// Copyright 2026 OpenObserve Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

mod cache;
pub mod caller;
mod destinations;
mod folders;
pub mod grpc;
mod pipelines;
mod tokens;

use std::sync::{Arc, LazyLock};

use anyhow::{Context, Result, ensure};
pub use cache::used_bytes as policy_cache_used_bytes;
pub use destinations::{
    DestinationApprovalRequest, authorize_alert_destinations, authorized_alert_destination,
    authorized_alert_destination_with_template, available_alert_destinations, destination_name,
    replace_destination_approvals, validate_report_renderer,
};
pub use folders::{authorize_folder_move, visible_folders};
pub use openobserve_rbac::{
    Action, DestinationApproval, Engine, Grant, PolicyDocument, Resource, ResourceKind, Role,
    STREAM_TYPES,
};
pub use pipelines::authorize_pipeline_permissions;
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, FromQueryResult, QueryFilter, Statement};
pub use tokens::ingestion_token_subjects;

use crate::{
    db,
    table::{
        entity::{organizations, users},
        users::get_id_by_email_with,
    },
};

/// Every RBAC refusal a client sees, whichever check failed.
pub const DENIED_MESSAGE: &str = "Access denied by organization RBAC policy";

/// The stored policy text of the organization whose placeholder the caller appends.
const POLICY_VALUE: &str =
    "SELECT value FROM meta WHERE module = 'rbac' AND key2 = 'policy' AND start_dt = 0 AND key1 = ";

/// A user subject, its membership and the policy text in one read. `$1` is a resolved ID; else
/// `$2`/`$3` is the email and its lowercase, resolved as `users::get_id_by_email_with` does.
static SUBJECT_POLICY_SQL: LazyLock<String> = LazyLock::new(|| {
    format!(
        "SELECT users.id, (users.is_root = true OR EXISTS (SELECT 1 FROM org_users WHERE org_users.email = users.email AND org_users.org_id = $4)) AS member, ({POLICY_VALUE}$4) AS policy FROM users WHERE users.id = COALESCE($1, (SELECT id FROM users WHERE email IN ($2, $3) ORDER BY CASE WHEN email = $2 THEN 0 ELSE 1 END LIMIT 1), (SELECT id FROM users WHERE LOWER(email) = $3 LIMIT 1))"
    )
});

/// Who a decision is for.
#[derive(Clone, Copy, Debug)]
pub enum Subject<'a> {
    /// A verified user's email, resolved in the same statement that reads the policy.
    Email(&'a str),
    /// A stable policy subject: a user ID or an `org-token:` subject.
    Id(&'a str),
}

pub fn enabled() -> bool {
    config::get_config().common.rbac_enabled
}

/// An authorization failure as the error every API layer already maps to HTTP 403.
pub fn denied(reason: impl std::fmt::Display) -> crate::errors::Error {
    crate::errors::Error::ErrorCode(crate::errors::ErrorCodes::AuthorizationDenied(
        reason.to_string(),
    ))
}

/// Refuses work that has no scoped RBAC path while RBAC is on.
pub fn refuse_when_enabled(reason: impl std::fmt::Display) -> crate::errors::Result<()> {
    if enabled() {
        return Err(denied(reason));
    }
    Ok(())
}

/// A password belongs to the global identity: only a verified self-update may change it.
pub fn password_change_denied(
    initiator: &str,
    target: &str,
    self_update: bool,
    new_password: bool,
) -> bool {
    new_password && (initiator != target || !self_update)
}

/// Whether `error` is an RBAC denial, which APIs answer with HTTP 403.
pub fn is_denied(error: &crate::errors::Error) -> bool {
    matches!(
        error,
        crate::errors::Error::ErrorCode(crate::errors::ErrorCodes::AuthorizationDenied(_))
    )
}

/// The text a client sees for `error`; a denial never reveals which check failed.
pub fn public_message(error: &crate::errors::Error) -> String {
    if is_denied(error) {
        DENIED_MESSAGE.to_string()
    } else {
        error.to_string()
    }
}

pub async fn user_subject(email: &str) -> Result<String> {
    get_id_by_email_with(db::get_orm_client_rw().await, email)
        .await?
        .context("RBAC identity does not exist")
}

pub async fn validate_subject(subject: &str, organization: &str) -> Result<()> {
    validate_subject_on(db::get_orm_client_rw().await, subject, organization).await
}

/// Fails unless `user_id` is a non-root service account of `org_id`, read from the primary store.
pub async fn validate_service_account_target(org_id: &str, user_id: &str) -> Result<()> {
    if !enabled() {
        return Ok(());
    }
    validate_service_account_target_on(db::get_orm_client_rw().await, org_id, user_id).await
}

pub async fn validate_service_account_target_on<C: ConnectionTrait>(
    client: &C,
    org_id: &str,
    user_id: &str,
) -> Result<()> {
    // Mutation also resolves email case-insensitively, so ambiguous identities must deny.
    let records = client
        .query_all(Statement::from_sql_and_values(
            client.get_database_backend(),
            "SELECT users.is_root, org_users.role FROM users INNER JOIN org_users ON users.email = org_users.email WHERE LOWER(users.email) = LOWER($1) AND org_users.org_id = $2 AND (SELECT COUNT(*) FROM users AS candidates WHERE LOWER(candidates.email) = LOWER($1)) = 1",
            [user_id.into(), org_id.into()],
        ))
        .await?;
    let [record] = records.as_slice() else {
        anyhow::bail!("Service account target is not permitted");
    };
    let is_root: bool = record.try_get("", "is_root")?;
    let role: i16 = record.try_get("", "role")?;
    anyhow::ensure!(
        !is_root && role == i16::from(config::meta::user::UserRole::ServiceAccount),
        "Service account target is not permitted"
    );
    Ok(())
}

pub async fn member_subjects(org: &str) -> Result<Vec<(String, String)>> {
    let db = db::get_orm_client_rw().await;
    let members = db
        .query_all(Statement::from_sql_and_values(
            db.get_database_backend(),
            "SELECT u.id, u.email FROM users u JOIN org_users ou ON ou.email = u.email
         WHERE ou.org_id = $1 ORDER BY u.email",
            [org.into()],
        ))
        .await?;
    members
        .into_iter()
        .map(|row| Ok((row.try_get("", "id")?, row.try_get("", "email")?)))
        .collect()
}

pub async fn visible_organizations(email: &str) -> Result<Vec<organizations::Model>> {
    let db = db::get_orm_client_rw().await;
    let subject = get_id_by_email_with(db, email)
        .await?
        .context("unknown identity")?;
    visible_organizations_on(db, &subject).await
}

pub async fn authorize_user(
    email: &str,
    organization: &str,
    action: Action,
    resource: Resource,
) -> Result<()> {
    authorize_all(Subject::Email(email), organization, &[action], &[resource]).await?;
    Ok(())
}

pub async fn authorize_subject(
    subject: &str,
    organization: &str,
    action: Action,
    resource: Resource,
) -> Result<()> {
    authorize_all(Subject::Id(subject), organization, &[action], &[resource]).await?;
    Ok(())
}

/// Fails unless `subject` may take every action on every resource, from one primary read.
/// Returns the subject ID it resolved to; `None` while RBAC is off, which allows everything.
pub async fn authorize_all(
    subject: Subject<'_>,
    organization: &str,
    actions: &[Action],
    resources: &[Resource],
) -> Result<Option<String>> {
    if !enabled() {
        return Ok(None);
    }
    let (subject, engine) = policy_for(subject, organization).await?;
    permits_all(&engine, &subject, organization, actions, resources)?;
    Ok(Some(subject))
}

/// The subject ID `subject` resolves to and the organization's compiled policy, after the
/// membership check; one primary read per API request, so revocation applies to the next one.
pub async fn policy_for(subject: Subject<'_>, organization: &str) -> Result<(String, Arc<Engine>)> {
    caller::reuse_policy(subject, organization, async {
        policy_for_on(db::get_orm_client_rw().await, subject, organization).await
    })
    .await
}

/// Fails unless `engine` lets `subject` take every action on every resource.
pub fn permits_all(
    engine: &Engine,
    subject: &str,
    organization: &str,
    actions: &[Action],
    resources: &[Resource],
) -> Result<()> {
    ensure!(!resources.is_empty(), "RBAC access denied");
    let allowed = decide(engine, subject, organization, actions, resources)?;
    ensure!(
        allowed.into_iter().all(|allowed| allowed),
        "RBAC access denied"
    );
    Ok(())
}

/// Whether `id` is in a [`readable_object_ids`] result; `None` means every object is readable.
pub fn readable(ids: &Option<std::collections::BTreeSet<String>>, id: &str) -> bool {
    ids.as_ref().is_none_or(|ids| ids.contains(id))
}

/// A wildcard grant leaves the list unrestricted. Named grants must enter paginated queries by ID.
pub async fn readable_object_ids(
    email: &str,
    organization: &str,
    kind: ResourceKind,
) -> Result<Option<std::collections::BTreeSet<String>>> {
    if !enabled() {
        return Ok(None);
    }
    let (subject, engine) = policy_for(Subject::Email(email), organization).await?;
    engine.readable_names(&subject, organization, kind)
}

/// Keeps the `items` whose resource `email` may `action`; with RBAC disabled, all of them.
pub async fn retain_allowed<T>(
    email: &str,
    organization: &str,
    action: Action,
    items: Vec<T>,
    resource: impl Fn(&T) -> Resource,
) -> Result<Vec<T>> {
    if !enabled() {
        return Ok(items);
    }
    let resources: Vec<_> = items.iter().map(resource).collect();
    let (subject, engine) = policy_for(Subject::Email(email), organization).await?;
    let allowed = decide(&engine, &subject, organization, &[action], &resources)?;
    Ok(items
        .into_iter()
        .zip(allowed)
        .filter_map(|(item, allowed)| allowed.then_some(item))
        .collect())
}

pub async fn read_policy(organization: &str) -> Result<PolicyDocument> {
    read_policy_on(db::get_orm_client_rw().await, organization).await
}

/// Concurrent revocation invalidates the write's authorization snapshot. [strong]
pub async fn replace_policy(
    email: &str,
    organization: &str,
    expected_version: u64,
    grants: Vec<Grant>,
) -> Result<PolicyDocument> {
    ensure!(enabled(), "RBAC is disabled");
    replace_policy_on(
        db::get_orm_client_rw().await,
        email,
        organization,
        expected_version,
        grants,
    )
    .await
}

/// Only a persisted root can initialize an existing organization once. [strong]
pub async fn bootstrap(email: &str, organization: &str) -> Result<PolicyDocument> {
    ensure!(enabled(), "RBAC is disabled");
    bootstrap_on(db::get_orm_client_rw().await, email, organization).await
}

/// Drops a departed member's grants, so a later re-invite starts without their old rights.
pub async fn revoke_departed(organization: &str, subject: Option<&str>) {
    let Some(subject) = subject.filter(|_| enabled()) else {
        return;
    };
    if let Err(e) = revoke_subject_on(db::get_orm_client_rw().await, organization, subject).await {
        log::error!("[RBAC] removing the grants of {subject} in {organization}: {e}");
    }
    match crate::pipeline::execution::owned_by(organization, subject).await {
        Ok(names) if !names.is_empty() => log::warn!(
            "[RBAC] {subject} left {organization}; writes into the sources of pipelines {names:?} are refused until someone saves them again"
        ),
        Ok(_) => {}
        Err(e) => log::error!("[RBAC] listing the pipelines of {subject} in {organization}: {e}"),
    }
}

async fn visible_organizations_on<C: ConnectionTrait>(
    db: &C,
    subject: &str,
) -> Result<Vec<organizations::Model>> {
    let rows = db.query_all(Statement::from_sql_and_values(db.get_database_backend(),
        "SELECT o.*, m.value AS policy FROM organizations o
         JOIN meta m ON m.module = 'rbac' AND m.key1 = o.identifier AND m.key2 = 'policy' AND m.start_dt = 0
         JOIN users u ON u.id = $1
         WHERE o.deleted_at IS NULL AND (u.is_root = true OR EXISTS (
            SELECT 1 FROM org_users ou WHERE ou.email = u.email AND ou.org_id = o.identifier))
         ORDER BY o.org_name, o.identifier", [subject.into()])).await?;
    let mut visible = Vec::new();
    for row in rows {
        let organization = organizations::Model::from_query_result(&row, "")?;
        let raw: String = row.try_get("", "policy")?;
        if let Ok(policy) = decode_policy(raw.as_bytes(), &organization.identifier)
            && policy.grants.iter().any(|grant| grant.subject == subject)
        {
            visible.push(organization);
        }
    }
    Ok(visible)
}

/// Membership of `subject` alone, through the same statement a decision uses.
async fn validate_subject_on<C: ConnectionTrait>(
    client: &C,
    subject: &str,
    organization: &str,
) -> Result<()> {
    subject_policy_on(client, Subject::Id(subject), organization).await?;
    Ok(())
}

async fn policy_for_on<C: ConnectionTrait>(
    client: &C,
    subject: Subject<'_>,
    organization: &str,
) -> Result<(String, Arc<Engine>)> {
    let (subject, raw) = subject_policy_on(client, subject, organization).await?;
    let raw = raw.context("RBAC policy has not been initialized")?;
    let engine = cache::engine(organization, &raw)?;
    Ok((subject, engine))
}

/// One primary-store statement resolves the subject, checks its membership and reads the policy
/// text. Root bootstrap may precede org membership; it still needs explicit policy grants.
async fn subject_policy_on<C: ConnectionTrait>(
    client: &C,
    subject: Subject<'_>,
    organization: &str,
) -> Result<(String, Option<String>)> {
    validate_organization(organization)?;
    let (id, email) = match subject {
        Subject::Id(id) => {
            if let Some(token) = openobserve_rbac::token_subject_id(id)? {
                let policy = tokens::token_policy_on(client, token, organization).await?;
                return Ok((id.to_owned(), policy));
            }
            (Some(id), None)
        }
        Subject::Email(email) => (None, Some(email)),
    };
    let lowered = email.map(str::to_lowercase);
    let row = client
        .query_one(Statement::from_sql_and_values(
            client.get_database_backend(),
            SUBJECT_POLICY_SQL.as_str(),
            [id.into(), email.into(), lowered.into(), organization.into()],
        ))
        .await?;
    let Some(row) = row else {
        match subject {
            Subject::Email(_) => anyhow::bail!("RBAC identity does not exist"),
            Subject::Id(_) => anyhow::bail!("RBAC organization membership denied"),
        }
    };
    let resolved: String = row.try_get("", "id")?;
    // A user ID never takes the token path, which only a token subject may use.
    ensure!(
        openobserve_rbac::token_subject_id(&resolved)?.is_none(),
        "RBAC organization membership denied"
    );
    let member: bool = row.try_get("", "member")?;
    ensure!(member, "RBAC organization membership denied");
    Ok((resolved, row.try_get("", "policy")?))
}

async fn read_policy_on<C: ConnectionTrait>(
    client: &C,
    organization: &str,
) -> Result<PolicyDocument> {
    let value = read_policy_text_on(client, organization).await?;
    decode_policy(value.as_bytes(), organization)
}

async fn read_policy_text_on<C: ConnectionTrait>(client: &C, organization: &str) -> Result<String> {
    policy_text_on(client, organization)
        .await?
        .context("RBAC policy has not been initialized")
}

async fn policy_text_on<C: ConnectionTrait>(
    client: &C,
    organization: &str,
) -> Result<Option<String>> {
    validate_organization(organization)?;
    let row = client
        .query_one(Statement::from_sql_and_values(
            client.get_database_backend(),
            format!("{POLICY_VALUE}$1"),
            [organization.into()],
        ))
        .await?;
    Ok(row.map(|row| row.try_get("", "value")).transpose()?)
}

/// Removes every grant of `subject`, retrying when a concurrent save wins the write.
async fn revoke_subject_on<C: ConnectionTrait>(
    client: &C,
    organization: &str,
    subject: &str,
) -> Result<()> {
    for _ in 0..3 {
        let Some(raw) = policy_text_on(client, organization).await? else {
            return Ok(());
        };
        let current = decode_policy(raw.as_bytes(), organization)?;
        if !current.grants.iter().any(|grant| grant.subject == subject) {
            return Ok(());
        }
        let mut document = current.clone();
        document.grants.retain(|grant| grant.subject != subject);
        // Without an administrator no one could manage or even decode the policy again.
        if !has_member_admin(client, &document).await {
            log::warn!(
                "[RBAC] kept the last organization administrator {subject} in {organization}"
            );
            return Ok(());
        }
        document.version = current
            .version
            .checked_add(1)
            .context("RBAC version overflow")?;
        if write_policy_on(client, &document, Some(current))
            .await
            .is_ok()
        {
            return Ok(());
        }
    }
    anyhow::bail!("RBAC policy kept changing during the revocation")
}

async fn replace_policy_on<C: ConnectionTrait>(
    client: &C,
    email: &str,
    organization: &str,
    expected_version: u64,
    grants: Vec<Grant>,
) -> Result<PolicyDocument> {
    let subject = get_id_by_email_with(client, email)
        .await?
        .context("unknown identity")?;
    validate_subject_on(client, &subject, organization).await?;
    let current = read_policy_on(client, organization).await?;
    ensure!(
        current.version == expected_version,
        "RBAC policy version conflict"
    );
    ensure!(
        Engine::new(&current)?.authorize(
            &subject,
            organization,
            Action::Manage,
            &Resource::organization()
        )?,
        "RBAC policy administration denied"
    );
    let document = PolicyDocument {
        destination_approvals: current.destination_approvals.clone(),
        schema_version: 1,
        version: expected_version
            .checked_add(1)
            .context("RBAC version overflow")?,
        organization: organization.into(),
        grants,
    };
    document.validate()?;
    // An unchanged grant of a departed subject is inert, so it must not block every later save.
    for grant in document
        .grants
        .iter()
        .filter(|g| !current.grants.contains(g))
    {
        validate_subject_on(client, &grant.subject, organization).await?;
    }

    ensure!(
        has_member_admin(client, &document).await,
        "policy requires an organization administrator"
    );
    write_policy_on(client, &document, Some(current)).await?;
    Ok(document)
}

async fn bootstrap_on<C: ConnectionTrait>(
    client: &C,
    email: &str,
    organization: &str,
) -> Result<PolicyDocument> {
    validate_organization(organization)?;
    let subject = get_id_by_email_with(client, email)
        .await?
        .context("unknown identity")?;
    let user = users::Entity::find_by_id(subject.clone())
        .one(client)
        .await?
        .context("unknown root")?;
    ensure!(user.is_root, "RBAC bootstrap requires root");
    ensure!(
        organizations::Entity::find()
            .filter(organizations::Column::Identifier.eq(organization))
            .one(client)
            .await?
            .is_some(),
        "unknown organization"
    );
    let document = PolicyDocument {
        destination_approvals: vec![],
        schema_version: 1,
        version: 1,
        organization: organization.into(),
        grants: vec![Grant {
            subject,
            role: Role::Admin,
            resources: vec![Resource::organization()],
        }],
    };
    document.validate()?;
    write_policy_on(client, &document, None).await?;
    Ok(document)
}

fn validate_organization(organization: &str) -> Result<()> {
    ensure!(
        !organization.is_empty() && !organization.contains(['/', '*', '\0']),
        "invalid organization"
    );
    Ok(())
}

/// Whether `subject` may take every action on each resource, in order.
fn decide(
    engine: &Engine,
    subject: &str,
    organization: &str,
    actions: &[Action],
    resources: &[Resource],
) -> Result<Vec<bool>> {
    ensure!(!actions.is_empty(), "RBAC decision needs an action");
    resources
        .iter()
        .map(|resource| {
            for action in actions {
                if !engine.authorize(subject, organization, *action, resource)? {
                    return Ok(false);
                }
            }
            Ok(true)
        })
        .collect()
}

/// A departed admin's stale grant cannot manage the policy, so only a current member counts.
async fn has_member_admin<C: ConnectionTrait>(client: &C, document: &PolicyDocument) -> bool {
    let admins = document.grants.iter().filter(|grant| {
        grant.role == Role::Admin && grant.resources.contains(&Resource::organization())
    });
    for admin in admins {
        if validate_subject_on(client, &admin.subject, &document.organization)
            .await
            .is_ok()
        {
            return true;
        }
    }
    false
}

fn decode_policy(bytes: &[u8], organization: &str) -> Result<PolicyDocument> {
    let document: PolicyDocument = serde_json::from_slice(bytes)?;
    document.validate()?;
    ensure!(
        document.organization == organization,
        "RBAC policy organization mismatch"
    );
    Ok(document)
}

async fn write_policy_on<C: ConnectionTrait>(
    client: &C,
    document: &PolicyDocument,
    previous: Option<PolicyDocument>,
) -> Result<()> {
    let value = serde_json::to_string(document)?;
    let result = if let Some(previous) = previous {
        client.execute(Statement::from_sql_and_values(client.get_database_backend(),
            "UPDATE meta SET value = $1 WHERE module = 'rbac' AND key1 = $2 AND key2 = 'policy' AND start_dt = 0 AND value = $3",
            [value.into(),document.organization.clone().into(),serde_json::to_string(&previous)?.into()])).await?
    } else {
        client.execute(Statement::from_sql_and_values(client.get_database_backend(),
            "INSERT INTO meta (module,key1,key2,start_dt,value) VALUES ('rbac',$1,'policy',0,$2) ON CONFLICT (module,key1,key2,start_dt) DO NOTHING",
            [document.organization.clone().into(),value.into()])).await?
    };
    ensure!(result.rows_affected() == 1, "RBAC policy version conflict");
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{
        net::IpAddr,
        sync::atomic::{AtomicU64, Ordering},
        time::{SystemTime, UNIX_EPOCH},
    };

    use sea_orm::{
        ConnectOptions, Database, DatabaseBackend, DatabaseConnection, DbErr, ExecResult,
        QueryResult, Schema,
    };

    use super::*;

    static SCHEMA_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    /// Each decision for a resolved subject ID, as the request paths make it.
    async fn allowed_subject_resource_actions_on<C: ConnectionTrait>(
        client: &C,
        subject: &str,
        organization: &str,
        actions: &[Action],
        resources: &[Resource],
    ) -> Result<Vec<bool>> {
        let (subject, engine) = policy_for_on(client, Subject::Id(subject), organization).await?;
        decide(&engine, &subject, organization, actions, resources)
    }

    /// A connection that counts the statements a decision sends.
    struct Counting<'a> {
        inner: &'a DatabaseConnection,
        statements: AtomicU64,
    }

    impl<'a> Counting<'a> {
        fn new(inner: &'a DatabaseConnection) -> Self {
            Self {
                inner,
                statements: AtomicU64::new(0),
            }
        }

        fn take(&self) -> u64 {
            self.statements.swap(0, Ordering::Relaxed)
        }

        fn count(&self) {
            self.statements.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[async_trait::async_trait]
    impl ConnectionTrait for Counting<'_> {
        fn get_database_backend(&self) -> DatabaseBackend {
            self.inner.get_database_backend()
        }

        async fn execute(&self, stmt: Statement) -> Result<ExecResult, DbErr> {
            self.count();
            self.inner.execute(stmt).await
        }

        async fn execute_unprepared(&self, sql: &str) -> Result<ExecResult, DbErr> {
            self.count();
            self.inner.execute_unprepared(sql).await
        }

        async fn query_one(&self, stmt: Statement) -> Result<Option<QueryResult>, DbErr> {
            self.count();
            self.inner.query_one(stmt).await
        }

        async fn query_all(&self, stmt: Statement) -> Result<Vec<QueryResult>, DbErr> {
            self.count();
            self.inner.query_all(stmt).await
        }
    }

    async fn database() -> DatabaseConnection {
        let client = match std::env::var("O2_RBAC_TEST_POSTGRES_URL") {
            Ok(url) => postgres_fixture(url).await,
            Err(std::env::VarError::NotPresent) => {
                let mut options = ConnectOptions::new("sqlite::memory:");
                options.max_connections(1);
                Database::connect(options).await.unwrap()
            }
            Err(std::env::VarError::NotUnicode(_)) => panic!("test database URL must be UTF-8"),
        };
        let backend = client.get_database_backend();
        let schema = Schema::new(backend);
        for statement in [
            schema.create_table_from_entity(users::Entity),
            schema.create_table_from_entity(organizations::Entity),
        ] {
            client.execute(backend.build(&statement)).await.unwrap();
        }
        let identity = if backend == DatabaseBackend::Sqlite {
            "INTEGER PRIMARY KEY AUTOINCREMENT"
        } else {
            assert_eq!(backend, DatabaseBackend::Postgres);
            "BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY"
        };
        client.execute_unprepared(&format!("CREATE TABLE meta (id {identity},module TEXT NOT NULL,key1 TEXT NOT NULL,key2 TEXT NOT NULL,start_dt BIGINT NOT NULL,value TEXT NOT NULL,UNIQUE(module,key1,key2,start_dt))")).await.unwrap();
        client.execute_unprepared("INSERT INTO organizations(identifier,org_name,org_type,status,created_at,updated_at) VALUES ('org','Org',0,'active',0,0)").await.unwrap();
        for (id, email, root) in [
            ("root-id", "root@example.test", true),
            ("viewer-id", "viewer@example.test", false),
        ] {
            client.execute(Statement::from_sql_and_values(backend,
                "INSERT INTO users(id,email,first_name,last_name,password,salt,is_root,user_type,created_at,updated_at,must_reset_password) VALUES($1,$2,'','','','',$3,0,0,0,false)",
                [id.into(),email.into(),root.into()])).await.unwrap();
        }
        client
            .execute_unprepared("CREATE TABLE org_users(email TEXT, org_id TEXT)")
            .await
            .unwrap();
        client
            .execute_unprepared("INSERT INTO org_users VALUES ('viewer@example.test', 'org')")
            .await
            .unwrap();
        client
    }

    async fn postgres_fixture(value: String) -> DatabaseConnection {
        assert_eq!(
            std::env::var("O2_RBAC_TEST_DISPOSABLE").as_deref(),
            Ok("1"),
            "PostgreSQL tests require explicit disposable-fixture acknowledgement"
        );
        let parsed = url::Url::parse(&value).expect("invalid disposable PostgreSQL URL");
        let host = parsed.host_str().unwrap_or("").trim_matches(['[', ']']);
        assert!(
            matches!(parsed.scheme(), "postgres" | "postgresql")
                && host
                    .parse::<IpAddr>()
                    .is_ok_and(|address| address.is_loopback())
                && parsed.port().is_some()
                && parsed.query().is_none()
                && parsed.fragment().is_none(),
            "PostgreSQL test URL must use an explicit numeric loopback host and port without query parameters"
        );
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sequence = SCHEMA_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let name = format!("rbac_test_{}_{nonce}_{sequence}", std::process::id());
        let mut options = ConnectOptions::new(value);
        options.max_connections(4).sqlx_logging(false);
        let setup = Database::connect(options.clone())
            .await
            .expect("could not connect to disposable PostgreSQL fixture");
        setup
            .execute_unprepared(&format!("CREATE SCHEMA {name}"))
            .await
            .expect("could not create isolated RBAC test schema");
        setup.close().await.unwrap();
        options.set_schema_search_path(name);
        Database::connect(options)
            .await
            .expect("could not connect to isolated RBAC test schema")
    }

    #[tokio::test]
    async fn organization_switcher_requires_a_grant_even_for_root() {
        let db = database().await;
        assert!(
            visible_organizations_on(&db, "root-id")
                .await
                .unwrap()
                .is_empty()
        );
        bootstrap_on(&db, "root@example.test", "org").await.unwrap();
        let visible = visible_organizations_on(&db, "root-id").await.unwrap();
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].identifier, "org");
        assert!(
            visible_organizations_on(&db, "viewer-id")
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn policy_bootstrap_requires_root_and_is_single_use() {
        let db = database().await;
        assert!(
            bootstrap_on(&db, "viewer@example.test", "org")
                .await
                .is_err()
        );
        assert!(read_policy_on(&db, "org").await.is_err());
        assert!(
            bootstrap_on(&db, "root@example.test", "missing")
                .await
                .is_err()
        );
        let policy = bootstrap_on(&db, "root@example.test", "org").await.unwrap();
        assert_eq!(policy.grants[0].subject, "root-id");
        assert!(bootstrap_on(&db, "root@example.test", "org").await.is_err());
        assert_eq!(read_policy_on(&db, "org").await.unwrap().version, 1);
    }

    #[tokio::test]
    async fn policy_membership_removal_denies_retained_grants_and_reassignment() {
        let db = database().await;
        let original = bootstrap_on(&db, "root@example.test", "org").await.unwrap();
        let mut grants = original.grants.clone();
        grants.push(Grant {
            subject: "viewer-id".into(),
            role: Role::Admin,
            resources: vec![Resource::organization()],
        });
        let policy = replace_policy_on(&db, "root@example.test", "org", 1, grants)
            .await
            .unwrap();
        validate_subject_on(&db, "viewer-id", "org").await.unwrap();
        assert_eq!(
            allowed_subject_resource_actions_on(
                &db,
                "viewer-id",
                "org",
                &[Action::Query],
                &[Resource::stream("logs", "api")]
            )
            .await
            .unwrap(),
            vec![true]
        );
        db.execute_unprepared("DELETE FROM org_users WHERE email = 'viewer@example.test'")
            .await
            .unwrap();
        assert!(validate_subject_on(&db, "viewer-id", "org").await.is_err());
        assert!(
            allowed_subject_resource_actions_on(
                &db,
                "viewer-id",
                "org",
                &[Action::Query],
                &[Resource::stream("logs", "api")]
            )
            .await
            .is_err()
        );
        assert!(
            allowed_subject_resource_actions_on(&db, "viewer-id", "org", &[Action::Read], &[])
                .await
                .is_err()
        );
        assert!(
            replace_policy_on(&db, "viewer@example.test", "org", 2, policy.grants.clone())
                .await
                .is_err()
        );
        let mut reassigned = policy.grants.clone();
        reassigned.last_mut().unwrap().role = Role::Viewer;
        assert!(
            replace_policy_on(&db, "root@example.test", "org", 2, reassigned)
                .await
                .is_err()
        );
        assert_eq!(read_policy_on(&db, "org").await.unwrap().version, 2);
        replace_policy_on(&db, "root@example.test", "org", 2, policy.grants.clone())
            .await
            .unwrap();
        validate_subject_on(&db, "root-id", "org").await.unwrap();
        let mut without_root_grant = policy.clone();
        without_root_grant
            .grants
            .retain(|grant| grant.subject != "root-id");
        assert!(
            !Engine::new(&without_root_grant)
                .unwrap()
                .authorize(
                    "root-id",
                    "org",
                    Action::Query,
                    &Resource::stream("logs", "ungranted")
                )
                .unwrap()
        );
        replace_policy_on(&db, "root@example.test", "org", 3, original.grants)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn revoking_a_departed_member_keeps_a_reinvite_from_restoring_old_rights() {
        let db = database().await;
        let original = bootstrap_on(&db, "root@example.test", "org").await.unwrap();
        let mut grants = original.grants.clone();
        grants.push(Grant {
            subject: "viewer-id".into(),
            role: Role::Viewer,
            resources: vec![Resource::stream("logs", "api")],
        });
        replace_policy_on(&db, "root@example.test", "org", 1, grants)
            .await
            .unwrap();
        db.execute_unprepared("DELETE FROM org_users WHERE email = 'viewer@example.test'")
            .await
            .unwrap();
        revoke_subject_on(&db, "org", "viewer-id").await.unwrap();
        let policy = read_policy_on(&db, "org").await.unwrap();
        assert_eq!(policy.version, 3);
        assert_eq!(policy.grants, original.grants);
        revoke_subject_on(&db, "org", "viewer-id").await.unwrap();
        assert_eq!(read_policy_on(&db, "org").await.unwrap().version, 3);
        revoke_subject_on(&db, "uninitialized", "viewer-id")
            .await
            .unwrap();
        revoke_subject_on(&db, "org", "root-id").await.unwrap();
        assert_eq!(read_policy_on(&db, "org").await.unwrap(), policy);

        db.execute_unprepared("INSERT INTO org_users VALUES ('viewer@example.test', 'org')")
            .await
            .unwrap();
        assert_eq!(
            allowed_subject_resource_actions_on(
                &db,
                "viewer-id",
                "org",
                &[Action::Query],
                &[Resource::stream("logs", "api")]
            )
            .await
            .unwrap(),
            vec![false]
        );
    }

    #[tokio::test]
    async fn a_departed_admin_does_not_count_as_the_last_administrator() {
        let db = database().await;
        let original = bootstrap_on(&db, "root@example.test", "org").await.unwrap();
        let mut grants = original.grants.clone();
        grants.push(Grant {
            subject: "viewer-id".into(),
            role: Role::Admin,
            resources: vec![Resource::organization()],
        });
        let policy = replace_policy_on(&db, "root@example.test", "org", 1, grants)
            .await
            .unwrap();
        db.execute_unprepared("DELETE FROM org_users WHERE email = 'viewer@example.test'")
            .await
            .unwrap();

        let mut demoted = policy.grants.clone();
        demoted[0].role = Role::Viewer;
        let refused = replace_policy_on(&db, "root@example.test", "org", 2, demoted).await;
        assert!(refused.is_err(), "{refused:?}");
        revoke_subject_on(&db, "org", "root-id").await.unwrap();
        assert_eq!(read_policy_on(&db, "org").await.unwrap(), policy);
    }

    #[tokio::test]
    async fn policy_updates_reject_escalation_and_stale_concurrent_writes() {
        let db = database().await;
        let policy = bootstrap_on(&db, "root@example.test", "org").await.unwrap();
        assert!(
            replace_policy_on(&db, "viewer@example.test", "org", 1, policy.grants.clone())
                .await
                .is_err()
        );
        let mut unknown = policy.grants.clone();
        unknown[0].subject = "missing-id".into();
        assert!(
            replace_policy_on(&db, "root@example.test", "org", 1, unknown)
                .await
                .is_err()
        );
        let (first, second) = tokio::join!(
            replace_policy_on(&db, "root@example.test", "org", 1, policy.grants.clone()),
            replace_policy_on(&db, "root@example.test", "org", 1, policy.grants.clone())
        );
        assert_eq!(usize::from(first.is_ok()) + usize::from(second.is_ok()), 1);
        assert_eq!(read_policy_on(&db, "org").await.unwrap().version, 2);
    }

    #[tokio::test]
    async fn policy_revocation_and_corruption_fail_closed() {
        let db = database().await;
        let original = bootstrap_on(&db, "root@example.test", "org").await.unwrap();
        let mut grants = original.grants.clone();
        grants.push(Grant {
            subject: "viewer-id".into(),
            role: Role::Viewer,
            resources: vec![Resource::stream("logs", "api")],
        });
        replace_policy_on(&db, "root@example.test", "org", 1, grants)
            .await
            .unwrap();
        let before = read_policy_on(&db, "org").await.unwrap();
        assert!(
            Engine::new(&before)
                .unwrap()
                .authorize(
                    "viewer-id",
                    "org",
                    Action::Query,
                    &Resource::stream("logs", "api")
                )
                .unwrap()
        );
        replace_policy_on(&db, "root@example.test", "org", 2, original.grants)
            .await
            .unwrap();
        let after = read_policy_on(&db, "org").await.unwrap();
        assert!(
            !Engine::new(&after)
                .unwrap()
                .authorize(
                    "viewer-id",
                    "org",
                    Action::Query,
                    &Resource::stream("logs", "api")
                )
                .unwrap()
        );
        db.execute_unprepared("UPDATE meta SET value='not json'")
            .await
            .unwrap();
        assert!(read_policy_on(&db, "org").await.is_err());
        assert!(bootstrap_on(&db, "root@example.test", "org").await.is_err());
    }

    #[tokio::test]
    async fn policy_revoked_administrator_cannot_restore_old_snapshot() {
        let db = database().await;
        let original = bootstrap_on(&db, "root@example.test", "org").await.unwrap();
        let mut grants = original.grants.clone();
        grants.push(Grant {
            subject: "viewer-id".into(),
            role: Role::Admin,
            resources: vec![Resource::organization()],
        });
        let captured = replace_policy_on(&db, "root@example.test", "org", 1, grants)
            .await
            .unwrap();
        replace_policy_on(&db, "root@example.test", "org", 2, original.grants)
            .await
            .unwrap();
        let mut stale_update = captured.clone();
        stale_update.version = 3;
        assert!(
            write_policy_on(&db, &stale_update, Some(captured))
                .await
                .is_err()
        );
        assert!(
            replace_policy_on(&db, "viewer@example.test", "org", 3, stale_update.grants)
                .await
                .is_err()
        );
        let current = read_policy_on(&db, "org").await.unwrap();
        assert_eq!(current.version, 3);
        assert_eq!(current.grants.len(), 1);
        assert_eq!(current.grants[0].subject, "root-id");
    }

    #[tokio::test]
    async fn every_stream_type_is_decided_without_failing_the_listing() {
        use config::meta::stream::{ALL_STREAM_TYPES, StreamType};

        let db = database().await;
        let original = bootstrap_on(&db, "root@example.test", "org").await.unwrap();
        let mut grants = original.grants;
        grants.push(Grant {
            subject: "viewer-id".into(),
            role: Role::Viewer,
            resources: vec![
                Resource::stream("profiles", "cpu"),
                Resource::stream("service_graph", "edges"),
            ],
        });
        replace_policy_on(&db, "root@example.test", "org", 1, grants)
            .await
            .unwrap();
        let listing: Vec<_> = ALL_STREAM_TYPES
            .iter()
            .map(|stream_type| match stream_type {
                // Exhaustive, so a new upstream stream type fails to build until RBAC accepts it.
                StreamType::Logs
                | StreamType::Metrics
                | StreamType::Traces
                | StreamType::Profiles
                | StreamType::ServiceGraph
                | StreamType::EnrichmentTables
                | StreamType::Filelist
                | StreamType::Metadata
                | StreamType::Index => Resource::stream(&stream_type.to_string(), "cpu"),
            })
            .collect();
        assert_eq!(
            allowed_subject_resource_actions_on(&db, "root-id", "org", &[Action::Read], &listing)
                .await
                .unwrap(),
            vec![true; listing.len()]
        );
        let scoped =
            allowed_subject_resource_actions_on(&db, "viewer-id", "org", &[Action::Read], &listing)
                .await
                .unwrap();
        for (resource, allowed) in listing.iter().zip(scoped) {
            assert_eq!(allowed, resource.stream_type == "profiles", "{resource:?}");
        }
        let graph = [
            Resource::stream("service_graph", "edges"),
            Resource::stream("service_graph", "other"),
        ];
        assert_eq!(
            allowed_subject_resource_actions_on(&db, "root-id", "org", &[Action::Query], &graph)
                .await
                .unwrap(),
            vec![true, true]
        );
        assert_eq!(
            allowed_subject_resource_actions_on(&db, "viewer-id", "org", &[Action::Query], &graph)
                .await
                .unwrap(),
            vec![true, false]
        );
    }

    async fn grant_viewer_and_token(db: &DatabaseConnection, token: &str) -> PolicyDocument {
        let backend = db.get_database_backend();
        let table = Schema::new(backend)
            .create_table_from_entity(crate::table::entity::org_ingestion_tokens::Entity);
        db.execute(backend.build(&table)).await.unwrap();
        db.execute(Statement::from_sql_and_values(backend,
            "INSERT INTO org_ingestion_tokens(id,org_id,name,token,description,is_default,enabled,created_by,created_at,updated_at) VALUES($1,'org','collector','secret','',false,true,'admin',0,0)",
            [token.into()])).await.unwrap();
        let original = bootstrap_on(db, "root@example.test", "org").await.unwrap();
        let mut grants = original.grants.clone();
        for (subject, role) in [
            ("viewer-id".to_string(), Role::Viewer),
            (format!("org-token:{token}"), Role::Ingester),
        ] {
            grants.push(Grant {
                subject,
                role,
                resources: vec![Resource::stream("logs", "api")],
            });
        }
        replace_policy_on(db, "root@example.test", "org", 1, grants)
            .await
            .unwrap();
        original
    }

    async fn api_decision<C: ConnectionTrait>(
        client: &C,
        subject: Subject<'_>,
        action: Action,
    ) -> Result<Vec<bool>> {
        let (subject, engine) = policy_for_on(client, subject, "org").await?;
        let api = [Resource::stream("logs", "api")];
        decide(&engine, &subject, "org", &[action], &api)
    }

    #[tokio::test]
    async fn one_decision_is_one_statement_for_ids_emails_and_tokens() {
        let db = database().await;
        let token = "000000000000000000000000001";
        grant_viewer_and_token(&db, token).await;
        let counting = Counting::new(&db);
        let token_subject = format!("org-token:{token}");
        for (subject, action) in [
            (Subject::Id("viewer-id"), Action::Query),
            (Subject::Email("Viewer@Example.test"), Action::Query),
            (Subject::Id(&token_subject), Action::Ingest),
        ] {
            assert_eq!(
                api_decision(&counting, subject, action).await.unwrap(),
                [true]
            );
            assert_eq!(counting.take(), 1);
        }
        let api = [Resource::stream("logs", "api")];
        assert_eq!(
            allowed_subject_resource_actions_on(
                &counting,
                "viewer-id",
                "org",
                &[Action::Query],
                &api
            )
            .await
            .unwrap(),
            vec![true]
        );
        assert_eq!(counting.take(), 1);
    }

    #[tokio::test]
    async fn a_changed_policy_text_is_honored_on_the_next_check() {
        let db = database().await;
        let token = "000000000000000000000000001";
        let original = grant_viewer_and_token(&db, token).await;
        let query = |subject| api_decision(&db, subject, Action::Query);
        assert_eq!(query(Subject::Id("viewer-id")).await.unwrap(), vec![true]);
        assert_eq!(
            query(Subject::Email("viewer@example.test")).await.unwrap(),
            vec![true]
        );
        replace_policy_on(&db, "root@example.test", "org", 2, original.grants)
            .await
            .unwrap();
        assert_eq!(query(Subject::Id("viewer-id")).await.unwrap(), vec![false]);
        assert_eq!(
            query(Subject::Email("viewer@example.test")).await.unwrap(),
            vec![false]
        );
        db.execute_unprepared("UPDATE meta SET value='not json'")
            .await
            .unwrap();
        assert!(query(Subject::Id("viewer-id")).await.is_err());
        assert!(query(Subject::Id("root-id")).await.is_err());
    }

    #[tokio::test]
    async fn the_one_statement_resolves_and_admits_subjects_as_the_separate_reads_did() {
        let db = database().await;
        let token = "000000000000000000000000001";
        grant_viewer_and_token(&db, token).await;
        for (id, email) in [
            ("mixed-id", "Mixed@Example.test"),
            ("upper-id", "Case@Example.test"),
            ("lower-id", "case@example.test"),
        ] {
            db.execute(Statement::from_sql_and_values(db.get_database_backend(),
                "INSERT INTO users(id,email,first_name,last_name,password,salt,is_root,user_type,created_at,updated_at,must_reset_password) VALUES($1,$2,'','','','',false,0,0,0,false)",
                [id.into(), email.into()])).await.unwrap();
        }
        db.execute_unprepared("INSERT INTO org_users VALUES ('Mixed@Example.test', 'org'), ('Case@Example.test', 'org'), ('case@example.test', 'org')")
            .await
            .unwrap();
        for email in [
            "viewer@example.test",
            "VIEWER@example.test",
            "root@example.test",
            "mixed@example.test",
            "Case@Example.test",
            "CASE@example.test",
            "case@example.test",
        ] {
            let expected = get_id_by_email_with(&db, email).await.unwrap().unwrap();
            let (subject, _) = subject_policy_on(&db, Subject::Email(email), "org")
                .await
                .unwrap();
            assert_eq!(subject, expected, "{email}");
        }
        assert!(
            subject_policy_on(&db, Subject::Email("missing@example.test"), "org")
                .await
                .is_err()
        );
        // Root needs no membership row; a removed member and an unknown ID are refused.
        assert!(
            subject_policy_on(&db, Subject::Id("root-id"), "org")
                .await
                .is_ok()
        );
        db.execute_unprepared("DELETE FROM org_users WHERE email = 'viewer@example.test'")
            .await
            .unwrap();
        for subject in [
            Subject::Id("viewer-id"),
            Subject::Email("viewer@example.test"),
            Subject::Id("missing-id"),
            Subject::Id("bad:namespace"),
        ] {
            assert!(subject_policy_on(&db, subject, "org").await.is_err());
        }
        // Root is a member of every organization, but one without a policy decides nothing.
        assert!(
            subject_policy_on(&db, Subject::Id("root-id"), "other")
                .await
                .is_ok_and(|(_, policy)| policy.is_none())
        );
        assert!(
            policy_for_on(&db, Subject::Id("root-id"), "other")
                .await
                .is_err()
        );
        let token_subject = format!("org-token:{token}");
        assert!(
            subject_policy_on(&db, Subject::Id(&token_subject), "org")
                .await
                .is_ok()
        );
        db.execute_unprepared("UPDATE org_ingestion_tokens SET enabled = false")
            .await
            .unwrap();
        assert!(
            subject_policy_on(&db, Subject::Id(&token_subject), "org")
                .await
                .is_err()
        );
        db.execute_unprepared(
            "UPDATE org_ingestion_tokens SET enabled = true, created_by = 'system'",
        )
        .await
        .unwrap();
        assert!(
            subject_policy_on(&db, Subject::Id(&token_subject), "org")
                .await
                .is_err()
        );
    }
}
