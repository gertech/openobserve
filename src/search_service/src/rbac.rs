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

use std::future::Future;

use ::datafusion::common::TableReference;
use config::{
    datafusion::request::FlightSearchRequest,
    meta::{search, sql::TableReferenceExt, stream::StreamType},
};
use infra::{
    errors::Error,
    rbac::caller::{self, Caller},
};
use proto::cluster_rpc::MetricsQueryRequest;
use tonic::Status;

use crate::input::{CacheMode, SearchInput};

/// Runs a gRPC search as the identity its sender resolved: the delegated subject, else its user.
pub async fn grpc_search(
    subject: &Option<String>,
    user: &Option<String>,
    search: impl Future<Output = Result<search::Response, Error>>,
) -> Result<search::Response, Error> {
    let caller = match subject.clone().filter(|_| infra::rbac::enabled()) {
        Some(subject) => Caller::Subject(subject),
        None => Caller::User(user.clone().unwrap_or_default()),
    };
    caller::scope(caller, search)
        .await
        .map_err(infra::rbac::denied)?
}

/// Authorizes a flight leg for the subject its leader delegated, else for its user.
pub async fn authorize_flight(
    req: &FlightSearchRequest,
    stream_type: StreamType,
    stream: &TableReference,
) -> Result<(), Error> {
    if !infra::rbac::enabled() {
        return Ok(());
    }
    let resource = infra::rbac::Resource::stream(stream_type.as_str(), &stream.stream_name());
    let org = &req.query_identifier.org_id;
    let decision = if let Some(subject) = req.super_cluster_info.rbac_subject.as_deref() {
        infra::rbac::authorize_subject(subject, org, infra::rbac::Action::Query, resource).await
    } else {
        let user = req
            .super_cluster_info
            .user_id
            .as_deref()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| infra::rbac::denied("Flight requires an execution identity"))?;
        infra::rbac::authorize_user(user, org, infra::rbac::Action::Query, resource).await
    };
    decision.map_err(infra::rbac::denied)
}

/// Gates every engine search: cached rows and aggregates are not scoped to a caller, so none is
/// read or written, and the caller must be allowed every stream the SQL reads.
pub(crate) async fn admit(input: &mut SearchInput) -> Result<(), Error> {
    if !infra::rbac::enabled() {
        return Ok(());
    }
    input.cache = CacheMode::Skip;
    let (req, org, stream_type) = (&input.req, &input.org_id, input.stream_type);
    ::search::rbac::reject_query_fn(req.query.query_fn.is_some())?;
    let sql = req.query.sql.as_str();
    let decision = match caller::subject() {
        Some(subject) => ::search::rbac::authorize_subject_event(
            sql,
            org,
            stream_type,
            &subject,
            req.search_type,
        )
        .await
        .map(drop),
        None => {
            let user = input.user_id.as_deref();
            ::search::rbac::authorize_batch([sql], org, stream_type, user, req.search_type, false)
                .await
        }
    };
    decision.map_err(infra::rbac::denied)
}

/// A metrics query must carry the subject its leader resolved.
pub fn require_metrics_subject(req: &MetricsQueryRequest) -> Result<(), Status> {
    if infra::rbac::enabled() && req.rbac_subject.as_deref().is_none_or(str::is_empty) {
        return Err(Status::permission_denied(
            "Metrics execution identity required",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use config::meta::{search::Request, stream::StreamType};
    use infra::rbac::{Grant, Resource, Role, caller::Caller};

    use super::admit;
    use crate::input::{CacheMode, SearchInput};

    const ORG: &str = "admit_org";
    const ROOT: &str = "root@admit.test";
    const VIEWER: &str = "viewer@admit.test";

    fn input(sql: &str, user: Option<&str>, query_fn: Option<&str>) -> SearchInput {
        let mut req = Request::default();
        req.query.sql = sql.into();
        req.query.query_fn = query_fn.map(str::to_string);
        SearchInput::new("admit-trace", ORG, StreamType::Logs, req)
            .with_user_id(user)
            .with_cache(CacheMode::Use)
    }

    async fn fixture() -> String {
        infra::db::create_table().await.unwrap();
        infra::table::create_user_tables().await.unwrap();
        let org_type = config::meta::organization::OrganizationType::Default;
        infra::table::organizations::add(ORG, "Admit fixture", org_type)
            .await
            .unwrap();
        for (email, is_root) in [(ROOT, true), (VIEWER, false)] {
            infra::table::users::add(infra::table::users::UserRecord {
                email: email.into(),
                first_name: String::new(),
                last_name: String::new(),
                password: String::new(),
                salt: String::new(),
                is_root,
                password_ext: None,
                user_type: config::meta::user::UserType::Internal,
                created_at: 0,
                updated_at: 0,
                must_reset_password: false,
                password_reset_reason: None,
                flagged_at: None,
                password_updated_at: None,
            })
            .await
            .unwrap();
        }
        let role = config::meta::user::UserRole::Viewer;
        infra::table::org_users::add(ORG, VIEWER, role, "fixture-token", None)
            .await
            .unwrap();
        let policy = infra::rbac::bootstrap(ROOT, ORG).await.unwrap();
        let viewer = infra::rbac::user_subject(VIEWER).await.unwrap();
        let mut grants = policy.grants;
        grants.push(Grant {
            subject: viewer.clone(),
            role: Role::Viewer,
            resources: vec![Resource::stream("logs", "allowed")],
        });
        infra::rbac::replace_policy(ROOT, ORG, policy.version, grants)
            .await
            .unwrap();
        viewer
    }

    /// Every engine search passes this gate, so a cached result never reaches an unchecked caller.
    #[tokio::test]
    async fn the_engine_admits_only_readable_streams_and_never_uses_the_cache() {
        if std::env::var_os("O2_ADMIT_RBAC_CHILD").is_none() {
            let directory =
                std::env::temp_dir().join(format!("admit-rbac-{}", config::ider::uuid()));
            std::fs::create_dir_all(&directory).unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "rbac::tests::the_engine_admits_only_readable_streams_and_never_uses_the_cache",
                    "--exact",
                    "--nocapture",
                ])
                .env("O2_ADMIT_RBAC_CHILD", "1")
                .env("ZO_RBAC_ENABLED", "true")
                .env("ZO_LOCAL_MODE", "true")
                .env("ZO_META_STORE", "sqlite")
                .env("ZO_DATA_DIR", directory.join("data"))
                .current_dir(&directory)
                .status()
                .unwrap();
            std::fs::remove_dir_all(directory).ok();
            assert!(status.success());
            return;
        }
        let viewer = fixture().await;

        let mut allowed = input("SELECT * FROM allowed", Some(VIEWER), None);
        admit(&mut allowed).await.unwrap();
        assert_eq!(allowed.cache, CacheMode::Skip);

        for mut refused in [
            input("SELECT * FROM hidden", Some(VIEWER), None),
            input("SELECT * FROM allowed", Some(VIEWER), Some(".x = 1")),
            input("SELECT * FROM allowed", None, None),
        ] {
            let err = admit(&mut refused).await.unwrap_err();
            assert!(infra::rbac::is_denied(&err), "{err}");
        }

        let mut delegated = input("SELECT * FROM allowed", None, None);
        let run = admit(&mut delegated);
        infra::rbac::caller::scope(Caller::Subject(viewer.clone()), run)
            .await
            .unwrap()
            .unwrap();
        let mut delegated = input("SELECT * FROM hidden", None, None);
        let run = admit(&mut delegated);
        let scoped = infra::rbac::caller::scope(Caller::Subject(viewer), run).await;
        assert!(scoped.unwrap().is_err());
    }
}
