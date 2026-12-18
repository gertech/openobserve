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

use std::{collections::HashMap, future::Future, sync::Arc};

use anyhow::{Result, bail};
use config::meta::user::OrgIngestionPrincipal;
use parking_lot::Mutex;

use super::{Action, Engine, Resource, ResourceKind, Subject};

tokio::task_local! {
    static CALLER: Scope;
}

/// Policies by organization and decision subject.
type Policies = Mutex<HashMap<(String, String), (String, Arc<Engine>)>>;

/// Who the current task searches as; only a verified boundary sets it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Caller {
    /// An authenticated user or service account, by its verified email.
    User(String),
    /// A stable policy subject a trusted boundary already resolved.
    Subject(String),
    /// An organization ingestion token, verified against its primary-store row.
    Token(OrgIngestionPrincipal),
}

#[derive(Clone)]
struct Scope {
    caller: Caller,
    /// What an API request already read, kept until it ends; scheduled and delegated work, which
    /// re-checks right before acting, has none.
    policies: Option<Arc<Policies>>,
}

/// Runs `fut` as `caller`; a nested scope may only repeat the current caller.
pub async fn scope<F: Future>(caller: Caller, fut: F) -> Result<F::Output> {
    if !super::enabled() {
        return Ok(fut.await);
    }
    match current() {
        Some(existing) if existing != caller => bail!("RBAC caller cannot change within a request"),
        Some(_) => Ok(fut.await),
        None => {
            let policies = (!matches!(caller, Caller::Subject(_))).then(Arc::default);
            Ok(CALLER.scope(Scope { caller, policies }, fut).await)
        }
    }
}

/// `fut` carrying the caller of the task that creates it, for work handed to `tokio::spawn`.
pub fn inherit<F: Future>(fut: F) -> impl Future<Output = F::Output> {
    let scope = CALLER.try_with(Clone::clone).ok();
    async move {
        match scope {
            Some(scope) => CALLER.scope(scope, fut).await,
            None => fut.await,
        }
    }
}

/// `tokio::spawn` for search work that must keep the spawning task's caller.
pub fn spawn<F>(fut: F) -> tokio::task::JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    tokio::spawn(inherit(fut))
}

pub fn current() -> Option<Caller> {
    CALLER.try_with(|scope| scope.caller.clone()).ok()
}

/// The current caller's subject when a trusted boundary already resolved it.
pub fn subject() -> Option<String> {
    CALLER
        .try_with(|scope| match &scope.caller {
            Caller::Subject(subject) => Some(subject.clone()),
            Caller::User(_) | Caller::Token(_) => None,
        })
        .ok()
        .flatten()
}

/// The org ingestion token the current request authenticated with.
pub fn token() -> Option<OrgIngestionPrincipal> {
    CALLER
        .try_with(|scope| match &scope.caller {
            Caller::Token(principal) => Some(principal.clone()),
            Caller::User(_) | Caller::Subject(_) => None,
        })
        .ok()
        .flatten()
}

/// The current caller's stable policy subject; no caller denies.
pub async fn current_subject() -> Result<String> {
    match policy_subject(current().as_ref())? {
        Subject::Id(subject) => Ok(subject.to_owned()),
        Subject::Email(email) => super::user_subject(email).await,
    }
}

/// `caller` as a decision subject, so a check can resolve an email in its own read.
pub fn policy_subject(caller: Option<&Caller>) -> Result<Subject<'_>> {
    match caller {
        Some(Caller::Subject(subject)) => Ok(Subject::Id(subject)),
        Some(Caller::User(email)) => Ok(Subject::Email(email)),
        Some(Caller::Token(_)) | None => bail!("RBAC execution identity required"),
    }
}

/// [`super::readable_object_ids`] for the request's verified user.
pub async fn readable_object_ids(
    organization: &str,
    kind: ResourceKind,
) -> Result<Option<std::collections::BTreeSet<String>>> {
    if !super::enabled() {
        return Ok(None);
    }
    super::readable_object_ids(&user_email()?, organization, kind).await
}

/// [`super::retain_allowed`] for the request's verified user.
pub async fn retain_allowed<T>(
    organization: &str,
    action: Action,
    items: Vec<T>,
    resource: impl Fn(&T) -> Resource,
) -> Result<Vec<T>> {
    if !super::enabled() {
        return Ok(items);
    }
    super::retain_allowed(&user_email()?, organization, action, items, resource).await
}

/// [`super::authorize_all`] for the request's caller; a request without one is denied.
pub async fn authorize_all(
    organization: &str,
    actions: &[Action],
    resources: &[Resource],
) -> Result<()> {
    if !super::enabled() {
        return Ok(());
    }
    let caller = current();
    let subject = policy_subject(caller.as_ref())?;
    super::authorize_all(subject, organization, actions, resources).await?;
    Ok(())
}

/// The verified email of the request's user; any other caller is denied.
fn user_email() -> Result<String> {
    match current() {
        Some(Caller::User(email)) => Ok(email),
        _ => bail!("RBAC user identity required"),
    }
}

/// `read`, run at most once per API request for each organization and subject.
pub(super) async fn reuse_policy(
    subject: Subject<'_>,
    organization: &str,
    read: impl Future<Output = Result<(String, Arc<Engine>)>>,
) -> Result<(String, Arc<Engine>)> {
    let Some(policies) = CALLER
        .try_with(|scope| scope.policies.clone())
        .ok()
        .flatten()
    else {
        return read.await;
    };
    let key = (organization.to_owned(), format!("{subject:?}"));
    let known = policies.lock().get(&key).cloned();
    if let Some(policy) = known {
        return Ok(policy);
    }
    let policy = read.await?;
    policies.lock().insert(key, policy.clone());
    Ok(policy)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn caller_scope_and_inheritance() {
        if std::env::var_os("O2_RBAC_CALLER_CHILD").is_none() {
            let inside = scope(Caller::User("a@example.test".into()), async { current() });
            assert_eq!(inside.await.unwrap(), None);
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "rbac::caller::tests::caller_scope_and_inheritance",
                    "--nocapture",
                ])
                .env("O2_RBAC_CALLER_CHILD", "1")
                .env("ZO_RBAC_ENABLED", "true")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        assert!(super::super::enabled());
        assert!(current_subject().await.is_err());
        let user = Caller::User("a@example.test".into());
        let delegated = Caller::Subject("subject-id".into());
        let nested = scope(user.clone(), async {
            let same = scope(user.clone(), async { current() }).await.unwrap();
            let other = scope(delegated.clone(), async { current() }).await;
            let lost = tokio::spawn(async { current() }).await.unwrap();
            let kept = tokio::spawn(inherit(async { current() })).await.unwrap();
            (same, other.is_err(), lost, kept)
        });
        let (same, switched, lost, kept) = nested.await.unwrap();
        assert_eq!(same, Some(user.clone()));
        assert!(switched, "a nested scope must not switch callers");
        assert_eq!(lost, None);
        assert_eq!(kept, Some(user));
        let resolved = scope(delegated, async { (subject(), current_subject().await) });
        let (carried, resolved) = resolved.await.unwrap();
        assert_eq!(carried.as_deref(), Some("subject-id"));
        assert_eq!(resolved.unwrap(), "subject-id");
        policies_are_read_once_per_api_request().await;
    }

    async fn policies_are_read_once_per_api_request() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let engine = Arc::new(
            Engine::new(&openobserve_rbac::PolicyDocument {
                schema_version: 1,
                version: 1,
                organization: "org".into(),
                grants: vec![openobserve_rbac::Grant {
                    subject: "id".into(),
                    role: openobserve_rbac::Role::Admin,
                    resources: vec![Resource::organization()],
                }],
                destination_approvals: vec![],
            })
            .unwrap(),
        );
        let reads = Arc::new(AtomicUsize::new(0));
        let decide = |subject: Subject<'static>, organization: &'static str| {
            let (reads, engine) = (reads.clone(), engine.clone());
            reuse_policy(subject, organization, async move {
                reads.fetch_add(1, Ordering::Relaxed);
                Ok(("id".to_owned(), engine))
            })
        };
        let user = Subject::Email("a@example.test");
        let request = scope(Caller::User("a@example.test".into()), async {
            decide(user, "org").await.unwrap();
            decide(user, "org").await.unwrap();
            tokio::spawn(inherit(decide(user, "org")))
                .await
                .unwrap()
                .unwrap();
            decide(user, "other").await.unwrap();
            decide(Subject::Id("id"), "org").await.unwrap();
        });
        request.await.unwrap();
        assert_eq!(reads.load(Ordering::Relaxed), 3);

        let scheduled = scope(Caller::Subject("id".into()), async {
            decide(Subject::Id("id"), "org").await.unwrap();
            decide(Subject::Id("id"), "org").await.unwrap();
        });
        scheduled.await.unwrap();
        decide(user, "org").await.unwrap();
        assert_eq!(reads.load(Ordering::Relaxed), 6);
    }

    #[test]
    fn policy_subject_keeps_an_email_for_the_one_statement_read() {
        let user = Caller::User("a@example.test".into());
        let delegated = Caller::Subject("subject-id".into());
        let token = Caller::Token(OrgIngestionPrincipal {
            org_id: "org".into(),
            token_id: "token".into(),
        });
        assert!(matches!(
            policy_subject(Some(&user)),
            Ok(Subject::Email("a@example.test"))
        ));
        assert!(matches!(
            policy_subject(Some(&delegated)),
            Ok(Subject::Id("subject-id"))
        ));
        assert!(policy_subject(Some(&token)).is_err());
        assert!(policy_subject(None).is_err());
    }
}
