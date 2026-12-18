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

use anyhow::{Result, ensure};
use config::meta::{
    alerts::{
        QueryCondition, QueryType, TriggerEvalResults,
        alert::{Alert, AlertTypeFilter},
    },
    destinations::{Destination, DestinationType, Module, Template, TemplateKind},
    stream::StreamType,
};
use db::alerts::{destinations::DestinationError, templates::TemplateError};
use infra::rbac::{Action, Resource, ResourceKind, caller::Caller};

use super::{
    ack::{AuthorizeFacts, Problem},
    alert::AlertError,
};

tokio::task_local! {
    // Only [`RunAsExecutionSubject`] sets it, so a derived stream, which records no identity, is
    // refused even inside another caller's scope.
    static EXECUTION_SUBJECT: String;
}

/// Chained onto a scheduled evaluation to run its query as the alert's recorded identity.
pub trait RunAsExecutionSubject:
    Future<Output = Result<TriggerEvalResults>> + Send + Sized
{
    fn run_as_execution_subject(self, alert: &Alert) -> impl Future<Output = Self::Output> + Send {
        let subject = alert.execution_subject.clone();
        async move {
            if !infra::rbac::enabled() {
                return self.await;
            }
            let subject = subject.ok_or(AlertError::PermissionDenied)?;
            let marked = EXECUTION_SUBJECT.scope(subject.clone(), self);
            infra::rbac::caller::scope(Caller::Subject(subject), marked)
                .await
                .map_err(|_| AlertError::PermissionDenied)?
        }
    }
}

impl<F: Future<Output = Result<TriggerEvalResults>> + Send> RunAsExecutionSubject for F {}

pub fn validate_query(query: &QueryCondition) -> Result<()> {
    ensure!(
        query.query_type == QueryType::SQL
            && query.sql.as_ref().is_some_and(|sql| !sql.trim().is_empty())
            && query.vrl_function.is_none()
            && query.multi_time_range.is_none()
            && query.search_event_type.is_none()
            && query.aggregation.is_none()
            && !query.multi_alert_enabled(),
        "Unsupported scoped alert query"
    );
    Ok(())
}

pub fn validate_shape(alert: &Alert) -> Result<()> {
    validate_query(&alert.query_condition)?;
    ensure!(
        !alert.is_real_time
            && alert.template.is_none()
            && alert.workflows.is_empty()
            && !alert.creates_incident
            && alert.oncall_team.is_none()
            && !alert.notify_on_recovery
            && alert.recovery_destinations.is_empty(),
        "Unsupported scoped alert delivery"
    );
    Ok(())
}

/// Whether RBAC permits saving an alert of this type; only scheduled alerts have an adapter.
pub fn allows_type(alert_type: Option<&AlertTypeFilter>) -> bool {
    !infra::rbac::enabled() || matches!(alert_type, None | Some(AlertTypeFilter::Scheduled))
}

pub async fn bind(alert: &mut Alert, org: &str, email: &str) -> Result<()> {
    // A clone carries its source's subject; it must not survive a save made while RBAC is off.
    alert.execution_subject = None;
    if !infra::rbac::enabled() {
        return Ok(());
    }
    alert.org_id = org.to_owned();
    validate_shape(alert)?;
    let subject = infra::rbac::user_subject(email).await?;
    infra::rbac::authorize_subject(
        &subject,
        &alert.org_id,
        Action::Write,
        Resource::new(
            ResourceKind::Alert,
            &alert
                .id
                .map(|id| id.to_string())
                .unwrap_or_else(|| "*".into()),
        ),
    )
    .await?;
    let sources = search::rbac::authorize_subject(
        alert.query_condition.sql.as_deref().unwrap_or_default(),
        &alert.org_id,
        alert.stream_type,
        &subject,
    )
    .await?;
    infra::rbac::authorize_alert_destinations(
        &subject,
        &alert.org_id,
        &sources,
        &alert.destinations,
    )
    .await?;
    alert.execution_subject = Some(subject);
    Ok(())
}

pub async fn authorize_execution(alert: &Alert) -> Result<Vec<Resource>> {
    validate_shape(alert)?;
    let subject = alert
        .execution_subject
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("Missing scoped alert execution identity"))?;
    let id = alert
        .id
        .ok_or_else(|| anyhow::anyhow!("Missing alert identity"))?;
    infra::rbac::authorize_all(
        infra::rbac::Subject::Id(subject),
        &alert.org_id,
        &[Action::Read, Action::Write],
        &[Resource::new(ResourceKind::Alert, &id.to_string())],
    )
    .await?;
    let client = infra::db::get_orm_client_rw().await;
    let (_, current) = db::alerts::alert::get_by_id(client, &alert.org_id, id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("Alert no longer exists"))?;
    ensure!(
        current.execution_subject == alert.execution_subject
            && current.updated_at == alert.updated_at
            && current.query_condition == alert.query_condition
            && current.destinations == alert.destinations
            && current.stream_type == alert.stream_type
            && current.stream_name == alert.stream_name,
        "Alert execution revision changed"
    );
    let sources = search::rbac::authorize_subject(
        alert.query_condition.sql.as_deref().unwrap_or_default(),
        &alert.org_id,
        alert.stream_type,
        subject,
    )
    .await?;
    infra::rbac::authorize_alert_destinations(
        subject,
        &alert.org_id,
        &sources,
        &alert.destinations,
    )
    .await?;
    Ok(sources)
}

/// Paths with no scoped adapter (real-time evaluation, recovery notices) refuse under RBAC.
pub fn deny_unscoped() -> Result<(), AlertError> {
    if infra::rbac::enabled() {
        return Err(AlertError::PermissionDenied);
    }
    Ok(())
}

/// The scheduled query check, as the identity [`RunAsExecutionSubject`] recorded.
pub async fn authorize_query(
    query: &QueryCondition,
    org: &str,
    stream_type: StreamType,
) -> Result<()> {
    if !infra::rbac::enabled() {
        return Ok(());
    }
    validate_query(query)?;
    let subject = EXECUTION_SUBJECT
        .try_with(Clone::clone)
        .map_err(|_| AlertError::PermissionDenied)?;
    let sql = query.sql.as_deref().unwrap_or_default();
    search::rbac::authorize_subject(sql, org, stream_type, &subject).await?;
    Ok(())
}

pub async fn authorize_evaluation(alert: &Alert) -> Result<()> {
    if infra::rbac::enabled() {
        authorize_execution(alert).await?;
    }
    Ok(())
}

/// Under RBAC, Write on the alert or on any alert of its incident replaces the upstream edit
/// right, OpenFGA or role, that lets a user ack; failing to read it refuses.
pub async fn ack_facts(problem: &Problem, actor: &str, facts: &mut AuthorizeFacts) {
    if infra::rbac::enabled() && !facts.root {
        facts.fga_enabled = true;
        facts.fga_allows = writes_any(problem, actor).await.unwrap_or(false);
        facts.fga_unavailable = None;
    }
}

/// The sources a notification is approved for; `None` with RBAC off.
pub async fn notification_sources(alert: &Alert) -> Result<Option<Vec<Resource>>, AlertError> {
    if !infra::rbac::enabled() {
        return Ok(None);
    }
    let sources = authorize_execution(alert)
        .await
        .map_err(|_| AlertError::PermissionDenied)?;
    Ok(Some(sources))
}

/// A destination for one send; the outer error refuses the whole notification.
pub async fn resolve_destination(
    alert: &Alert,
    scoped: &Option<Vec<Resource>>,
    name: &str,
) -> Result<Result<(Destination, Option<Template>), DestinationError>, AlertError> {
    let Some(sources) = scoped else {
        return Ok(super::destinations::get_with_template(&alert.org_id, name).await);
    };
    let approved = approved_destination(alert, sources, name)
        .await
        .map_err(|_| AlertError::PermissionDenied)?;
    if !approved
        .1
        .as_ref()
        .is_some_and(|template| template.kind == TemplateKind::Custom)
    {
        return Err(AlertError::PermissionDenied);
    }
    Ok(Ok(approved))
}

/// Fails unless the destination approved for the snapshot is still the one about to be sent to.
pub async fn recheck_dispatch(
    alert: &Alert,
    destination_id: &str,
    dest_type: &DestinationType,
    template: &Template,
) -> Result<()> {
    if !infra::rbac::enabled() {
        return Ok(());
    }
    let sources = authorize_execution(alert).await?;
    let name = infra::rbac::destination_name(&alert.org_id, destination_id)
        .await?
        .ok_or(AlertError::PermissionDenied)?;
    let (current, current_template) = approved_destination(alert, &sources, &name).await?;
    let Module::Alert {
        destination_type, ..
    } = current.module
    else {
        return Err(AlertError::PermissionDenied.into());
    };
    ensure!(
        current.id.map(|id| id.to_string()).as_deref() == Some(destination_id)
            && serde_json::to_value(&destination_type)? == serde_json::to_value(dest_type)?
            && serde_json::to_value(current_template)? == serde_json::to_value(Some(template))?,
        "Destination approval changed before dispatch"
    );
    Ok(())
}

/// A template save under RBAC: an org-local custom template only.
pub async fn authorize_template_save(template: &Template) -> Result<(), TemplateError> {
    db::alerts::templates::rbac::ensure_local_mutation(&template.org_id, &template.name).await?;
    if infra::rbac::enabled() && template.kind != TemplateKind::Custom {
        return Err(TemplateError::AuthorizationDenied);
    }
    Ok(())
}

/// A template delete under RBAC: an org-local template only.
pub async fn authorize_template_delete(org_id: &str, name: &str) -> Result<(), TemplateError> {
    db::alerts::templates::rbac::ensure_local_mutation(org_id, name).await
}

/// The destination approved for the alert's recorded subject.
async fn approved_destination(
    alert: &Alert,
    sources: &[Resource],
    name: &str,
) -> Result<(Destination, Option<Template>)> {
    let subject = alert
        .execution_subject
        .as_deref()
        .ok_or(AlertError::PermissionDenied)?;
    infra::rbac::authorized_alert_destination_with_template(subject, &alert.org_id, sources, name)
        .await
}

async fn writes_any(problem: &Problem, actor: &str) -> Result<bool> {
    let ids: Vec<String> = match problem {
        Problem::Firing { target, .. } => vec![target.alert_id.clone()],
        Problem::Incident { incident_id, .. } => {
            infra::table::alert_incidents::get_incident_alerts(incident_id)
                .await?
                .into_iter()
                .map(|alert| alert.alert_id)
                .collect()
        }
    };
    let resource = |id: &String| Resource::new(ResourceKind::Alert, id);
    let writable =
        infra::rbac::retain_allowed(actor, problem.org_id(), Action::Write, ids, resource);
    Ok(!writable.await?.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn legacy_scheduled_sql_has_no_implicit_execution_authority() {
        let mut alert = Alert::default();
        alert.query_condition.query_type = QueryType::SQL;
        alert.query_condition.sql = Some("SELECT id FROM logs".into());
        let error = authorize_execution(&alert).await.unwrap_err();
        assert_eq!(error.to_string(), "Missing scoped alert execution identity");
    }

    #[test]
    fn only_scoped_scheduled_sql_shape_is_supported() {
        let mut alert = Alert::default();
        alert.query_condition.query_type = QueryType::SQL;
        alert.query_condition.sql = Some("SELECT * FROM logs".into());
        assert!(validate_shape(&alert).is_ok());
        for change in [
            |a: &mut Alert| a.is_real_time = true,
            |a: &mut Alert| a.query_condition.query_type = QueryType::PromQL,
            |a: &mut Alert| a.query_condition.vrl_function = Some(".secret".into()),
            |a: &mut Alert| a.template = Some("override".into()),
            |a: &mut Alert| a.creates_incident = true,
            |a: &mut Alert| a.notify_on_recovery = true,
            |a: &mut Alert| a.workflows.push("workflow".into()),
        ] {
            let mut unsafe_alert = alert.clone();
            change(&mut unsafe_alert);
            assert!(validate_shape(&unsafe_alert).is_err());
        }
    }
}
