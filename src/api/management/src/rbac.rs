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

//! Organization RBAC checks of the management HTTP handlers.

use std::{collections::BTreeSet, sync::Arc};

use axum::response::Response;
use config::meta::{
    alerts::alert::Alert,
    dashboards::{Dashboard, ListDashboardsParams, reports::Report},
    folder::{DEFAULT_FOLDER, Folder, FolderType},
};
use db::folders::FolderError;
use infra::{
    rbac::{Action, DENIED_MESSAGE, Resource, ResourceKind},
    table::{
        alert_composites::CompositeWithChildren,
        dashboards::rbac::{IDS_PER_QUERY, page, scope},
    },
};

use crate::{
    common::meta::{http::HttpResponse as MetaHttpResponse, stream::Stream},
    models::alerts::requests::MoveAlertsRequestBody,
};

const UNAVAILABLE: &str = "Organization RBAC policy is unavailable";

/// Object IDs a caller may read; `None` when RBAC is off or a wildcard grant covers the kind.
pub(crate) struct Readable(Option<BTreeSet<String>>);

impl Readable {
    /// The readable IDs of the request's verified caller.
    pub(crate) async fn of_caller(org_id: &str, kind: ResourceKind) -> Result<Self, Response> {
        infra::rbac::caller::readable_object_ids(org_id, kind)
            .await
            .map(Self)
            .map_err(|_| MetaHttpResponse::forbidden(DENIED_MESSAGE))
    }

    pub(crate) async fn of_user(
        user_id: &str,
        org_id: &str,
        kind: ResourceKind,
    ) -> Result<Self, Response> {
        infra::rbac::readable_object_ids(user_id, org_id, kind)
            .await
            .map(Self)
            .map_err(|_| MetaHttpResponse::forbidden(DENIED_MESSAGE))
    }

    pub(crate) fn contains(&self, id: &str) -> bool {
        infra::rbac::readable(&self.0, id)
    }

    pub(crate) fn is_restricted(&self) -> bool {
        self.0.is_some()
    }

    pub(crate) fn retain<T>(&self, items: &mut Vec<T>, id: impl Fn(&T) -> &str) {
        if self.is_restricted() {
            items.retain(|item| self.contains(id(item)));
        }
    }

    /// Narrows an optional ID predicate of a paginated query to the readable IDs. Returns `true`,
    /// leaving no predicate, when the readable IDs alone are too many to bind: filter in memory.
    pub(crate) fn restrict(&self, ids: &mut Option<Vec<String>>) -> bool {
        let Some(readable) = &self.0 else {
            return false;
        };
        match ids {
            Some(ids) => ids.retain(|id| readable.contains(id)),
            None if readable.len() > IDS_PER_QUERY => return true,
            None => *ids = Some(readable.iter().cloned().collect()),
        }
        false
    }
}

/// What a composite's detail may show of the children its caller cannot read.
pub(crate) struct CompositeAccess {
    readable: Readable,
    hide_condition: bool,
}

impl CompositeAccess {
    pub(crate) async fn of_caller(composite: &CompositeWithChildren) -> Result<Self, Response> {
        let definition = &composite.definition;
        let readable = Readable::of_caller(&definition.org, ResourceKind::Alert).await?;
        let mut operands = definition.expression.split(['{', '}']).skip(1).step_by(2);
        let mut children = composite.children.iter().map(|c| c.child_alert_id.as_str());
        let hide_condition = readable.is_restricted()
            && (operands.any(|id| !readable.contains(id))
                || children.any(|id| !readable.contains(id)));
        Ok(Self {
            readable,
            hide_condition,
        })
    }

    pub(crate) fn shows(&self, child_id: &str) -> bool {
        self.readable.contains(child_id)
    }

    /// The condition names its operands, so it is withheld when any of them is unreadable.
    pub(crate) fn redact(&self, detail: &mut serde_json::Value) {
        if self.hide_condition {
            detail["composite_condition"]["expression"] = serde_json::Value::Null;
            detail["evaluation"] = serde_json::Value::Null;
        }
    }
}

/// Binds a saved alert to its author; any refusal is the same 403.
pub(crate) async fn bind_alert(
    alert: &mut Alert,
    org_id: &str,
    user_id: &str,
) -> Result<(), Response> {
    openobserve_core::alerts::rbac::bind(alert, org_id, user_id)
        .await
        .map_err(|_| MetaHttpResponse::forbidden("Alert authorization denied"))
}

/// Binds a report saved through v1, which always lives in the default folder, create or update.
pub(crate) async fn bind_v1_report(
    report: &mut Report,
    org_id: &str,
    user_id: &str,
) -> Result<(), Response> {
    openobserve_core::dashboards::reports::scoped::bind_new(report, org_id, user_id, DEFAULT_FOLDER)
        .await
        .map_err(MetaHttpResponse::forbidden)
}

pub(crate) async fn delete_alerts(org_id: &str, ids: &[String]) -> Option<Response> {
    authorize_batch(org_id, Action::Delete, ResourceKind::Alert, ids).await
}

pub(crate) async fn write_alerts(org_id: &str, ids: &[svix_ksuid::Ksuid]) -> Option<Response> {
    authorize_batch(org_id, Action::Write, ResourceKind::Alert, ids).await
}

pub(crate) async fn delete_dashboards(org_id: &str, ids: &[String]) -> Option<Response> {
    authorize_batch(org_id, Action::Delete, ResourceKind::Dashboard, ids).await
}

pub(crate) async fn delete_reports(org_id: &str, ids: &[String]) -> Option<Response> {
    authorize_batch(org_id, Action::Delete, ResourceKind::Report, ids).await
}

/// The `(alert_id, name, folder_id)` parents the user may read.
pub(crate) async fn readable_parents(
    user_id: &str,
    org_id: &str,
    mut parents: Vec<(String, String, String)>,
) -> Result<Vec<(String, String, String)>, Response> {
    let readable = Readable::of_user(user_id, org_id, ResourceKind::Alert).await?;
    readable.retain(&mut parents, |(id, ..)| id);
    Ok(parents)
}

/// Anomaly configs have no RBAC resource, so a batch naming one is refused whole.
pub(crate) async fn alert_move(org_id: &str, req: &MoveAlertsRequestBody) -> Option<Response> {
    if !infra::rbac::enabled() {
        return None;
    }
    if !req.anomaly_config_ids.is_empty() {
        return Some(MetaHttpResponse::forbidden(DENIED_MESSAGE));
    }
    let ids: Vec<String> = req.alert_ids.iter().map(ToString::to_string).collect();
    folder_move(org_id, FolderType::Alerts, &ids, &req.dst_folder_id).await
}

pub(crate) async fn dashboard_move(org_id: &str, ids: &[String], dst: &str) -> Option<Response> {
    folder_move(org_id, FolderType::Dashboards, ids, dst).await
}

pub(crate) async fn report_move(org_id: &str, ids: &[String], dst: &str) -> Option<Response> {
    if let Some(denied) = folder_move(org_id, FolderType::Reports, ids, dst).await {
        return Some(denied);
    }
    let scoped = openobserve_core::dashboards::reports::scoped::check_move(org_id, ids).await;
    scoped.err().map(MetaHttpResponse::forbidden)
}

/// Lists the dashboards `user_id` may read; named grants narrow the query, so pages stay full.
pub(crate) async fn list_dashboards(
    user_id: &str,
    mut params: ListDashboardsParams,
) -> Result<Vec<(Folder, Dashboard)>, Response> {
    let kind = ResourceKind::Dashboard;
    let readable = infra::rbac::readable_object_ids(user_id, &params.org_id, kind)
        .await
        .map_err(|_| MetaHttpResponse::forbidden(UNAVAILABLE))?;
    let Some(ids) = readable.map(Arc::new) else {
        return Ok(openobserve_core::dashboards::list_dashboards(user_id, params).await?);
    };
    let keep = |dashboard: &Dashboard| dashboard.dashboard_id().is_some_and(|id| ids.contains(id));
    let mut dashboards = if ids.is_empty() {
        Vec::new()
    } else if ids.len() > IDS_PER_QUERY {
        // Too many IDs to bind: list every match, keep the readable ones, then cut the page.
        let page_size_and_idx = params.page_size_and_idx.take();
        let mut all = openobserve_core::dashboards::list_dashboards(user_id, params).await?;
        all.retain(|(_, dashboard)| keep(dashboard));
        page(all, page_size_and_idx)
    } else {
        let list = openobserve_core::dashboards::list_dashboards(user_id, params);
        scope(ids.clone(), list).await?
    };
    // Fails closed should the list ever run outside the narrowing scope.
    dashboards.retain(|(_, dashboard)| keep(dashboard));
    Ok(dashboards)
}

pub(crate) async fn readable_streams(
    user_id: &str,
    org_id: &str,
    streams: Vec<Stream>,
) -> Result<Vec<Stream>, Response> {
    let resource = |s: &Stream| Resource::stream(&s.stream_type.to_string(), &s.name);
    infra::rbac::retain_allowed(user_id, org_id, Action::Read, streams, resource)
        .await
        .map_err(|_| MetaHttpResponse::forbidden(UNAVAILABLE))
}

/// Keeps the folders the RBAC caller may see; with RBAC off, all of them.
pub(crate) async fn visible_folders(
    org_id: &str,
    folder_type: FolderType,
    folders: Result<Vec<Folder>, FolderError>,
) -> Result<Vec<Folder>, FolderError> {
    let folders = folders?;
    match infra::rbac::visible_folders(org_id, folder_type).await {
        Ok(visible) => Ok(folders
            .into_iter()
            .filter(|folder| infra::rbac::readable(&visible, &folder.folder_id))
            .collect()),
        Err(_) => Err(denied_folder()),
    }
}

/// Under RBAC a missing folder is refused like a hidden one, so names cannot be probed.
pub(crate) async fn visible_folder(
    org_id: &str,
    folder_type: FolderType,
    folder: Result<Folder, FolderError>,
) -> Result<Folder, FolderError> {
    if !infra::rbac::enabled() {
        return folder;
    }
    let folder = folder.map_err(|_| denied_folder())?;
    visible_folders(org_id, folder_type, Ok(vec![folder]))
        .await?
        .pop()
        .ok_or_else(denied_folder)
}

async fn folder_move(
    org_id: &str,
    folder_type: FolderType,
    ids: &[String],
    destination: &str,
) -> Option<Response> {
    infra::rbac::authorize_folder_move(org_id, folder_type, ids, destination)
        .await
        .err()
        .map(|_| MetaHttpResponse::forbidden(DENIED_MESSAGE))
}

/// A batch needs what each object's own route needs; one denial changes nothing.
async fn authorize_batch(
    org_id: &str,
    action: Action,
    kind: ResourceKind,
    ids: &[impl ToString],
) -> Option<Response> {
    if ids.is_empty() {
        return None;
    }
    let resources: Vec<_> = ids
        .iter()
        .map(|id| Resource::new(kind, &id.to_string()))
        .collect();
    infra::rbac::caller::authorize_all(org_id, &[action], &resources)
        .await
        .err()
        .map(|_| MetaHttpResponse::forbidden(DENIED_MESSAGE))
}

/// The handlers answer this variant with a 403 carrying its message unchanged.
fn denied_folder() -> FolderError {
    FolderError::PermittedFoldersValidator(DENIED_MESSAGE.to_owned())
}

#[cfg(test)]
#[path = "models/alerts/requests_rbac_tests.rs"]
mod alert_requests_tests;
#[cfg(test)]
#[path = "request/folders_rbac_tests.rs"]
mod folders_tests;
#[cfg(test)]
#[path = "request/alerts/templates_rbac_tests.rs"]
mod templates_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn handler_body(source: &'static str, signature: &str) -> &'static str {
        let rest = &source[source.find(signature).expect(signature)..];
        &rest[..rest.find("\n}\n").expect("handler end")]
    }

    #[test]
    fn restrict_leaves_more_ids_than_one_statement_binds_to_the_caller() {
        let few = Readable(Some(BTreeSet::from(["a".to_string(), "b".to_string()])));
        let mut tagged = Some(vec!["a".to_string(), "c".to_string()]);
        assert!(!few.restrict(&mut tagged));
        assert_eq!(tagged, Some(vec!["a".to_string()]));
        let mut all = None;
        assert!(!few.restrict(&mut all));
        assert_eq!(all.map(|ids| ids.len()), Some(2));

        let many = Readable(Some((0..=IDS_PER_QUERY).map(|n| format!("a{n}")).collect()));
        let mut unbounded = None;
        assert!(many.restrict(&mut unbounded));
        assert!(unbounded.is_none());
        let mut tagged = Some(vec!["a1".to_string(), "x".to_string()]);
        assert!(!many.restrict(&mut tagged));
        assert_eq!(tagged, Some(vec!["a1".to_string()]));
        // A tag list only ever shrinks, so it binds no more IDs than it did without RBAC.
        let mut broad: Option<Vec<String>> =
            Some((0..=IDS_PER_QUERY + 5).map(|n| format!("a{n}")).collect());
        assert!(!many.restrict(&mut broad));
        assert_eq!(broad.map(|ids| ids.len()), Some(IDS_PER_QUERY + 1));

        let mut open = None;
        assert!(!Readable(None).restrict(&mut open));
        assert!(open.is_none());
    }

    /// The upstream alert list holds these hooks; a sync that drops one would show unreadable
    /// alerts, or a wrong page, to a caller with more readable IDs than one query binds.
    #[test]
    fn the_alert_list_keeps_its_readable_hooks() {
        let source = include_str!("request/alerts/mod.rs");
        // The row filter guards both the regular rows and the merged anomaly rows.
        for (hook, count) in [
            (
                "let filter_readable_in_memory = readable.restrict(&mut params.tag_alert_ids);",
                1,
            ),
            (
                ".filter(|item| readable.contains(&item.alert_id.to_string()))",
                2,
            ),
            (
                "let list = if merges_extra || filter_readable_in_memory {",
                1,
            ),
        ] {
            assert_eq!(source.matches(hook).count(), count, "{hook}");
        }
    }

    /// Saves outside these hooks would keep the wrong identity or none, and stop running.
    #[test]
    fn clone_detection_and_v1_report_saves_bind_the_caller() {
        let alerts = include_str!("request/alerts/mod.rs");
        let clone = handler_body(alerts, "pub async fn clone_alert(");
        let bound = clone
            .find("crate::rbac::bind_alert(")
            .expect("clone binds the caller");
        assert!(bound < clone.find("alert::create(").expect("clone saves"));
        assert!(clone.contains("allows_type(Some(&AlertTypeFilter::Composite))"));
        let detections = include_str!("request/security/detections.rs");
        let detection = handler_body(detections, "pub async fn update_detection(");
        let bound = detection
            .find("crate::rbac::bind_alert(")
            .expect("a detection edit binds the editor");
        assert!(bound < detection.find("alert::update(").expect("detection saves"));
        let reports = include_str!("request/dashboards/reports.rs");
        for signature in ["pub async fn create_report(", "pub async fn update_report("] {
            let handler = handler_body(reports, signature);
            let bound = handler
                .find("crate::rbac::bind_v1_report(")
                .expect(signature);
            assert!(
                bound < handler.find("reports::save(").expect(signature),
                "{signature}"
            );
        }
    }

    /// A sync that drops one of these hooks would let a batch reach objects its caller cannot.
    #[test]
    fn bulk_handlers_authorize_every_id_before_writing() {
        let alerts = include_str!("request/alerts/mod.rs");
        let dashboards = include_str!("request/dashboards/mod.rs");
        let reports = include_str!("request/dashboards/reports.rs");
        for (source, signature, hook, write) in [
            (
                alerts,
                "pub async fn delete_alert_bulk(",
                "crate::rbac::delete_alerts(",
                "alert::delete_by_id_user(",
            ),
            (
                alerts,
                "pub async fn enable_alert_bulk(",
                "crate::rbac::write_alerts(",
                "alert::enable_by_id(",
            ),
            (
                dashboards,
                "pub async fn delete_dashboard_bulk(",
                "crate::rbac::delete_dashboards(",
                "dashboards::delete_dashboard(",
            ),
            (
                reports,
                "pub async fn delete_report_bulk_v2(",
                "crate::rbac::delete_reports(",
                "reports::delete_by_id(",
            ),
        ] {
            let handler = handler_body(source, signature);
            let checked = handler.find(hook).expect(signature);
            assert!(checked < handler.find(write).expect(write), "{signature}");
        }
    }
}
