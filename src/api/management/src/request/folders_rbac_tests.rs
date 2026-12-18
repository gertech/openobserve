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

use std::collections::BTreeSet;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
    routing::{delete, get, patch},
};
use config::meta::dashboards::reports::{Report, ReportExecutionContext};
use infra::rbac::{Grant, Resource, ResourceKind, Role};
use serde_json::{Value, json};
use tower::ServiceExt;

const ORG: &str = "folders_rbac";
const ROOT: &str = "root@folders.test";
const EDITOR: &str = "editor@folders.test";

fn app() -> Router {
    use crate::request::{
        dashboards::{
            create_dashboard, delete_dashboard_bulk, list_dashboards, move_dashboards,
            reports::move_reports,
        },
        folders::{create_folder, get_folder, get_folder_by_name, list_folders},
    };
    Router::new()
        .route(
            "/v2/{org_id}/folders/{folder_type}",
            get(list_folders).post(create_folder),
        )
        .route(
            "/v2/{org_id}/folders/{folder_type}/{folder_id}",
            get(get_folder),
        )
        .route(
            "/v2/{org_id}/folders/{folder_type}/name/{folder_name}",
            get(get_folder_by_name),
        )
        .route(
            "/{org_id}/dashboards",
            get(list_dashboards).post(create_dashboard),
        )
        .route("/{org_id}/dashboards/move", patch(move_dashboards))
        .route("/{org_id}/dashboards/bulk", delete(delete_dashboard_bulk))
        .route("/v2/{org_id}/reports/move", patch(move_reports))
}

async fn call(method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    call_as(EDITOR, method, uri, body).await
}

async fn call_as(user: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .header("user_id", user)
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
    let response = infra::rbac::caller::scope(
        infra::rbac::caller::Caller::User(user.into()),
        app().oneshot(request),
    )
    .await
    .unwrap()
    .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn folder(name: &str) -> String {
    let body = json!({"name": name, "description": ""});
    let (status, folder) = call("POST", &format!("/v2/{ORG}/folders/dashboards"), Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{folder}");
    folder["folderId"].as_str().unwrap().to_owned()
}

async fn dashboard(folder: &str) -> String {
    titled_dashboard(folder, folder).await
}

async fn titled_dashboard(folder: &str, title: &str) -> String {
    let body = json!({"version": 8, "title": title, "description": "",
        "tabs": [{"tabId": "main", "name": "Main", "panels": []}]});
    let uri = format!("/{ORG}/dashboards?folder={folder}");
    let (status, dashboard) = call("POST", &uri, Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{dashboard}");
    dashboard
        .to_string()
        .split("\"dashboardId\":\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap()
        .to_owned()
}

async fn listed() -> BTreeSet<String> {
    let (status, body) = call("GET", &format!("/v2/{ORG}/folders/dashboards"), None).await;
    assert_eq!(status, StatusCode::OK);
    body["list"]
        .as_array()
        .unwrap()
        .iter()
        .map(|folder| folder["folderId"].as_str().unwrap().to_owned())
        .collect()
}

async fn grant(kind: ResourceKind, objects: &[(Role, &str)]) {
    let policy = infra::rbac::read_policy(ORG).await.unwrap();
    let mut grants: Vec<_> = policy
        .grants
        .into_iter()
        .filter(|grant| grant.role == Role::Admin)
        .collect();
    let subject = infra::rbac::user_subject(EDITOR).await.unwrap();
    for (role, id) in objects {
        grants.push(Grant {
            subject: subject.clone(),
            role: *role,
            resources: vec![Resource::new(kind, id)],
        });
    }
    infra::rbac::replace_policy(ROOT, ORG, policy.version, grants)
        .await
        .unwrap();
}

async fn fixture() {
    infra::db_init().await.unwrap();
    infra::table::migrate().await.unwrap();
    let org_type = config::meta::organization::OrganizationType::Default;
    infra::table::organizations::add(ORG, "Folders fixture", org_type)
        .await
        .unwrap();
    for (email, is_root) in [(ROOT, true), (EDITOR, false)] {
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
    let role = config::meta::user::UserRole::Editor;
    infra::table::org_users::add(ORG, EDITOR, role, "fixture-token", None)
        .await
        .unwrap();
    infra::rbac::bootstrap(ROOT, ORG).await.unwrap();
}

/// A report stored straight in `default`, so the test needs no renderer.
async fn report(name: &str, scoped: bool) -> String {
    let board: config::meta::dashboards::v8::Dashboard = serde_json::from_value(json!({
        "version": 8, "title": name, "description": "", "owner": ROOT,
        "tabs": [{"tabId": "main", "name": "Main", "panels": []}]
    }))
    .unwrap();
    let board = openobserve_core::dashboards::create_dashboard(ORG, "default", board.into())
        .await
        .unwrap();
    let dashboard = json!({
        "dashboard": board.dashboard_id().unwrap(), "folder": "default", "tabs": ["main"]
    });
    let report = Report {
        name: name.into(),
        org_id: ORG.into(),
        dashboards: vec![serde_json::from_value(dashboard).unwrap()],
        execution_context: scoped.then(|| ReportExecutionContext {
            author_subject: "author".into(),
            renderer_subject: "renderer".into(),
            folder_id: "default".into(),
            destination_names: vec![],
        }),
        ..Default::default()
    };
    let conn = infra::db::get_orm_client_rw().await;
    db::dashboards::reports::create_without_updating_trigger(conn, "default", report)
        .await
        .unwrap()
}

async fn report_folder(report_id: &str) -> String {
    let (folder, _) = openobserve_core::dashboards::reports::get_by_id(ORG, report_id)
        .await
        .unwrap();
    folder.folder_id
}

/// In the parent, reruns `test` alone in a child with RBAC on and a fresh data directory, then
/// returns true; inside that child it returns false so the test body runs.
fn ran_in_child(test: &str) -> bool {
    if std::env::var_os("O2_FOLDERS_RBAC_CHILD").is_some() {
        return false;
    }
    let directory = std::env::temp_dir().join(format!("folders-rbac-{}", config::ider::uuid()));
    let module = module_path!().split_once("::").unwrap().1;
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &format!("{module}::{test}"), "--nocapture"])
        .env("O2_FOLDERS_RBAC_CHILD", "1")
        .env("ZO_RBAC_ENABLED", "true")
        .env("ZO_META_STORE", "sqlite")
        .env("ZO_DATA_DIR", &directory)
        .output()
        .unwrap();
    if directory.exists() {
        std::fs::remove_dir_all(directory).unwrap();
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{stdout}"
    );
    true
}

#[tokio::test]
async fn rbac_folders_show_only_folders_with_readable_objects() {
    if ran_in_child("rbac_folders_show_only_folders_with_readable_objects") {
        return;
    }
    fixture().await;
    let (team_a, team_b, team_c) = (
        folder("team-a").await,
        folder("team-b").await,
        folder("team-c").await,
    );
    let (a, b, c) = (
        dashboard(&team_a).await,
        dashboard(&team_b).await,
        dashboard(&team_c).await,
    );
    grant(
        ResourceKind::Dashboard,
        &[(Role::Editor, &a), (Role::Viewer, &c)],
    )
    .await;

    let visible = listed().await;
    assert!(visible.contains(&team_a) && visible.contains(&team_c));
    assert!(!visible.contains(&team_b));
    let get = |path: String| async move {
        call("GET", &format!("/v2/{ORG}/folders/{path}"), None)
            .await
            .0
    };
    assert_eq!(get(format!("dashboards/{team_a}")).await, StatusCode::OK);
    assert_eq!(
        get(format!("dashboards/{team_b}")).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get("dashboards/name/team-b".into()).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get("dashboards/missing".into()).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(get("workflows".into()).await, StatusCode::FORBIDDEN);

    let mv = |ids: Vec<&String>, dst: &String| {
        let body = json!({"dashboard_ids": ids, "dst_folder_id": dst});
        async move {
            call("PATCH", &format!("/{ORG}/dashboards/move"), Some(body))
                .await
                .0
        }
    };
    assert_eq!(
        mv(vec![&a], &team_b).await,
        StatusCode::FORBIDDEN,
        "hidden destination"
    );
    assert_eq!(
        mv(vec![&c], &team_a).await,
        StatusCode::FORBIDDEN,
        "read-only dashboard"
    );
    assert_eq!(
        mv(vec![&a, &b], &team_c).await,
        StatusCode::FORBIDDEN,
        "one unwritable"
    );
    assert_eq!(listed().await, visible, "a refused batch moves nothing");
    assert_eq!(mv(vec![&a], &team_c).await, StatusCode::OK);
    assert!(!listed().await.contains(&team_a));

    grant(ResourceKind::Dashboard, &[(Role::Viewer, "*")]).await;
    assert!(
        listed()
            .await
            .is_superset(&BTreeSet::from([team_a, team_b, team_c]))
    );
}

#[tokio::test]
async fn rbac_refuses_moving_a_scoped_report_out_of_its_folder() {
    if ran_in_child("rbac_refuses_moving_a_scoped_report_out_of_its_folder") {
        return;
    }
    fixture().await;
    let (scoped, plain) = (report("scoped", true).await, report("plain", false).await);
    let body = json!({"name": "elsewhere", "description": ""});
    let uri = format!("/v2/{ORG}/folders/reports");
    let (status, created) = call_as(ROOT, "POST", &uri, Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let destination = created["folderId"].as_str().unwrap().to_owned();
    let mv = |ids: Vec<&String>| {
        let body = json!({"report_ids": ids, "dst_folder_id": destination});
        async move {
            call_as(
                ROOT,
                "PATCH",
                &format!("/v2/{ORG}/reports/move"),
                Some(body),
            )
            .await
        }
    };

    let (status, refused) = mv(vec![&scoped]).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    assert_eq!(refused["message"], "Scoped report moves are unsupported");
    assert_eq!(report_folder(&scoped).await, "default");
    assert_eq!(mv(vec![&plain, &scoped]).await.0, StatusCode::FORBIDDEN);
    assert_eq!(
        report_folder(&plain).await,
        "default",
        "a refused batch moves nothing"
    );
    // The core hook refuses on its own, for callers that skip the handler's check.
    use openobserve_core::dashboards::reports::{self, ReportError, SendReportError};
    let moved = reports::move_to_folder(ORG, std::slice::from_ref(&scoped), &destination).await;
    assert!(
        matches!(
            moved,
            Err(ReportError::SendReportError(
                SendReportError::AuthorizationDenied
            ))
        ),
        "{moved:?}"
    );
    assert_eq!(report_folder(&scoped).await, "default");

    assert_eq!(mv(vec![&plain]).await.0, StatusCode::OK);
    assert_eq!(report_folder(&plain).await, destination);
}

#[tokio::test]
async fn rbac_dashboard_pages_hold_only_readable_dashboards() {
    if ran_in_child("rbac_dashboard_pages_hold_only_readable_dashboards") {
        return;
    }
    fixture().await;
    let team = folder("team").await;
    let mut ids = Vec::new();
    for title in ["page-0", "page-1", "page-2", "page-3", "page-4", "page-5"] {
        ids.push(titled_dashboard(&team, title).await);
    }
    let unpaged =
        || config::meta::dashboards::ListDashboardsParams::new(ORG).where_title_contains("page");
    let params = |page: u64| unpaged().paginate(2, page);
    let dashboard_ids = |list: Vec<(
        config::meta::folder::Folder,
        config::meta::dashboards::Dashboard,
    )>| {
        list.into_iter()
            .map(|(_, dashboard)| dashboard.dashboard_id().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    let page = |page: u64| async move {
        dashboard_ids(
            crate::rbac::list_dashboards(EDITOR, params(page))
                .await
                .unwrap(),
        )
    };
    let readable = [ids[1].clone(), ids[3].clone(), ids[4].clone()];
    grant(
        ResourceKind::Dashboard,
        &[
            (Role::Viewer, &ids[1]),
            (Role::Editor, &ids[3]),
            (Role::Viewer, &ids[4]),
        ],
    )
    .await;
    let mut expected = openobserve_core::dashboards::list_dashboards(EDITOR, unpaged())
        .await
        .map(dashboard_ids)
        .unwrap();
    expected.retain(|id| readable.contains(id));
    assert_eq!(expected.len(), readable.len());
    for (index, chunk) in (0..).zip(expected.chunks(2)) {
        assert_eq!(page(index).await, chunk, "page {index}");
    }
    assert!(page(2).await.is_empty());
    let uri = format!("/{ORG}/dashboards?title=page&pageSize=2");
    let (status, body) = call("GET", &uri, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let listed: Vec<_> = body["dashboards"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["dashboard_id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(listed, expected[..2]);

    grant(ResourceKind::Dashboard, &[(Role::Viewer, "*")]).await;
    for index in 0..4 {
        let unrestricted = openobserve_core::dashboards::list_dashboards(EDITOR, params(index))
            .await
            .map(dashboard_ids)
            .unwrap();
        assert_eq!(page(index).await, unrestricted, "page {index}");
    }
    assert_eq!(page(0).await, [ids[0].clone(), ids[1].clone()]);
}

#[tokio::test]
async fn rbac_bulk_delete_needs_delete_on_every_dashboard() {
    if ran_in_child("rbac_bulk_delete_needs_delete_on_every_dashboard") {
        return;
    }
    fixture().await;
    let team = folder("team").await;
    let (owned, viewed) = (dashboard(&team).await, dashboard(&team).await);
    grant(
        ResourceKind::Dashboard,
        &[(Role::Editor, &owned), (Role::Viewer, &viewed)],
    )
    .await;
    let bulk = |ids: Vec<&String>| {
        let body = json!({ "ids": ids });
        async move {
            call("DELETE", &format!("/{ORG}/dashboards/bulk"), Some(body))
                .await
                .0
        }
    };

    assert_eq!(bulk(vec![&owned, &viewed]).await, StatusCode::FORBIDDEN);
    let exists = |id| db::dashboards::dashboard_in_org(ORG, id);
    assert!(exists(&owned).await, "a refused batch deletes nothing");
    assert_eq!(bulk(vec![&owned]).await, StatusCode::OK);
    assert!(!exists(&owned).await);
    assert!(exists(&viewed).await);
}

#[tokio::test]
async fn rbac_ack_needs_write_on_the_alert_not_an_upstream_role() {
    if ran_in_child("rbac_ack_needs_write_on_the_alert_not_an_upstream_role") {
        return;
    }
    use openobserve_core::alerts::ack::{self, AckError, Act, Groups, Problem, Via};
    fixture().await;
    let problem = Problem::Firing {
        target: ack::AckTarget {
            org_id: ORG.into(),
            alert_id: "alert-a".into(),
            name: "a".into(),
            folder_id: "default".into(),
            multi_alert: false,
            composite: false,
            silence_micros: 0,
            evaluates_through_silence: false,
        },
        groups: Groups::All,
    };
    let refused = ack::authorize_problem(&problem, EDITOR, Act::Ack).await;
    assert!(matches!(refused, Err(AckError::Refused(_))), "{refused:?}");

    grant(ResourceKind::Alert, &[(Role::Editor, "alert-a")]).await;
    let allowed = ack::authorize_problem(&problem, EDITOR, Act::Ack).await;
    assert!(matches!(allowed, Ok(Via::Fga)), "{allowed:?}");
}
