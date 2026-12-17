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

use axum::{Router, body::Body, middleware, routing::get};
use tower::ServiceExt;

use super::*;

const TOKEN_ORG: &str = "token-org";

async fn token_probe(request: Request) -> Response {
    let (mut parts, _) = request.into_parts();
    let credential = parts.headers["authorization"].to_str().unwrap().to_owned();
    let mut result = AuthValidationResult {
        user_email: "root@example.test".to_owned(),
        user_role: None,
        is_internal_user: false,
        token_name: Some("collector".to_owned()),
        delegation: None,
        mcp: None,
    };
    if let Err(response) = authorize(&mut parts, &credential, &mut result).await {
        return response;
    }
    let email = result.user_email;
    let principal = parts
        .extensions
        .get::<OrgIngestionPrincipal>()
        .map(|principal| principal.token_id.clone());
    Json(serde_json::json!({"email": email, "token": principal})).into_response()
}

async fn send_token(path: &str, token: &str) -> (StatusCode, serde_json::Value) {
    let app = Router::new()
        .route(
            "/api/{org_id}/{stream_name}/_json",
            axum::routing::any(token_probe),
        )
        .route("/api/{org_id}/streams", axum::routing::any(token_probe));
    let basic = config::utils::base64::encode(&format!("root@example.test:{token}"));
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header("authorization", format!("Basic {basic}"))
        .body(Body::empty())
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or_default())
}

/// A token acts only as its own primary-store row, never as the username sent with it.
#[tokio::test]
async fn rbac_ingestion_token_drops_the_claimed_username_and_is_re_read() {
    if std::env::var_os("O2_RBAC_TOKEN_CHILD").is_none() {
        let directory = std::env::temp_dir().join(format!("rbac-token-{}", config::ider::uuid()));
        let test = "handler::http::router::rbac::tests::rbac_ingestion_token_drops_the_claimed_username_and_is_re_read";
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--nocapture"])
            .env("O2_RBAC_TOKEN_CHILD", "1")
            .env("ZO_RBAC_ENABLED", "true")
            .env("ZO_DATA_DIR", &directory)
            .status()
            .unwrap();
        if directory.exists() {
            std::fs::remove_dir_all(directory).unwrap();
        }
        assert!(status.success());
        return;
    }
    infra::db_init().await.unwrap();
    infra::table::migrate().await.unwrap();
    openobserve_core::organization::check_and_create_org_without_ofga(TOKEN_ORG)
        .await
        .unwrap();
    infra::table::users::add(infra::table::users::UserRecord {
        email: "root@example.test".into(),
        first_name: String::new(),
        last_name: String::new(),
        password: String::new(),
        salt: String::new(),
        is_root: true,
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
    let token = infra::table::org_ingestion_tokens::generate_token();
    let id = config::ider::uuid();
    infra::table::org_ingestion_tokens::add(
        &infra::table::org_ingestion_tokens::OrgIngestionTokenRecord {
            id: id.clone(),
            org_id: TOKEN_ORG.into(),
            name: "collector".into(),
            token: token.clone(),
            description: String::new(),
            is_default: false,
            enabled: true,
            created_by: "root@example.test".into(),
            created_at: 0,
            updated_at: 0,
            splunk_token: None,
        },
    )
    .await
    .unwrap();
    let policy = rbac::bootstrap("root@example.test", TOKEN_ORG)
        .await
        .unwrap();
    let mut grants = policy.grants;
    grants.push(rbac::Grant {
        subject: format!("org-token:{id}"),
        role: rbac::Role::Ingester,
        resources: vec![Resource::stream("logs", "permitted")],
    });
    rbac::replace_policy("root@example.test", TOKEN_ORG, policy.version, grants)
        .await
        .unwrap();

    let ingest = format!("/api/{TOKEN_ORG}/permitted/_json");
    let (status, body) = send_token(&ingest, &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["email"], "", "the claimed username must not survive");
    assert_eq!(body["token"], id.as_str());
    let unknown = format!(
        "{}unknown",
        infra::table::org_ingestion_tokens::ORG_INGESTION_TOKEN_PREFIX
    );
    assert_eq!(
        send_token(&ingest, &unknown).await.0,
        StatusCode::UNAUTHORIZED
    );
    let read = format!("/api/{TOKEN_ORG}/streams");
    assert_eq!(send_token(&read, &token).await.0, StatusCode::FORBIDDEN);
    infra::table::org_ingestion_tokens::set_enabled(TOKEN_ORG, "collector", false)
        .await
        .unwrap();
    assert_eq!(
        send_token(&ingest, &token).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn ingestion_credential_cannot_be_used_as_a_user_without_an_adapted_route() {
    let request = Request::builder()
        .method("POST")
        .uri("/api/org/_search")
        .body(Body::empty())
        .unwrap();
    let (mut parts, _) = request.into_parts();
    let credential = format!("Basic {}", config::utils::base64::encode("root:o2oi_token"));
    assert!(authorize_token(&mut parts, &credential).await.is_err());
}

#[test]
fn token_routes_are_upstream_ingestion_writes_the_route_gate_admits() {
    for route in TOKEN_INGEST_ROUTES {
        let path = route
            .trim_start_matches("/api/")
            .replace("{org_id}", "org")
            .replace("{stream_name}", "logs");
        assert!(
            common::meta::ingestion_routes::is_ingestion_write(&Method::POST, &path, Some(route)),
            "{route}"
        );
        assert_ne!(
            disposition("POST", route),
            Disposition::Unsupported,
            "{route}"
        );
    }
}

#[tokio::test]
async fn unknown_direct_api_and_alternate_auth_routes_deny() {
    for path in [
        "/api/org/future",
        "/aws/org/logs/_kinesis_firehose",
        "/api/public_dashboards/slug/data",
        "/proxy/org/target",
    ] {
        let app = Router::new()
            .route(path, get(|| async { "sensitive" }))
            .layer(middleware::from_fn(|req, next| gate(true, req, next)));
        let response = app
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header("user_id", "root@example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
    }
}

#[tokio::test]
async fn disabled_mode_and_public_health_retain_behavior() {
    for (enabled, path) in [(false, "/api/org/future"), (true, "/healthz")] {
        let app = Router::new()
            .route(path, get(|| async { "ok" }))
            .layer(middleware::from_fn(move |req, next| {
                gate(enabled, req, next)
            }));
        let response = app
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
}

#[tokio::test]
async fn serving_router_denies_unsupported_operations_before_authentication() {
    for (method, path) in [
        ("POST", "/api/org/_bulk"),
        ("GET", "/api/public_dashboards/slug/data"),
        ("POST", "/api/org/prometheus/api/v1/query_exemplars"),
    ] {
        let app = super::super::create_app_router(|_| Router::new())
            .layer(middleware::from_fn(|req, next| gate(true, req, next)));
        let response = app
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("user_id", "root@example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
    }
}

#[tokio::test]
async fn future_web_api_is_not_a_static_asset_exception() {
    let app = Router::new()
        .route("/web/admin/export", get(|| async { "secret" }))
        .layer(middleware::from_fn(|req, next| gate(true, req, next)));
    let response = app
        .oneshot(
            Request::builder()
                .uri("/web/admin/export")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[test]
fn only_scoped_promql_execution_routes_are_declared() {
    for method in ["GET", "POST"] {
        for endpoint in ["query", "query_range"] {
            assert_eq!(
                disposition(
                    method,
                    &format!("/api/{{org_id}}/prometheus/api/v1/{endpoint}")
                ),
                Disposition::MetricsQuery
            );
        }
        for endpoint in [
            "query_exemplars",
            "query_data",
            "metadata",
            "series",
            "labels",
            "write",
        ] {
            assert_eq!(
                disposition(
                    method,
                    &format!("/api/{{org_id}}/prometheus/api/v1/{endpoint}")
                ),
                Disposition::Unsupported
            );
        }
    }
    assert_eq!(
        disposition("POST", "/api/{org_id}/ingest/metrics/_json"),
        Disposition::Member
    );
}

#[test]
fn only_otlp_log_export_is_declared_among_alternate_log_protocols() {
    assert_eq!(
        disposition("POST", "/api/{org_id}/v1/logs"),
        Disposition::Member
    );
    for path in [
        "/api/{org_id}/_bulk",
        "/api/{org_id}/_hec",
        "/api/{org_id}/loki/api/v1/push",
        "/api/{org_id}/v1/metrics",
    ] {
        assert_eq!(
            disposition("POST", path),
            Disposition::Unsupported,
            "{path}"
        );
    }
}

#[test]
fn stream_type_ambiguity_and_noncanonical_names_deny() {
    let (parts, _) = Request::builder()
        .uri("/api/org/streams/logs?type=logs&type=metrics")
        .body(Body::empty())
        .unwrap()
        .into_parts();
    assert!(resource_for(&parts, Action::Read, ResourceKind::Stream, "logs").is_err());
    let (parts, _) = Request::builder()
        .uri("/api/org/streams/logs?type=unknown")
        .body(Body::empty())
        .unwrap()
        .into_parts();
    assert!(resource_for(&parts, Action::Read, ResourceKind::Stream, "logs").is_err());
}

#[test]
fn every_stream_type_reaches_the_policy_except_on_log_ingest_routes() {
    let parts = |query: &str| {
        Request::builder()
            .uri(format!("/api/org/streams/cpu?{query}"))
            .body(Body::empty())
            .unwrap()
            .into_parts()
            .0
    };
    for stream_type in rbac::STREAM_TYPES {
        let resource = resource_for(
            &parts(&format!("type={stream_type}")),
            Action::Read,
            ResourceKind::Stream,
            "cpu",
        )
        .unwrap();
        assert_eq!(resource, Resource::stream(stream_type, "cpu"));
    }
    for query in ["type=metrics", "type=profiles", "type=LOGS", "type=enrich"] {
        assert!(resource_for(&parts(query), Action::Ingest, ResourceKind::Stream, "cpu").is_err());
    }
    let logs = resource_for(&parts(""), Action::Ingest, ResourceKind::Stream, "cpu").unwrap();
    assert_eq!(logs, Resource::stream("logs", "cpu"));
}

#[tokio::test]
async fn a_login_without_an_org_role_is_refused() {
    let (mut parts, _) = Request::new(Body::empty()).into_parts();
    assert!(
        authorize_enabled(&mut parts, "root@example.com", false)
            .await
            .is_err()
    );
}
#[test]
fn folders_list_for_members_change_for_admins_and_moves_check_each_object() {
    let folders = "/api/v2/{org_id}/folders/{folder_type}";
    let folder = "/api/v2/{org_id}/folders/{folder_type}/{folder_id}";
    let by_name = "/api/v2/{org_id}/folders/{folder_type}/name/{folder_name}";
    for (method, path) in [("GET", folders), ("GET", folder), ("GET", by_name)] {
        assert_eq!(disposition(method, path), Disposition::Member, "{path}");
    }
    for (method, path) in [("POST", folders), ("PUT", folder), ("DELETE", folder)] {
        assert_eq!(
            disposition(method, path),
            Disposition::Permission(Action::Manage, ResourceKind::Organization, ""),
            "{method} {path}"
        );
    }
    for (method, path) in [
        ("PATCH", "/api/{org_id}/dashboards/move"),
        ("PUT", "/api/{org_id}/folders/dashboards/{dashboard_id}"),
        ("PATCH", "/api/v2/{org_id}/alerts/move"),
        ("PATCH", "/api/v2/{org_id}/reports/move"),
    ] {
        assert_eq!(disposition(method, path), Disposition::Member, "{path}");
    }
    for supported in ["dashboards", "alerts", "reports"] {
        assert!(folder_type_supported(supported));
    }
    for refused in [
        "synthetics",
        "workflows",
        "prompts",
        "downtimes",
        "fleets",
        "",
    ] {
        assert!(!folder_type_supported(refused), "{refused}");
    }
}

#[test]
fn oidc_sign_in_routes_stay_reachable_like_password_login() {
    for (method, path) in [
        ("GET", "/auth/oidc/login"),
        ("GET", "/auth/oidc/callback"),
        ("GET", "/auth/oidc/session"),
        ("POST", "/auth/oidc/logout"),
    ] {
        assert_eq!(disposition(method, path), Disposition::Public, "{path}");
    }
}

#[test]
fn search_helpers_check_their_streams_and_index_lookups_stay_refused() {
    for (method, path) in [
        ("GET", "/api/{org_id}/{stream_name}/_around"),
        ("POST", "/api/{org_id}/{stream_name}/_around"),
        ("GET", "/api/{org_id}/{stream_names}/_around_multi"),
        ("POST", "/api/{org_id}/_values_stream"),
        ("POST", "/api/{org_id}/result_schema"),
        (
            "GET",
            "/api/{org_id}/{stream_name}/traces/{trace_id}/details",
        ),
        ("GET", "/api/{org_id}/{stream_name}/traces/{trace_id}/dag"),
    ] {
        assert_eq!(disposition(method, path), Disposition::Query, "{path}");
    }
    assert_eq!(
        disposition("GET", "/api/{org_id}/{stream_name}/_values"),
        Disposition::Permission(Action::Query, ResourceKind::Stream, "stream_name")
    );
    for path in [
        "/api/{org_id}/traces/time_range",
        "/api/{org_id}/{stream_name}/traces/time_range",
    ] {
        assert_eq!(disposition("GET", path), Disposition::Unsupported, "{path}");
    }
    assert_eq!(
        disposition("POST", "/api/{org_id}/_search_history"),
        Disposition::Unsupported
    );
}

#[test]
fn scoped_collections_delegate_to_permission_filtered_handlers() {
    for path in [
        "/api/{org_id}/dashboards",
        "/api/{org_id}/savedviews",
        "/api/v2/{org_id}/alerts",
        "/api/v2/{org_id}/reports",
    ] {
        assert!(matches!(disposition("GET", path), Disposition::Member));
        assert!(matches!(
            disposition("POST", path),
            Disposition::Permission(Action::Write, _, "*")
        ));
    }
}

#[test]
fn self_authenticating_credential_and_background_only_routes_stay_refused() {
    // Declaring any of these would skip authorization, because they authenticate themselves or
    // not at all; credential and background-only features stay refused too.
    for (method, path) in [
        ("ANY", "/datadog/{org_id}/{*rest}"),
        ("GET", "/proxy/{org_id}/{*target_url}"),
        ("POST", "/aws/{org_id}/{stream_name}/_kinesis_firehose"),
        ("POST", "/gcp/{org_id}/{stream_name}/_sub"),
        ("POST", "/api/slack/events"),
        ("POST", "/api/v2/{org_id}/incidents/events/{token}"),
        ("POST", "/api/v2/{org_id}/oncall/ack"),
        ("GET", "/api/v2/{org_id}/alerts/charts/render"),
        ("GET", "/api/{org_id}/passcode"),
        ("GET", "/api/{org_id}/rumtoken"),
        ("POST", "/api/{org_id}/synthetics"),
        ("POST", "/api/{org_id}/status_pages"),
        ("POST", "/api/{org_id}/slos"),
    ] {
        assert_eq!(
            disposition(method, path),
            Disposition::Unsupported,
            "{method} {path}"
        );
    }
}
