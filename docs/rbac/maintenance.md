# Maintaining the RBAC branch

The branch starts at upstream commit `c828ccec7a43f58e98cc51e0838b745544a15789`. Keep the fork as `origin` and OpenObserve as `upstream`, and keep the upstream AGPL-3.0 license and notices.

## Feature-owned code

| Path | Contents |
| --- | --- |
| `src/extensions/rbac` | Casbin model, roles and typed permission decisions, with engine tests |
| `src/infra/src/rbac.rs`, `src/infra/src/rbac/` | Policy storage, stable identities, the request caller, ingestion tokens, delivery approvals, pipeline checks, the gRPC gate and shared helpers |
| `src/infra/src/table/rbac_migration/` | The fork's own migrator, with its history in `seaql_migrations_rbac`, and the two migrations that add the recorded execution identity to alerts and reports. See [Fork migrations](#fork-migrations). |
| `src/infra/src/pipeline/execution.rs` | Wraps upstream's pipeline store: each successful write records the saving request's caller in the fork's `rbac_pipeline_execution` table (except inside `keeping_subject`, used by enable and disable), with a hash of the definition. A read uses the identity only while the hash still matches the stored definition, so an edit or a lost race between two saves leaves the pipeline without one. A new toggle path must run inside `keeping_subject`. |
| `src/search/src/rbac.rs`, `src/promql_service/src/rbac.rs` | SQL and PromQL source authorization |
| `src/core/src/{alerts,pipeline,metrics}/rbac.rs`, `src/db/src/alerts/templates/rbac.rs` | Scheduled alerts, pipelines, metric batches and organization-local templates |
| `src/core/src/dashboards/reports/{scoped,browser_scope}.rs` | Scoped report rendering and its browser sandbox |
| `src/infra/src/table/dashboards/rbac.rs` | The task-local that narrows the dashboard list query to the dashboards a caller's named grants cover |
| `src/api/http/src/handler/http/router/rbac*.rs` | Route permissions, org ingestion token identity, the RBAC management API and router-forwarding tests |
| `**/*rbac_tests.rs` | RBAC regression tests that sit beside the upstream modules they test |
| `web/src/components/iam/RbacPolicy.vue`, `web/src/composables/use{DashboardRbac,ApprovedAlertDestinations}.ts`, `web/src/services/rbac.ts` | IAM page, permission-aware UI, and their specs |
| `scripts/rbac`, `tests/ui-testing/scripts/rbac-browser-smoke.cjs` | Live smoke suites and the endpoint inventory generator |
| `vendor/chromiumoxide_types` | Browser-protocol types patched for OpenObserve's arbitrary-precision JSON setting (see its README) |
| `docs/rbac` | These docs, plus the generated [endpoints.md](endpoints.md) and [rpc.md](rpc.md) that checks read |

## Changes to upstream files

With RBAC off, every hook below leaves upstream behaviour unchanged. A file whose only change is a `mod rbac_tests;` line just declares the tests beside it.

| Upstream file | Why |
| --- | --- |
| `Cargo.toml`, `Cargo.lock`, `src/core/Cargo.toml`, `src/infra/Cargo.toml` | Add the RBAC crate and its dependencies, and point the browser-protocol types at the vendored copy. |
| `src/config/src/config/mod.rs` | The `ZO_RBAC_ENABLED` setting. |
| `src/config/src/config/memory/{mod,settings}.rs`, `src/jobs/src/job/metrics.rs` | Register the compiled-policy cache as the `rbac_policy_cache` memory consumer, sized by `ZO_MEMORY_RATIO_RBAC_POLICY_CACHE` while RBAC is on, and report its used bytes. |
| `src/infra/src/table/dashboards.rs` | A `pub mod rbac;` line, and one `rbac::narrow` line in `list_models` that applies the readable IDs of an enclosing `rbac::scope`; outside a scope it changes nothing. |
| `src/config/src/meta/{user,alerts/alert,dashboards/reports}.rs`, `src/ingestion_common/src/lib.rs` | Carry the verified ingestion-token identity and the recorded execution identity. |
| `src/infra/src/lib.rs`, `src/infra/src/errors/mod.rs`, `src/core/src/http.rs` | Register the RBAC module, and keep authorization denials as HTTP 403 across RPC. |
| `src/infra/src/table/{alerts,reports,entity}/…`, `src/core/src/pipeline/db.rs` | Store and read the recorded identity in the same transaction as the object. |
| `src/infra/src/pipeline/mod.rs` | A `pub mod execution;` line, and `CLIENT` wrapped in `execution::recorded`. |
| `src/infra/src/table/mod.rs`, `src/main.rs` | Declare the fork migrator, run it after upstream's migrations (releasing the migration lock if it fails), and run it again at startup. |
| `src/infra/src/table/org_ingestion_tokens.rs`, `src/core/src/ingestion_tokens.rs`, `src/api/management/src/request/organization/ingestion_tokens.rs` | Re-read tokens from the primary store, and keep system and feature tokens out of grants. |
| `src/api/common/src/auth/validator.rs` | Stop logins, OIDC sessions included, from creating organizations while RBAC is on. |
| `src/api/http/src/handler/http/router/mod.rs`, `src/api/http/src/router/http/mod.rs`, `openapi_coverage/mod.rs` | One-line hooks into `router/rbac.rs`: authorize after authentication, run the handler as the request caller, and mount the RBAC API and the router-forwarding path. |
| `src/api/grpc/src/server.rs`, `src/api/grpc/src/handler/grpc/auth/mod.rs`, `request/{event,logs,metrics/querier}.rs`, `src/api/grpc/src/router/grpc/ingest/logs.rs` | Attach the gRPC gate, and hook OTLP log export into `auth/rbac.rs`, which accepts only the caller's own credential. |
| `src/infra/src/client/grpc.rs` | One line in `make_grpc_search_client` that sends a delegated subject as the `o2-rbac-subject` header, which `grpc_server.rs` reads. |
| `src/search/src/{lib.rs,sql/mod.rs,datafusion/…}`, `src/config/src/datafusion/request.rs`, `src/proto/proto/cluster/{metrics,plan}.proto`, `src/proto/src/generated/cluster.rs` | Authorize every SQL source when a query is built, and carry the verified identity to other nodes. |
| `src/search_service/src/{lib,grpc_server}.rs`, `cluster/mod.rs`, `grpc/flight/mod.rs`, `streaming/{mod,multi}.rs`, `patterns/mod.rs` | Gate every engine search in `rbac::admit` (authorize, refuse query functions, skip the shared caches), run gRPC searches as the verified caller, and keep the caller in background search tasks. |
| `src/api/search/src/search/{context,mod,search_stream,saved_view}.rs`, `traces/{mod,details,list/query,list/stream}.rs`, `promql/mod.rs` | Authorize every request in the search gate before any query of a batch runs, check field values before the schema is read, authorize trace and PromQL queries, keep the caller in streamed responses, skip the trace time index, and filter saved views. |
| `src/promql_service/src/{lib,service}.rs`, `search/{mod.rs,grpc/mod.rs,grpc/wal.rs}` | Authorize each named metric and carry the identity through PromQL storage reads. |
| `src/core/src/logs/{ingest,otlp,bulk}.rs`, `src/core/src/traces/mod.rs`, `src/core/src/metrics/{json,mod}.rs`, `src/api/ingest/src/request/{logs,metrics}/ingest.rs` | Authorize every destination and pipeline output before writing, and return 403 on denial. |
| `src/core/src/pipeline/{mod,batch_execution}.rs`, `src/api/pipelines/src/{request/pipeline,models/pipelines}.rs` | Save pipelines with the editor's identity, keep it when a pipeline is enabled or disabled, run only scoped pipelines, filter listings, and hide error samples from unreadable streams. |
| `src/core/src/alerts/{mod,alert,templates,derived_streams}.rs`, `src/db/src/alerts/{alert,templates}.rs`, `src/api/management/src/request/alerts/mod.rs` | Run scheduled SQL alerts as their recorded identity, check delivery approvals before sending, keep templates organization-local, and filter alert listings. |
| `src/core/src/dashboards/reports.rs`, `src/db/src/dashboards/reports.rs`, `src/api/management/src/request/dashboards/{mod,reports}.rs`, `src/report_server/src/router.rs`, `src/web/{build.rs,src/lib.rs}` | Render scoped reports in a sandboxed browser, refuse the standalone report server, refuse moving a scoped report, and filter dashboard and report listings. The web crate only locates the report worker; the sandbox serves it without network access. |
| `src/api/management/src/request/{stream,service_accounts}/mod.rs`, `src/core/src/{users,organization}.rs` | Filter stream listings, block cross-identity password resets and service-account takeover, and delete a departed member's grants. |
| `src/api/management/src/request/folders.rs`, the `move` handlers in `request/{dashboards/mod,dashboards/reports,alerts/mod}.rs` | Show only folders that hold a readable object, and check Write on every moved object and the destination. |
| `src/infra/src/db/nats.rs`, `src/infra/src/file_list/mod.rs`, `src/db/src/system_settings.rs` | Mechanical: string concatenations that a Casbin dependency made ambiguous. |
| `web/src/views/{User,AddAlertView,Dashboards/Dashboards,Dashboards/ViewDashboard}.vue`, `web/src/components/alerts/AddAlert.vue`, `web/src/composables/useAlertForm.ts`, `web/src/services/http.ts`, `web/src/locales/languages/en-US.json` | IAM page, permission-aware controls, approved alert destinations and the access-denied message. |
| `web/src/views/Dashboards/viewDashboard{,.timeRange}.spec.ts`, `src/infra/src/table/reports/queries.rs` (tests) | Run the dashboard specs as an RBAC-off server, and expect the recorded-identity column in report queries. |

## Fork migrations

The fork's schema changes never go into upstream's migrator or `DB_SCHEMA_VERSION`, so an upstream sync cannot collide with them. `src/infra/src/table/rbac_migration/` has its own sea-orm migrator, whose history is the `seaql_migrations_rbac` table.

- Every call to `infra::table::migrate()` runs it right after upstream's migrations, under the same `/database/migration` lock.
- Server startup runs it once more after `init_db`, because `init_db` skips all migrations when the stored schema version matches, so a fork-only release would never apply a new fork migration. Every node runs it; the lock serialises them and a second run finds nothing pending.
- The `openobserve init-db` / `upgrade-db` commands run only `init_db`, so they do not apply a fork-only migration; the next server start does.
- If a table the fork migrations alter does not exist yet, the migrator logs a warning and records nothing, so the next run applies them.
- A new fork migration goes into that module's `migrations()` list, and its table and column into `FORK_COLUMNS`.

## Updating from upstream

1. Start from a clean checkout and keep a backup branch of the current release.
2. Fetch `upstream` and review its changes to the files above, especially authentication results, route registration, search and ingestion entry points, new background tasks on search paths, and the gRPC services:

   ```sh
   git diff --stat "$OLD" "$NEW" -- $(git diff --name-only c828ccec7a43f58e98cc51e0838b745544a15789 HEAD -- src web)
   ```

3. Merge the upstream release into a candidate branch (rebase only if nobody else uses the branch), resolving conflicts at the hooks.
4. Agree changes to the authentication validator or HTTP middleware with the OIDC branch owner. The authenticated identity handed to handlers is the contract between the two features.
5. Regenerate the route inventory and review every changed line. New routes appear as `Unsupported` and stay refused until you give them a permission. The check also fails if a cluster RPC was added or removed without updating [rpc.md](rpc.md).

   ```sh
   python3 scripts/rbac/endpoint_inventory.py
   git diff docs/rbac/endpoints.md
   python3 scripts/rbac/endpoint_inventory.py --check
   ```

6. If upstream added a `tokio::spawn` on a search path, use `infra::rbac::caller::spawn` there, or that search will be refused. New RPCs are refused by the gRPC gate; add one to its allowlist only once it checks its own caller.
7. Run the [regression checks](#regression-checks), then record the upstream commit and results.

## Regression checks

In the Rust workspace:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -W clippy::too_many_lines -W clippy::cognitive_complexity -W clippy::excessive_nesting -D warnings
cargo test -p openobserve-rbac
cargo test --no-fail-fast -p infra -p search_service -p openobserve-api-http -p openobserve-api-grpc -p openobserve-core \
  -p openobserve-api-search -p openobserve-api-management -p openobserve-api-pipelines -p report_server \
  --lib -- rbac openapi_coverage handler::grpc::auth logs::otlp cache::tests
cargo build
```

Live suites against the compiled server, each on fresh loopback servers with temporary data (install `grpcio`, have `protoc` on the path, and Docker for PostgreSQL):

```sh
python3 scripts/rbac/run_http_smoke.py --binary target/debug/openobserve --store both
python3 scripts/rbac/otlp_logs_smoke.py --binary target/debug/openobserve --store both --acknowledge-disposable-fixture
python3 scripts/rbac/alert_smoke.py --binary target/debug/openobserve --acknowledge-disposable-fixture
python3 scripts/rbac/report_smoke.py --binary "$PWD/target/debug/openobserve" --acknowledge-disposable-fixture
python3 scripts/rbac/template_smoke.py --binary target/debug/openobserve --acknowledge-disposable-fixture
```

The first runs the HTTP and gRPC suites on SQLite and PostgreSQL. It covers bootstrap, roles, cross-organization and cross-stream access, SQL joins, CTEs, subqueries and unions, downloads, streaming and trace listing, ingestion and org tokens, pipelines, revocation, and a disable/re-enable rollback. The report suite needs Google Chrome and `pdftotext`. The web suites (`npm run format:check`, `lint:ci` and the RBAC specs under `web/src`) apply after any change under `web/`.

Before disabling RBAC in production, make sure an operator can still sign in as root. Policies and recorded identities stay in the metadata store.
