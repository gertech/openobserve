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

use std::ops::ControlFlow;

use anyhow::{Result, ensure};
use config::meta::stream::StreamType;
use datafusion::common::TableReference;
use sqlparser::{
    ast::{Expr, Statement, TableFactor, Visit, Visitor},
    dialect::PostgreSqlDialect,
    parser::Parser,
};

struct FunctionGuard<'a> {
    forbidden: &'a [String],
}

impl Visitor for FunctionGuard<'_> {
    type Break = String;
    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<Self::Break> {
        if let Expr::Function(function) = expression {
            let name = function.name.to_string().replace('"', "");
            if self.forbidden.iter().any(|f| f.eq_ignore_ascii_case(&name)) {
                return ControlFlow::Break(name);
            }
        }
        ControlFlow::Continue(())
    }
}

struct SourceGuard;

impl Visitor for SourceGuard {
    type Break = ();

    fn pre_visit_table_factor(&mut self, table: &TableFactor) -> ControlFlow<Self::Break> {
        match table {
            TableFactor::Table { args: None, .. }
            | TableFactor::Derived { .. }
            | TableFactor::NestedJoin { .. } => ControlFlow::Continue(()),
            _ => ControlFlow::Break(()),
        }
    }
}

/// Refuses a query function (VRL): it can read data that source authorization never sees.
pub fn reject_query_fn(present: bool) -> Result<(), infra::errors::Error> {
    if infra::rbac::enabled() && present {
        return Err(infra::rbac::denied(
            "Query transforms require a scoped adapter",
        ));
    }
    Ok(())
}

/// Authorizes `sql` for the identity a search `Request` carries: its subject, else its user.
pub async fn authorize_request(
    req: &config::datafusion::request::Request,
    sql: &str,
) -> Result<(), infra::errors::Error> {
    if !infra::rbac::enabled() {
        return Ok(());
    }
    let event = req
        .search_event_type
        .as_ref()
        .and_then(|s| s.parse::<config::meta::search::SearchEventType>().ok());
    match req.rbac_subject.as_deref() {
        Some(subject) => authorize_subject_event(sql, &req.org_id, req.stream_type, subject, event)
            .await
            .map(drop),
        None => {
            authorize(
                sql,
                &req.org_id,
                req.stream_type,
                req.user_id.as_deref(),
                event,
            )
            .await
        }
    }
    .map_err(infra::rbac::denied)
}

/// Authorizes a streaming search for `user`, refusing a query function as well.
pub async fn authorize_search(
    sql: &str,
    org: &str,
    stream_type: StreamType,
    user: &str,
    event: Option<config::meta::search::SearchEventType>,
    has_query_fn: bool,
) -> Result<(), infra::errors::Error> {
    authorize(sql, org, stream_type, Some(user), event)
        .await
        .map_err(infra::rbac::denied)?;
    reject_query_fn(has_query_fn)
}

/// Whether `user` may query the named stream. Callers check it before reading the stream's
/// schema, whose missing-field reply would reveal the stream's fields.
pub async fn can_query(user: &str, org: &str, stream_type: StreamType, stream: &str) -> bool {
    let stream = infra::rbac::Resource::stream(stream_type.as_str(), stream);
    infra::rbac::authorize_user(user, org, infra::rbac::Action::Query, stream)
        .await
        .is_ok()
}

/// Authorizes `sql` for the caller of the current task; outside any caller scope this denies.
pub async fn authorize_current(
    sql: &str,
    org: &str,
    stream_type: StreamType,
    event: Option<config::meta::search::SearchEventType>,
) -> Result<()> {
    if !infra::rbac::enabled() {
        return Ok(());
    }
    let caller = infra::rbac::caller::current();
    let subject = infra::rbac::caller::policy_subject(caller.as_ref())?;
    authorize_statements([sql], org, stream_type, subject, event).await?;
    Ok(())
}

pub async fn authorize_batch<'a>(
    statements: impl IntoIterator<Item = &'a str>,
    org: &str,
    stream_type: StreamType,
    user: Option<&str>,
    event: Option<config::meta::search::SearchEventType>,
    has_transform: bool,
) -> Result<()> {
    if !infra::rbac::enabled() {
        return Ok(());
    }
    ensure!(!has_transform, "Query transforms require a scoped adapter");
    let email = user
        .filter(|user| !user.is_empty())
        .ok_or_else(|| anyhow::anyhow!("RBAC execution identity required"))?;
    let subject = infra::rbac::Subject::Email(email);
    authorize_statements(statements, org, stream_type, subject, event).await?;
    Ok(())
}

pub async fn authorize_subject(
    sql: &str,
    org: &str,
    stream_type: StreamType,
    subject: &str,
) -> Result<Vec<infra::rbac::Resource>> {
    authorize_subject_event(sql, org, stream_type, subject, None).await
}

pub async fn authorize_subject_event(
    sql: &str,
    org: &str,
    stream_type: StreamType,
    subject: &str,
    event: Option<config::meta::search::SearchEventType>,
) -> Result<Vec<infra::rbac::Resource>> {
    ensure!(!subject.is_empty(), "RBAC execution identity required");
    let subject = infra::rbac::Subject::Id(subject);
    authorize_statements([sql], org, stream_type, subject, event).await
}

async fn authorize_statements<'a>(
    statements: impl IntoIterator<Item = &'a str>,
    org: &str,
    stream_type: StreamType,
    subject: infra::rbac::Subject<'_>,
    event: Option<config::meta::search::SearchEventType>,
) -> Result<Vec<infra::rbac::Resource>> {
    let prefix = format!("{org}/");
    let forbidden: Vec<String> = transform::QUERY_FUNCTIONS
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| entry.name.clone())
        .collect();
    let mut resources = Vec::new();
    for sql in statements {
        resources.extend(executed_sources(sql, &forbidden)?.iter().map(|source| {
            infra::rbac::Resource::stream(
                source.schema().unwrap_or(stream_type.as_str()),
                source.table(),
            )
        }));
    }
    ensure!(
        !resources.is_empty(),
        "RBAC requires explicit source streams"
    );
    // RBAC off decides nothing; the sources are still checked so a bad query fails the same way.
    infra::rbac::authorize_all(subject, org, required_actions(event), &resources).await?;
    Ok(resources)
}

/// `Sql::new` parses this text with the same parser and rewrites only the parsed statement.
fn executed_sources(sql: &str, forbidden: &[String]) -> Result<Vec<TableReference>> {
    reject_custom_functions(sql, forbidden)?;
    checked_sources(sql)
}

fn reject_custom_functions(sql: &str, forbidden: &[String]) -> Result<()> {
    let statements = Parser::parse_sql(&PostgreSqlDialect {}, sql)?;
    let mut guard = FunctionGuard { forbidden };
    if let ControlFlow::Break(name) = statements.visit(&mut guard) {
        anyhow::bail!("Custom function {name} requires a scoped RBAC adapter");
    }
    Ok(())
}

fn required_actions(
    event: Option<config::meta::search::SearchEventType>,
) -> &'static [infra::rbac::Action] {
    if event == Some(config::meta::search::SearchEventType::Download) {
        &[infra::rbac::Action::Query, infra::rbac::Action::Export]
    } else {
        &[infra::rbac::Action::Query]
    }
}

fn checked_sources(sql: &str) -> Result<Vec<TableReference>> {
    let statements = Parser::parse_sql(&PostgreSqlDialect {}, sql)?;
    ensure!(
        statements.len() == 1 && matches!(&statements[0], Statement::Query(_)),
        "RBAC requires one SELECT query"
    );
    ensure!(
        matches!(
            statements.visit(&mut SourceGuard),
            ControlFlow::Continue(())
        ),
        "RBAC requires named streams; table functions and special table sources are unsupported"
    );
    let sources = config::meta::sql::resolve_stream_names_with_type(sql)?;
    ensure!(!sources.is_empty(), "RBAC requires explicit source streams");
    for source in &sources {
        ensure!(
            source.catalog().is_none(),
            "cross-catalog queries are not authorized"
        );
        if let Some(schema) = source.schema() {
            ensure!(
                matches!(schema, "logs" | "metrics" | "traces" | "enrichment_tables"),
                "unknown stream type"
            );
        }
    }
    Ok(sources)
}

async fn authorize(
    sql: &str,
    org: &str,
    stream_type: StreamType,
    user: Option<&str>,
    event: Option<config::meta::search::SearchEventType>,
) -> Result<()> {
    if !infra::rbac::enabled() {
        return Ok(());
    }
    let user = user
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("RBAC execution identity required"))?;
    let subject = infra::rbac::Subject::Email(user);
    authorize_statements([sql], org, stream_type, subject, event).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_download_wire_event_requires_query_and_export() {
        let event: config::meta::search::SearchEventType =
            serde_json::from_str("\"download\"").unwrap();
        assert_eq!(
            required_actions(Some(event)),
            &[infra::rbac::Action::Query, infra::rbac::Action::Export]
        );
        assert_eq!(
            required_actions(Some(config::meta::search::SearchEventType::UI)),
            &[infra::rbac::Action::Query]
        );
        assert_eq!(required_actions(None), &[infra::rbac::Action::Query]);
    }

    #[test]
    fn custom_enrichment_functions_in_nested_queries_are_rejected() {
        let forbidden = vec!["secret_lookup".to_string()];
        for sql in [
            "SELECT secret_lookup(message) FROM public_logs",
            "WITH c AS (SELECT SECRET_LOOKUP(message) FROM public_logs) SELECT * FROM c",
            "SELECT * FROM public_logs WHERE id IN (SELECT secret_lookup(id) FROM other_logs)",
        ] {
            assert!(reject_custom_functions(sql, &forbidden).is_err());
        }
        assert!(reject_custom_functions("SELECT count(*) FROM public_logs", &forbidden).is_ok());
    }

    #[test]
    fn sources_match_the_streams_sql_new_resolves() {
        for sql in [
            "SELECT _timestamp FROM public_logs -- ::_o2_custom\r/*\nUNION ALL SELECT _timestamp FROM secret_logs\n-- */",
            "SELECT _timestamp FROM public_logs /* -- */ UNION ALL SELECT _timestamp FROM secret_logs",
            "SELECT _timestamp FROM public_logs WHERE a = 'x::_o2_custom' UNION ALL SELECT _timestamp FROM secret_logs",
        ] {
            let tables = |refs: Vec<TableReference>| {
                let mut names: Vec<String> = refs.iter().map(|r| r.table().to_owned()).collect();
                names.sort();
                names
            };
            let resolved = config::meta::sql::resolve_stream_names_with_type(sql).unwrap();
            assert_eq!(
                tables(executed_sources(sql, &[]).unwrap()),
                tables(resolved),
                "{sql:?}"
            );
        }
    }

    #[test]
    fn source_resolution_includes_nested_and_combined_streams() {
        for sql in [
            "SELECT * FROM public_logs p JOIN secret_logs s ON p.id = s.id",
            "WITH c AS (SELECT * FROM secret_logs) SELECT * FROM public_logs UNION ALL SELECT * FROM c",
            "SELECT * FROM public_logs WHERE id IN (SELECT id FROM secret_logs)",
        ] {
            let sources = checked_sources(sql).unwrap();
            assert!(sources.iter().any(|s| s.table() == "secret_logs"), "{sql}");
            assert!(sources.iter().any(|s| s.table() == "public_logs"), "{sql}");
        }
    }

    #[test]
    fn external_table_functions_cannot_hide_behind_an_authorized_stream() {
        for sql in [
            "SELECT * FROM public_logs CROSS JOIN read_parquet('/tmp/secret.parquet')",
            "SELECT * FROM public_logs CROSS JOIN LATERAL read_parquet('/tmp/secret.parquet')",
            "SELECT * FROM public_logs CROSS JOIN TABLE(read_parquet('/tmp/secret.parquet'))",
            "WITH hidden AS (SELECT * FROM read_parquet('/tmp/secret.parquet')) SELECT * FROM public_logs CROSS JOIN hidden",
            "SELECT * FROM public_logs WHERE id IN (SELECT id FROM read_parquet('/tmp/secret.parquet'))",
            "SELECT * FROM public_logs UNION ALL SELECT * FROM read_parquet('/tmp/secret.parquet')",
        ] {
            let statements = Parser::parse_sql(&PostgreSqlDialect {}, sql).unwrap();
            assert!(
                matches!(statements.visit(&mut SourceGuard), ControlFlow::Break(())),
                "{sql}"
            );
            assert!(checked_sources(sql).is_err(), "{sql}");
        }
    }

    #[test]
    fn unsupported_statement_shapes_are_rejected() {
        for sql in [
            "SELECT * FROM public_logs; SELECT * FROM secret_logs",
            "COPY public_logs TO '/tmp/output'",
            "SELECT * FROM other_org.logs.secret_logs",
            "SELECT * FROM unknown_type.secret_logs",
            "",
        ] {
            assert!(checked_sources(sql).is_err(), "{sql}");
        }
    }
}
