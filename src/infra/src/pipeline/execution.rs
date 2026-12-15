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

use std::collections::HashSet;

use config::meta::pipeline::Pipeline;
use sea_orm::{ConnectionTrait, Statement, Value};
use sqlx::{FromRow, Row};

use crate::errors::Result;

tokio::task_local! {
    static KEEPING: ();
}

const RECORD_SUBJECT: &str =
    "UPDATE pipeline SET execution_subject = $1 WHERE id = $2 AND org = $3";

/// Names bound in one `IN` list, well under SQLite's 32766 and PostgreSQL's 65535 parameters.
const NAMES_PER_QUERY: usize = 1000;

#[derive(Debug, Clone, PartialEq)]
pub struct PipelineExecution {
    pub pipeline: Pipeline,
    pub subject: Option<String>,
}

pub async fn for_stream(org: &str, stream: &str) -> Result<Vec<PipelineExecution>> {
    let sql = "SELECT * FROM pipeline WHERE (org = $1 OR stream_org = $1) AND enabled = true AND source_type = 'realtime' AND stream_name = $2 AND stream_type = 'logs'";
    load(sql, org, stream).await
}

pub async fn by_id(org: &str, id: &str) -> Result<Option<PipelineExecution>> {
    Ok(
        load("SELECT * FROM pipeline WHERE org = $1 AND id = $2", org, id)
            .await?
            .pop(),
    )
}

/// Whether the primary store holds the pipeline, so a lagging replica cannot make
/// [`super::put`] pair a new subject with an old definition.
pub async fn stored(pipeline: &Pipeline) -> Result<bool> {
    let sql = "SELECT COUNT(*) FROM pipeline WHERE org = $1 AND id = $2";
    let count: i64 = if matches!(
        config::meta::meta_store::MetaStore::from(config::get_config().common.meta_store.as_str()),
        config::meta::meta_store::MetaStore::PostgreSQL
    ) {
        sqlx::query_scalar(sql)
            .bind(&pipeline.org)
            .bind(&pipeline.id)
            .fetch_one(&crate::db::postgres::CLIENT_RW.clone())
            .await?
    } else {
        sqlx::query_scalar(sql)
            .bind(&pipeline.org)
            .bind(&pipeline.id)
            .fetch_one(&crate::db::sqlite::CLIENT_RW.clone())
            .await?
    };
    Ok(count > 0)
}

/// The identity a pipeline written now runs as: the saving request's caller, else none.
pub async fn recorded_subject() -> Option<String> {
    if keeping() {
        return None;
    }
    crate::rbac::caller::current_subject().await.ok()
}

/// Runs `fut` so its pipeline writes keep the recorded identity, a column any write replaces.
pub async fn keeping_subject<F: Future>(fut: F) -> F::Output {
    KEEPING.scope((), fut).await
}

fn keeping() -> bool {
    KEEPING.try_with(|_| ()).is_ok()
}

/// Written in the transaction that writes the definition, so the two never disagree; a write
/// lost to a racing request or a stale version records nothing.
pub(super) async fn record_sqlite(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    pipeline: &Pipeline,
    subject: Option<String>,
    written: bool,
) -> Result<()> {
    if !written || keeping() {
        return Ok(());
    }
    sqlx::query(RECORD_SUBJECT)
        .bind(subject)
        .bind(&pipeline.id)
        .bind(&pipeline.org)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub(super) async fn record_postgres(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    pipeline: &Pipeline,
    subject: Option<String>,
    written: bool,
) -> Result<()> {
    if !written || keeping() {
        return Ok(());
    }
    sqlx::query(RECORD_SUBJECT)
        .bind(subject)
        .bind(&pipeline.id)
        .bind(&pipeline.org)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub async fn has_enabled_source(org: &str, stream: &str, stream_type: &str) -> Result<bool> {
    let streams = [stream.to_owned()];
    Ok(enabled_sources(org, &streams, stream_type)
        .await?
        .contains(stream))
}

/// The `streams` that feed an enabled realtime pipeline, read from the primary in one query.
pub async fn enabled_sources(
    org: &str,
    streams: &[String],
    stream_type: &str,
) -> Result<HashSet<String>> {
    enabled_sources_on(
        crate::db::get_orm_client_rw().await,
        org,
        streams,
        stream_type,
    )
    .await
}

/// The enabled realtime pipelines of `org` that run as `subject`, by name.
pub async fn owned_by(org: &str, subject: &str) -> Result<Vec<String>> {
    owned_by_on(crate::db::get_orm_client_rw().await, org, subject).await
}

async fn enabled_sources_on<C: ConnectionTrait>(
    client: &C,
    org: &str,
    streams: &[String],
    stream_type: &str,
) -> Result<HashSet<String>> {
    let mut enabled = HashSet::new();
    for names in streams.chunks(NAMES_PER_QUERY) {
        let placeholders: Vec<String> = (3..names.len() + 3).map(|i| format!("${i}")).collect();
        let sql = format!(
            "SELECT DISTINCT stream_name FROM pipeline WHERE enabled = true AND source_type = 'realtime' AND stream_org = $1 AND stream_type = $2 AND stream_name IN ({})",
            placeholders.join(",")
        );
        let values: Vec<Value> = [org, stream_type]
            .into_iter()
            .chain(names.iter().map(String::as_str))
            .map(Value::from)
            .collect();
        let rows = client
            .query_all(Statement::from_sql_and_values(
                client.get_database_backend(),
                sql,
                values,
            ))
            .await?;
        for row in rows {
            enabled.insert(row.try_get::<String>("", "stream_name")?);
        }
    }
    Ok(enabled)
}

async fn owned_by_on<C: ConnectionTrait>(
    client: &C,
    org: &str,
    subject: &str,
) -> Result<Vec<String>> {
    let sql = "SELECT name FROM pipeline WHERE org = $1 AND execution_subject = $2 AND enabled = true AND source_type = 'realtime' ORDER BY name";
    let rows = client
        .query_all(Statement::from_sql_and_values(
            client.get_database_backend(),
            sql,
            [org.into(), subject.into()],
        ))
        .await?;
    rows.iter()
        .map(|row| Ok(row.try_get::<String>("", "name")?))
        .collect()
}

async fn load(sql: &str, org: &str, key: &str) -> Result<Vec<PipelineExecution>> {
    if matches!(
        config::meta::meta_store::MetaStore::from(config::get_config().common.meta_store.as_str()),
        config::meta::meta_store::MetaStore::PostgreSQL
    ) {
        let rows = sqlx::query(sql)
            .bind(org)
            .bind(key)
            .fetch_all(&crate::db::postgres::CLIENT_RW.clone())
            .await?;
        rows.iter()
            .map(|row| {
                Ok(PipelineExecution {
                    pipeline: Pipeline::from_row(row)?,
                    subject: row.try_get("execution_subject")?,
                })
            })
            .collect()
    } else {
        let rows = sqlx::query(sql)
            .bind(org)
            .bind(key)
            .fetch_all(&crate::db::sqlite::CLIENT_RW.clone())
            .await?;
        rows.iter()
            .map(|row| {
                Ok(PipelineExecution {
                    pipeline: Pipeline::from_row(row)?,
                    subject: row.try_get("execution_subject")?,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use sea_orm::{ConnectOptions, Database};

    use super::*;

    #[tokio::test]
    async fn enabled_sources_match_the_per_name_count() {
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1);
        let db = Database::connect(options).await.unwrap();
        db.execute_unprepared("CREATE TABLE pipeline (enabled BOOLEAN, source_type TEXT, stream_org TEXT, stream_name TEXT, stream_type TEXT)")
            .await
            .unwrap();
        db.execute_unprepared(
            "INSERT INTO pipeline VALUES (true,'realtime','org','piped','metrics'), (true,'realtime','org','piped','metrics'), (false,'realtime','org','disabled','metrics'), (true,'scheduled','org','scheduled','metrics'), (true,'realtime','other','foreign','metrics'), (true,'realtime','org','logs','logs')",
        )
        .await
        .unwrap();
        let names: Vec<String> = ["piped", "disabled", "scheduled", "foreign", "logs", "plain"]
            .map(String::from)
            .into();
        let enabled = enabled_sources_on(&db, "org", &names, "metrics")
            .await
            .unwrap();
        assert_eq!(enabled, HashSet::from(["piped".to_string()]));
        assert!(
            enabled_sources_on(&db, "org", &[], "metrics")
                .await
                .unwrap()
                .is_empty()
        );
        let mut many: Vec<String> = (0..2 * NAMES_PER_QUERY).map(|i| format!("m{i}")).collect();
        many.push("piped".into());
        let enabled = enabled_sources_on(&db, "org", &many, "metrics")
            .await
            .unwrap();
        assert_eq!(enabled, HashSet::from(["piped".to_string()]));
    }

    #[tokio::test]
    async fn owned_pipelines_are_the_subjects_enabled_realtime_ones() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        db.execute_unprepared("CREATE TABLE pipeline (name TEXT, org TEXT, execution_subject TEXT, enabled BOOLEAN, source_type TEXT)")
            .await
            .unwrap();
        db.execute_unprepared(
            "INSERT INTO pipeline VALUES ('b','org','bob',true,'realtime'), ('a','org','bob',true,'realtime'), ('off','org','bob',false,'realtime'), ('sched','org','bob',true,'scheduled'), ('other','org','ann',true,'realtime'), ('elsewhere','org2','bob',true,'realtime')",
        )
        .await
        .unwrap();
        assert_eq!(owned_by_on(&db, "org", "bob").await.unwrap(), ["a", "b"]);
        assert!(owned_by_on(&db, "org", "nobody").await.unwrap().is_empty());
    }
}
