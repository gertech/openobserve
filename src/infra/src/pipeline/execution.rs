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

use async_trait::async_trait;
use config::meta::{pipeline::Pipeline, stream::StreamParams};
use sea_orm::{ConnectionTrait, Statement, Value};
use sqlx::{FromRow, Row};

use super::{Decoded, DecodedPipelines, PipelineRef, PipelineTable};
use crate::errors::Result;

tokio::task_local! {
    static KEEPING: ();
}

/// The fork's identity table; a row counts only while its hash matches the stored definition.
const CREATE_TABLE: &str = "CREATE TABLE IF NOT EXISTS rbac_pipeline_execution (
    org VARCHAR(256) NOT NULL,
    pipeline_id VARCHAR(256) NOT NULL,
    definition_hash VARCHAR(64) NOT NULL,
    subject VARCHAR(256),
    PRIMARY KEY (org, pipeline_id)
)";

const RECORD: &str = "INSERT INTO rbac_pipeline_execution (org, pipeline_id, definition_hash, subject) VALUES ($1, $2, $3, $4)
ON CONFLICT (org, pipeline_id) DO UPDATE SET definition_hash = excluded.definition_hash, subject = excluded.subject";

const WITH_EXECUTION: &str = "SELECT p.*, e.definition_hash AS execution_hash, e.subject AS execution_subject FROM pipeline p LEFT JOIN rbac_pipeline_execution e ON e.org = p.org AND e.pipeline_id = p.id";

/// Names bound in one `IN` list, well under SQLite's 32766 and PostgreSQL's 65535 parameters.
const NAMES_PER_QUERY: usize = 1000;

#[derive(Debug, Clone, PartialEq)]
pub struct PipelineExecution {
    pub pipeline: Pipeline,
    pub subject: Option<String>,
}

/// Upstream's pipeline store, recording who each written definition runs as.
struct Recorded(Box<dyn PipelineTable>);

#[async_trait]
impl PipelineTable for Recorded {
    async fn create_table(&self) -> Result<()> {
        self.0.create_table().await?;
        let db = crate::db::get_orm_client_ddl().await;
        db.execute_unprepared(CREATE_TABLE).await?;
        Ok(())
    }

    async fn create_table_index(&self) -> Result<()> {
        self.0.create_table_index().await
    }

    async fn drop_table(&self) -> Result<()> {
        self.0.drop_table().await?;
        let db = crate::db::get_orm_client_ddl().await;
        db.execute_unprepared("DROP TABLE IF EXISTS rbac_pipeline_execution")
            .await?;
        Ok(())
    }

    async fn put(&self, pipeline: &Pipeline) -> Result<bool> {
        let subject = recorded_subject().await;
        let inserted = self.0.put(pipeline).await?;
        record(pipeline, subject, inserted).await?;
        Ok(inserted)
    }

    async fn update(&self, pipeline: &Pipeline, expected_version: Option<i32>) -> Result<bool> {
        let subject = recorded_subject().await;
        let updated = self.0.update(pipeline, expected_version).await?;
        record(pipeline, subject, updated).await?;
        Ok(updated)
    }

    async fn get_by_stream(&self, stream_params: &StreamParams) -> Result<Vec<Pipeline>> {
        self.0.get_by_stream(stream_params).await
    }

    async fn get_by_id(&self, pipeline_id: &str) -> Result<Decoded> {
        self.0.get_by_id(pipeline_id).await
    }

    async fn get_with_same_source_stream(&self, pipeline: &Pipeline) -> Result<Vec<Pipeline>> {
        self.0.get_with_same_source_stream(pipeline).await
    }

    async fn list(&self) -> Result<DecodedPipelines> {
        self.0.list().await
    }

    async fn list_by_org(&self, org: &str) -> Result<DecodedPipelines> {
        self.0.list_by_org(org).await
    }

    async fn delete_by_org(&self, org: &str) -> Result<Vec<String>> {
        let deleted = self.0.delete_by_org(org).await?;
        execute(
            "DELETE FROM rbac_pipeline_execution WHERE org = $1",
            vec![org.into()],
        )
        .await?;
        Ok(deleted)
    }

    async fn list_streams_with_pipeline(&self, org: &str) -> Result<Vec<Pipeline>> {
        self.0.list_streams_with_pipeline(org).await
    }

    async fn delete(&self, pipeline_id: &str) -> Result<Pipeline> {
        let deleted = self.0.delete(pipeline_id).await?;
        let sql = "DELETE FROM rbac_pipeline_execution WHERE org = $1 AND pipeline_id = $2";
        execute(sql, vec![deleted.org.as_str().into(), pipeline_id.into()]).await?;
        Ok(deleted)
    }

    async fn list_refs(&self) -> Result<Vec<PipelineRef>> {
        self.0.list_refs().await
    }

    async fn get_ref(&self, pipeline_id: &str) -> Result<Option<PipelineRef>> {
        self.0.get_ref(pipeline_id).await
    }
}

/// Wraps upstream's store so every written definition records the identity it runs as.
pub(super) fn recorded(inner: Box<dyn PipelineTable>) -> Box<dyn PipelineTable> {
    Box::new(Recorded(inner))
}

pub async fn for_stream(org: &str, stream: &str) -> Result<Vec<PipelineExecution>> {
    let sql = format!(
        "{WITH_EXECUTION} WHERE (p.org = $1 OR p.stream_org = $1) AND p.enabled = true AND p.source_type = 'realtime' AND p.stream_name = $2 AND p.stream_type = 'logs'"
    );
    load(&sql, org, stream).await
}

pub async fn by_id(org: &str, id: &str) -> Result<Option<PipelineExecution>> {
    let sql = format!("{WITH_EXECUTION} WHERE p.org = $1 AND p.id = $2");
    Ok(load(&sql, org, id).await?.pop())
}

/// The identity a pipeline written now runs as: the saving request's caller, else none.
pub async fn recorded_subject() -> Option<String> {
    if keeping() {
        return None;
    }
    crate::rbac::caller::current_subject().await.ok()
}

/// Runs `fut` so its pipeline writes keep the recorded identity.
pub async fn keeping_subject<F: Future>(fut: F) -> F::Output {
    KEEPING.scope((), fut).await
}

fn keeping() -> bool {
    KEEPING.try_with(|_| ()).is_ok()
}

/// Hashes what a pipeline does, so enabling it keeps its identity while any edit, or a lost race
/// between two saves, leaves the identity unmatched and the pipeline without one.
fn definition_hash(pipeline: &Pipeline) -> Result<String> {
    let definition = (
        &pipeline.source,
        &pipeline.kind,
        &pipeline.nodes,
        &pipeline.edges,
    );
    Ok(crate::idempotency::canonical_sha256(&serde_json::to_value(
        definition,
    )?))
}

async fn record(pipeline: &Pipeline, subject: Option<String>, written: bool) -> Result<()> {
    if !written || keeping() {
        return Ok(());
    }
    let values = vec![
        pipeline.org.as_str().into(),
        pipeline.id.as_str().into(),
        definition_hash(pipeline)?.into(),
        subject.into(),
    ];
    execute(RECORD, values).await
}

async fn execute(sql: &str, values: Vec<Value>) -> Result<()> {
    let db = crate::db::get_orm_client_rw().await;
    let statement = Statement::from_sql_and_values(db.get_database_backend(), sql, values);
    db.execute(statement).await?;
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
    let sql = "SELECT p.name FROM pipeline p JOIN rbac_pipeline_execution e ON e.org = p.org AND e.pipeline_id = p.id WHERE p.org = $1 AND e.subject = $2 AND p.enabled = true AND p.source_type = 'realtime' ORDER BY p.name";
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
                paired(
                    Pipeline::from_row(row)?,
                    row.try_get("execution_hash")?,
                    row.try_get("execution_subject")?,
                )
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
                paired(
                    Pipeline::from_row(row)?,
                    row.try_get("execution_hash")?,
                    row.try_get("execution_subject")?,
                )
            })
            .collect()
    }
}

fn paired(
    pipeline: Pipeline,
    hash: Option<String>,
    subject: Option<String>,
) -> Result<PipelineExecution> {
    let current = hash.as_deref() == Some(definition_hash(&pipeline)?.as_str());
    Ok(PipelineExecution {
        subject: subject.filter(|_| current),
        pipeline,
    })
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
        db.execute_unprepared("CREATE TABLE pipeline (id TEXT, name TEXT, org TEXT, enabled BOOLEAN, source_type TEXT)")
            .await
            .unwrap();
        db.execute_unprepared(CREATE_TABLE).await.unwrap();
        db.execute_unprepared(
            "INSERT INTO pipeline VALUES ('1','b','org',true,'realtime'), ('2','a','org',true,'realtime'), ('3','off','org',false,'realtime'), ('4','sched','org',true,'scheduled'), ('5','other','org',true,'realtime'), ('6','elsewhere','org2',true,'realtime')",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "INSERT INTO rbac_pipeline_execution VALUES ('org','1','h','bob'), ('org','2','h','bob'), ('org','3','h','bob'), ('org','4','h','bob'), ('org','5','h','ann'), ('org2','6','h','bob')",
        )
        .await
        .unwrap();
        assert_eq!(owned_by_on(&db, "org", "bob").await.unwrap(), ["a", "b"]);
        assert!(owned_by_on(&db, "org", "nobody").await.unwrap().is_empty());
    }

    #[test]
    fn an_identity_holds_only_for_the_definition_it_was_recorded_with() {
        let pipeline = Pipeline {
            id: "p".into(),
            version: 1,
            enabled: true,
            org: "org".into(),
            name: "p".into(),
            description: String::new(),
            source: Default::default(),
            kind: Default::default(),
            nodes: vec![],
            edges: vec![],
        };
        let hash = definition_hash(&pipeline).unwrap();
        let subject = || Some("saver".to_string());
        let toggled = Pipeline {
            enabled: false,
            version: 2,
            ..pipeline.clone()
        };
        assert_eq!(
            paired(toggled, Some(hash.clone()), subject())
                .unwrap()
                .subject,
            subject()
        );
        let edited = Pipeline {
            edges: vec![config::meta::pipeline::components::Edge::new(
                "a".into(),
                "b".into(),
            )],
            ..pipeline.clone()
        };
        assert_eq!(paired(edited, Some(hash), subject()).unwrap().subject, None);
        assert_eq!(paired(pipeline, None, subject()).unwrap().subject, None);
    }
}
