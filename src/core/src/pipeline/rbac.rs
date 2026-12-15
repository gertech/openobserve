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

use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use config::meta::{
    pipeline::{
        Pipeline, PipelineKind,
        components::{NodeData, PipelineSource},
    },
    stream::{StreamParams, StreamType},
};
use infra::{
    pipeline::execution::PipelineExecution,
    rbac::{Action, Engine, Resource, ResourceKind, Subject},
};
use ingestion_common::IngestUser;

use super::{batch_execution::ExecutablePipeline, db::PipelineError};
use crate::authz::Refusal;

#[derive(Debug, Clone)]
pub(super) struct ScopedContext {
    pub execution: PipelineExecution,
    pub trigger: String,
}

pub fn resources(pipeline: &Pipeline) -> Result<Vec<Resource>> {
    ensure!(
        pipeline.kind == PipelineKind::User,
        "Only user pipelines have a scoped adapter"
    );
    let PipelineSource::Realtime(source) = &pipeline.source else {
        bail!("Scheduled pipelines require a scoped adapter");
    };
    ensure!(
        source.org_id == pipeline.org && source.stream_type == StreamType::Logs,
        "Only same-organization log pipelines are supported"
    );
    let mut resources = Vec::new();
    for node in &pipeline.nodes {
        match &node.data {
            NodeData::Stream(stream) => {
                ensure!(
                    !config::meta::self_reporting::usage::is_internal_rollup_stream(
                        &stream.stream_name
                    ) && !config::meta::self_reporting::protected_streams::is_read_protected_stream(
                        &stream.stream_name
                    ),
                    "Protected stream has no user pipeline adapter"
                );
                ensure!(
                    stream.org_id == pipeline.org && stream.stream_type == StreamType::Logs,
                    "Pipeline stream scope mismatch"
                );
                ensure!(
                    !stream.stream_name.contains(['{', '}', '*'])
                        && config::utils::schema::format_stream_name(
                            stream.stream_name.to_string()
                        ) == stream.stream_name.as_str(),
                    "Pipeline requires fixed normalized stream names"
                );
                let resource = Resource::stream("logs", &stream.stream_name);
                if !resources.contains(&resource) {
                    resources.push(resource);
                }
            }
            NodeData::Condition(_) => {}
            _ => bail!("Pipeline node has no scoped execution adapter"),
        }
    }
    ensure!(
        resources.contains(&Resource::stream("logs", &source.stream_name)),
        "Pipeline source is absent"
    );
    Ok(resources)
}

/// Fails unless `user` may ingest into every resource. Returns the subject a scoped pipeline
/// runs as with the policy it was checked on; `None` for a system job.
pub async fn authorize_ingest(
    org: &str,
    user: &IngestUser,
    resources: &[Resource],
) -> Result<Option<(String, Arc<Engine>)>> {
    let token;
    let subject = match user {
        // Only server code builds a system job; reading what it writes still needs a grant.
        IngestUser::SystemJob(_) => return Ok(None),
        IngestUser::User(email) => Subject::Email(email),
        IngestUser::OrgToken(principal) if principal.org_id == org => {
            token = format!("org-token:{}", principal.token_id);
            Subject::Id(&token)
        }
        _ => bail!("Scoped ingestion identity required"),
    };
    let (subject, engine) = infra::rbac::policy_for(subject, org).await?;
    // An empty batch writes nothing, so only the identity is checked.
    if !resources.is_empty() {
        infra::rbac::permits_all(&engine, &subject, org, &[Action::Ingest], resources)
            .context("Ingestion destination access denied")?;
    }
    Ok(Some((subject, engine)))
}

/// Authorizes a log destination and every scoped pipeline output for `user`, before any write.
async fn authorize_log_destinations(
    org: &str,
    stream: &str,
    user: &IngestUser,
) -> infra::errors::Result<Vec<ExecutablePipeline>> {
    let resolved = authorize_ingest(org, user, &[Resource::stream("logs", stream)])
        .await
        .map_err(infra::rbac::denied)?;
    load(org, stream, resolved)
        .await
        .map_err(infra::rbac::denied)
}

/// A handler's placeholder user, replaced by the org ingestion token the request verified.
pub fn verified_user(user: IngestUser) -> IngestUser {
    match (user, infra::rbac::caller::token()) {
        (IngestUser::User(_), Some(principal)) => IngestUser::OrgToken(principal),
        (user, _) => user,
    }
}

/// Authorizes a log write as the verified user, returning its scoped pipelines; `None` with RBAC
/// off.
pub async fn scoped_logs(
    org: &str,
    stream: &str,
    user: IngestUser,
    is_derived: bool,
) -> infra::errors::Result<(IngestUser, Option<Vec<ExecutablePipeline>>)> {
    if !infra::rbac::enabled() {
        return Ok((user, None));
    }
    let user = verified_user(user);
    if is_derived && !matches!(user, IngestUser::SystemJob(_)) {
        return Err(infra::rbac::denied(
            "Derived ingestion requires a scoped adapter",
        ));
    }
    let pipelines = authorize_log_destinations(org, stream, &user).await?;
    Ok((user, Some(pipelines)))
}

/// [`scoped_logs`] for an OTLP export, with the user its usage is reported under.
pub async fn scoped_otlp_logs(
    org: &str,
    stream: &str,
    user_email: &str,
) -> infra::errors::Result<(String, Option<Vec<ExecutablePipeline>>)> {
    let user = IngestUser::User(user_email.to_owned());
    let (user, pipelines) = scoped_logs(org, stream, user, false).await?;
    Ok((attributed_user(Some(&user), user_email), pipelines))
}

/// Under RBAC an org token is attributed to its verified row, never the Basic username it sent.
pub fn attributed_user(scoped_user: Option<&IngestUser>, user_email: &str) -> String {
    match scoped_user {
        Some(token @ IngestUser::OrgToken(_)) => token.to_email(),
        _ => user_email.to_owned(),
    }
}

/// Whether RBAC refuses a trace write: the stream needs Ingest and must feed no pipeline.
pub async fn trace_write_denied(
    stream: &StreamParams,
    user: &IngestUser,
    executable_pipelines: &[ExecutablePipeline],
) -> bool {
    if !infra::rbac::enabled() {
        return false;
    }
    let (org, stream) = (stream.org_id.as_str(), stream.stream_name.as_str());
    let allowed = authorize_ingest(org, user, &[Resource::stream("traces", stream)]).await;
    let has_pipeline = infra::pipeline::execution::has_enabled_source(org, stream, "traces").await;
    allowed.is_err()
        || !has_pipeline.is_ok_and(|present| !present)
        || !executable_pipelines.is_empty()
}

/// A failed pipeline run refuses the whole scoped write instead of storing partial results.
pub fn fail_closed(error: impl std::fmt::Display) -> infra::errors::Result<()> {
    infra::rbac::refuse_when_enabled(error)
}

async fn validate_save(pipeline: &Pipeline) -> Result<()> {
    if !infra::rbac::enabled() {
        return Ok(());
    }
    // The subject authorized here is the one storage records for the pipeline to run as.
    let subject = infra::pipeline::execution::recorded_subject().await;
    ensure!(
        subject.is_some(),
        "Pipeline requires a verified execution subject"
    );
    let execution = PipelineExecution {
        pipeline: pipeline.clone(),
        subject,
    };
    authorize(&pipeline.org, &[execution], None, None).await
}

/// [`validate_save`] answered as a 403; callers run it before the stream-in-use check, whose
/// answer would reveal other pipelines.
pub(super) async fn check_save(pipeline: &Pipeline) -> Result<(), PipelineError> {
    validate_save(pipeline).await.map_err(|_| refusal())
}

/// Checked before the pipeline is read, so a refusal never reveals whether it exists.
async fn authorize_update(org: &str, id: &str) -> Result<()> {
    if !infra::rbac::enabled() {
        return Ok(());
    }
    let subject = infra::rbac::caller::current_subject().await?;
    let target = Resource::new(ResourceKind::Pipeline, id);
    infra::rbac::authorize_subject(&subject, org, Action::Write, target).await
}

/// [`authorize_update`] answered as a 403.
pub(super) async fn check_update(org: &str, id: &str) -> Result<(), PipelineError> {
    authorize_update(org, id).await.map_err(|_| refusal())
}

/// The stream's scoped pipelines, run as the [`authorize_ingest`] subject; `None` is a system
/// job, which runs none.
pub async fn load(
    org: &str,
    stream: &str,
    resolved: Option<(String, Arc<Engine>)>,
) -> Result<Vec<ExecutablePipeline>> {
    let Some((trigger, engine)) = resolved else {
        return Ok(Vec::new());
    };
    let executions = infra::pipeline::execution::for_stream(org, stream).await?;
    for execution in &executions {
        let mut pipeline = execution.pipeline.clone();
        pipeline.validate()?;
        ensure!(
            pipeline.source == execution.pipeline.source,
            "Stored pipeline source mismatch"
        );
        resources(&pipeline)?;
    }
    if !executions.is_empty() {
        authorize(org, &executions, Some(&trigger), Some(engine)).await?;
    }
    let mut result = Vec::new();
    for execution in executions {
        let mut executable = ExecutablePipeline::new(&execution.pipeline).await?;
        executable.scoped_context = Some(ScopedContext {
            execution,
            trigger: trigger.clone(),
        });
        result.push(executable);
    }
    Ok(result)
}

pub(super) async fn validate_execution(org: &str, context: Option<&ScopedContext>) -> Result<()> {
    if !infra::rbac::enabled() {
        return Ok(());
    }
    let context =
        context.ok_or_else(|| anyhow::anyhow!("Pipeline execution has no scoped identity"))?;
    let stored = infra::pipeline::execution::by_id(org, &context.execution.pipeline.id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("Pipeline no longer exists"))?;
    ensure!(
        stored == context.execution && stored.pipeline.enabled,
        "Pipeline changed before execution"
    );
    authorize(org, &[stored], Some(&context.trigger), None).await
}

pub(super) fn validate_outputs(
    context: Option<&ScopedContext>,
    outputs: impl Iterator<Item = StreamParams>,
) -> Result<()> {
    let Some(context) = context else {
        return Ok(());
    };
    let allowed = destination_resources(&context.execution.pipeline)?;
    for output in outputs {
        ensure!(
            output.org_id == context.execution.pipeline.org
                && output.stream_type == StreamType::Logs
                && allowed.contains(&Resource::stream("logs", &output.stream_name)),
            "Unapproved pipeline output"
        );
    }
    Ok(())
}

/// A scoped run fails whole instead of storing a partial result.
pub(super) fn fail_run(reason: impl std::fmt::Display) -> Result<()> {
    if infra::rbac::enabled() {
        bail!("{reason}");
    }
    Ok(())
}

/// `engine` is the policy `trigger` was already checked on in this request, if any.
async fn authorize(
    org: &str,
    executions: &[PipelineExecution],
    trigger: Option<&str>,
    engine: Option<Arc<Engine>>,
) -> Result<()> {
    let mut permissions = Vec::new();
    for execution in executions {
        let pipeline = &execution.pipeline;
        ensure!(pipeline.org == org, "Pipeline organization mismatch");
        let subject = execution
            .subject
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Legacy pipeline has no scoped execution subject"))?;
        ensure!(
            !subject.starts_with("org-token:") && !subject.is_empty(),
            "Pipeline executor must be a user"
        );
        permissions.push((
            subject.clone(),
            Action::Write,
            Resource::new(ResourceKind::Pipeline, &pipeline.id),
        ));
        let source = pipeline.get_source_stream_params();
        permissions.push((
            subject.clone(),
            Action::Query,
            Resource::stream("logs", &source.stream_name),
        ));
        for resource in resources(pipeline)? {
            if let Some(trigger) = trigger {
                permissions.push((trigger.to_owned(), Action::Ingest, resource.clone()));
            }
        }
        for resource in destination_resources(pipeline)? {
            permissions.push((subject.clone(), Action::Ingest, resource));
        }
    }
    infra::rbac::authorize_pipeline_permissions(org, trigger.zip(engine), &permissions).await
}

fn refusal() -> PipelineError {
    PipelineError::Refused(Refusal::new(common::meta::http::HttpResponse::forbidden(
        infra::rbac::DENIED_MESSAGE,
    )))
}

fn destination_resources(pipeline: &Pipeline) -> Result<Vec<Resource>> {
    resources(pipeline)?;
    Ok(pipeline
        .nodes
        .iter()
        .filter(|node| !pipeline.edges.iter().any(|edge| edge.source == node.id))
        .filter_map(|node| match &node.data {
            NodeData::Stream(stream) => Some(Resource::stream("logs", &stream.stream_name)),
            _ => None,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use config::meta::pipeline::components::{Edge, Node};

    use super::*;

    fn local() -> Pipeline {
        let source = StreamParams::new("org", "input", StreamType::Logs);
        let destination = StreamParams::new("org", "output", StreamType::Logs);
        Pipeline {
            id: "pipe".into(),
            version: 1,
            enabled: true,
            org: "org".into(),
            name: "routing".into(),
            description: String::new(),
            source: PipelineSource::Realtime(source.clone()),
            kind: PipelineKind::User,
            nodes: vec![
                Node::new(
                    "source".into(),
                    NodeData::Stream(source),
                    0.,
                    0.,
                    "input".into(),
                ),
                Node::new(
                    "destination".into(),
                    NodeData::Stream(destination),
                    0.,
                    0.,
                    "output".into(),
                ),
            ],
            edges: vec![Edge::new("source".into(), "destination".into())],
        }
    }

    #[test]
    fn rbac_refuses_a_save_or_update_without_a_verified_caller() {
        crate::ssrf_test_support::isolated(
            concat!(
                module_path!(),
                "::rbac_refuses_a_save_or_update_without_a_verified_caller"
            ),
            &[("ZO_RBAC_ENABLED", "true")],
            || async {
                assert!(validate_save(&local()).await.is_err());
                assert!(authorize_update("org", "pipe").await.is_err());
            },
        );
    }

    #[test]
    fn rbac_enable_keeps_the_identity_the_pipeline_was_saved_with() {
        crate::ssrf_test_support::isolated(
            concat!(
                module_path!(),
                "::rbac_enable_keeps_the_identity_the_pipeline_was_saved_with"
            ),
            &[("ZO_RBAC_ENABLED", "true")],
            || async {
                use infra::rbac::caller::{Caller, scope};
                if !crate::pipeline::tests::meta_store().await {
                    return;
                }
                let pipeline = Pipeline {
                    id: "rbac_keep_pl".into(),
                    org: "test_org".into(),
                    name: "rbac_keep_pl".into(),
                    source: PipelineSource::Realtime(StreamParams::default()),
                    nodes: vec![],
                    edges: vec![],
                    ..local()
                };
                let as_subject = |name: &str| Caller::Subject(name.to_string());
                let recorded = || async {
                    let row = infra::pipeline::execution::by_id("test_org", "rbac_keep_pl").await;
                    row.unwrap().unwrap().subject
                };
                let save = crate::pipeline::db::set(&pipeline);
                scope(as_subject("saver"), save).await.unwrap().unwrap();
                let toggle =
                    crate::pipeline::enable_pipeline("test_org", &pipeline.id, false, false);
                scope(as_subject("toggler"), toggle).await.unwrap().unwrap();
                // A background caller, such as a scheduler pause, has no caller at all.
                crate::pipeline::enable_pipeline("test_org", &pipeline.id, true, false)
                    .await
                    .unwrap();
                assert_eq!(recorded().await.as_deref(), Some("saver"));
                let save = crate::pipeline::db::set(&pipeline);
                scope(as_subject("toggler"), save).await.unwrap().unwrap();
                assert_eq!(
                    recorded().await.as_deref(),
                    Some("toggler"),
                    "a save replaces it"
                );
                crate::pipeline::delete_pipeline(&pipeline.id)
                    .await
                    .unwrap();
            },
        );
    }

    #[test]
    fn rbac_a_stored_definition_reads_back_with_its_identity() {
        crate::ssrf_test_support::isolated(
            concat!(
                module_path!(),
                "::rbac_a_stored_definition_reads_back_with_its_identity"
            ),
            &[("ZO_RBAC_ENABLED", "true")],
            || async {
                use infra::rbac::caller::{Caller, scope};
                if !crate::pipeline::tests::meta_store().await {
                    return;
                }
                let pipeline = Pipeline {
                    id: "rbac_roundtrip_pl".into(),
                    name: "rbac_roundtrip_pl".into(),
                    ..local()
                };
                let save = crate::pipeline::db::set(&pipeline);
                scope(Caller::Subject("saver".into()), save)
                    .await
                    .unwrap()
                    .unwrap();
                let stored = infra::pipeline::execution::by_id("org", &pipeline.id).await;
                let subject = stored.unwrap().unwrap().subject;
                crate::pipeline::delete_pipeline(&pipeline.id)
                    .await
                    .unwrap();
                assert_eq!(subject.as_deref(), Some("saver"));
                let gone = infra::pipeline::execution::owned_by("org", "saver").await;
                assert!(
                    gone.unwrap().is_empty(),
                    "a deleted pipeline drops its identity"
                );
            },
        );
    }

    #[test]
    fn rbac_refuses_writes_into_the_source_of_a_pipeline_without_a_subject() {
        crate::ssrf_test_support::isolated(
            concat!(
                module_path!(),
                "::rbac_refuses_writes_into_the_source_of_a_pipeline_without_a_subject"
            ),
            &[("ZO_RBAC_ENABLED", "true")],
            || async {
                if !crate::pipeline::tests::meta_store().await {
                    return;
                }
                let source = StreamParams::new("org", "rbac_legacy_input", StreamType::Logs);
                let mut pipeline = local();
                pipeline.id = "rbac_legacy_pl".into();
                pipeline.name = "rbac_legacy_pl".into();
                pipeline.source = PipelineSource::Realtime(source.clone());
                pipeline.nodes[0].data = NodeData::Stream(source);
                // Saved with no caller, as a pipeline saved before RBAC was enabled.
                crate::pipeline::db::set(&pipeline).await.unwrap();
                let stored = infra::pipeline::execution::by_id("org", &pipeline.id).await;
                assert_eq!(stored.unwrap().unwrap().subject, None);
                let policy = infra::rbac::PolicyDocument {
                    schema_version: 1,
                    version: 1,
                    organization: "org".into(),
                    grants: vec![infra::rbac::Grant {
                        subject: "writer".into(),
                        role: infra::rbac::Role::Ingester,
                        resources: vec![Resource::stream("logs", "rbac_legacy_input")],
                    }],
                    destination_approvals: Vec::new(),
                };
                let engine = Arc::new(Engine::new(&policy).unwrap());
                let writer = Some(("org-token:writer".to_string(), engine));
                let loaded = load("org", "rbac_legacy_input", writer).await;
                crate::pipeline::delete_pipeline(&pipeline.id)
                    .await
                    .unwrap();
                let Err(refused) = loaded else {
                    panic!("the write must be refused");
                };
                assert!(
                    refused.to_string().contains("no scoped execution subject"),
                    "{refused}"
                );
            },
        );
    }

    #[tokio::test]
    async fn internal_jobs_ingest_without_grants_and_run_no_pipelines() {
        let job = IngestUser::SystemJob(ingestion_common::SystemJobType::SelfReporting);
        let streams = [
            Resource::stream("logs", "usage"),
            Resource::stream("logs", "triggers"),
        ];
        let resolved = authorize_ingest("org", &job, &streams).await.unwrap();
        assert!(resolved.is_none());
        assert!(load("org", "usage", resolved).await.unwrap().is_empty());
    }

    #[test]
    fn scoped_pipeline_resolves_source_and_all_fixed_outputs() {
        let mut pipeline = local();
        pipeline.validate().unwrap();
        assert_eq!(
            resources(&pipeline).unwrap(),
            vec![
                Resource::stream("logs", "input"),
                Resource::stream("logs", "output")
            ]
        );
        assert_eq!(
            destination_resources(&pipeline).unwrap(),
            vec![Resource::stream("logs", "output")]
        );
        pipeline.nodes.push(Node::new(
            "extra".into(),
            NodeData::Stream(StreamParams::new("org", "secret", StreamType::Logs)),
            0.,
            0.,
            "output".into(),
        ));
        pipeline
            .edges
            .push(Edge::new("source".into(), "extra".into()));
        assert_eq!(destination_resources(&pipeline).unwrap().len(), 2);
        let context = ScopedContext {
            execution: PipelineExecution {
                pipeline,
                subject: Some("user".into()),
            },
            trigger: "writer".into(),
        };
        assert!(
            validate_outputs(
                Some(&context),
                [StreamParams::new("org", "unapproved", StreamType::Logs)].into_iter()
            )
            .is_err()
        );
    }

    #[test]
    fn scoped_pipeline_rejects_dynamic_cross_org_and_unsupported_nodes() {
        for stream in [
            StreamParams::new("other", "output", StreamType::Logs),
            StreamParams::new("org", "{tenant}", StreamType::Logs),
            StreamParams::new("org", "output", StreamType::Metrics),
        ] {
            let mut pipeline = local();
            pipeline.nodes[1].data = NodeData::Stream(stream);
            assert!(resources(&pipeline).is_err());
        }
        let mut pipeline = local();
        pipeline.nodes[1].data = NodeData::WorkflowTrigger;
        assert!(resources(&pipeline).is_err());
        pipeline = local();
        pipeline.kind = PipelineKind::Evaluation;
        assert!(resources(&pipeline).is_err());
    }
}
