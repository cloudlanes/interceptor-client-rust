//! Pipelines (`client-api/v1.md` § Pipelines; `ion-protocol.md` § Pipelines over ion):
//! application-registered continuous SQL, managed on the control stream.
//!
//! | Call | Request | Answer |
//! |---|---|---|
//! | `register(spec)` | `RegisterPipeline { spec }` | `PipelineRegistered { id }` |
//! | `start` / `pause` / `resume` / `delete` | `StartPipeline { id }`, … | `Ok` |
//! | `list(namespace)` | `ListPipelines { namespace }` | `PipelineList { items }` |
//! | `get(id)` | `GetPipeline { id }` | `Pipeline { id, spec, status }` |
//! | `watch(id)` | `WatchPipeline { id }` | a server-initiated pipeline stream of record batches |
//!
//! The spec is the pipeline's definition (`pipelines.md`), JSON-shaped like management bodies.

use opentelemetry::KeyValue;
use serde_json::Value;

use crate::client::Client;
use crate::codec::{In, Out, PipelineFrame};
use crate::connection::{Failure, ResultKey};
use crate::error::{ClientError, Result};
use crate::management::{ion_to_json, json_to_ion};
use crate::queries::RecordBatchStream;
use crate::retry::RetryClass;
use crate::telemetry::spans;

/// A pipeline's definition and status.
#[derive(Debug, Clone, PartialEq)]
pub struct Pipeline {
    /// Pipeline id.
    pub id: String,
    /// The spec.
    pub spec: Value,
    /// Lifecycle status, for example `running`; runtime figures (watermark lag, backlog,
    /// blocked) when the server reports them.
    pub status: String,
}

/// The answer to `register`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipelineRegistration {
    /// The new pipeline's id.
    pub id: String,
    /// Whether a kept checkpoint for the same name was restored.
    pub restored: bool,
}

/// The pipelines API of a client.
#[derive(Debug, Clone)]
pub struct Pipelines {
    client: Client,
}

impl Client {
    /// The pipelines API.
    #[must_use]
    pub fn pipelines(&self) -> Pipelines {
        Pipelines {
            client: self.clone(),
        }
    }
}

fn pipeline(frame: PipelineFrame) -> Result<Pipeline> {
    Ok(Pipeline {
        id: frame.id,
        spec: ion_to_json(&frame.spec).map_err(ClientError::malformed)?,
        status: frame.status,
    })
}

fn unexpected(frame: &In) -> Failure {
    Failure::Answer(ClientError::unexpected(format!(
        "{frame:?} on the control stream"
    )))
}

impl Pipelines {
    async fn request(&self, class: RetryClass, frame: Out) -> Result<In> {
        self.client
            .run(class, None, |connection| {
                let frame = frame.clone();
                async move { connection.request(&frame).await }
            })
            .await
    }

    /// Registers a pipeline.
    ///
    /// # Errors
    ///
    /// `permanent.invalid_argument`, `permanent.already_exists`, `permanent.quota_exceeded`,
    /// `permanent.checkpoint_incompatible`.
    pub async fn register(&self, spec: &Value) -> Result<PipelineRegistration> {
        let frame = Out::RegisterPipeline {
            spec: json_to_ion(spec),
            trace: self.client.inner.telemetry.current_context(),
        };
        match self.request(RetryClass::Once, frame).await? {
            In::PipelineRegistered { id, restored } => Ok(PipelineRegistration { id, restored }),
            other => Err(unexpected(&other).into_error()),
        }
    }

    async fn command(&self, frame: &'static str, id: &str, class: RetryClass) -> Result<()> {
        let request = Out::PipelineCommand {
            frame,
            id: id.to_owned(),
        };
        match self.request(class, request).await? {
            In::Ok => Ok(()),
            other => Err(unexpected(&other).into_error()),
        }
    }

    /// Starts consuming.
    ///
    /// # Errors
    ///
    /// `permanent.not_found`.
    pub async fn start(&self, id: &str) -> Result<()> {
        self.command("StartPipeline", id, RetryClass::Idempotent)
            .await
    }

    /// Suspends consumption; state is kept.
    ///
    /// # Errors
    ///
    /// `permanent.not_found`.
    pub async fn pause(&self, id: &str) -> Result<()> {
        self.command("PausePipeline", id, RetryClass::Idempotent)
            .await
    }

    /// Resumes from the last checkpoint.
    ///
    /// # Errors
    ///
    /// `permanent.not_found`.
    pub async fn resume(&self, id: &str) -> Result<()> {
        self.command("ResumePipeline", id, RetryClass::Idempotent)
            .await
    }

    /// Tears the pipeline down; its checkpoint is kept per policy.
    ///
    /// # Errors
    ///
    /// `permanent.not_found`.
    pub async fn delete(&self, id: &str) -> Result<()> {
        self.command("DeletePipeline", id, RetryClass::Once).await
    }

    /// The namespace's pipelines.
    ///
    /// # Errors
    ///
    /// `permanent.not_found`.
    pub async fn list(&self, namespace: &str) -> Result<Vec<Pipeline>> {
        let frame = Out::ListPipelines {
            namespace: namespace.to_owned(),
        };
        match self.request(RetryClass::Idempotent, frame).await? {
            In::PipelineList { items } => items.into_iter().map(pipeline).collect(),
            other => Err(unexpected(&other).into_error()),
        }
    }

    /// One pipeline, with its status.
    ///
    /// # Errors
    ///
    /// `permanent.not_found`.
    pub async fn get(&self, id: &str) -> Result<Pipeline> {
        let frame = Out::PipelineCommand {
            frame: "GetPipeline",
            id: id.to_owned(),
        };
        match self.request(RetryClass::Idempotent, frame).await? {
            In::Pipeline(frame) => pipeline(frame),
            other => Err(unexpected(&other).into_error()),
        }
    }

    /// The pipeline's output as record batches, one per closed window, on a server-initiated
    /// pipeline stream.
    ///
    /// # Errors
    ///
    /// `permanent.not_found`.
    pub async fn watch(&self, id: &str) -> Result<RecordBatchStream> {
        let span = self.client.inner.telemetry.span(
            spans::CLIENT_WATCH_PIPELINE,
            vec![KeyValue::new("pipeline_id", id.to_owned())],
        );
        let trace = span.context();
        let opened = self
            .client
            .run(RetryClass::Idempotent, None, |connection| {
                let frame = Out::WatchPipeline {
                    id: id.to_owned(),
                    trace: trace.clone(),
                };
                async move {
                    let key = ResultKey::Pipeline(id.to_owned());
                    let (stream, events) = connection.request_stream(&frame, key.clone()).await?;
                    Ok((connection, key, stream, events))
                }
            })
            .await;
        match opened {
            Ok((connection, key, stream, events)) => Ok(RecordBatchStream::new(
                connection, key, stream, events, span,
            )),
            Err(error) => {
                span.end(error.code());
                Err(error)
            }
        }
    }
}
