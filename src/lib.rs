//! Rust client for `interceptor-server`, speaking the ion protocol (TCP + TLS 1.3, ALPN
//! `interceptor-ion/1`).
//!
//! The API follows the shared client specification (`interceptor-docs/client-api/v1.md`) in four
//! modules, each an idiomatic Rust shape: `async fn` returning `Result<_, ClientError>`, and
//! streams of deliveries and record batches.
//!
//! | Module | Types |
//! |---|---|
//! | Core messaging | [`Sender`], [`Receiver`], [`SessionReceiver`], [`Transaction`] |
//! | Management | [`Management`]: namespaces, queues, topics, subscriptions, rules, access policies, purge, sessions, rebalance |
//! | Pipelines | [`Pipelines`] |
//! | Ad-hoc SQL | [`Queries`] |
//!
//! ```no_run
//! # async fn demo() -> interceptor_client::Result<()> {
//! use interceptor_client::{Client, ClientOptions, Credential, Message};
//!
//! let client = Client::new(
//!     ClientOptions::new("ion://broker.example:5674", Credential::sas("SharedAccessSignature …"))
//!         .with_namespace("contoso-prod"),
//! )?;
//! let sender = client.sender("orders");
//! sender.send(Message::new("hello").with_message_id("order-1")).await?;
//!
//! let receiver = client.receiver("orders");
//! for delivery in receiver.receive(10, std::time::Duration::from_secs(1)).await? {
//!     receiver.complete(&delivery).await?;
//! }
//! # Ok(())
//! # }
//! ```

/// The ion ALPN token this client major speaks: `interceptor-client` 0.x and 1.x pin ion major 1.
pub const ION_ALPN: &str = "interceptor-ion/1";

pub mod arrow;
mod auth;
mod client;
pub mod codec;
mod connection;
pub mod error;
pub mod flow;
pub mod ipc;
mod management;
pub mod message;
pub mod payload;
mod pipelines;
mod queries;
mod receiver;
pub mod retry;
mod sender;
pub mod telemetry;
mod transaction;
pub mod wire;

pub use auth::{Credential, TokenFuture, TokenSource};
pub use client::{Client, ClientOptions, DEFAULT_PORT, TlsSettings, parse_endpoint};
pub use codec::{Compression, ReceiveMode};
pub use error::{ClientError, ErrorClass, Result};
pub use management::{
    AccessPolicy, Management, Namespace, Queue, RebalanceAction, Resource, Rule, Subscription,
    Topic,
};
pub use message::{LockToken, Message, PropertyValue, ReceivedMessage};
pub use pipelines::{Pipeline, PipelineRegistration, Pipelines};
pub use queries::{Queries, QueryOptions, RecordBatchStream};
pub use receiver::{Deliveries, Receiver, ReceiverOptions, SessionReceiver, Settlement};
pub use sender::{SendOptions, SendOutcome, Sender, SenderOptions};
pub use telemetry::MetricsSink;
pub use transaction::Transaction;
