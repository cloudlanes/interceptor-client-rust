//! Management (`client-api/v1.md` § Management; `ion-protocol.md` § Management over ion): typed
//! CRUD over the same resources as the operator's custom resources, plus purge, session listing
//! and rebalance.
//!
//! - **Wire.** Each call is one management stream: the `OPEN` carries `Request { rpc, body }`
//!   with `FIN`, and the server answers `Response { body }` or an `Error`, then `FIN`. Calls run
//!   concurrently on one connection, a stream each. They are never redirected.
//! - **Bodies.** A resource is its key fields (`namespace`, `name`, and `topic` / `subscription`
//!   for children) and `properties`, the resource's custom-resource spec: camelCase JSON with
//!   humantime durations (`{"lockDuration": "45s", "maxDeliveryCount": 10}`). The client keeps
//!   `properties` as `serde_json::Value`, so it follows the server's schema without a copy of it.
//! - **Mutations** go through the operator's reconciler, exactly as a custom-resource edit does.

use std::marker::PhantomData;

use ion_rs::{Element, Int, IonType, Sequence, Struct};
use opentelemetry::KeyValue;
use serde_json::{Map, Value};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::client::Client;
use crate::codec::{In, Out};
use crate::connection::{Connection, Failure, StreamEvent};
use crate::error::{ClientError, Result};
use crate::retry::RetryClass;
use crate::sender::link_gone;
use crate::telemetry::{self, management_span};
use crate::wire;

/// A managed resource: its key fields and its `properties`.
pub trait Resource: Sized + Clone {
    /// The kind in RPC names: `Queue` in `CreateQueue`.
    const KIND: &'static str;
    /// The plural in list RPC names: `Queues` in `ListQueues`.
    const PLURAL: &'static str;
    /// The RPCs: create, get, update, delete, list.
    const RPC: [&'static str; 5];
    /// What names one resource.
    type Key;
    /// What a list is scoped to.
    type Scope;
    /// This resource's key.
    fn key(&self) -> Self::Key;
    /// Writes key fields into a body.
    fn write_key(key: &Self::Key, out: &mut Map<String, Value>);
    /// Writes a list scope into a body.
    fn write_scope(scope: &Self::Scope, out: &mut Map<String, Value>);
    /// Reads a resource from a response item.
    ///
    /// # Errors
    ///
    /// `protocol.malformed_frame` when a key field or `properties` is missing.
    fn read(item: &Map<String, Value>) -> Result<Self>;
    /// The resource's spec.
    fn properties(&self) -> &Value;
}

fn text(item: &Map<String, Value>, name: &str) -> Result<String> {
    item.get(name)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| ClientError::malformed(format!("management body: {name} missing")))
}

fn properties(item: &Map<String, Value>) -> Result<Value> {
    item.get("properties")
        .cloned()
        .ok_or_else(|| ClientError::malformed("management body: properties missing"))
}

fn put(out: &mut Map<String, Value>, name: &str, value: &str) {
    out.insert(name.to_owned(), Value::String(value.to_owned()));
}

macro_rules! resource {
    (
        $(#[$meta:meta])*
        $name:ident, $kind:literal, $plural:literal,
        key ($($field:ident),+) = $key:ty,
        scope ($($scope_field:ident),*) = $scope:ty,
        $(#[$fmeta:meta])* fields { $($(#[$doc:meta])* $f:ident),+ }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq)]
        pub struct $name {
            $($(#[$doc])* pub $f: String,)+
            /// The spec: camelCase JSON, as in the custom resource.
            pub properties: Value,
        }

        impl Resource for $name {
            const KIND: &'static str = $kind;
            const PLURAL: &'static str = $plural;
            const RPC: [&'static str; 5] = [
                concat!("Create", $kind),
                concat!("Get", $kind),
                concat!("Update", $kind),
                concat!("Delete", $kind),
                concat!("List", $plural),
            ];
            type Key = $key;
            type Scope = $scope;

            fn key(&self) -> Self::Key {
                key_of!(self; $($field),+)
            }

            #[allow(unused_parens, reason = "a one-field key is a plain string")]
            fn write_key(key: &Self::Key, out: &mut Map<String, Value>) {
                let ($($field),+) = key;
                $(put(out, wire_name(stringify!($field)), $field);)+
            }

            #[allow(unused_variables, unused_parens, reason = "a scope may be empty")]
            fn write_scope(scope: &Self::Scope, out: &mut Map<String, Value>) {
                let ($($scope_field),*) = scope;
                $(put(out, wire_name(stringify!($scope_field)), $scope_field);)*
            }

            fn read(item: &Map<String, Value>) -> Result<Self> {
                Ok(Self {
                    $($f: text(item, wire_name(stringify!($f)))?,)+
                    properties: properties(item)?,
                })
            }

            fn properties(&self) -> &Value {
                &self.properties
            }
        }
    };
}

macro_rules! key_of {
    ($self:ident; $one:ident) => {
        $self.$one.clone()
    };
    ($self:ident; $($field:ident),+) => {
        ($($self.$field.clone()),+)
    };
}

/// Struct fields that differ from their body field: a namespace's own name is `namespace`.
fn wire_name(field: &'static str) -> &'static str {
    match field {
        "ns" => "namespace",
        other => other,
    }
}

resource! {
    /// A namespace.
    Namespace, "Namespace", "Namespaces",
    key (ns) = String,
    scope () = (),
    fields {
        /// The namespace's name.
        ns
    }
}

resource! {
    /// A queue.
    Queue, "Queue", "Queues",
    key (namespace, name) = (String, String),
    scope (namespace) = String,
    fields {
        /// Its namespace.
        namespace,
        /// Its name.
        name
    }
}

resource! {
    /// A topic.
    Topic, "Topic", "Topics",
    key (namespace, name) = (String, String),
    scope (namespace) = String,
    fields {
        /// Its namespace.
        namespace,
        /// Its name.
        name
    }
}

resource! {
    /// A subscription of a topic.
    Subscription, "Subscription", "Subscriptions",
    key (namespace, topic, name) = (String, String, String),
    scope (namespace, topic) = (String, String),
    fields {
        /// Its namespace.
        namespace,
        /// Its topic.
        topic,
        /// Its name.
        name
    }
}

resource! {
    /// A rule of a subscription.
    Rule, "Rule", "Rules",
    key (namespace, topic, subscription, name) = (String, String, String, String),
    scope (namespace, topic, subscription) = (String, String, String),
    fields {
        /// Its namespace.
        namespace,
        /// Its topic.
        topic,
        /// Its subscription.
        subscription,
        /// Its name.
        name
    }
}

resource! {
    /// An access policy (SAS key or mTLS / Azure AD grant) of a namespace.
    AccessPolicy, "AccessPolicy", "AccessPolicies",
    key (namespace, name) = (String, String),
    scope (namespace) = String,
    fields {
        /// Its namespace.
        namespace,
        /// Its name.
        name
    }
}

/// What a rebalance does (`partitioning.md` § Online split and merge).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RebalanceAction {
    /// Split partitions.
    Split,
    /// Merge partitions.
    Merge,
}

/// The management API of a client.
#[derive(Debug, Clone)]
pub struct Management {
    client: Client,
}

/// CRUD on one kind of resource.
#[derive(Debug, Clone)]
pub struct Resources<R> {
    management: Management,
    kind: PhantomData<fn() -> R>,
}

impl Client {
    /// The management API.
    #[must_use]
    pub fn management(&self) -> Management {
        Management {
            client: self.clone(),
        }
    }
}

impl Management {
    fn resources<R>(&self) -> Resources<R> {
        Resources {
            management: self.clone(),
            kind: PhantomData,
        }
    }

    /// Namespaces.
    #[must_use]
    pub fn namespaces(&self) -> Resources<Namespace> {
        self.resources()
    }

    /// Queues.
    #[must_use]
    pub fn queues(&self) -> Resources<Queue> {
        self.resources()
    }

    /// Topics.
    #[must_use]
    pub fn topics(&self) -> Resources<Topic> {
        self.resources()
    }

    /// Subscriptions.
    #[must_use]
    pub fn subscriptions(&self) -> Resources<Subscription> {
        self.resources()
    }

    /// Rules.
    #[must_use]
    pub fn rules(&self) -> Resources<Rule> {
        self.resources()
    }

    /// Access policies.
    #[must_use]
    pub fn access_policies(&self) -> Resources<AccessPolicy> {
        self.resources()
    }

    /// Runs `rpc` with `body` and returns the response body.
    async fn call(
        &self,
        rpc: &'static str,
        body: Map<String, Value>,
        class: RetryClass,
    ) -> Result<Map<String, Value>> {
        let telemetry = &self.client.inner.telemetry;
        let span = telemetry.span(management_span(rpc), vec![KeyValue::new("rpc", rpc)]);
        let trace = span.context();
        let body = json_to_ion(&Value::Object(body));
        let result = self
            .client
            .run(class, None, |connection| {
                call(connection, rpc, body.clone(), trace.clone())
            })
            .await;
        span.end(
            result
                .as_ref()
                .map_or_else(ClientError::code, |_| telemetry::OK),
        );
        let body = ion_to_json(&result?).map_err(ClientError::malformed)?;
        match body {
            Value::Object(map) => Ok(map),
            _ => Err(ClientError::malformed("the response body is not a struct")),
        }
    }

    /// A queue's runtime properties (message counts, partitions): broker state.
    ///
    /// # Errors
    ///
    /// `permanent.not_found`.
    pub async fn queue_runtime_properties(&self, namespace: &str, name: &str) -> Result<Value> {
        self.runtime(
            "GetQueueRuntimeProperties",
            Queue::write_key,
            &(namespace.to_owned(), name.to_owned()),
        )
        .await
    }

    /// A topic's runtime properties.
    ///
    /// # Errors
    ///
    /// `permanent.not_found`.
    pub async fn topic_runtime_properties(&self, namespace: &str, name: &str) -> Result<Value> {
        self.runtime(
            "GetTopicRuntimeProperties",
            Topic::write_key,
            &(namespace.to_owned(), name.to_owned()),
        )
        .await
    }

    /// A subscription's runtime properties.
    ///
    /// # Errors
    ///
    /// `permanent.not_found`.
    pub async fn subscription_runtime_properties(
        &self,
        namespace: &str,
        topic: &str,
        name: &str,
    ) -> Result<Value> {
        let key = (namespace.to_owned(), topic.to_owned(), name.to_owned());
        self.runtime(
            "GetSubscriptionRuntimeProperties",
            Subscription::write_key,
            &key,
        )
        .await
    }

    async fn runtime<K>(
        &self,
        rpc: &'static str,
        write: fn(&K, &mut Map<String, Value>),
        key: &K,
    ) -> Result<Value> {
        let mut body = Map::new();
        write(key, &mut body);
        let response = self.call(rpc, body, RetryClass::Idempotent).await?;
        response
            .get("runtime")
            .cloned()
            .ok_or_else(|| ClientError::malformed(format!("{rpc}: runtime missing")))
    }

    /// Tombstones every live message of a queue; returns how many.
    ///
    /// # Errors
    ///
    /// `permanent.not_found`.
    pub async fn purge_queue(&self, namespace: &str, name: &str) -> Result<u64> {
        let mut body = Map::new();
        Queue::write_key(&(namespace.to_owned(), name.to_owned()), &mut body);
        count(
            &self
                .call("PurgeQueue", body, RetryClass::Idempotent)
                .await?,
        )
    }

    /// Tombstones every live message of a subscription; returns how many.
    ///
    /// # Errors
    ///
    /// `permanent.not_found`.
    pub async fn purge_subscription(
        &self,
        namespace: &str,
        topic: &str,
        name: &str,
    ) -> Result<u64> {
        let mut body = Map::new();
        Subscription::write_key(
            &(namespace.to_owned(), topic.to_owned(), name.to_owned()),
            &mut body,
        );
        count(
            &self
                .call("PurgeSubscription", body, RetryClass::Idempotent)
                .await?,
        )
    }

    /// A page of a session-enabled queue's session ids, ascending: `top` after `skip`. Without
    /// `updated_since`, the sessions with a live message or state; with it, those whose state
    /// was written after it. Needs `listen`.
    ///
    /// # Errors
    ///
    /// `permanent.not_found`, `permanent.invalid_argument`.
    pub async fn queue_sessions(
        &self,
        namespace: &str,
        name: &str,
        updated_since: Option<OffsetDateTime>,
        skip: u32,
        top: u32,
    ) -> Result<Vec<String>> {
        let mut body = Map::new();
        Queue::write_key(&(namespace.to_owned(), name.to_owned()), &mut body);
        self.sessions("ListQueueSessions", body, updated_since, skip, top)
            .await
    }

    /// As [`queue_sessions`](Self::queue_sessions), for a subscription.
    ///
    /// # Errors
    ///
    /// `permanent.not_found`, `permanent.invalid_argument`.
    pub async fn subscription_sessions(
        &self,
        namespace: &str,
        topic: &str,
        name: &str,
        updated_since: Option<OffsetDateTime>,
        skip: u32,
        top: u32,
    ) -> Result<Vec<String>> {
        let mut body = Map::new();
        Subscription::write_key(
            &(namespace.to_owned(), topic.to_owned(), name.to_owned()),
            &mut body,
        );
        self.sessions("ListSubscriptionSessions", body, updated_since, skip, top)
            .await
    }

    async fn sessions(
        &self,
        rpc: &'static str,
        mut body: Map<String, Value>,
        updated_since: Option<OffsetDateTime>,
        skip: u32,
        top: u32,
    ) -> Result<Vec<String>> {
        if let Some(since) = updated_since {
            let text = since
                .format(&Rfc3339)
                .map_err(|e| ClientError::invalid(format!("updated_since: {e}")))?;
            body.insert("updatedSince".to_owned(), Value::String(text));
        }
        body.insert("skip".to_owned(), skip.into());
        body.insert("top".to_owned(), top.into());
        let response = self.call(rpc, body, RetryClass::Idempotent).await?;
        response
            .get("sessions")
            .and_then(Value::as_array)
            .ok_or_else(|| ClientError::malformed(format!("{rpc}: sessions missing")))?
            .iter()
            .map(|s| {
                s.as_str().map(str::to_owned).ok_or_else(|| {
                    ClientError::malformed(format!("{rpc}: a session id is not text"))
                })
            })
            .collect()
    }

    /// Asks the operator to split or merge `target` (`namespace/entity`) to `to_partitions`.
    ///
    /// # Errors
    ///
    /// `permanent.not_found`, `permanent.invalid_argument`, `transient.unavailable`.
    pub async fn trigger_rebalance(
        &self,
        target: &str,
        action: RebalanceAction,
        to_partitions: u32,
    ) -> Result<()> {
        let mut body = Map::new();
        put(&mut body, "target", target);
        put(
            &mut body,
            "action",
            match action {
                RebalanceAction::Split => "split",
                RebalanceAction::Merge => "merge",
            },
        );
        body.insert("toPartitions".to_owned(), to_partitions.into());
        self.call("TriggerRebalance", body, RetryClass::Once)
            .await?;
        Ok(())
    }
}

fn count(response: &Map<String, Value>) -> Result<u64> {
    response
        .get("count")
        .and_then(Value::as_u64)
        .ok_or_else(|| ClientError::malformed("count missing"))
}

impl<R: Resource> Resources<R> {
    fn item(resource: &R) -> Map<String, Value> {
        let mut body = Map::new();
        R::write_key(&resource.key(), &mut body);
        body.insert("properties".to_owned(), resource.properties().clone());
        body
    }

    /// Creates `resource`.
    ///
    /// # Errors
    ///
    /// `permanent.already_exists`, `permanent.invalid_argument`, `permanent.quota_exceeded`.
    pub async fn create(&self, resource: &R) -> Result<R> {
        let body = Self::item(resource);
        let response = self
            .management
            .call(R::RPC[0], body, RetryClass::Once)
            .await?;
        R::read(&response)
    }

    /// Reads one resource.
    ///
    /// # Errors
    ///
    /// `permanent.not_found`.
    pub async fn get(&self, key: &R::Key) -> Result<R> {
        let mut body = Map::new();
        R::write_key(key, &mut body);
        let response = self
            .management
            .call(R::RPC[1], body, RetryClass::Idempotent)
            .await?;
        R::read(&response)
    }

    /// Replaces `resource`'s properties.
    ///
    /// # Errors
    ///
    /// `permanent.not_found`, `permanent.invalid_argument`.
    pub async fn update(&self, resource: &R) -> Result<R> {
        let body = Self::item(resource);
        let response = self
            .management
            .call(R::RPC[2], body, RetryClass::Idempotent)
            .await?;
        R::read(&response)
    }

    /// Deletes one resource.
    ///
    /// # Errors
    ///
    /// `permanent.not_found`.
    pub async fn delete(&self, key: &R::Key) -> Result<()> {
        let mut body = Map::new();
        R::write_key(key, &mut body);
        self.management
            .call(R::RPC[3], body, RetryClass::Once)
            .await?;
        Ok(())
    }

    /// Lists the resources in `scope`.
    ///
    /// # Errors
    ///
    /// `permanent.not_found` when the scope does not exist.
    pub async fn list(&self, scope: &R::Scope) -> Result<Vec<R>> {
        let mut body = Map::new();
        R::write_scope(scope, &mut body);
        let response = self
            .management
            .call(R::RPC[4], body, RetryClass::Idempotent)
            .await?;
        response
            .get("items")
            .and_then(Value::as_array)
            .ok_or_else(|| ClientError::malformed("items missing"))?
            .iter()
            .map(|item| {
                item.as_object()
                    .ok_or_else(|| ClientError::malformed("an item is not a struct"))
                    .and_then(R::read)
            })
            .collect()
    }
}

/// One RPC on its own management stream.
async fn call(
    connection: Connection,
    rpc: &'static str,
    body: Element,
    trace: Option<crate::codec::TraceContext>,
) -> std::result::Result<Element, Failure> {
    let request = Out::Request { rpc, body, trace };
    let (stream, mut events) =
        connection.open_stream(wire::kind::MANAGEMENT, &request, true, None)?;
    let answered = connection.answer_within(read_answer(&mut events)).await;
    if matches!(&answered, Err(Failure::Answer(e)) if e.code() == crate::error::TIMEOUT) {
        connection.reset(stream, crate::connection::CANCELLED);
    }
    answered
}

async fn read_answer(
    events: &mut tokio::sync::mpsc::UnboundedReceiver<StreamEvent>,
) -> std::result::Result<Element, Failure> {
    let mut answer = None;
    while let Some(event) = events.recv().await {
        match event {
            StreamEvent::Frame(In::Response { body }) => answer = Some(Ok(body)),
            StreamEvent::Frame(In::Error(error)) => {
                answer = Some(Err(Failure::Answer(error.into())));
            }
            StreamEvent::Frame(other) => {
                return Err(Failure::Answer(ClientError::unexpected(format!(
                    "{other:?} on a management stream"
                ))));
            }
            StreamEvent::Batch(_) => {}
            StreamEvent::Fin => break,
            StreamEvent::Reset(error) => return Err(Failure::Answer(error)),
            StreamEvent::Ended(end) => return answer.unwrap_or(Err(Failure::Ended(end))),
        }
    }
    answer.unwrap_or_else(|| Err(Failure::Ended(link_gone())))
}

/// JSON as Ion, as the server converts it: objects become structs, arrays lists, integers ints,
/// other numbers floats.
pub(crate) fn json_to_ion(value: &Value) -> Element {
    match value {
        Value::Null => Element::null(IonType::Null),
        Value::Bool(b) => (*b).into(),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Int::from(i).into()
            } else if let Some(u) = n.as_u64() {
                Int::from(u).into()
            } else {
                n.as_f64().unwrap_or(f64::NAN).into()
            }
        }
        Value::String(s) => s.as_str().into(),
        Value::Array(items) => ion_rs::List::from(Sequence::new(
            items.iter().map(json_to_ion).collect::<Vec<_>>(),
        ))
        .into(),
        Value::Object(map) => Struct::builder()
            .with_fields(map.iter().map(|(k, v)| (k.as_str(), json_to_ion(v))))
            .build()
            .into(),
    }
}

/// Ion back to JSON. Symbols read as strings, timestamps as RFC 3339 text.
pub(crate) fn ion_to_json(element: &Element) -> std::result::Result<Value, String> {
    if element.is_null() {
        return Ok(Value::Null);
    }
    Ok(match element.ion_type() {
        IonType::Bool => Value::Bool(element.as_bool().unwrap_or_default()),
        IonType::Int => {
            let int = element.as_int().ok_or("not an int")?;
            if let Some(i) = int.as_i64() {
                Value::from(i)
            } else {
                Value::from(
                    int.as_u64()
                        .ok_or_else(|| format!("{int} is out of range"))?,
                )
            }
        }
        IonType::Float => serde_json::Number::from_f64(element.as_float().unwrap_or(f64::NAN))
            .map(Value::Number)
            .ok_or("a float that JSON cannot hold")?,
        IonType::Decimal => {
            let text = element.to_string();
            serde_json::Number::from_f64(text.replace('d', "e").parse().map_err(|_| "a decimal")?)
                .map(Value::Number)
                .ok_or("a decimal that JSON cannot hold")?
        }
        IonType::Timestamp => {
            Value::String(element.as_timestamp().ok_or("not a timestamp")?.to_string())
        }
        IonType::String | IonType::Symbol => {
            Value::String(element.as_text().ok_or("not text")?.to_owned())
        }
        IonType::List | IonType::SExp => Value::Array(
            element
                .as_sequence()
                .ok_or("not a sequence")?
                .iter()
                .map(ion_to_json)
                .collect::<std::result::Result<_, _>>()?,
        ),
        IonType::Struct => {
            let mut map = Map::new();
            for (name, value) in element.as_struct().ok_or("not a struct")? {
                let name = name.text().ok_or("a field without a name")?;
                map.insert(name.to_owned(), ion_to_json(value)?);
            }
            Value::Object(map)
        }
        other => return Err(format!("unexpected {other} value")),
    })
}

#[cfg(test)]
mod tests {
    use rstest::rstest;
    use serde_json::json;

    use super::*;

    #[rstest]
    #[case(json!({"a": 1, "b": [true, null, "x"], "c": {"d": -2.5}}))]
    #[case(json!({"big": u64::MAX, "neg": i64::MIN}))]
    #[case(json!({}))]
    fn json_survives_ion(#[case] value: Value) {
        assert_eq!(ion_to_json(&json_to_ion(&value)).unwrap(), value);
    }

    #[test]
    fn queue_bodies_match_the_server_layout() {
        let queue = Queue {
            namespace: "contoso-prod".into(),
            name: "sales/orders".into(),
            properties: json!({"lockDuration": "45s", "maxDeliveryCount": 10}),
        };
        let body = Resources::<Queue>::item(&queue);
        assert_eq!(
            Value::Object(body),
            json!({
                "namespace": "contoso-prod",
                "name": "sales/orders",
                "properties": {"lockDuration": "45s", "maxDeliveryCount": 10},
            })
        );
        assert_eq!(Queue::RPC[0], "CreateQueue");
        assert_eq!(AccessPolicy::RPC[4], "ListAccessPolicies");
        assert_eq!(
            Namespace::RPC,
            [
                "CreateNamespace",
                "GetNamespace",
                "UpdateNamespace",
                "DeleteNamespace",
                "ListNamespaces"
            ]
        );
    }

    #[test]
    fn keys_and_scopes_name_their_parents() {
        let mut body = Map::new();
        Rule::write_key(
            &("ns".into(), "events".into(), "audit".into(), "gold".into()),
            &mut body,
        );
        assert_eq!(
            Value::Object(body),
            json!({"namespace": "ns", "topic": "events", "subscription": "audit", "name": "gold"})
        );
        let mut scope = Map::new();
        Subscription::write_scope(&("ns".into(), "events".into()), &mut scope);
        assert_eq!(
            Value::Object(scope),
            json!({"namespace": "ns", "topic": "events"})
        );
        let mut namespace = Map::new();
        Namespace::write_key(&"contoso".to_owned(), &mut namespace);
        assert_eq!(Value::Object(namespace), json!({"namespace": "contoso"}));
        let mut empty = Map::new();
        Namespace::write_scope(&(), &mut empty);
        assert!(empty.is_empty());
    }
}
