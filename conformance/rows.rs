//! Message rows in a vector, through the client's own message model: a `send` row becomes an
//! [`interceptor_client::Message`] (which the client encodes as it does any transfer), and a
//! received batch, decoded by the client into [`ReceivedMessage`]s, becomes rows to match.
//!
//! | Field | Ion type | Message |
//! |---|---|---|
//! | `message_id`, `correlation_id`, `label`, `to`, `reply_to`, `session_id`, `content_type`, `partition_key` | string | the system property |
//! | `scheduled_enqueue_time` | timestamp | scheduled send |
//! | `ttl_ms` | int | time to live |
//! | `body` | string (its UTF-8 bytes) or blob | the body |
//! | `properties` | struct | application properties, as frames carry them |
//!
//! A received row also has `partition`, `sequence_number`, `delivery_count`, `state` (a symbol)
//! and `enqueued_time`; its `body` is a blob, and a string `body` in a pattern stands for its
//! UTF-8 bytes.

use std::collections::BTreeMap;
use std::time::Duration;

use bytes::Bytes;
use interceptor_client::codec::{property, timestamp};
use interceptor_client::{Message, PropertyValue, ReceivedMessage};
use ion_rs::{Element, IonType, Struct};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// The message a `send` row describes.
///
/// # Errors
///
/// A field of the wrong type, or one no message has.
pub fn message(row: &Element) -> Result<Message, String> {
    let fields = row.as_struct().ok_or("a row is not a struct")?;
    let mut message = Message::default();
    for (name, value) in fields.fields() {
        let name = name.text().unwrap_or_default();
        let text = || {
            value
                .as_string()
                .map(str::to_owned)
                .ok_or_else(|| format!("`{name}` is not a string"))
        };
        match name {
            "message_id" => message.message_id = Some(text()?),
            "correlation_id" => message.correlation_id = Some(text()?),
            "label" => message.label = Some(text()?),
            "to" => message.to = Some(text()?),
            "reply_to" => message.reply_to = Some(text()?),
            "session_id" => message.session_id = Some(text()?),
            "content_type" => message.content_type = Some(text()?),
            "partition_key" => message.partition_key = Some(text()?),
            "scheduled_enqueue_time" => {
                message.scheduled_enqueue_time = Some(read_timestamp(value)?);
            }
            "ttl_ms" => {
                let ms = value
                    .as_i64()
                    .and_then(|ms| u64::try_from(ms).ok())
                    .ok_or("`ttl_ms` is not a non-negative int")?;
                message.time_to_live = Some(Duration::from_millis(ms));
            }
            "body" => message.body = body(value)?,
            "properties" => message.application_properties = properties(value)?,
            other => return Err(format!("a send row has no field `{other}`")),
        }
    }
    Ok(message)
}

fn body(value: &Element) -> Result<Bytes, String> {
    match value.ion_type() {
        IonType::String => Ok(Bytes::copy_from_slice(
            value.as_string().unwrap_or_default().as_bytes(),
        )),
        IonType::Blob => Ok(Bytes::copy_from_slice(value.as_blob().unwrap_or_default())),
        _ => Err("`body` is neither a string nor a blob".to_owned()),
    }
}

fn read_timestamp(value: &Element) -> Result<OffsetDateTime, String> {
    if value.ion_type() != IonType::Timestamp || value.is_null() {
        return Err(format!("{value} is not a timestamp"));
    }
    OffsetDateTime::parse(&value.to_string(), &Rfc3339)
        .map_err(|e| format!("timestamp {value}: {e}"))
}

fn properties(value: &Element) -> Result<BTreeMap<String, PropertyValue>, String> {
    let fields = value.as_struct().ok_or("`properties` is not a struct")?;
    fields
        .fields()
        .map(|(name, value)| {
            let name = name.text().unwrap_or_default().to_owned();
            let uuid = value.annotations().first() == Some("uuid");
            let property = match value.ion_type() {
                _ if value.is_null() => PropertyValue::Null,
                IonType::Bool => PropertyValue::Bool(value.as_bool().unwrap_or_default()),
                IonType::Int => PropertyValue::Int(
                    value
                        .as_i64()
                        .ok_or_else(|| format!("property {name} exceeds i64"))?,
                ),
                IonType::Float => PropertyValue::Double(value.as_float().unwrap_or_default()),
                IonType::String if uuid => PropertyValue::Uuid(
                    value
                        .as_string()
                        .unwrap_or_default()
                        .parse()
                        .map_err(|e| format!("property {name}: {e}"))?,
                ),
                IonType::String => {
                    PropertyValue::String(value.as_string().unwrap_or_default().to_owned())
                }
                IonType::Timestamp => PropertyValue::Timestamp(read_timestamp(value)?),
                IonType::Blob => PropertyValue::Binary(Bytes::copy_from_slice(
                    value.as_blob().unwrap_or_default(),
                )),
                other => return Err(format!("property {name} of Ion type {other}")),
            };
            Ok((name, property))
        })
        .collect()
}

/// A message the client received, as an Ion row.
pub fn row(received: &ReceivedMessage) -> Element {
    let message = &received.message;
    let mut builder = Struct::builder();
    for (name, value) in [
        ("message_id", &message.message_id),
        ("correlation_id", &message.correlation_id),
        ("label", &message.label),
        ("to", &message.to),
        ("reply_to", &message.reply_to),
        ("session_id", &message.session_id),
        ("content_type", &message.content_type),
        ("partition_key", &message.partition_key),
    ] {
        if let Some(value) = value {
            builder = builder.with_field(name, Element::string(value.as_str()));
        }
    }
    if let Some(at) = message.scheduled_enqueue_time {
        builder = builder.with_field("scheduled_enqueue_time", timestamp(at));
    }
    if let Some(ttl) = message.time_to_live {
        builder = builder.with_field(
            "ttl_ms",
            Element::int(i64::try_from(ttl.as_millis()).unwrap_or(i64::MAX)),
        );
    }
    let mut properties = Struct::builder();
    for (name, value) in &message.application_properties {
        properties = properties.with_field(name.as_str(), property(value));
    }
    builder
        .with_field("body", Element::blob(received.body().as_ref()))
        .with_field("properties", Element::from(properties.build()))
        .with_field("partition", Element::int(i64::from(received.partition)))
        .with_field(
            "sequence_number",
            Element::int(i64::try_from(received.sequence_number).unwrap_or(i64::MAX)),
        )
        .with_field(
            "delivery_count",
            Element::int(i64::from(received.delivery_count)),
        )
        .with_field("state", Element::symbol(received.state.as_str()))
        .with_field("enqueued_time", timestamp(received.enqueued_time))
        .build()
        .into()
}

/// A row pattern as the matcher takes it: a string `body` becomes the blob of its UTF-8 bytes.
pub fn pattern(row: &Element) -> Element {
    let Some(fields) = row.as_struct() else {
        return row.clone();
    };
    let mut builder = Struct::builder();
    for (name, value) in fields.fields() {
        let value = if name.text() == Some("body") && value.ion_type() == IonType::String {
            Element::blob(value.as_string().unwrap_or_default().as_bytes())
        } else {
            value.clone()
        };
        builder = builder.with_field(name.clone(), value);
    }
    Element::from(builder.build()).with_annotations(row.annotations().clone())
}

#[cfg(test)]
mod tests {
    use interceptor_client::message::{from_batch, to_batch};

    use super::*;
    use crate::pattern::{Bindings, matches};

    fn ion(text: &str) -> Element {
        Element::read_one(text.as_bytes()).unwrap()
    }

    /// A send row goes through the client's batch encoder and decoder and matches its pattern.
    #[test]
    fn a_sent_row_comes_back_through_the_client_codec() {
        let sent = ion(
            r#"{ message_id: "m-1", label: "red", partition_key: "k", ttl_ms: 60000,
                 scheduled_enqueue_time: 2030-01-01T00:00:00Z, body: "hello",
                 properties: { n: 5, vip: true, ratio: 0.5e0, none: null, at: 2030-01-01T00:00:00Z,
                               raw: {{AQI=}}, id: uuid::"7d444840-9dc0-11d1-b245-5ffdce74fad2" } }"#,
        );
        let message = message(&sent).unwrap();
        assert_eq!(message.time_to_live, Some(Duration::from_mins(1)));
        let batch = to_batch(&[message]).unwrap();
        let received = from_batch(&batch).unwrap();
        let row = row(&received[0]);
        matches(
            &pattern(&ion(
                r#"{ message_id: "m-1", label: "red", partition_key: "k", ttl_ms: 60000,
                     scheduled_enqueue_time: 2030-01-01T00:00:00.000000000Z, body: "hello",
                     properties: { n: 5, vip: true, ratio: 0.5e0, none: null,
                                   at: 2030-01-01T00:00:00.000000000Z, raw: {{AQI=}},
                                   id: uuid::"7d444840-9dc0-11d1-b245-5ffdce74fad2" },
                     state: live, enqueued_time: '$any', sequence_number: '$any' }"#,
            )),
            &row,
            &mut Bindings::default(),
        )
        .unwrap_or_else(|why| panic!("{why}\n  got: {row}"));
    }

    #[test]
    fn unknown_or_ill_typed_fields_are_refused() {
        assert!(
            message(&ion("{ sequence_number: 1 }"))
                .unwrap_err()
                .contains("no field")
        );
        assert!(
            message(&ion("{ label: 1 }"))
                .unwrap_err()
                .contains("not a string")
        );
        assert!(message(&ion("{ body: 1 }")).unwrap_err().contains("body"));
        assert!(
            message(&ion("{ properties: { x: [1] } }"))
                .unwrap_err()
                .contains("Ion type")
        );
    }
}
