//! The conformance corpus (`interceptor-docs/ion-conformance/v1/README.md`): vector files in
//! Apache Ion text, one vector per file, read into [`Vector`]s.
//!
//! A vector is one annotated struct:
//!
//! ```text
//! vector::{
//!   name: "delivery/send-and-receive",
//!   description: "…",
//!   connect: authenticated,        // or `raw`: TLS only, the vector runs the ion handshake
//!   token: "conformance",          // the SAS token of the `authenticated` handshake
//!   pending: "E10-T017",           // pins today's refusal until the owning task replaces it
//!   steps: [ send::{…}, expect::{…}, … ],
//! }
//! ```
//!
//! This is the Rust client's own reader of the format, kept in step with interceptor-server's
//! reference reader (`crates/conformance/src/corpus.rs`).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use interceptor_client::wire::kind;
use ion_rs::{Element, Struct};

/// The token of an `authenticated` vector that names none: the reference server's full-rights
/// SAS token.
pub const DEFAULT_TOKEN: &str = "conformance";

/// Stream kinds by name, as `open` fields write them.
const KINDS: [(&str, u8); 5] = [
    ("delivery", kind::DELIVERY),
    ("session", kind::SESSION),
    ("query", kind::QUERY),
    ("pipeline", kind::PIPELINE),
    ("management", kind::MANAGEMENT),
];

/// How a vector's connection starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Connect {
    /// TLS 1.3, then the client's `ClientHandshake` and `Authenticate` with the vector's token:
    /// the steps start on a ready connection.
    Authenticated,
    /// TLS 1.3 only: the steps run the ion handshake themselves.
    Raw,
}

/// One conformance vector.
#[derive(Debug, Clone)]
pub struct Vector {
    /// Its name: the file's path below `vectors/`, without `.ion`.
    pub name: String,
    /// How its connection starts.
    pub connect: Connect,
    /// The token of a [`Connect::Authenticated`] start.
    pub token: String,
    /// The task that replaces this vector's pinned refusal, if any.
    pub pending: Option<String>,
    /// The steps, in order.
    pub steps: Vec<Step>,
}

/// What a `send` step puts in its `DATA` frames.
#[derive(Debug, Clone, PartialEq)]
pub struct Send {
    /// The stream.
    pub stream: u32,
    /// The kind byte of the stream's `OPEN`, for its first frame.
    pub open: Option<u8>,
    /// An Ion value, written length-prefixed.
    pub frame: Option<Element>,
    /// Message rows, written as one record batch of the message schema.
    pub rows: Option<Vec<Element>>,
    /// Raw payload bytes, after the frame and rows.
    pub payload: Option<Vec<u8>>,
    /// Sets `FIN` on the last frame.
    pub fin: bool,
}

/// What an `expect` step waits for on its stream.
#[derive(Debug, Clone, PartialEq)]
pub enum Expectation {
    /// The next Ion frame matches the pattern.
    Frame(Element),
    /// The next record batch has these rows.
    Rows(Vec<Element>),
    /// The stream is reset with this code.
    Reset(String),
    /// The server half-closes the stream.
    Fin,
    /// The server opens the stream with this kind byte.
    Open(u8),
    /// A `PONG` with this payload.
    Pong([u8; 8]),
    /// The server closes the connection.
    Closed,
}

/// One step of a vector.
#[derive(Debug, Clone, PartialEq)]
pub enum Step {
    /// `DATA` frames.
    Send(Send),
    /// Raw bytes, wire frame headers included.
    Wire(Vec<u8>),
    /// A `PING`.
    Ping([u8; 8]),
    /// A `WINDOW_UPDATE`.
    WindowUpdate {
        /// The stream (0: the connection).
        stream: u32,
        /// The bytes granted.
        increment: u32,
    },
    /// A client `RESET`.
    Reset {
        /// The stream.
        stream: u32,
        /// The ion error code.
        code: String,
    },
    /// Something the server sends.
    Expect {
        /// The stream.
        stream: u32,
        /// What.
        what: Expectation,
    },
    /// Nothing but a `Flow` arrives on the stream for `ms` milliseconds.
    Quiet {
        /// The stream.
        stream: u32,
        /// How long.
        ms: u64,
    },
}

/// The directory holding the vectors: `dir/vectors` when there is one (a corpus directory such
/// as `ion-conformance/v1/`), otherwise `dir` itself.
pub fn vectors_root(dir: &Path) -> PathBuf {
    let vectors = dir.join("vectors");
    if vectors.is_dir() {
        vectors
    } else {
        dir.to_path_buf()
    }
}

/// Reads every `*.ion` file below `root`, sorted by name.
///
/// # Errors
///
/// The first file that cannot be read or is not a valid vector, or two vectors with one name.
pub fn load(root: &Path) -> Result<Vec<Vector>, String> {
    let mut files = Vec::new();
    collect(root, &mut files)?;
    files.sort();
    let mut names = BTreeSet::new();
    let mut vectors = Vec::with_capacity(files.len());
    for file in files {
        let name = file
            .strip_prefix(root)
            .unwrap_or(&file)
            .with_extension("")
            .to_string_lossy()
            .replace('\\', "/");
        let text = std::fs::read(&file).map_err(|e| format!("{}: {e}", file.display()))?;
        let vector = parse(&text, &name).map_err(|e| format!("{}: {e}", file.display()))?;
        if !names.insert(vector.name.clone()) {
            return Err(format!("{}: a second vector named {name}", file.display()));
        }
        vectors.push(vector);
    }
    Ok(vectors)
}

fn collect(dir: &Path, files: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in entries {
        let path = entry.map_err(|e| format!("{}: {e}", dir.display()))?.path();
        if path.is_dir() {
            collect(&path, files)?;
        } else if path.extension().is_some_and(|e| e == "ion") {
            files.push(path);
        }
    }
    Ok(())
}

/// Parses one vector from Ion text; `name` must be its own `name` field.
///
/// # Errors
///
/// What is wrong with it.
pub fn parse(text: &[u8], name: &str) -> Result<Vector, String> {
    let values = Element::read_all(text).map_err(|e| format!("not Ion text: {e}"))?;
    let [source] = values.iter().collect::<Vec<_>>()[..] else {
        return Err(format!("{} values; a vector file holds one", values.len()));
    };
    if source.annotations().first() != Some("vector") {
        return Err("the value is not annotated `vector`".to_owned());
    }
    let fields = source.as_struct().ok_or("the vector is not a struct")?;
    let declared = text_field(fields, "name")?.ok_or("no `name`")?;
    if declared != name {
        return Err(format!("named {declared:?}, but its path says {name:?}"));
    }
    let connect = match fields.get("connect").map(Element::as_text) {
        None | Some(Some("authenticated")) => Connect::Authenticated,
        Some(Some("raw")) => Connect::Raw,
        Some(other) => return Err(format!("`connect` is {other:?}; authenticated or raw")),
    };
    let steps = fields
        .get("steps")
        .and_then(Element::as_sequence)
        .ok_or("no `steps` list")?
        .elements()
        .enumerate()
        .map(|(i, s)| step(s).map_err(|e| format!("step {i}: {e}")))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Vector {
        name: declared.to_owned(),
        connect,
        token: text_field(fields, "token")?
            .unwrap_or(DEFAULT_TOKEN)
            .to_owned(),
        pending: text_field(fields, "pending")?.map(str::to_owned),
        steps,
    })
}

fn text_field<'a>(fields: &'a Struct, name: &str) -> Result<Option<&'a str>, String> {
    fields
        .get(name)
        .map(|v| v.as_text().ok_or_else(|| format!("`{name}` is not text")))
        .transpose()
}

fn u32_field(fields: &Struct, name: &str) -> Result<Option<u32>, String> {
    fields
        .get(name)
        .map(|v| {
            v.as_i64()
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| format!("`{name}` is not a u32"))
        })
        .transpose()
}

fn bool_field(fields: &Struct, name: &str) -> Result<bool, String> {
    fields.get(name).map_or(Ok(false), |v| {
        v.as_bool().ok_or_else(|| format!("`{name}` is not a bool"))
    })
}

fn ping_payload(fields: &Struct, name: &str) -> Result<[u8; 8], String> {
    let bytes = fields
        .get(name)
        .and_then(Element::as_blob)
        .ok_or_else(|| format!("`{name}` is not a blob"))?;
    bytes
        .try_into()
        .map_err(|_| format!("`{name}` has {} bytes; a ping payload has 8", bytes.len()))
}

/// A stream kind by name, or a raw kind byte.
fn open(value: &Element) -> Result<u8, String> {
    if let Some(byte) = value.as_i64() {
        return u8::try_from(byte).map_err(|_| format!("kind byte {byte}"));
    }
    let name = value
        .as_text()
        .ok_or("`open` is neither a kind nor a byte")?;
    KINDS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, byte)| *byte)
        .ok_or_else(|| format!("{name} is not a stream kind with an OPEN byte"))
}

fn step(step: &Element) -> Result<Step, String> {
    let verb = step
        .annotations()
        .first()
        .ok_or("a step has no verb annotation")?;
    let empty = Struct::builder().build();
    let fields = step.as_struct().unwrap_or(&empty);
    let stream = u32_field(fields, "stream")?.unwrap_or(0);
    Ok(match verb {
        "send" => {
            let send = Send {
                stream,
                open: fields.get("open").map(open).transpose()?,
                frame: fields.get("frame").cloned(),
                rows: fields
                    .get("rows")
                    .map(|rows| {
                        rows.as_sequence()
                            .map(|rows| rows.elements().cloned().collect())
                            .ok_or("`rows` is not a list")
                    })
                    .transpose()?,
                payload: fields
                    .get("payload")
                    .map(|p| {
                        p.as_blob()
                            .map(<[u8]>::to_vec)
                            .ok_or("`payload` is not a blob")
                    })
                    .transpose()?,
                fin: bool_field(fields, "fin")?,
            };
            if send.frame.is_none() && send.rows.is_none() && send.payload.is_none() && !send.fin {
                return Err("a send with nothing to send".to_owned());
            }
            Step::Send(send)
        }
        "wire" => Step::Wire(
            fields
                .get("bytes")
                .and_then(Element::as_blob)
                .ok_or("`bytes` is not a blob")?
                .to_vec(),
        ),
        "ping" => Step::Ping(ping_payload(fields, "payload")?),
        "window_update" => Step::WindowUpdate {
            stream,
            increment: u32_field(fields, "increment")?.ok_or("no `increment`")?,
        },
        "reset" => Step::Reset {
            stream,
            code: text_field(fields, "code")?.ok_or("no `code`")?.to_owned(),
        },
        "quiet" => Step::Quiet {
            stream,
            ms: fields
                .get("ms")
                .and_then(Element::as_i64)
                .and_then(|ms| u64::try_from(ms).ok())
                .ok_or("no `ms`")?,
        },
        "expect" => Step::Expect {
            stream,
            what: expectation(fields)?,
        },
        other => return Err(format!("unknown step {other}")),
    })
}

fn expectation(fields: &Struct) -> Result<Expectation, String> {
    let mut found = Vec::new();
    if let Some(frame) = fields.get("frame") {
        found.push(Expectation::Frame(frame.clone()));
    }
    if let Some(rows) = fields.get("rows") {
        let rows = rows.as_sequence().ok_or("`rows` is not a list")?;
        found.push(Expectation::Rows(rows.elements().cloned().collect()));
    }
    if let Some(code) = text_field(fields, "reset")? {
        found.push(Expectation::Reset(code.to_owned()));
    }
    if bool_field(fields, "fin")? {
        found.push(Expectation::Fin);
    }
    if let Some(kind) = fields.get("open") {
        found.push(Expectation::Open(open(kind)?));
    }
    if fields.get("pong").is_some() {
        found.push(Expectation::Pong(ping_payload(fields, "pong")?));
    }
    if bool_field(fields, "closed")? {
        found.push(Expectation::Closed);
    }
    match found.len() {
        // A recorder placeholder: only interceptor-server's recorder fills those.
        0 => Err("an empty expect: record the vector first".to_owned()),
        1 => Ok(found.remove(0)),
        _ => Err(
            "an expect names more than one of frame, rows, reset, fin, open, pong, closed"
                .to_owned(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[test]
    fn a_minimal_vector_takes_the_defaults() {
        let vector = parse(
            br#"vector::{ name: "lifecycle/minimal", steps: [
                send::{ stream: 1, open: delivery, frame: Flow::{ link_id: 1, credit: 5 } },
                expect::{ stream: 1, reset: "permanent.not_supported" },
            ] }"#,
            "lifecycle/minimal",
        )
        .unwrap();
        assert_eq!(vector.connect, Connect::Authenticated);
        assert_eq!(vector.token, DEFAULT_TOKEN);
        assert_eq!(vector.pending, None);
        let Step::Send(send) = &vector.steps[0] else {
            panic!("a send")
        };
        assert_eq!(send.open, Some(kind::DELIVERY));
        assert_eq!(
            vector.steps[1],
            Step::Expect {
                stream: 1,
                what: Expectation::Reset("permanent.not_supported".to_owned())
            }
        );
    }

    #[rstest]
    #[case::not_a_vector("{ name: \"x\", steps: [] }", "annotated")]
    #[case::two_values("vector::{ name: \"x\", steps: [] } 1", "2 values")]
    #[case::wrong_name("vector::{ name: \"y\", steps: [] }", "its path says")]
    #[case::no_steps("vector::{ name: \"x\" }", "steps")]
    #[case::unknown_verb("vector::{ name: \"x\", steps: [jump::{}] }", "unknown step jump")]
    #[case::empty_send(
        "vector::{ name: \"x\", steps: [send::{ stream: 1 }] }",
        "nothing to send"
    )]
    #[case::two_expectations(
        "vector::{ name: \"x\", steps: [expect::{ fin: true, closed: true }] }",
        "more than one"
    )]
    #[case::placeholder(
        "vector::{ name: \"x\", steps: [expect::{ stream: 3 }] }",
        "record the vector"
    )]
    #[case::bad_kind(
        "vector::{ name: \"x\", steps: [send::{ open: control, fin: true }] }",
        "OPEN byte"
    )]
    #[case::short_ping("vector::{ name: \"x\", steps: [ping::{ payload: {{AAA=}} }] }", "8")]
    #[case::bad_connect(
        "vector::{ name: \"x\", connect: tls, steps: [] }",
        "authenticated or raw"
    )]
    fn invalid_vectors_say_why(#[case] text: &str, #[case] why: &str) {
        let error = parse(text.as_bytes(), "x").unwrap_err();
        assert!(error.contains(why), "{error}");
    }
}
