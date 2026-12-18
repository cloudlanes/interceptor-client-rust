# interceptor-client-rust

The official **Rust** client for [interceptor-server](https://github.com/cloudlanes/interceptor-server), speaking the native **ion** protocol: TCP + TLS 1.3, ALPN `interceptor-ion/1`, default port 5674.

The client follows the shared API specification (`interceptor-docs/client-api/v1.md`) in four modules: core messaging, management, pipelines and ad-hoc SQL. Each module has an idiomatic Rust shape: `async fn` returning `Result<_, ClientError>`, `Receiver::deliveries() -> impl Stream`, and Arrow `RecordBatch` streams for query and pipeline results.

| | |
|---|---|
| Minimum runtime | Rust stable, current and previous; the crate's floor is **Rust 1.88** (`rust-version`, edition 2024), on a Tokio runtime |
| TLS stack | `tokio` + `tokio-rustls` 0.26 (rustls 0.23, `ring`), TLS 1.3 only |
| Speaks | ion major 1 (`interceptor-ion/1`): every 0.x and 1.x release |
| Zero copy | Message bodies are `bytes::Bytes` views of the memory the connection read them into; see [Zero-copy boundary](#zero-copy-boundary) |

```rust
use interceptor_client::{Client, ClientOptions, Credential, Message};

let client = Client::new(
    ClientOptions::new("ion://broker.example:5674", Credential::sas(token)).with_namespace("contoso-prod"),
)?;
client.sender("orders").send(Message::new("hello").with_message_id("order-1")).await?;
let receiver = client.receiver("orders");
for delivery in receiver.receive(10, Duration::from_secs(1)).await? {
    receiver.complete(&delivery).await?;
}
let batches = client.queries().execute("SELECT count(*) FROM orders", Default::default()).await?.collect().await?;
```

## Layout

| Path | What |
|---|---|
| `src/` | The `interceptor-client` crate (see [The client](#the-client-e13-t011)) |
| `tests/` | Integration tests; `tests/support` is a fake ion server over TLS 1.3 with an in-memory broker |
| `benches/client.rs` | Criterion benchmarks of the send and receive hot paths |
| `conformance/conformance.rs` | The conformance harness (`cargo test --test conformance`); `corpus.rs`, `pattern.rs`, `rows.rs` and `runner.rs` beside it are its corpus runner |
| `conformance/certs.sh` | Test TLS material for the reference server (the same file in all six client repositories) |
| `spike/` | The TLS-stack spike (E13-T004): the `tls_spike` example (`cargo run --release --example tls_spike`). `spike/run.sh` runs it against the reference server; see below |
| `.github/workflows/ci.yml` | CI: build and test, then the conformance suite |

## Building

```sh
cargo test
```

## Conformance suite

Every `interceptor-client-*` repository runs the shared ion conformance corpus against a reference `interceptor-server`, started with this language's testcontainers tooling (clients.md § Shared conformance test suite). A client release is blocked if any vector fails for its ion major.

The corpus is `interceptor-docs/ion-conformance/v1/` (E10-T023). `reference_server_passes_the_corpus` starts the reference server image, waits for `/readyz`, requires it to negotiate `interceptor-ion/1`, and then runs every vector of `INTERCEPTOR_CONFORMANCE_CORPUS`, each on a fresh TLS 1.3 connection. It prints one line per vector and fails if any vector fails, naming the vector, the step and what arrived instead. A vector that does not read fails the suite too, so a corpus cannot pass unrun.

The runner drives the client's own layers, not a second implementation of the protocol:

| Vector part | Client layer |
|---|---|
| Wire frame headers, both ways | `wire::Header` |
| The `authenticated` start | `codec::Out::ClientHandshake` / `Authenticate` through `codec::framed`; the answers read as `codec::In` |
| Ion frames on control and management streams | `codec::FrameBuffer` |
| Delivery and session streams | `arrow::DeliveryStreamReader`, `finish` at `FIN` |
| Query and pipeline streams | `arrow::BatchStreamReader`, `finish` at `FIN` |
| Every Ion frame the server sends | `codec::decode`: a frame the client cannot read fails the vector, before the frame is matched as Ion against the vector's pattern |
| `send` rows | `Message`, `message::to_batch`, `ipc::TransferEncoder` |
| `expect` rows | `message::from_batch` into `ReceivedMessage`, then as an Ion row |

A vector's own `send` frames go out as the vector writes them, since many are wrong on purpose. Patterns, bindings and rows follow the corpus README; `pattern.rs` is the same matcher as interceptor-server's reference runner. The vector reader, matcher and row conversion have unit tests, which `cargo test` runs without Docker.

`the_client_speaks_to_the_reference_server` runs this crate's `Client` against the same server and its fixture: a SAS token that is not one of the fixture's is refused (`permanent.unauthorised`); the full-rights token `conformance` creates a queue, sends, receives and completes a message; the listen-only token's send is refused (`permanent.unauthorised`). When `INTERCEPTOR_TLS_DIR` holds `client.crt` / `client.key` (`spike/certs.sh`), the client presents the certificate: the broker maps it to an `mtlsSubject:` principal, and the reference server, which has no mapping for it, refuses with `permanent.unauthorised`. An `ExecuteQuery`, which the server does not serve before E10-T018, ends with its code instead of hanging.

Running it locally needs Docker:

```sh
sh conformance/certs.sh /tmp/interceptor-tls
export INTERCEPTOR_TLS_DIR=/tmp/interceptor-tls
export INTERCEPTOR_CONFORMANCE_CORPUS=../../interceptor-docs/ion-conformance/v1
# the image, unless pulled: docker buildx build --target conformance --load \
#   -t ghcr.io/cloudlanes/interceptor-conformance:main <interceptor-server checkout>
cargo test --locked --test conformance -- --nocapture
```

| Env | Meaning |
|---|---|
| `INTERCEPTOR_TLS_DIR` | `ca.crt`, `tls.crt`, `tls.key` from `conformance/certs.sh`. When unset, the suite skips. |
| `INTERCEPTOR_SERVER_IMAGE` | The reference server image. Default `ghcr.io/cloudlanes/interceptor-conformance:main`, the image whose fixture the vectors need. |
| `INTERCEPTOR_ION_ALPN` | The ion major under test. Default `interceptor-ion/1`. |
| `INTERCEPTOR_CONFORMANCE_CORPUS` | The corpus directory for that major (`v1/`, holding `vectors/`), or the vectors directory itself. Unset or missing, no vectors run. |

- **io_uring.** The server needs io_uring, and Docker's default seccomp profile blocks it. So the harness starts it with `seccomp=unconfined`.
- **SNI.** The harness sends SNI `ion.conformance.test`, which the test certificate covers along with `localhost` and `127.0.0.1`. The server rejects connections without SNI.

## TLS-stack spike (E13-T004)

`spike/main.rs` shows that `tokio` + `tokio-rustls` carries ion end to end against the reference server (clients.md § Per-language transport stack):

1. TLS 1.3 with ALPN `interceptor-ion/1`, SNI `ion.conformance.test` and a client certificate.
2. The control stream: `ClientHandshake` → `ServerHandshake`, then `Authenticate { kind: mtls }` → `AuthenticateResult { ok: true }`. A control frame is a big-endian `u32` length followed by one Apache Ion binary value.
3. `PING` / `PONG`, and one `DATA` round trip on client stream 1: a management stream whose `OPEN` carries `ListNamespaces`, answered with a `DATA` frame and `FIN`.
4. A second connection resumes the TLS session from the first one's ticket and authenticates again. The broker's resumption counter must grow.
5. Throughput: bulk `DATA` frames through this language's TLS stack on loopback.

Run it with Docker:

```sh
sh spike/run.sh
```

`spike/run.sh` (the same in all six repositories) writes test TLS material with `spike/certs.sh` and starts the broker image (`INTERCEPTOR_SERVER_IMAGE`) on a private Docker network as `ion.conformance.test`. It then runs the spike in the toolchain container that `spike/spike.conf` names. `spike/certs.sh` is `conformance/certs.sh` plus a client certificate for mTLS; the broker verifies client certificates against the `ca.crt` in its TLS directory.

| Env | Meaning |
|---|---|
| `ION_SPIKE_ADDR` | The broker's ion `host:port` |
| `ION_SPIKE_METRICS` | The broker's metrics `host:port`. It serves HTTPS, so the host must be a name in the server certificate. |
| `ION_SPIKE_TLS_DIR` | `spike/certs.sh` output |
| `ION_SPIKE_SNI` | Default `ion.conformance.test` |
| `ION_SPIKE_BULK_MIB` | Default 256 |

### Results

One run per language through `spike/run.sh`, each against a fresh broker built from interceptor-server `HEAD`: Linux containers on an OrbStack VM (Apple M1 Pro, 10 vCPUs). "Full" is the first connection's TCP + TLS handshake, which includes start-up and JIT warm-up. "Resumed" is the second connection's handshake, resumed from a ticket; the broker's `interceptor_ion_session_resumption_total{outcome="resumed"}` went from 0 to 1 in every run. Bulk is 256 MiB of 64 KiB `DATA` frames to a TLS 1.3 sink in the same process on loopback, so it is the language's own TLS on both ends.

| Language | Stack (runtime) | Full | Resumed | `PING` RTT | Bulk `DATA` |
|---|---|---|---|---|---|
| Rust | `tokio-rustls` 0.26, ring | 30.2 ms | 0.3 ms | 0.02 ms | 2867 MiB/s |
| Go | `crypto/tls` (Go 1.22) | 34.7 ms | 0.5 ms | 0.02 ms | 2853 MiB/s |
| Python | `asyncio` + `ssl`, OpenSSL 3.5 (3.11) | 31.4 ms | 0.9 ms | 0.07 ms | 1052 MiB/s |
| .NET | `SslStream`, OpenSSL (.NET 10 runtime, `net8.0` target) | 91.0 ms | 1.6 ms | 0.52 ms | 1572 MiB/s |
| Node.js | `node:tls` (Node 20) | 59.0 ms | 2.0 ms | 0.12 ms | 948 MiB/s |
| Java | Netty 4.2 `SslHandler`, JDK engine (Java 17) | 82.1 ms | 5.4 ms | 0.81 ms | 502 MiB/s |
| Java | Netty 4.2 `SslHandler`, OpenSSL engine (`netty-tcnative` BoringSSL) | 79.9 ms | 2.3 ms | 0.85 ms | 1101 MiB/s |

Stream 1 is answered with `Error(permanent.unauthorised)`: the spike's mTLS principal holds no rights, so `ListNamespaces` is refused. That is still the server's `DATA` reply and `FIN` on a client stream.

### Findings

- **.NET 8 does not resume mTLS sessions on Linux.** `SslStream` on the .NET 8 runtime never resumes a TLS session that offered a client certificate, whether the certificate comes from `ClientCertificates`, `ClientCertificateContext` or `LocalCertificateSelectionCallback`. Without a client certificate it resumes. The .NET 10 runtime resumes in all four cases. On .NET 8, an mTLS client therefore pays a full handshake on every reconnect, including redirects. It still works. The .NET spike targets `net8.0` and runs on the .NET 10 runtime (`RollForward=Major`).
- **Python's asyncio TLS cannot resume.** `asyncio.open_connection(ssl=...)` and `start_tls` take no `session`. The spike drives `ssl.SSLObject` over two `ssl.MemoryBIO`s on a plain asyncio socket, which is what asyncio does internally, and passes the saved `SSLSession` to `wrap_bio`. Two details: TLS 1.3 tickets arrive after the handshake, so the session is taken after the first reads; and after the peer's `close_notify`, `SSLObject.read` returns `b""` instead of raising.
- **Python needs no native framing extension.** At 64 KiB frames, throughput is bound by OpenSSL, not by Python. The pure-Python framing loop alone handles 6.6 M frames/s encoding and 5.5 M frames/s decoding 256-byte frames: header `struct` pack/unpack and zero-copy `memoryview` slices. At 100,000 small frames per second, that is under 2 % of one core. `amazon.ion` already loads its C extension (`ionc`) for the Ion control frames. Revisit only if a profile of the real client says otherwise.
- **Java: the JDK engine is the slowest stack.** It reaches about 0.5 GiB/s, and the JDK reports no TLS resumption, so the spike checks it on the broker. Netty's OpenSSL engine on BoringSSL (`netty-tcnative-boringssl-static`) more than doubles bulk throughput, with the same API. The client should default to the JDK engine, which has no native dependency, and use `netty-tcnative` when it is on the class path.
- **Resumption is keyed by the server name in every stack.** Java's `SslContext.newHandler(alloc, host, port)` and .NET's `TargetHost` key the session cache. A redirect to another pod (`ion-<ordinal>.<domain>`) is a different name, so the client resumes only with that pod's own ticket, as clients.md expects.
- **Rust specifics.** `rustls`' default in-memory session store keeps the tickets, and `handshake_kind()` reports `Resumed`. The bulk loop rewrites one reused 64 KiB + 10 byte buffer's header in place.

## Retry policy (E13-T007)

`src/retry.rs`: `RetryPolicy::decide` implements the shared reconnect, retry and redirect policy (`interceptor-docs/client-api/retry-policy.md`). The function is pure: given an operation's retry class, its attempt (retries, consecutive redirects, a random `u32` for jitter) and what happened (a stream error, a connection error, a `Close`, or a lost connection), it returns the action (retry, surface or continue), the delay, and what happens to the connection (keep it, connect to an endpoint, connect through the Service, or close it). `Client::run` (`src/client.rs`) applies the decisions to every operation of the client (E13-T011, below).

- **Defaults:** `initialRetryDelay` 100 ms, `maxRetryDelay` 5 s, `maxRetries` unlimited for sends and 10 for every other call.
- **Backoff:** exponential with equal jitter, in integers, so the same jitter gives the same delay in all six languages.
- **Vectors:** `conformance/retry-policy-v1.json`, identical in all six repositories and generated by interceptor-server (`interceptor_ion::retry_policy`). `tests/retry_policy.rs` runs every vector as a unit test (`cargo test --test retry_policy`), so CI's `build` job runs them. `serde_json` is a dev-dependency only.

## Arrow streams (E13-T005)

`src/arrow.rs`: `BatchStreamReader` reads a server-initiated query or pipeline stream (`interceptor-docs/client-api/arrow-streams.md`) as `arrow_array::RecordBatch`es. `push` each `DATA` payload after the kind byte, take batches with `next_batch` as they complete, and call `finish` at `FIN`. `header()` is the `OpenQueryStream` / `OpenPipelineStream` Ion binary; decoding it belongs to the client's ion codec.

- **Copies:** none for message bodies (E13-T006, below). `push` copies a payload that is already in memory once; the framing layer reads into `read_buf` instead.
- **Errors:** `BatchStreamError` (`code()` = `protocol.malformed_frame`) when there is no header, the header is over 1 MiB, the stream ends inside the header or a message, ends before the end-of-stream marker, or carries bytes after it.
- **Vector:** `conformance/arrow-query-v1.bin` is a query stream exactly as interceptor-server frames it (an `OPEN` with the `OpenQueryStream` header, 64 KiB `DATA` frames, `FIN`): 12,345 rows in pages of 10000, 0 and 2345. `conformance/arrow-query-v1.json` describes it. Both are identical in all six repositories and generated by interceptor-server (`crates/ion/tests/arrow_query_vectors.rs`).
- **Tests:** `tests/arrow_streams.rs` decodes the vector and checks every value. It feeds the vector in chunks of 1 byte to 64 KiB + 5, and runs the malformed-stream table. It also writes 1,000,000 conformance rows with arrow-ipc's `StreamWriter` in 8192-row pages, cuts them into 64 KiB payloads and reads 123 native batches back, checking every value.
- **Dependencies:** `arrow-array`, `arrow-buffer`, `arrow-ipc` and `arrow-schema` 59 (the server's version; no compression features) and `bytes`.

## Zero-copy payloads (E13-T006)

Message bodies reach the application as `bytes::Bytes` views of the memory they were read into from the connection (`interceptor-docs/client-api/arrow-streams.md` § Zero copy).

- **In-place reads.** `BatchStreamReader` and `DeliveryStreamReader` (`src/arrow.rs`) hand out their buffers one part of a unit at a time: `read_buf(max)` is where the next stream bytes go, and `commit(n)` takes the `n` bytes read. The connection's reader (`src/connection.rs`, E13-T011) reads each `DATA` payload from the TLS stream straight into them; `read_payload(&mut impl Read, len)` does that for a blocking reader. A body lands in a buffer of exactly the Arrow message's body length, 64-byte aligned, however many payloads it spans, and arrow-ipc's `read_record_batch` decodes over it without a copy. `push(&[u8])` copies a payload already in memory.
- **Delivery streams.** `DeliveryStreamReader` yields `Unit::Header(Bytes)` (the Ion binary of `DeliveryOpened`, `Deliver`, …, which `src/codec.rs` decodes) and `Unit::Batch(RecordBatch)` in stream order, and applies dictionary replacements.
- **Bodies.** `payload::body(&batch, row) -> Option<Bytes>` (`src/payload.rs`) is a view of the batch's `body` value buffer: `Bytes::from_owner` over an Arrow `Buffer` slice. It keeps that memory alive after the batch is dropped.
- **Boundary.** The bytes are copied once, by the read from the TLS stream into the reader's buffer; nothing copies them after that. Ion headers and Arrow metadata go into small buffers of their own.
- **Vector:** `conformance/delivery-v1.bin` / `.json` is a receiver link's stream as interceptor-server frames it (`crates/ion/tests/delivery_vectors.rs`): `DeliveryOpened`, then eight `Deliver` headers each followed by a one-row message batch, with bodies of 0 B to 256 KiB, and a `partition` dictionary replaced half-way. Identical in all six repositories.
- **Tests:** `tests/zero_copy.rs` reads the vector frame by frame from a `Read` that records every buffer it was asked to fill, checks every header and body, and checks that each body lies inside that memory. It also feeds the stream in chunks of 1 byte to 64 KiB + 5 and refuses cut and overlong streams.
- **Allocation benchmark:** `tests/receive_allocations.rs` (`cargo test --test receive_allocations -- --nocapture`) counts bytes allocated per delivery with `dhat`, over 32 deliveries in 64 KiB payloads. Each delivery allocates its body size plus about 1.1 KiB (the batch's Arrow structures): 1.003 bytes per body byte at 256 KiB, 1.001 at 1 MiB. A body copy would double it.

## The client (E13-T011)

The full v1 API (`interceptor-docs/client-api/v1.md`), hand-written over the ion framing layer.

| Module | Types | ion |
|---|---|---|
| Core messaging | `Sender` (`send`, `send_batch`, `schedule`, `cancel_scheduled`, `send_mandatory`, `send_with`), `Receiver` (`receive`, `deliveries`, `peek`, `complete`, `abandon`, `defer`, `deadletter`, `settle`, `receive_deferred`, `renew_lock`), `SessionReceiver` (the same plus `get_session_state`, `set_session_state`, `renew_session_lock`), `Transaction` (`Client::begin_transaction`, `commit`, `rollback`) | delivery and session streams; `BeginTx` / `CommitTx` / `RollbackTx` on the control stream |
| Management | `Management`: `namespaces()`, `queues()`, `topics()`, `subscriptions()`, `rules()`, `access_policies()` (`create`, `get`, `update`, `delete`, `list`), `*_runtime_properties`, `purge_queue`, `purge_subscription`, `queue_sessions`, `subscription_sessions`, `trigger_rebalance` | one management stream per call |
| Pipelines | `Pipelines`: `register`, `start`, `pause`, `resume`, `delete`, `list`, `get`, `watch` | control stream; `watch` on a server-initiated pipeline stream |
| Ad-hoc SQL | `Queries`: `execute`, `explain` → `RecordBatchStream` (`Stream<Item = Result<RecordBatch>>`) | `ExecuteQuery`; batches on a server-initiated query stream |

**Source layout.**

| File | What |
|---|---|
| `src/wire.rs` | The 10-byte frame header, frame types, flags, stream kinds |
| `src/codec.rs` | Typed Ion control frames (`Out` sent, `In` received), length-prefixed framing (`FrameBuffer`), and a bounded nesting pre-scan before `ion-rs` recurses |
| `src/flow.rs` | Byte windows: `SendWindow` / `RecvWindow`, the server's grant rules |
| `src/connection.rs` | One connection: TCP, TLS 1.3, handshake, authentication, the reader and writer tasks, routing to streams and control waiters |
| `src/client.rs` | `Client`, `ClientOptions`, `TlsSettings`, the pool and the retry executor |
| `src/sender.rs`, `src/receiver.rs`, `src/transaction.rs` | Core messaging |
| `src/management.rs`, `src/pipelines.rs`, `src/queries.rs` | Management, pipelines, SQL |
| `src/message.rs` | `Message`, `ReceivedMessage`, `PropertyValue`, `LockToken`, and the server's message schema (`to_batch`, `from_batch`) |
| `src/ipc.rs` | `TransferEncoder`: a sender link's Arrow IPC stream as `DATA` payloads, large buffers sliced in place |
| `src/telemetry.rs` | `client.*` spans, W3C propagation, the `MetricsSink` hook |
| `src/auth.rs` | `Credential` (mTLS, SAS, JWT) and `TokenSource` |

**Connections.**
- `Client` is one principal (its `Credential`) and optionally one namespace. It keeps `pool_size` connections per endpoint (default 1); many calls share one connection, each on its own stream.
- TLS 1.3 only, ALPN `interceptor-ion/1`, SNI = the endpoint's host, `expected_server_name` = the same. rustls keeps session tickets per server name, so a reconnect to the same pod resumes (`Client::resumed`). Early data is never sent.
- **Reader task.** It reads frame headers and routes payloads. A delivery, session, query or pipeline stream's payload is read from the TLS stream straight into that stream's `arrow` reader. Control and management streams collect Ion frames. It answers `PING`, applies `WINDOW_UPDATE`, follows `Close` (the connection takes no new streams; the pool connects again, to the `Close`'s endpoint when it names one) and answers `AuthenticateChallenge` with a fresh token from the `TokenSource`.
- **Writer task: a fair scheduler.**
  - Every batch starts with all pending control frames.
  - Then it takes one frame from each stream that has data and window, round robin.
  - Frames are cut at min(the server's max frame size, the stream window, the connection window) with `Bytes::split_to`; `OPEN` goes on the first piece and `FIN` on the last.
  - A batch is at most 64 frames and 256 KiB, written with `write_vectored`.
- **Windows.**
  - 1 MiB per stream and 16 MiB per connection each way, granted back with the server's rules.
  - Bytes the reader consumes itself are granted at once.
  - A query or pipeline batch is granted when the application takes it, so a slow consumer stalls only its stream.

**Retry and redirect.** Every operation runs in `Client::run`, which applies `RetryPolicy::decide`:
- A `Redirect`, or `transient.partition_moving` with an endpoint, reconnects there at once and sends again. The `Sender` or `Receiver` then stays on that endpoint ("sticky").
- Other `transient.*` answers back off on the same connection.
- A lost connection retries by the operation's class.
- `protocol.*` closes the connection.
- A connect failure gives up a redirect target for the bootstrap address.
- Two timeouts end waits with `transient.timeout`, which the policy then handles:
  - `connect_timeout` (10 s): connecting, and opening a link.
  - `operation_timeout` (60 s): control requests, management calls, result streams.

**Links.**
- A `Sender` opens its delivery link on first use and again on a new connection.
- Credit:
  - `DeliveryOpened` / `Flow` set it.
  - A `Flow` replaces the credit as of the transfer it follows, so messages sent since are taken off it.
  - A transfer waits for credit.
- A transfer is one `Transfer` header and one batch, enqueued back to back under the link's encoder lock.
- `receive(count, wait)` grants `count` with `Flow`, then sets credit back to 0 when the wait ends. Deliveries already on their way are kept for the next call.
- `deliveries(prefetch)` keeps a prefetch window open from a background task.
- A lock token is valid on the link that delivered it. Settling after that link closed is `permanent.lock_lost`.
- A transaction belongs to the connection that began it. Sends and settlements in it must use that connection.

**Telemetry** (`interceptor-docs/client-api/telemetry.md`).
- **Spans.** Each operation opens one `CLIENT` span through the global OpenTelemetry tracer provider:
  - `client.connect` (`endpoint`, `resumed`)
  - `client.send` (`entity`, `bytes`, `outcome`)
  - `client.receive` (`entity`, `bytes`)
  - `client.settle` (`entity`, `operation`, `outcome`)
  - `client.watch_pipeline` (`pipeline_id`, `rows_consumed`)
  - `client.execute_query` (`sql_hash`, `rows_consumed`, `duration`)
  - `client.management.<rpc_in_snake_case>` (`rpc`, `outcome`)
- **Propagation.** The span's W3C context goes into the frame that starts the operation: `ClientHandshake`, `Transfer`, `Request`, `ExecuteQuery`, `WatchPipeline`. `OpenDelivery`, `OpenSession`, `BeginTx` and `RegisterPipeline` carry the application's current context.
- **Switching off.** `tracing: false` turns both off. With no SDK installed, they cost the no-op tracer.
- **Metrics.** `MetricsSink` receives `interceptor_client_operations_total`, `_operation_duration_seconds`, `_bytes_total`, `_connections`, `_retries_total` and `_redirects_total`.
- **Logs.** The client logs through `tracing` at `debug!` with `error.kind`. A token, body, property value or SQL text is never recorded.

**Compression.** `SenderOptions::compression` / `ReceiverOptions::compression` ask for `lz4` or `zstd` on `OpenDelivery` / `OpenSession`.
- arrow-ipc compresses the link's batches (`LZ4_FRAME`, `ZSTD`) and decompresses the server's.
- It needs the default `compression` feature (`arrow-ipc/lz4`, `arrow-ipc/zstd`).

### Zero-copy boundary

| Direction | Where bytes are copied | Where they are not |
|---|---|---|
| Send, one message | Once, inside rustls, when the plaintext is encrypted into TLS records | The body `Bytes` becomes the Arrow values buffer (`Buffer::from(Bytes)`), and its `DATA` frames are slices of it (`ipc::TransferEncoder`, buffers of 4 KiB or more), handed to `write_vectored` |
| Send, a batch of several messages | Additionally once into one contiguous Arrow values buffer, which Arrow requires | That buffer is then sliced into frames as above |
| Receive | Once, by the read from the TLS stream (rustls's plaintext buffer → the reader's body buffer, 64-byte aligned, exactly the body's length) | arrow-ipc decodes the batch over that buffer; `ReceivedMessage::body()` / `payload::body` is a `Bytes` view of it that keeps it alive after the batch is dropped |
| Query and pipeline results | As for receive | `RecordBatch`es share the buffers they were read into |
| Control frames, Ion headers, IPC metadata, small Arrow buffers (< 4 KiB) | Copied into small buffers of their own | — |

### Wire assumptions

The client follows the server's frames exactly where interceptor-server serves an operation. `tests/codec.rs` checks every frame the client sends against the server's text-dump snapshot. Where the server does not serve an operation yet, the client follows the HLD and `client-api/v1.md`, and the owning server task fixes the wire:

| Operation | What the client sends and expects | Owner |
|---|---|---|
| Sessions | `OpenSession { link_id, entity, namespace?, session_id?, max_wait_ms?, settlement_mode?, compression? }` → `SessionOpened { link_id, session_id, locked_until? }` (a `DeliveryOpened` is also accepted); `GetSessionState {}` → `SessionState { state? }` (a blob); `SetSessionState { state? }` → `SessionStateSet {}`; `RenewSessionLock {}` → `SessionLockRenewed { new_expiry }` | E10-T012 |
| Pipelines | The `frame::pipeline` frames; `PipelineRegistered.restored` is read when present; `watch` waits for the `OpenPipelineStream` whose `pipeline_id` matches | E10-T017 |
| SQL | `ExecuteQuery` with `options { memory_bytes, timeout_ms }`; `explain(sql)` is `ExecuteQuery` of `EXPLAIN <sql>`; failures are `Error { query_id }` or a `RESET` of the query stream | E10-T018 |
| Rebalance | `Request { rpc: TriggerRebalance, body: { target, action, toPartitions } }` → `Response {}` | E05-T019 |
| Compression | `compression` on the open frames; Arrow IPC buffer compression on the batches | E10-T022 |
| Cancelling a result stream | Dropping a `RecordBatchStream` early sends `RESET permanent.cancelled` | E10-T018 |

### Tests

| File | What |
|---|---|
| `tests/feature_matrix.rs` | One test per row of the `clients.md` feature matrix, end to end over TLS 1.3 against the fake ion server in `tests/support`: messaging and settlement, the deliveries stream, sessions, session state and accept-next, transactions, scheduled sends, cancelling them, deferral, purge, management CRUD over all six resource kinds, pipelines, ad-hoc SQL, mTLS, SAS, JWT with a challenge refresh, TLS session resumption on reconnect, lz4 / zstd compression, mandatory topic sends |
| `tests/connection.rs` | Redirects (sticky, counted), transient retries and permanent surfacing, protocol errors closing the connection, drains, a lost connection under a `once` operation, refused credentials, `PING`/`PONG`, a 3 MiB body through the flow-control windows, the handshake fields, pooling of 70 concurrent calls on one connection, the operation timeout |
| `tests/telemetry.rs` | Every span name, kind, parent and attribute through an in-memory OpenTelemetry exporter; `trace_parent` in each frame equals the span's own id; nothing with `tracing: false` |
| `tests/codec.rs` | The client's frames against interceptor-server's text-dump snapshot, every received frame decoded, a contract snapshot of the client's frames, and the message schema against the server-framed delivery vector |
| `conformance/conformance.rs` | The ion conformance corpus and the live client test against the reference server (above), and unit tests of the corpus runner |
| unit tests | The frame header against the server's wire contract, windows and grants (rstest, proptest), the writer's fair scheduling, splitting and vectored writes, the nesting pre-scan, framing across every split, endpoints, messages through Arrow IPC (proptest), zero-copy slicing, compression, JSON ↔ Ion bodies |

`tests/support` is written independently of the client's codec. It parses frames from the wire and writes every Ion frame as Ion text.

### Benchmarks

`cargo bench --bench client` (Apple M-series, release):

| Path | 256 B | 64 KiB | 1 MiB |
|---|---|---|---|
| `transfer`: `Transfer` header + message batch + IPC payloads | 22 µs | 22 µs | 23 µs |
| `delivery`: `Deliver` header + IPC payloads → `ReceivedMessage` (`push`, a copying feed) | 12.5 µs | 15 µs | 41 µs |

- A transfer's cost does not grow with the body, because the body is never copied.
- The fixed cost is building the 19-column message batch (its property map and three dictionaries) and arrow-ipc's metadata.
- `send_batch` pays it once per batch.

**Not here.**

| Item | Owner |
|---|---|
| Running the corpus in CI: the template checks out no corpus and pulls the broker image | E13-T009 |
| The server ends of sessions, pipelines, SQL, rebalance and compression | E10-T012, E10-T017, E10-T018, E05-T019, E10-T022 |
| Requesting handshake capabilities and pinning the client major to the ion major | E13-T010 |
| Publishing to crates.io (`publish = false` until the release gate) | E13-T009, E13-T010 |
| Per-language idiom guide | E13-T003 |

## CI

`.github/workflows/ci.yml` runs on pull requests, on pushes to `main` and by hand:

| Job | What fails it |
|---|---|
| `build` | Formatting, lint, build or unit tests, on the minimum runtime |
| `conformance` | interceptor-server's reusable `client-conformance.yml` template. It sets up the toolchain, pulls the reference server image (`interceptor-conformance`, set by `server-image`) from GHCR, writes test TLS material, and runs `cargo test --locked --test conformance -- --nocapture`. |
| `ci` | Any other job not passing. Make it the required status check on `main`. |

The template and the reference server image live in the private `interceptor-server` repository. Two settings make them reachable from here:

- interceptor-server's **Actions → Access** must be open to the organisation.
- The `interceptor-conformance` package must grant this repository read access (package settings → **Manage Actions access**).

## Security

See [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
