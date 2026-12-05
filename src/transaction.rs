//! `Transaction` (`client-api/v1.md` § Core messaging; `ion-protocol.md` § Sessions and
//! transactions): the coordinator pattern on the control stream.
//!
//! `BeginTx` → `TxStarted { tx_id }`; sends ([`crate::SendOptions::transaction`]) and settlements
//! ([`crate::Receiver::settle`]) carry the `tx_id`; `CommitTx` / `RollbackTx` end it. A
//! transaction belongs to the connection that began it and binds to one partition. The server
//! rolls back a transaction whose connection ends.

use crate::client::Client;
use crate::codec::{In, Out};
use crate::connection::{Connection, Failure};
use crate::error::{ClientError, Result};
use crate::retry::RetryClass;

/// An open transaction. Commit or roll it back; dropping it leaves it to the server, which rolls
/// it back when the connection ends.
#[derive(Debug)]
pub struct Transaction {
    id: u64,
    connection: Connection,
}

impl Client {
    /// Begins a transaction in the client's namespace.
    ///
    /// # Errors
    ///
    /// `permanent.invalid_argument` when the principal has several namespaces and the client
    /// names none, and the errors of any call.
    pub async fn begin_transaction(&self) -> Result<Transaction> {
        let namespace = self.inner.namespace.clone();
        let trace = self.inner.telemetry.current_context();
        self.run(RetryClass::Once, None, |connection| {
            let frame = Out::BeginTx {
                namespace: namespace.clone(),
                trace: trace.clone(),
            };
            async move {
                match connection.request(&frame).await? {
                    In::TxStarted { tx_id } => Ok(Transaction {
                        id: tx_id,
                        connection,
                    }),
                    other => Err(unexpected(&other)),
                }
            }
        })
        .await
    }
}

impl Transaction {
    /// The transaction id.
    #[must_use]
    pub const fn id(&self) -> u64 {
        self.id
    }

    pub(crate) const fn connection(&self) -> &Connection {
        &self.connection
    }

    /// Commits: every send of the transaction is stored and every settlement applied. Wait for
    /// each send's answer before committing.
    ///
    /// # Errors
    ///
    /// `permanent.not_found` when the transaction is unknown (its connection ended),
    /// `permanent.lock_lost` when a settled lock expired. A failed commit stores nothing.
    pub async fn commit(self) -> Result<()> {
        let tx_id = self.id;
        match self
            .connection
            .request_tx(tx_id, &Out::CommitTx { tx_id })
            .await
            .map_err(Failure::into_error)?
        {
            In::TxCommitted { .. } => Ok(()),
            other => Err(unexpected(&other).into_error()),
        }
    }

    /// Rolls back: nothing of the transaction takes effect.
    ///
    /// # Errors
    ///
    /// `permanent.not_found` when the transaction is unknown.
    pub async fn rollback(self) -> Result<()> {
        let tx_id = self.id;
        match self
            .connection
            .request_tx(tx_id, &Out::RollbackTx { tx_id })
            .await
            .map_err(Failure::into_error)?
        {
            In::TxRolledBack { .. } => Ok(()),
            other => Err(unexpected(&other).into_error()),
        }
    }
}

fn unexpected(frame: &In) -> Failure {
    Failure::Answer(ClientError::unexpected(format!(
        "{frame:?} on the control stream"
    )))
}
