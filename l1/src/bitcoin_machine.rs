//! A command runs to its next I/O boundary. Storage retries reapply the same
//! pure transition to the actual CAS candidate, without replaying any I/O.
use crate::bitcoin_read::{Failure, Result};
use crate::bitcoin_types::Command;
use glyphteck_effects::{Machine as Runner, Step as Boundary, StepError};
use serde_json::{json, Value};
use std::{cell::RefCell, rc::Rc};

type Mutation = Box<dyn Fn(Value, u64) -> Result<Value>>;
type PendingMutation = Rc<RefCell<Option<Mutation>>>;

pub struct Host {
    io: glyphteck_effects::Host<Value, Value>,
    mutation: PendingMutation,
}
impl Host {
    pub async fn call(&self, method: &str, args: Value) -> Value {
        self.io.call(json!({"method":method,"args":args})).await
    }
    pub async fn read(&self) -> Value {
        self.call("read", json!([])).await
    }
    pub async fn update(
        &self,
        revision: Option<u64>,
        change: impl Fn(Value) -> Result<Value> + 'static,
    ) -> Value {
        self.update_at(revision, move |s, _| change(s)).await
    }
    pub async fn update_at(
        &self,
        revision: Option<u64>,
        change: impl Fn(Value, u64) -> Result<Value> + 'static,
    ) -> Value {
        *self.mutation.borrow_mut() = Some(Box::new(change));
        let options = revision
            .map(|r| json!({"expectedRevision":r}))
            .unwrap_or(json!({}));
        let state = self.call("update", json!([options])).await;
        *self.mutation.borrow_mut() = None;
        state
    }
}

pub(crate) enum Step {
    Request(Value),
    Done(Value),
    Inscriptions(crate::bitcoin_discovery::InscriptionList),
}

pub struct Machine {
    mutation: PendingMutation,
    task: Runner<Value, Value, Result<Step>>,
}
impl Machine {
    pub fn new(command: String, input: Value) -> Self {
        Self::start(Command::parse(&command), input)
    }
    pub(crate) fn start(command: Command, input: Value) -> Self {
        let mutation = PendingMutation::default();
        let pending = mutation.clone();
        let task = Runner::new(move |io| async move {
            let io = Host {
                io,
                mutation: pending,
            };
            let result = match command {
                Command::PaymentCandidates
                | Command::PaymentPrepare
                | Command::TransferPrepare
                | Command::PaymentSign
                | Command::PaymentVerify => crate::bitcoin_payment::run(&io, command, &input).await,
                Command::RevealPrepare
                | Command::RevealSign
                | Command::RevealVerify
                | Command::RevealFunding => {
                    crate::bitcoin_publication::run(&io, command, &input).await
                }
                cmd if cmd.escrow() => crate::bitcoin_escrow::run(&io, cmd, &input).await,
                Command::FundEscrow
                | Command::PreparePayment
                | Command::PreparePublication
                | Command::PrepareInscriptionTransfer
                | Command::SendPayment
                | Command::Publish
                | Command::SendInscriptionTransfer
                | Command::Resume
                | Command::Operation
                | Command::Operations
                | Command::CancelOperation => {
                    crate::bitcoin_journal::run(&io, command, &input).await
                }
                Command::CoreBroadcast => {
                    crate::bitcoin_provider::core_broadcast(&io, &input).await
                }
                Command::OrdinalCoverage => crate::bitcoin_ordinals::coverage(&io, &input).await,
                _ => return crate::bitcoin_inventory::run(&io, command, input).await,
            }?;
            Ok(Step::Done(result))
        });
        Self { mutation, task }
    }
    pub(crate) fn step(&mut self, response: Option<Value>) -> Result<Step> {
        match self.task.step(response) {
            Ok(Boundary::Request(value)) => Ok(Step::Request(value)),
            Ok(Boundary::Done(result)) => result,
            Err(StepError::Complete) => Err(Failure::new("bitcoin inventory command complete")),
            Err(StepError::MissingRequest) => Err(Failure::new("missing bitcoin request")),
        }
    }
    pub fn next(&mut self, response: Option<Value>) -> Result<Value> {
        let result = match self.step(response)? {
            Step::Request(request) => return Ok(request),
            Step::Done(value) => value,
            Step::Inscriptions(list) => list.into_value(),
        };
        Ok(json!({"method":"done","value":result}))
    }
    pub fn mutate(&self, state: Value) -> Result<Value> {
        self.mutate_at(state, 0)
    }
    pub fn mutate_at(&self, state: Value, now: u64) -> Result<Value> {
        let mutation = self.mutation.borrow();
        (mutation
            .as_ref()
            .ok_or_else(|| Failure::new("no bitcoin mutation requested"))?)(state, now)
    }
}
