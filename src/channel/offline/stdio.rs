//! A single local invoice per role. The host authenticates its peer and pins
//! the selected chain. No remote RPC, account balance, mining or key export.
use super::*;
use crate::pqsb::Key;
use bitcoin::consensus::encode::serialize_hex;
use glyphteck_delivery::{
    local,
    recovery::{SigningState, Store},
};

mod observer;
mod payee;
mod payer;
use observer::Observer;

const MAX_HEIGHT: u32 = 512;
const MAX_BLOCK_HEX: usize = 8_000_000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Payer,
    Payee,
}

impl Role {
    fn profile(self) -> &'static str {
        match self {
            Self::Payer => "invoice-payer",
            Self::Payee => "invoice-payee",
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Creation {
    Payer {},
    Payee { payments_sats: Vec<u64> },
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Create(Creation),
    Destination {
        session: String,
    },
    Issue {
        session: String,
    },
    Review(payer::Plan),
    Fund(Authorization),
    Send(Authorization),
    Accept {
        session: String,
        chain: Branch,
        invoice_id: String,
        packet: String,
    },
    Status {
        session: String,
        chain: Branch,
    },
    Claim {
        session: String,
        chain: Branch,
        invoice_id: String,
    },
    Refund(Authorization),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Authorization {
    session: String,
    chain: Branch,
    review_id: String,
}

#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Reply {
    Create {
        session: String,
    },
    Destination {
        script_pubkey: String,
    },
    Issue {
        issuer: String,
        invoice_id: String,
        invoice: String,
        payments_sats: Vec<u64>,
    },
    Review(payer::Review),
    Fund(Signed),
    Send {
        invoice_id: String,
        packet: String,
    },
    Accept(Status),
    Status(Status),
    #[serde(rename = "status")]
    PayerStatus {
        review_id: Option<String>,
        #[serde(flatten)]
        status: Status,
    },
    Claim(Signed),
    Refund(Signed),
}

#[derive(Serialize)]
struct Signed {
    txid: String,
    tx_hex: String,
}

impl Signed {
    fn new(tx: &Transaction) -> Self {
        Self {
            txid: tx.compute_txid().to_string(),
            tx_hex: serialize_hex(tx),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Branch {
    height: u32,
    tip: String,
    blocks: Vec<String>,
}

fn canonical_hex(text: &str) -> bool {
    !text.is_empty()
        && text.len().is_multiple_of(2)
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Branch {
    fn validate(&self) -> Result<()> {
        ensure!(
            (1..=MAX_HEIGHT).contains(&self.height)
                && self.blocks.len() == self.height as usize
                && self.tip.len() == 64
                && canonical_hex(&self.tip)
                && self.blocks.iter().map(String::len).sum::<usize>() <= MAX_BLOCK_HEX
                && self.blocks.iter().all(|raw| canonical_hex(raw)),
            "invalid local block prefix"
        );
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Destination,
    Issued,
    FundingPending,
    FundingUnconfirmed,
    Funded,
    ClaimReady,
    RefundReady,
    RefundRace,
    LockSpent,
    Paid,
    Refunded,
    Spent,
}

#[derive(Serialize)]
struct Status {
    state: State,
    invoice_id: Option<String>,
    confirmations: u32,
    available_sats: u64,
    blocks_before_refund: Option<u32>,
}

impl Status {
    fn new(state: State, invoice_id: Option<String>, blocks_before_refund: Option<u32>) -> Self {
        Self {
            state,
            invoice_id,
            confirmations: 0,
            available_sats: 0,
            blocks_before_refund,
        }
    }

    // An available output must also have a usable personal key on this device.
    fn observe_output(
        mut self,
        owner: &Backup,
        coin: &Coin,
        output: OutputState,
    ) -> Result<Self> {
        match output {
            OutputState::Available { confirmations } => {
                ensure!(confirmations > 0);
                let key = Key::restore(owner.clone())?;
                ensure!(
                    coin.output == pay(key.address(), coin.sats())
                        && owner.reopen()?.signing_state()? == SigningState::Unused,
                    "unavailable payout key"
                );
                self.confirmations = confirmations;
                self.available_sats = coin.sats();
            }
            OutputState::Spent(_) | OutputState::PendingSpend { .. } => self.state = State::Spent,
        }
        Ok(self)
    }
}

struct Participant {
    role: Role,
    bound: Option<[u8; 32]>,
    observer: Observer,
}

impl Participant {
    fn create(&mut self, request: Creation) -> Result<Reply> {
        ensure!(self.bound.is_none(), "already bound");
        let profile = self.role.profile();
        let id = match (self.role, request) {
            (Role::Payer, Creation::Payer {}) => Store::create_invoice(profile, payer::create)?,
            (Role::Payee, Creation::Payee { payments_sats }) => {
                glyphteck_invoice::channel_total(&payments_sats, glyphteck_invoice::MAX_PAYMENTS)
                    .map_err(anyhow::Error::msg)?;
                Store::create_invoice(profile, |store| payee::create(store, &payments_sats))?
            }
            _ => anyhow::bail!("wrong participant role"),
        };
        self.bound = Some(id);
        Ok(Reply::Create {
            session: hex::encode(id),
        })
    }

    fn open(
        &mut self,
        role: Role,
        session: &str,
        operation: impl FnOnce(&Store, &mut Observer) -> Result<Reply>,
    ) -> Result<Reply> {
        ensure!(role == self.role, "wrong participant role");
        ensure!(session.len() == 64 && canonical_hex(session), "invalid session");
        let mut id = [0; 32];
        hex::decode_to_slice(session, &mut id)?;
        ensure!(*self.bound.get_or_insert(id) == id, "session changed");
        Store::invoice(role.profile(), &id, |store| operation(store, &mut self.observer))
    }

    fn execute(&mut self, request: Request) -> Result<Reply> {
        match request {
            Request::Create(request) => self.create(request),
            Request::Destination { session } => {
                self.open(Role::Payer, &session, |store, _| payer::destination(store))
            }
            Request::Issue { session } => {
                self.open(Role::Payee, &session, |store, _| payee::issue(store))
            }
            Request::Review(plan) => self.open(Role::Payer, &plan.session, |store, observer| {
                plan.review(store, observer)
            }),
            Request::Fund(auth) => self.open(Role::Payer, &auth.session, |store, observer| {
                payer::fund(store, &auth, observer)
            }),
            Request::Send(auth) => self.open(Role::Payer, &auth.session, |store, observer| {
                observer.observe(&auth.chain, |node| payer::send(store, node, &auth.review_id))
            }),
            Request::Refund(auth) => self.open(Role::Payer, &auth.session, |store, observer| {
                observer.observe(&auth.chain, |node| payer::refund(store, node, &auth.review_id))
            }),
            Request::Accept {
                session,
                chain,
                invoice_id,
                packet,
            } => self.open(Role::Payee, &session, |store, observer| {
                observer.observe(&chain, |node| payee::accept(store, node, &invoice_id, &packet))
            }),
            Request::Claim {
                session,
                chain,
                invoice_id,
            } => self.open(Role::Payee, &session, |store, observer| {
                observer.observe(&chain, |node| payee::claim(store, node, &invoice_id))
            }),
            Request::Status { session, chain } => {
                let role = self.role;
                self.open(role, &session, |store, observer| {
                    observer.observe(&chain, |node| match role {
                        Role::Payer => payer::status(store, node),
                        Role::Payee => Ok(Reply::Status(payee::status(store, node)?)),
                    })
                })
            }
        }
    }
}

/// One role and one local session per pipe. Only create allocates a session.
/// The operator retains its locator before exposing any invoice or destination.
pub fn serve_invoice(role: &str) -> Result<()> {
    let role = match role {
        "payer" => Role::Payer,
        "payee" => Role::Payee,
        _ => anyhow::bail!("expected payer or payee"),
    };
    let mut participant = Participant {
        role,
        bound: None,
        observer: Observer::default(),
    };
    let result = local::serve_frames(|frame| {
        let request: Request = serde_json::from_slice(frame)?;
        Ok(serde_json::to_vec(&participant.execute(request)?)?)
    });
    result
        .and(participant.observer.stop())
        .map_err(|_| anyhow::anyhow!("local invoice operation declined"))
}
