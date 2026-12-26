//! One public read owns its selector, outstanding provider request and selected inscription.
use super::bitcoin_data::{extract, Data, Entry, Filters, Record};
use super::bitcoin_script::Ordinal;

#[derive(Debug)]
pub struct Failure(glyphteck_effects::Fault);

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}
impl std::error::Error for Failure {}

impl std::ops::Deref for Failure {
    type Target = glyphteck_effects::Fault;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Failure {
    pub fn new(message: impl Into<String>) -> Self {
        Self(glyphteck_effects::Fault::new(message))
    }
    pub fn coded(code: &'static str, message: &str) -> Self {
        Self(glyphteck_effects::Fault::coded(code, message))
    }
    pub fn data(message: &str) -> Self {
        Self::coded("bitcoin/data", message)
    }
    pub fn decoder_bytes() -> Self {
        Self::coded(
            "bitcoin/content-encoding",
            "bitcoin content decoder returned invalid bytes",
        )
    }
}
pub type Result<T> = std::result::Result<T, Failure>;

pub fn valid_hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub enum Selector {
    Tx(String),
    Inscription(String, usize),
    Block(String),
    Height(u32),
}
pub fn inscription(id: &str) -> Option<Selector> {
    let (hash, suffix) = id.split_once('i')?;
    if !valid_hash(hash)
        || suffix.is_empty()
        || suffix.len() > 1 && suffix.starts_with('0')
        || !suffix.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some(Selector::Inscription(
        hash.into(),
        suffix.parse::<u32>().ok()? as usize,
    ))
}

#[derive(Debug, PartialEq)]
pub enum Phase {
    Identity,
    Height,
    Transaction(String),
    Block(String),
    Delegate(String, usize),
    Decode,
    ConfirmHeight,
    ConfirmIdentity,
    Done,
}

pub struct Resolution {
    pub source: Entry,
    pub delegate: Option<Entry>,
}
impl Resolution {
    pub fn content(&self) -> &Ordinal {
        let Record::Ordinal(ord) = &self.delegate.as_ref().unwrap_or(&self.source).record else {
            unreachable!()
        };
        ord
    }
    pub fn encoding(&self) -> Result<Option<&str>> {
        self.content()
            .value(9)
            .map(std::str::from_utf8)
            .transpose()
            .map_err(|_| {
                Failure::coded(
                    "bitcoin/content-encoding",
                    "bitcoin content encoding must be utf-8",
                )
            })
    }
}
pub enum Outcome {
    Raw(Data),
    Resolved(Resolution),
}

pub struct Read {
    pub selector: Selector,
    pub filters: Filters,
    pub network: String,
    pub phase: Phase,
    pub outcome: Option<Outcome>,
    block_hash: Option<String>,
}

impl Read {
    pub fn new(
        selector: Selector,
        network: String,
        filters: Filters,
        has_decoder: bool,
    ) -> Result<Self> {
        if matches!(selector, Selector::Inscription(..)) {
            if !filters.ordinals {
                return Err(Failure::new("inscription lookup requires ordinals"));
            }
            if !has_decoder {
                return Err(Failure::coded(
                    "bitcoin/content-decoder-required",
                    "bitcoin content decoder required",
                ));
            }
        }
        Ok(Self {
            selector,
            network,
            filters,
            phase: Phase::Identity,
            outcome: None,
            block_hash: None,
        })
    }
    pub fn start(&mut self) {
        self.phase = match &self.selector {
            Selector::Tx(id) | Selector::Inscription(id, _) => Phase::Transaction(id.clone()),
            Selector::Height(_) => Phase::Height,
            Selector::Block(id) => Phase::Block(id.clone()),
        };
    }
    pub fn height_hash(&mut self, hash: Option<String>) -> Result<()> {
        if self.phase == Phase::ConfirmHeight {
            if hash != self.block_hash {
                return Err(Failure::new("bitcoin block height changed during read"));
            }
            self.phase = Phase::ConfirmIdentity;
        } else {
            let hash = hash.ok_or_else(|| Failure::new("bitcoin data source hash changed"))?;
            self.block_hash = Some(hash.clone());
            self.phase = Phase::Block(hash);
        }
        Ok(())
    }
    pub fn wire(&mut self, bytes: &[u8]) -> Result<()> {
        let (block, expected) = match &self.phase {
            Phase::Block(id) => (true, id),
            Phase::Transaction(id) | Phase::Delegate(id, _) => (false, id),
            _ => unreachable!(),
        };
        let ordinals = Filters::ordinals();
        let resolving = matches!(self.selector, Selector::Inscription(..));
        let mut result = extract(
            bytes,
            block,
            if resolving { &ordinals } else { &self.filters },
        )
        .map_err(Failure::data)?;
        if result.id != *expected {
            return Err(Failure::new("bitcoin data source hash changed"));
        }
        if let Selector::Inscription(_, source_index) = self.selector {
            let mut take = |index: usize| {
                let position = result
                    .entries
                    .iter()
                    .position(|entry| entry.index == index)
                    .ok_or_else(|| {
                        Failure::coded(
                            "bitcoin/inscription-not-found",
                            "bitcoin inscription not found",
                        )
                    })?;
                Ok::<_, Failure>(result.entries.swap_remove(position))
            };
            if let Phase::Delegate(_, index) = self.phase {
                let delegate = take(index)?;
                let Some(Outcome::Resolved(resolution)) = self.outcome.as_mut() else {
                    unreachable!()
                };
                resolution.delegate = Some(delegate);
            } else {
                let source = take(source_index)?;
                let Record::Ordinal(ord) = &source.record else {
                    unreachable!()
                };
                let target = ord.delegate();
                let mut resolution = Resolution {
                    source,
                    delegate: None,
                };
                if let Some(target) = target {
                    let index = target.index as usize;
                    if target.txid != result.id {
                        self.outcome = Some(Outcome::Resolved(resolution));
                        self.phase = Phase::Delegate(target.txid, index);
                        return Ok(());
                    }
                    if index != source_index {
                        resolution.delegate = Some(take(index)?);
                    }
                }
                self.outcome = Some(Outcome::Resolved(resolution));
            }
            if self.resolution().content().body.is_none() {
                return Err(Failure::coded(
                    "bitcoin/inscription-body-missing",
                    "bitcoin inscription body missing",
                ));
            }
            self.resolution().encoding()?;
            self.phase = Phase::Decode;
        } else {
            self.outcome = Some(Outcome::Raw(result));
            self.phase = if matches!(self.selector, Selector::Height(_)) {
                Phase::ConfirmHeight
            } else {
                Phase::ConfirmIdentity
            };
        }
        Ok(())
    }
    pub fn resolution(&self) -> &Resolution {
        match self.outcome.as_ref() {
            Some(Outcome::Resolved(value)) => value,
            _ => unreachable!(),
        }
    }
    pub fn decoded(&mut self, bytes: bool) -> Result<()> {
        if !bytes {
            return Err(Failure::decoder_bytes());
        }
        self.phase = Phase::ConfirmIdentity;
        Ok(())
    }
    pub fn confirm(&mut self, same_identity: bool) -> Result<()> {
        if !same_identity {
            return Err(Failure::new("bitcoin data chain changed"));
        }
        self.phase = Phase::Done;
        Ok(())
    }
}
