//! Length-delimited Bitcoin wire framing. All script and witness slices borrow the admitted wire.
use sha2::{Digest, Sha256};

pub const MAX_BYTES: usize = 4_000_000;
pub const MAX_ITEMS: usize = 100_000;
const MAX_MONEY: u64 = 2_100_000_000_000_000;
type Hash = [u8; 32];
pub type Result<T> = std::result::Result<T, &'static str>;

fn hash(parts: &[&[u8]]) -> Hash {
    let mut digest = Sha256::new();
    for part in parts {
        digest.update(part);
    }
    Sha256::digest(digest.finalize()).into()
}

pub fn displayed_hash(hash: &[u8]) -> String {
    use std::fmt::Write;
    let mut id = String::with_capacity(hash.len() * 2);
    for byte in hash.iter().rev() {
        write!(id, "{byte:02x}").unwrap();
    }
    id
}

struct Cursor<'a> {
    rest: &'a [u8],
    items: usize,
}
impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (bytes, rest) = self
            .rest
            .split_at_checked(n)
            .ok_or("truncated bitcoin transaction")?;
        self.rest = rest;
        Ok(bytes)
    }
    fn compact(&mut self) -> Result<u64> {
        const EOF: &str = "Reader(): readByte: Unexpected end of buffer";
        let prefix = self.take(1).map_err(|_| EOF)?[0];
        let (width, minimum, error) = match prefix {
            253 => (2, 253, "Reader(): Wrong CompactSize(16)"),
            254 => (4, 0x10000, "Reader(): Wrong CompactSize(32)"),
            255 => (8, 0x100000000, "Reader(): Wrong CompactSize(64)"),
            n => return Ok(n as u64),
        };
        let mut bytes = [0; 8];
        bytes[..width].copy_from_slice(self.take(width).map_err(|_| EOF)?);
        let n = u64::from_le_bytes(bytes);
        if n < minimum {
            return Err(error);
        }
        Ok(n)
    }
    fn length(&mut self) -> Result<usize> {
        let n = self.compact()?;
        if n > MAX_BYTES as u64 {
            return Err("bitcoin transaction field length exceeds limit");
        }
        Ok(n as usize)
    }
    fn count(&mut self) -> Result<usize> {
        let n = self.length()?;
        self.items += n;
        if self.items > MAX_ITEMS {
            return Err("bitcoin data item limit exceeded");
        }
        Ok(n)
    }
    fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.length()?;
        self.take(n)
    }
}

pub struct Input<'a> {
    pub prevout: &'a [u8],
    pub script: &'a [u8],
    pub sequence: &'a [u8],
    pub witness: Vec<&'a [u8]>,
}
pub struct Transaction<'a> {
    pub version: &'a [u8],
    pub lock: &'a [u8],
    pub inputs: Vec<Input<'a>>,
    wire: &'a [u8],
    hash: Hash,
    pub weight: usize,
    pub coinbase: bool,
    witness: bool,
    reserved: Option<&'a [u8]>,
    pub scripts: Vec<(usize, &'a [u8])>,
    pub outputs: Vec<(u64, &'a [u8])>,
}
impl Transaction<'_> {
    pub fn witness_id(&self) -> String {
        displayed_hash(&hash(&[self.wire]))
    }
    pub fn txid(&self) -> String {
        displayed_hash(&self.hash)
    }
}

pub fn transaction(wire: &[u8], trailing: bool) -> Result<Transaction<'_>> {
    parse(wire, trailing, false)
}

pub fn spending_transaction(wire: &[u8]) -> Result<Transaction<'_>> {
    parse(wire, false, true)
}

fn parse(wire: &[u8], trailing: bool, capture: bool) -> Result<Transaction<'_>> {
    let mut r = Cursor {
        rest: wire,
        items: 0,
    };
    let version = r.take(4)?;
    let witness = r.rest.starts_with(&[0, 1]);
    if witness {
        r.take(2)?;
    }
    let base = r.rest;
    let inputs = r.count()?;
    if inputs == 0 {
        return Err("bitcoin transaction inputs required");
    }
    let mut observed = Vec::new();
    let mut coinbase = false;
    for _ in 0..inputs {
        let prevout = r.take(36)?;
        coinbase = inputs == 1 && prevout[..32] == [0; 32] && prevout[32..] == [255; 4];
        let script = r.bytes()?;
        let sequence = r.take(4)?;
        if capture {
            observed.push(Input {
                prevout,
                script,
                sequence,
                witness: Vec::new(),
            });
        }
    }
    let count = r.count()?;
    if count == 0 {
        return Err("bitcoin transaction outputs required");
    }
    let mut outputs = Vec::new();
    let mut total = 0u64;
    for _ in 0..count {
        let amount = u64::from_le_bytes(r.take(8)?.try_into().unwrap());
        total = total.saturating_add(amount);
        outputs.push((amount, r.bytes()?));
    }
    let base = &base[..base.len() - r.rest.len()];
    let mut scripts = Vec::new();
    let mut reserved = None;
    let mut has_stack = false;
    if witness {
        // Parse every stack even when the caller only wants the transaction id.
        let mut captured = observed.iter_mut();
        for i in 0..inputs {
            let mut input = captured.next();
            let count = r.count()?;
            has_stack |= count != 0;
            // Only the last three elements can select an unversioned tapscript (with optional annex).
            let mut tail = [None; 3];
            for _ in 0..count {
                let element = r.bytes()?;
                if let Some(input) = &mut input {
                    input.witness.push(element);
                }
                tail = [tail[1], tail[2], Some(element)];
            }
            if coinbase && count == 1 {
                reserved = tail[2];
            }
            let annex = tail[2].is_some_and(|v| v.first() == Some(&0x50));
            if let Some(script) = tail[if annex { 0 } else { 1 }] {
                scripts.push((i, script));
            }
        }
    }
    let lock = r.take(4)?;
    if !trailing && !r.rest.is_empty() {
        return Err("bitcoin transaction framing mismatch");
    }
    if witness && !has_stack {
        return Err("Segwit flag with only empty witness fields");
    }
    let wire = &wire[..wire.len() - r.rest.len()];
    let weight = (8 + base.len()) * 3 + wire.len();
    if weight > MAX_BYTES {
        return Err("bitcoin transaction weight limit exceeded");
    }
    if total > MAX_MONEY {
        return Err("bitcoin transaction output value exceeds money range");
    }
    Ok(Transaction {
        wire,
        version,
        lock,
        inputs: observed,
        hash: hash(&[version, base, lock]),
        weight,
        coinbase,
        witness,
        reserved,
        scripts,
        outputs,
    })
}

fn merkle(mut nodes: Vec<Hash>, reject_mutations: bool) -> Result<Hash> {
    while nodes.len() > 1 {
        for i in (0..nodes.len()).step_by(2) {
            let left = nodes[i];
            let right = nodes.get(i + 1);
            if reject_mutations && right == Some(&left) {
                return Err("mutated bitcoin merkle tree");
            }
            nodes[i / 2] = hash(&[&left, right.unwrap_or(&left)]);
        }
        nodes.truncate(nodes.len().div_ceil(2));
    }
    Ok(nodes[0])
}

pub fn header_hash(header: &[u8]) -> Result<String> {
    if header.len() != 80 {
        return Err("invalid bitcoin block header");
    }
    Ok(displayed_hash(&hash(&[header])))
}

pub fn block(wire: &[u8]) -> Result<(String, Vec<Transaction<'_>>)> {
    if wire.len() < 81 {
        return Err("bitcoin block header and transactions required");
    }
    let mut r = Cursor {
        rest: &wire[80..],
        items: 0,
    };
    let count = r.compact()?;
    if !(1..=MAX_ITEMS as u64).contains(&count) {
        return Err("bitcoin block transaction count exceeds limit");
    }
    let mut weight = (wire.len() - r.rest.len()) * 4;
    let mut transactions = Vec::new();
    for _ in 0..count {
        let tx = transaction(r.rest, true)?;
        r.take(tx.wire.len())?;
        weight += tx.weight;
        transactions.push(tx);
    }
    if !r.rest.is_empty() || weight > MAX_BYTES {
        return Err("bitcoin block framing or weight mismatch");
    }
    let first = &transactions[0];
    if !first.coinbase || transactions[1..].iter().any(|tx| tx.coinbase) {
        return Err("bitcoin block coinbase placement mismatch");
    }
    if merkle(transactions.iter().map(|tx| tx.hash).collect(), true)? != wire[36..68] {
        return Err("bitcoin block merkle root mismatch");
    }
    let commitment = first
        .outputs
        .iter()
        .rev()
        .map(|(_, script)| script)
        .find(|s| s.len() >= 38 && s.starts_with(&[0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed]));
    if let Some(script) = commitment {
        let reserved = first
            .reserved
            .filter(|v| v.len() == 32)
            .ok_or("bitcoin block witness reserved value mismatch")?;
        let leaves = std::iter::once([0; 32])
            .chain(transactions[1..].iter().map(|tx| hash(&[tx.wire])))
            .collect();
        if hash(&[&merkle(leaves, false)?, reserved]) != script[6..38] {
            return Err("bitcoin block witness commitment mismatch");
        }
    } else if transactions.iter().any(|tx| tx.witness) {
        return Err("bitcoin block witness commitment missing");
    }
    Ok((header_hash(&wire[..80])?, transactions))
}
