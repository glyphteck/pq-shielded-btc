//! ord 0.29.1 instruction/envelope grammar. A bad push invalidates the entire tapscript.
use super::bitcoin_wire::{displayed_hash, Result, MAX_ITEMS};
use std::collections::HashSet;
use zeroize::Zeroizing;

pub type Bytes = Zeroizing<Vec<u8>>;
pub fn joined<'a>(chunks: impl Iterator<Item = &'a [u8]> + Clone) -> Bytes {
    let mut result = Bytes::new(Vec::with_capacity(chunks.clone().map(<[u8]>::len).sum()));
    for chunk in chunks {
        result.extend_from_slice(chunk);
    }
    result
}
pub const MAX_ENTRIES: usize = 10_000;
const ENTRY_LIMIT: &str = "bitcoin data entry limit exceeded";

#[derive(PartialEq, Clone, Copy)]
enum Instruction<'a> {
    Push(&'a [u8]),
    Op(u8),
}

struct Instructions<'a>(&'a [u8]);
impl<'a> Iterator for Instructions<'a> {
    type Item = Result<Instruction<'a>>;
    fn next(&mut self) -> Option<Self::Item> {
        let (&op, rest) = self.0.split_first()?;
        self.0 = rest;
        let size = match op {
            0..=75 => op as usize,
            76..=78 => {
                let width = 1 << (op - 76);
                let Some((len, rest)) = self.0.split_at_checked(width) else {
                    return Some(Err("truncated bitcoin script push length"));
                };
                self.0 = rest;
                let mut size = [0; 4];
                size[..width].copy_from_slice(len);
                u32::from_le_bytes(size) as usize
            }
            _ => return Some(Ok(Instruction::Op(op))),
        };
        let Some((bytes, rest)) = self.0.split_at_checked(size) else {
            return Some(Err("truncated bitcoin script push"));
        };
        self.0 = rest;
        Some(Ok(Instruction::Push(bytes)))
    }
}

pub struct Reference {
    pub txid: String,
    pub index: u32,
}
impl std::fmt::Display for Reference {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "{}i{}", self.txid, self.index)
    }
}

pub fn reference(bytes: &[u8]) -> Option<Reference> {
    if !(32..=36).contains(&bytes.len()) {
        return None;
    }
    let suffix = &bytes[32..];
    if suffix.len() != 4 && suffix.last() == Some(&0) {
        return None;
    }
    let mut index = [0; 4];
    index[..suffix.len()].copy_from_slice(suffix);
    Some(Reference {
        txid: displayed_hash(&bytes[..32]),
        index: u32::from_le_bytes(index),
    })
}

pub fn pointer(bytes: &[u8]) -> Option<String> {
    if bytes.iter().skip(8).any(|b| *b != 0) {
        return None;
    }
    let n = bytes.len().min(8);
    let mut value = [0; 8];
    value[..n].copy_from_slice(&bytes[..n]);
    Some(u64::from_le_bytes(value).to_string())
}

pub struct Ordinal {
    pub input: usize,
    pub offset: usize,
    pub fields: Vec<(Bytes, Bytes)>,
    pub body: Option<Vec<Bytes>>,
    pub duplicate: bool,
    pub incomplete: bool,
    pub unknown_even: bool,
    pub pushnum: bool,
    pub stutter: bool,
}

impl Ordinal {
    fn new(input: usize, offset: usize, payload: &[&[u8]], pushnum: bool, stutter: bool) -> Self {
        let end = payload
            .iter()
            .step_by(2)
            .position(|p| p.is_empty())
            .map_or(payload.len(), |i| i * 2);
        let mut seen = HashSet::new();
        let mut duplicate = false;
        let mut unknown_even = false;
        let fields = payload[..end]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let repeated = !seen.insert(pair[0]);
                duplicate |= repeated;
                // Pointer (tag 2) is the only recognized even tag and consumes just its first occurrence.
                unknown_even |= pair[0][0] % 2 == 0 && (pair[0] != [2] || repeated);
                (Bytes::new(pair[0].to_vec()), Bytes::new(pair[1].to_vec()))
            })
            .collect();
        let body = payload
            .get(end + 1..)
            .map(|chunks| chunks.iter().map(|v| Bytes::new(v.to_vec())).collect());
        Self {
            input,
            offset,
            fields,
            body,
            duplicate,
            incomplete: end % 2 != 0,
            unknown_even,
            pushnum,
            stutter,
        }
    }
    pub fn values(&self, tag: u8) -> impl Iterator<Item = &[u8]> + Clone {
        self.fields
            .iter()
            .filter(move |(key, _)| key.as_slice() == [tag])
            .map(|(_, v)| v.as_slice())
    }
    pub fn value(&self, tag: u8) -> Option<&[u8]> {
        self.values(tag).next()
    }
    pub fn text(&self, tag: u8) -> Option<&str> {
        std::str::from_utf8(self.value(tag)?).ok()
    }
    pub fn body_bytes(&self) -> Option<Bytes> {
        Some(joined(self.body.as_ref()?.iter().map(|v| v.as_slice())))
    }
    pub fn pointer(&self) -> Option<String> {
        pointer(self.value(2)?)
    }
    pub fn delegate(&self) -> Option<Reference> {
        reference(self.value(11)?)
    }
    pub fn resolved_type(&self) -> &str {
        self.text(1)
            .filter(|s| !s.bytes().any(|b| (b < 32 && b != 9) || b == 127))
            .unwrap_or("application/octet-stream")
    }
}

pub fn envelopes(script: &[u8], input: usize) -> Result<Vec<Ordinal>> {
    use Instruction::*;
    const NUMBERS: [u8; 17] = [129, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    let mut reader = Instructions(script).peekable();
    let mut entries = Vec::new();
    let mut stutter = false;
    while let Some(instruction) = reader.next() {
        let Ok(instruction) = instruction else {
            return Ok(Vec::new());
        };
        if instruction != Push(&[]) {
            continue;
        }
        if reader.next_if_eq(&Ok(Op(0x63))).is_none()
            || reader.next_if_eq(&Ok(Push(b"ord"))).is_none()
        {
            stutter = reader.peek() == Some(&Ok(Push(&[])));
            continue;
        }
        let mut payload = Vec::new();
        let mut pushnum = false;
        loop {
            match reader.next() {
                Some(Ok(Op(0x68))) => {
                    if entries.len() >= MAX_ENTRIES {
                        return Err(ENTRY_LIMIT);
                    }
                    entries.push(Ordinal::new(
                        input,
                        entries.len(),
                        &payload,
                        pushnum,
                        stutter,
                    ));
                    break;
                }
                Some(Ok(Push(bytes))) => payload.push(bytes),
                Some(Ok(Op(op @ (0x4f | 0x51..=0x60)))) => {
                    let i = op.saturating_sub(0x50) as usize;
                    pushnum = true;
                    payload.push(&NUMBERS[i..=i]);
                }
                Some(Err(_)) => return Ok(Vec::new()),
                _ => {
                    stutter = false;
                    break;
                }
            }
            if payload.len() > MAX_ITEMS {
                return Err("bitcoin data item limit exceeded");
            }
        }
    }
    Ok(entries)
}

pub struct OpReturn {
    pub script: Bytes,
    pub chunks: Vec<Bytes>,
    pub push_only: bool,
    pub malformed: bool,
}
pub fn op_return(script: &[u8]) -> Result<OpReturn> {
    let mut record = OpReturn {
        script: Bytes::new(script.to_vec()),
        chunks: Vec::new(),
        push_only: true,
        malformed: false,
    };
    for instruction in Instructions(&script[1..]) {
        match instruction {
            Ok(Instruction::Push(bytes)) => {
                if record.chunks.len() >= MAX_ITEMS {
                    return Err("bitcoin data item limit exceeded");
                }
                record.chunks.push(Bytes::new(bytes.to_vec()));
            }
            Ok(Instruction::Op(_)) => record.push_only = false,
            Err(_) => {
                record.malformed = true;
                break;
            }
        }
    }
    Ok(record)
}
