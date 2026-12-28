//! Lossless transport of the pinned KoalaBear D4 binary FRI proof.
//! This is a codec, not a verifier. Unpack to the exact Plonky3 artifact
//! and always run the normal verifier with its independent statement.
//! Layout follows recursion/src/artifact/{assembly,native/{batch,fri,mmcs}}.
use crate::ledger::MAX_ENVELOPE_BYTES as LIMIT;
use anyhow::{Context, Result, ensure};
use std::borrow::Cow;

const HEADER: &[u8] = b"P3RCART\0\x02\x00\x02\x03\x01";
const REVISION: &[u8] = &[1, 0];
const PREFIX: usize = HEADER.len() + 4 + REVISION.len();

mod runs;

// Native scalars use little-endian u32s. Transport scalars use 31 bits.
// The pinned verifier checks field membership and the proof itself.

trait Source {
    fn take(&mut self, width: u32) -> Result<u32>;
    fn finish(&self) -> Result<()>;
}

trait Target: Default {
    fn put(&mut self, value: u32, width: u32) -> Result<()>;
}

#[derive(Default)]
struct Bits<'a> {
    input: &'a [u8],
    read: u64,
    left: u32,
}

impl<'a> Bits<'a> {
    fn new(bytes: &'a [u8]) -> Result<Self> {
        ensure!(bytes.len() <= LIMIT, "oversized proof");
        Ok(Self {
            input: bytes,
            ..Self::default()
        })
    }
}

impl Source for Bits<'_> {
    fn take(&mut self, width: u32) -> Result<u32> {
        while self.left < width {
            let (first, rest) = self.input.split_first().context("truncated proof")?;
            self.input = rest;
            self.read |= u64::from(*first) << self.left;
            self.left += 8;
        }
        let word = self.read & ((1_u64 << width) - 1);
        self.read >>= width;
        self.left -= width;
        Ok(word as u32)
    }

    fn finish(&self) -> Result<()> {
        ensure!(
            self.input.is_empty() && self.read == 0,
            "trailing proof bits"
        );
        Ok(())
    }
}

#[derive(Default)]
struct Buffer {
    output: Vec<u8>,
    write: u64,
    used: u32,
}

impl Buffer {
    fn bytes(mut self) -> Result<Vec<u8>> {
        if self.used != 0 {
            self.put(0, 8 - self.used)?;
        }
        Ok(self.output)
    }
}

impl Target for Buffer {
    fn put(&mut self, value: u32, width: u32) -> Result<()> {
        ensure!((u64::from(value) >> width) == 0, "invalid packed word");
        self.write |= u64::from(value) << self.used;
        self.used += width;
        while self.used >= 8 {
            ensure!(self.output.len() < LIMIT, "oversized proof");
            self.output.push(self.write as u8);
            self.write >>= 8;
            self.used -= 8;
        }
        Ok(())
    }
}

// One traversal defines the artifact for every transport. A column
// reader must obey exactly the same lengths and presence flags as a
// bit reader. An extra or missing word in either column is an error.
struct Codec<I, O> {
    input: I,
    output: O,
    packing: bool,
}

impl<I: Source, O: Target> Codec<I, O> {
    fn word(&mut self, native: u32, packed: u32) -> Result<u32> {
        let (from, to) = if self.packing {
            (native, packed)
        } else {
            (packed, native)
        };
        let value = self.input.take(from)?;
        self.output.put(value, to)?;
        Ok(value)
    }

    fn present(&mut self) -> Result<bool> {
        Ok(self.word(8, 1)? == 1)
    }

    fn len(&mut self) -> Result<usize> {
        let n = if self.packing {
            let n = self.input.take(32)?;
            self.output.put(n.min(255), 8)?;
            if n >= 255 {
                self.output.put(n, 32)?;
            }
            n
        } else {
            let short = self.input.take(8)?;
            let n = if short == 255 {
                let long = self.input.take(32)?;
                ensure!(long >= 255, "nonminimal proof length");
                long
            } else {
                short
            };
            self.output.put(n, 32)?;
            n
        };
        ensure!(n as usize <= LIMIT / 4, "oversized proof vector");
        Ok(n as usize)
    }

    fn fields(&mut self, count: usize) -> Result<()> {
        ensure!(count <= LIMIT / 4, "oversized field array");
        for _ in 0..count {
            self.word(32, 31)?;
        }
        Ok(())
    }

    fn vector(&mut self, lanes: usize) -> Result<()> {
        let n = self.len()?;
        self.fields(n * lanes)
    }

    fn batch(&mut self) -> Result<()> {
        self.vector(1)?; // public statement
        for _ in 0..2 {
            self.vector(8)?; // main, quotient
            if self.present()? {
                self.vector(8)?;
            } // permutation, random
        }
        for _ in 0..self.len()? {
            self.vector(4)?; // trace
            for _ in 0..3 {
                if self.present()? {
                    self.vector(4)?;
                }
            }
            for _ in 0..self.len()? {
                self.vector(4)?;
            } // quotient chunks
            if self.present()? {
                self.vector(4)?;
            }
            self.vector(4)?;
            self.vector(4)?;
        }
        self.fri()?;
        for _ in 0..self.len()? {
            if self.present()? {
                self.fields(4)?;
            }
        }
        for _ in 0..self.len()? {
            self.len()?;
        } // degrees
        if self.present()? {
            self.fields(1)?;
        }
        self.fields(1)
    }

    fn fri(&mut self) -> Result<()> {
        self.fields(1)?;
        for _ in 0..self.len()? {
            self.vector(8)?;
        }
        self.vector(1)?;
        for _ in 0..self.len()? {
            for _ in 0..self.len()? {
                for _ in 0..self.len()? {
                    self.vector(1)?;
                }
            }
            self.vector(8)?; // input multiproof
        }
        for _ in 0..self.len()? {
            for _ in 0..self.len()? {
                self.vector(4)?;
            }
            self.vector(8)?; // folding multiproof
        }
        self.vector(4)?;
        self.fields(1)
    }
}

fn pack<T: Target>(bytes: &[u8]) -> Result<T> {
    ensure!(bytes.len() <= LIMIT, "oversized proof");
    let after = bytes.strip_prefix(HEADER).context("wrong proof suite")?;
    let (size, rest) = after.split_first_chunk::<4>().context("short proof")?;
    ensure!(
        u32::from_le_bytes(*size) as usize == rest.len(),
        "wrong artifact size"
    );
    let raw = rest
        .strip_prefix(REVISION)
        .context("wrong proof revision")?;
    let mut codec = Codec {
        input: Bits::new(raw)?,
        output: T::default(),
        packing: true,
    };
    codec.batch()?;
    codec.input.finish()?;
    Ok(codec.output)
}

fn unpack(source: impl Source) -> Result<Vec<u8>> {
    let mut output = Buffer::default();
    output.output.extend_from_slice(HEADER);
    output.output.extend_from_slice(&[0; 4]);
    output.output.extend_from_slice(REVISION);
    let mut codec = Codec {
        input: source,
        output,
        packing: false,
    };
    codec.batch()?;
    codec.input.finish()?;
    let mut native = codec.output.bytes()?;
    let size = u32::try_from(native.len() - PREFIX + REVISION.len())?;
    native[HEADER.len()..HEADER.len() + 4].copy_from_slice(&size.to_le_bytes());
    Ok(native)
}

impl crate::agg::Root {
    pub fn encode(self, proof: Vec<u8>) -> Result<Vec<u8>> {
        match self {
            Self::Balanced => Ok(proof),
            Self::Compact => pack::<Buffer>(&proof)?.bytes(),
            Self::Dense => runs::encode(&proof),
        }
    }

    pub fn decode(self, bytes: &[u8]) -> Result<Cow<'_, [u8]>> {
        match self {
            Self::Balanced => Ok(Cow::Borrowed(bytes)),
            Self::Compact => Ok(Cow::Owned(unpack(Bits::new(bytes)?)?)),
            Self::Dense => Ok(Cow::Owned(runs::decode(bytes)?)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        StockRound, agg::Root, clearing::Transcript, ledger::Envelope, witness::WitnessPlan,
    };

    #[test]
    fn all_public_groups_have_one_lossless_encoding() -> Result<()> {
        let recording = StockRound::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/fixtures/regtest.json"
        ))?;
        let parts = WitnessPlan::from_recording(&recording)?;
        let history = Transcript::read(&parts)?;
        for group in history.envelopes() {
            let Envelope::AggBatch { proof, .. } = group else {
                anyhow::bail!("expected a batch")
            };
            for root in [Root::Compact, Root::Dense] {
                let mut packed = root.encode(proof.clone())?;
                ensure!(packed.len() < proof.len());
                assert_eq!(root.decode(&packed)?.as_ref(), proof);
                for cut in [0, 1, packed.len() / 2, packed.len() - 1] {
                    ensure!(root.decode(&packed[..cut]).is_err());
                }
                packed.push(0);
                ensure!(root.decode(&packed).is_err());
            }
        }
        for bytes in [&[255, 254, 0, 0, 0], &[255; 5]] {
            ensure!(Root::Compact.decode(bytes).is_err());
        }
        Ok(())
    }
}
