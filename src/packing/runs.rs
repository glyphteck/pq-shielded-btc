//! Optional lossless column coding of a public aggregate. All scalars
//! remain verbatim or reference previously decoded scalars in the same
//! proof. No external dictionary, prior transcript or wallet state.
use super::{Bits, Buffer, LIMIT, Source, Target, pack, unpack};
use anyhow::{Context, Result, bail, ensure};
use std::{collections::HashMap, vec::IntoIter};

// Maximum number of native 32-bit words in one artifact. The parent
// decoder independently enforces the limit on the complete output.
const WORDS: usize = LIMIT / 4;

#[derive(Default)]
struct Columns<T> {
    controls: T,
    scalars: T,
}

impl<T> Columns<T> {
    fn lane(&mut self, width: u32) -> &mut T {
        if width == 31 {
            &mut self.scalars
        } else {
            &mut self.controls
        }
    }
}

impl Target for Columns<Vec<u32>> {
    fn put(&mut self, value: u32, width: u32) -> Result<()> {
        let values = self.lane(width);
        ensure!(
            values.len() < WORDS && u64::from(value) >> width == 0,
            "invalid proof word"
        );
        values.push(value);
        Ok(())
    }
}

impl Source for Columns<IntoIter<u32>> {
    fn take(&mut self, width: u32) -> Result<u32> {
        let value = self.lane(width).next().context("truncated column")?;
        ensure!(u64::from(value) >> width == 0, "wrong proof word width");
        Ok(value)
    }

    fn finish(&self) -> Result<()> {
        ensure!(
            self.controls.len() == 0 && self.scalars.len() == 0,
            "unused column data"
        );
        Ok(())
    }
}

fn number(out: &mut Buffer, mut n: usize) -> Result<()> {
    ensure!(n <= WORDS, "oversized count");
    while n >= 128 {
        out.put((n as u32 & 127) | 128, 8)?;
        n >>= 7;
    }
    out.put(n as u32, 8)
}

fn read_number(input: &mut Bits<'_>) -> Result<usize> {
    let mut value = 0;
    for shift in [0, 7, 14] {
        let byte = input.take(8)? as usize;
        value |= (byte & 127) << shift;
        if byte < 128 {
            ensure!(value <= WORDS && (shift == 0 || byte != 0), "invalid count");
            return Ok(value);
        }
    }
    bail!("oversized count")
}

#[derive(Clone, Copy)]
enum Lane {
    Controls,
    Scalars,
}

impl Lane {
    fn literals(self, out: &mut Buffer, slice: &[u32]) -> Result<()> {
        number(out, slice.len())?;
        for &value in slice {
            match self {
                Self::Controls => number(out, value as usize)?,
                Self::Scalars => out.put(value, 31)?,
            }
        }
        Ok(())
    }

    // Greedy longest run at the latest occurrence of the current word.
    // The map is never iterated. Wire bytes do not depend on a hash seed.
    fn write(self, out: &mut Buffer, words: &[u32]) -> Result<()> {
        number(out, words.len())?;
        let minimum = match self {
            Self::Controls => 5,
            Self::Scalars => 2,
        };
        let mut last = HashMap::<u32, usize>::new();
        let mut start = 0;
        let mut i = 0;
        while i < words.len() {
            if let Some(&previous) = last.get(&words[i]) {
                let n = words[i..]
                    .iter()
                    .zip(&words[previous..])
                    .take_while(|(a, b)| a == b)
                    .count();
                if n >= minimum {
                    self.literals(out, &words[start..i])?;
                    number(out, i - previous)?;
                    number(out, n)?;
                    for (j, &value) in words[i..i + n].iter().enumerate() {
                        last.insert(value, i + j);
                    }
                    i += n;
                    start = i;
                    continue;
                }
            }
            last.insert(words[i], i);
            i += 1;
        }
        if start < words.len() {
            self.literals(out, &words[start..])?;
        }
        Ok(())
    }

    fn read(self, input: &mut Bits<'_>) -> Result<Vec<u32>> {
        let size = read_number(input)?;
        let mut words = Vec::new();
        while words.len() < size {
            let n = read_number(input)?;
            ensure!(n <= size - words.len(), "bad literal count");
            for _ in 0..n {
                words.push(match self {
                    Self::Controls => u32::try_from(read_number(input)?)?,
                    Self::Scalars => input.take(31)?,
                });
            }
            if words.len() == size {
                break;
            }
            let distance = read_number(input)?;
            let count = read_number(input)?;
            ensure!(
                (1..=words.len()).contains(&distance) && (1..=size - words.len()).contains(&count),
                "bad copy bounds"
            );
            for _ in 0..count {
                words.push(words[words.len() - distance]);
            }
        }
        Ok(words)
    }
}

pub(super) fn encode(native: &[u8]) -> Result<Vec<u8>> {
    let columns = pack::<Columns<Vec<u32>>>(native)?;
    let mut out = Buffer::default();
    Lane::Controls.write(&mut out, &columns.controls)?;
    Lane::Scalars.write(&mut out, &columns.scalars)?;
    out.bytes()
}

pub(super) fn decode(raw: &[u8]) -> Result<Vec<u8>> {
    let mut bits = Bits::new(raw)?;
    let controls = Lane::Controls.read(&mut bits)?.into_iter();
    let scalars = Lane::Scalars.read(&mut bits)?.into_iter();
    bits.finish()?;
    let native = unpack(Columns { controls, scalars })?;
    // The commitment to the next state includes the exact wire bytes.
    // Require a unique choice of literals, copy locations and lengths.
    ensure!(encode(&native)? == raw, "noncanonical dictionary encoding");
    Ok(native)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_columns_cross_byte_boundaries() -> Result<()> {
        let mut out = Buffer::default();
        let controls = [1, 0, 1, 255, 4096, 1, 0, 1, 255, 4096];
        let values = [0, 1, 0, 1, 0, 1, 0, 1, 0x7fff_ffff, 0, 0, 0, 0];
        Lane::Controls.write(&mut out, &controls)?;
        Lane::Scalars.write(&mut out, &values)?;
        let raw = out.bytes()?;
        let mut bits = Bits::new(&raw)?;
        ensure!(Lane::Controls.read(&mut bits)? == controls);
        ensure!(Lane::Scalars.read(&mut bits)? == values);
        bits.finish()?;
        Ok(())
    }

    #[test]
    fn lengths_and_backward_references_are_bounded() -> Result<()> {
        for raw in [
            &[0x80, 0][..],
            &[0xff, 0xff, 0x7f],
            &[0x80, 0x80, 0x80, 0],
            &[1, 2],
            &[1, 0, 0, 1],
            &[2, 1, 0, 2, 1],
            &[2, 1, 0, 1, 2],
            &[2, 1, 0, 1, 0],
        ] {
            ensure!(Lane::Controls.read(&mut Bits::new(raw)?).is_err());
        }
        Ok(())
    }
}
