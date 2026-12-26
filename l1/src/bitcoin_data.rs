use super::bitcoin_script::{envelopes, op_return, Bytes, OpReturn, Ordinal, MAX_ENTRIES};
use super::bitcoin_wire::{self as wire, Result, Transaction, MAX_BYTES};

pub struct Filters {
    pub ordinals: bool,
    pub op_return: bool,
    pub content_type: Option<Vec<u16>>,
}
impl Filters {
    pub fn ordinals() -> Self {
        Self {
            ordinals: true,
            op_return: false,
            content_type: None,
        }
    }
    pub fn matches(&self, content_type: Option<&str>) -> bool {
        self.content_type.as_ref().is_none_or(|filter| {
            content_type.is_some_and(|s| s.encode_utf16().eq(filter.iter().copied()))
        })
    }
}

pub fn decode_hex(hex: &[u8]) -> Result<Bytes> {
    const ERROR: &str = "bitcoin wire hex required";
    if hex.is_empty() || hex.len() > 2 * MAX_BYTES || !hex.len().is_multiple_of(2) {
        return Err(ERROR);
    }
    fn digit(b: u8) -> Result<u8> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(ERROR),
        }
    }
    let mut bytes = Bytes::new(Vec::with_capacity(hex.len() / 2));
    for &[high, low] in hex.as_chunks::<2>().0 {
        bytes.push(digit(high)? << 4 | digit(low)?);
    }
    Ok(bytes)
}

pub enum Record {
    Ordinal(Ordinal),
    OpReturn(OpReturn),
}
pub struct Entry {
    pub txid: String,
    pub index: usize,
    pub transaction_index: Option<usize>,
    pub record: Record,
}
impl Entry {
    pub fn inscription_id(&self) -> String {
        format!("{}i{}", self.txid, self.index)
    }
}

pub struct Data {
    pub block: bool,
    pub id: String,
    pub transactions: usize,
    pub entries: Vec<Entry>,
}
impl Data {
    fn collect(
        &mut self,
        tx: &Transaction<'_>,
        filters: &Filters,
        transaction_index: Option<usize>,
    ) -> Result<()> {
        let txid = tx.txid();
        let mut add = |index, record| {
            if self.entries.len() >= MAX_ENTRIES {
                return Err("bitcoin data entry limit exceeded");
            }
            self.entries.push(Entry {
                txid: txid.clone(),
                index,
                transaction_index,
                record,
            });
            Ok(())
        };
        if filters.ordinals {
            let mut index = 0;
            for &(input, script) in &tx.scripts {
                for ordinal in envelopes(script, input)? {
                    if filters.matches(ordinal.text(1)) {
                        add(index, Record::Ordinal(ordinal))?;
                    }
                    index += 1;
                }
            }
        }
        if filters.op_return && filters.content_type.is_none() {
            for (index, (_, script)) in tx.outputs.iter().enumerate() {
                if script.first() == Some(&0x6a) {
                    add(index, Record::OpReturn(op_return(script)?))?;
                }
            }
        }
        Ok(())
    }
}

pub fn extract(bytes: &[u8], block: bool, filters: &Filters) -> Result<Data> {
    if bytes.is_empty() || bytes.len() > MAX_BYTES {
        return Err("bounded bitcoin wire bytes required");
    }
    if block {
        let (id, transactions) = wire::block(bytes)?;
        let mut data = Data {
            block,
            id,
            transactions: transactions.len(),
            entries: Vec::new(),
        };
        for (i, tx) in transactions.iter().enumerate() {
            data.collect(tx, filters, Some(i))?;
        }
        Ok(data)
    } else {
        let tx = wire::transaction(bytes, false)?;
        let mut data = Data {
            block,
            id: tx.txid(),
            transactions: 1,
            entries: Vec::new(),
        };
        data.collect(&tx, filters, None)?;
        Ok(data)
    }
}
