//! The public data schema. Every binary field serializes as an owned Uint8Array.
use crate::{
    bitcoin_data::{Data, Entry, Record},
    bitcoin_script::{joined, reference, Bytes},
};
use serde::{Serialize, Serializer};
use serde_bytes::Bytes as Binary;
use wasm_bindgen::JsValue;

pub fn encode(value: &impl Serialize) -> Result<JsValue, JsValue> {
    value
        .serialize(
            &serde_wasm_bindgen::Serializer::new()
                .serialize_maps_as_objects(true)
                .serialize_missing_as_null(true),
        )
        .map_err(Into::into)
}

impl Serialize for Data {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        #[serde(
            tag = "type",
            rename_all = "lowercase",
            rename_all_fields = "camelCase"
        )]
        enum View<'a> {
            Block {
                block_hash: &'a str,
                transactions: usize,
                data: &'a [Entry],
            },
            Transaction {
                txid: &'a str,
                transactions: usize,
                data: &'a [Entry],
            },
        }
        let data = &self.entries;
        let transactions = self.transactions;
        let view = if self.block {
            View::Block {
                block_hash: &self.id,
                transactions,
                data,
            }
        } else {
            View::Transaction {
                txid: &self.id,
                transactions,
                data,
            }
        };
        view.serialize(serializer)
    }
}

struct Chunks<'a>(&'a [Bytes]);
impl Serialize for Chunks<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(|chunk| Binary::new(chunk)))
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Return<'a> {
    txid: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    transaction_index: Option<usize>,
    protocol: &'static str,
    output_index: usize,
    script: &'a Binary,
    push_only: bool,
    malformed: bool,
    chunks: Chunks<'a>,
    bytes: Option<&'a Binary>,
    content_type: (),
    content_encoding: (),
}
#[derive(Serialize)]
struct Field<'a> {
    tag: &'a Binary,
    value: &'a Binary,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Flags {
    duplicate_field: bool,
    incomplete_field: bool,
    unrecognized_even_field: bool,
    pushnum: bool,
    stutter: bool,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Inscription<'a> {
    txid: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    transaction_index: Option<usize>,
    protocol: &'static str,
    index: usize,
    inscription_id: String,
    input_index: usize,
    envelope_offset: usize,
    body_chunks: Option<Chunks<'a>>,
    bytes: Option<&'a Binary>,
    content_type: Option<&'a str>,
    content_type_bytes: Option<&'a Binary>,
    content_encoding: Option<&'a str>,
    content_encoding_bytes: Option<&'a Binary>,
    metaprotocol: Option<&'a str>,
    metaprotocol_bytes: Option<&'a Binary>,
    property_encoding: Option<&'a str>,
    property_encoding_bytes: Option<&'a Binary>,
    delegate: Option<String>,
    delegate_bytes: Option<&'a Binary>,
    pointer: Option<String>,
    pointer_bytes: Option<&'a Binary>,
    rune: Option<&'a Binary>,
    parents: Vec<String>,
    parent_bytes: Vec<&'a Binary>,
    metadata: Option<&'a Binary>,
    properties: Option<&'a Binary>,
    fields: Vec<Field<'a>>,
    flags: Flags,
}
impl Serialize for Entry {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let txid = self.txid.as_str();
        let transaction_index = self.transaction_index;
        match &self.record {
            Record::OpReturn(op) => {
                let bytes = (op.push_only && !op.malformed)
                    .then(|| joined(op.chunks.iter().map(|b| b.as_slice())));
                Return {
                    txid,
                    transaction_index,
                    protocol: "op_return",
                    output_index: self.index,
                    script: Binary::new(&op.script),
                    push_only: op.push_only,
                    malformed: op.malformed,
                    chunks: Chunks(&op.chunks),
                    bytes: bytes.as_ref().map(|v| Binary::new(v)),
                    content_type: (),
                    content_encoding: (),
                }
                .serialize(serializer)
            }
            Record::Ordinal(ord) => {
                let bytes = ord.body_bytes();
                let field = |tag| ord.value(tag).map(Binary::new);
                let combined = |tag| ord.value(tag).map(|_| joined(ord.values(tag)));
                let metadata = combined(5);
                let properties = combined(17);
                Inscription {
                    txid,
                    transaction_index,
                    protocol: "ordinals",
                    index: self.index,
                    inscription_id: self.inscription_id(),
                    input_index: ord.input,
                    envelope_offset: ord.offset,
                    body_chunks: ord.body.as_deref().map(Chunks),
                    bytes: bytes.as_ref().map(|v| Binary::new(v)),
                    content_type: ord.text(1),
                    content_type_bytes: field(1),
                    content_encoding: ord.text(9),
                    content_encoding_bytes: field(9),
                    metaprotocol: ord.text(7),
                    metaprotocol_bytes: field(7),
                    property_encoding: ord.text(19),
                    property_encoding_bytes: field(19),
                    delegate: ord.delegate().map(|id| id.to_string()),
                    delegate_bytes: field(11),
                    pointer: ord.pointer(),
                    pointer_bytes: field(2),
                    rune: field(13),
                    parents: ord
                        .values(3)
                        .filter_map(reference)
                        .map(|id| id.to_string())
                        .collect(),
                    parent_bytes: ord.values(3).map(Binary::new).collect(),
                    metadata: metadata.as_ref().map(|v| Binary::new(v)),
                    properties: properties.as_ref().map(|v| Binary::new(v)),
                    fields: ord
                        .fields
                        .iter()
                        .map(|(k, v)| Field {
                            tag: Binary::new(k),
                            value: Binary::new(v),
                        })
                        .collect(),
                    flags: Flags {
                        duplicate_field: ord.duplicate,
                        incomplete_field: ord.incomplete,
                        unrecognized_even_field: ord.unknown_even,
                        pushnum: ord.pushnum,
                        stutter: ord.stutter,
                    },
                }
                .serialize(serializer)
            }
        }
    }
}
