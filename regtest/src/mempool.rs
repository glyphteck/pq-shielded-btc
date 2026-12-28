//! Read spends of selected outpoints from local Core. Never use this view
//! to credit a wallet or establish on-chain availability.
use super::RegtestNode;
use anyhow::{Context, Result, ensure};
use bitcoin::{OutPoint, Transaction, Txid, consensus::deserialize};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Runtime policy of the connected node, expressed in transactions and vB.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "MempoolInfo")]
pub struct Limits {
    pub count: usize,
    pub vbytes: u64,
}

#[derive(Deserialize)]
struct MempoolInfo {
    loaded: bool,
    limitclustercount: usize,
    limitclustersize: u64,
}

impl TryFrom<MempoolInfo> for Limits {
    type Error = anyhow::Error;

    fn try_from(info: MempoolInfo) -> Result<Self> {
        // Core sets loaded after its initial load attempt. This is not a
        // guarantee of persistence or agreement with any other mempool.
        ensure!(info.loaded, "node is still loading its mempool");
        Ok(Self {
            count: info.limitclustercount,
            vbytes: info.limitclustersize,
        })
    }
}

#[derive(Deserialize)]
pub struct Cluster {
    clusterweight: u64,
    txcount: usize,
    chunks: Vec<Chunk>,
}

#[derive(Deserialize)]
struct Chunk {
    chunkweight: u64,
    txs: Vec<Txid>,
}

/// The union of the active clusters containing the selected parents.
/// Include unrelated descendants, but count a common spender only once.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Connected {
    pub weight: u64,
    pub ids: BTreeSet<Txid>,
}

impl Connected {
    pub fn read(parents: &[Txid], mut get: impl FnMut(Txid) -> Result<Cluster>) -> Result<Self> {
        let mut result = Self::default();
        for &id in parents {
            if result.ids.contains(&id) {
                continue;
            }
            let cluster = get(id)?;
            let mut weight = 0u64;
            let before = result.ids.len();
            for chunk in cluster.chunks {
                ensure!(
                    chunk.chunkweight > 0 && !chunk.txs.is_empty(),
                    "invalid cluster chunk"
                );
                weight = weight
                    .checked_add(chunk.chunkweight)
                    .context("cluster weight overflow")?;
                for txid in chunk.txs {
                    ensure!(result.ids.insert(txid), "overlapping cluster observations");
                }
            }
            ensure!(
                result.ids.contains(&id)
                    && result.ids.len() - before == cluster.txcount
                    && weight == cluster.clusterweight,
                "inconsistent mempool cluster"
            );
            result.weight = result
                .weight
                .checked_add(weight)
                .context("cluster weight overflow")?;
        }
        Ok(result)
    }
}

#[derive(Serialize)]
pub struct Output {
    txid: Txid,
    vout: u32,
}

#[derive(Serialize)]
pub struct Options {
    mempool_only: bool,
    return_spending_tx: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    txid: Txid,
    vout: u32,
    spendingtxid: Option<Txid>,
    spendingtx: Option<String>,
}

/// Mempool spends of the requested outputs, with each witness checked
/// against the approved bytes by the caller.
#[derive(Default, PartialEq, Eq)]
pub struct Spends {
    spending: BTreeMap<OutPoint, Txid>,
    transactions: BTreeMap<Txid, Transaction>,
}

impl Spends {
    /// A competing spend or a different witness must stop a signed handoff.
    pub fn contains(&self, expected: &Transaction) -> Result<bool> {
        let mut found = false;
        for input in &expected.input {
            if let Some(id) = self.spending.get(&input.previous_output) {
                ensure!(
                    self.transactions.get(id) == Some(expected),
                    "mempool spend differs from approval"
                );
                found = true;
            }
        }
        Ok(found)
    }

    pub fn spender(&self, point: OutPoint) -> Option<&Transaction> {
        self.transactions.get(self.spending.get(&point)?)
    }

    pub fn transactions(&self) -> impl Iterator<Item = &Transaction> {
        self.transactions.values()
    }
}

/// Use IDs for discovery, then fetch each spender once. A single large
/// witness can claim many outputs. Asking for it at every output could
/// enlarge the response by a factor of hundreds.
pub fn read(
    outputs: &[OutPoint],
    mut rpc: impl FnMut(&[Output], Options) -> Result<Vec<Observation>>,
) -> Result<Spends> {
    let mut query = |points: &[OutPoint], full| -> Result<Vec<Observation>> {
        let args = points
            .iter()
            .map(|p| Output {
                txid: p.txid,
                vout: p.vout,
            })
            .collect::<Vec<_>>();
        let rows = rpc(
            &args,
            Options {
                mempool_only: true,
                return_spending_tx: full,
            },
        )?;
        ensure!(rows.len() == points.len(), "incomplete spender list");
        for (row, p) in rows.iter().zip(points) {
            ensure!(
                row.txid == p.txid && row.vout == p.vout,
                "wrong spender outpoint"
            );
            ensure!(
                row.spendingtx.is_some() == (full && row.spendingtxid.is_some()),
                "unexpected spender data"
            );
        }
        Ok(rows)
    };
    let all = outputs.iter().copied().collect::<BTreeSet<_>>();
    ensure!(all.len() == outputs.len(), "repeated requested outpoint");
    let mut result = Spends::default();
    if outputs.is_empty() {
        return Ok(result);
    }
    let mut fetch = BTreeMap::new();
    for (point, row) in outputs.iter().zip(query(outputs, false)?) {
        if let Some(id) = row.spendingtxid {
            result.spending.insert(*point, id);
            fetch.entry(id).or_insert(*point);
        }
    }
    let unique = fetch.into_values().collect::<Vec<_>>();
    let mut actual = BTreeMap::new();
    for group in unique.chunks(16) {
        for (point, row) in group.iter().zip(query(group, true)?) {
            let tx: Transaction = deserialize(&hex::decode(
                row.spendingtx.context("spender disappeared")?,
            )?)?;
            let id = tx.compute_txid();
            ensure!(
                row.spendingtxid == Some(id) && result.spending.get(point) == Some(&id),
                "spender changed during read"
            );
            for input in &tx.input {
                let prev = input.previous_output;
                if all.contains(&prev) {
                    ensure!(
                        actual.insert(prev, id).is_none(),
                        "conflicting mempool spends"
                    );
                }
            }
            result.transactions.insert(id, tx);
        }
    }
    ensure!(actual == result.spending, "inconsistent spender snapshot");
    Ok(result)
}

impl RegtestNode {
    pub fn cluster_limits(&self) -> Result<Limits> {
        self.rpc("getmempoolinfo", super::EMPTY)
    }

    pub fn connected(&self, parents: &[Txid]) -> Result<Connected> {
        Connected::read(parents, |txid| self.rpc("getmempoolcluster", [txid]))
    }

    pub fn pending_spends(&self, points: &[OutPoint]) -> Result<Spends> {
        read(points, |args, options| {
            self.rpc("gettxspendingprevout", (args, options))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{TxIn, consensus::encode::serialize_hex};

    #[test]
    fn an_empty_mempool_during_startup_is_not_evidence() -> Result<()> {
        let reply = r#"{"loaded":true,"size":0,"limitclustercount":64,"limitclustersize":101000}"#;
        let limits: Limits = serde_json::from_str(reply)?;
        assert_eq!((limits.count, limits.vbytes), (64, 101_000));
        for invalid in [
            reply.replace("true", "false"),
            reply.replace("loaded", "unknown"),
        ] {
            assert!(serde_json::from_str::<Limits>(&invalid).is_err());
        }
        Ok(())
    }

    #[test]
    fn connected_counts_a_common_spender_once() -> Result<()> {
        let id = |n: u32| {
            crate::spending(
                OutPoint {
                    vout: n,
                    ..OutPoint::null()
                },
                vec![],
            )
            .compute_txid()
        };
        let [a, b, c, other] = [0, 1, 2, 3].map(id);
        let cluster = |txs: Vec<Txid>| Cluster {
            clusterweight: 1000,
            txcount: txs.len(),
            chunks: vec![Chunk {
                chunkweight: 1000,
                txs,
            }],
        };
        let mut queries = Vec::new();
        let usage = Connected::read(&[a, b, c], |txid| {
            queries.push(txid);
            Ok(if txid == a {
                cluster(vec![a, b, other])
            } else {
                cluster(vec![c])
            })
        })?;
        assert_eq!(queries, [a, c]);
        assert_eq!(usage.weight, 2000);
        assert_eq!(usage.ids.len(), 4);
        assert!(Connected::read(&[a], |_| Ok(cluster(vec![b]))).is_err());
        assert!(Connected::read(&[a, b], |t| Ok(cluster(vec![t, other]))).is_err());
        assert!(
            Connected::read(&[a], |_| Ok(Cluster {
                clusterweight: 800,
                ..cluster(vec![a])
            }))
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn gettxspendingprevout_checks_identity_and_every_spent_input() -> Result<()> {
        let mut tx = crate::spending(OutPoint::null(), vec![]);
        tx.input.push(TxIn {
            previous_output: OutPoint {
                vout: 2,
                ..OutPoint::null()
            },
            ..TxIn::default()
        });
        let points = tx
            .input
            .iter()
            .map(|i| i.previous_output)
            .collect::<Vec<_>>();
        let calls = std::cell::Cell::new(0);
        let lookup = |outputs: &[Output], options: Options| -> Result<Vec<Observation>> {
            assert!(options.mempool_only);
            calls.set(calls.get() + 1);
            assert_eq!(
                outputs.len(),
                if options.return_spending_tx { 1 } else { 2 }
            );
            Ok(outputs
                .iter()
                .map(|p| Observation {
                    txid: p.txid,
                    vout: p.vout,
                    spendingtxid: Some(tx.compute_txid()),
                    spendingtx: options.return_spending_tx.then(|| serialize_hex(&tx)),
                })
                .collect())
        };
        let snapshot = read(&points, lookup)?;
        assert_eq!(calls.get(), 2);
        assert!(snapshot.contains(&tx)?);
        assert_eq!(snapshot.transactions().count(), 1);
        assert!(read(&points, |_, _| Ok(vec![])).is_err());
        assert!(
            read(&points, |args, opts| {
                let mut rows = lookup(args, opts)?;
                rows[0].vout = 8;
                Ok(rows)
            })
            .is_err()
        );
        assert!(
            read(&points, |args, opts| {
                let mut rows = lookup(args, opts)?;
                if rows.len() == 2 {
                    rows[1].spendingtxid = None;
                }
                Ok(rows)
            })
            .is_err()
        );
        assert!(
            read(&points, |args, opts| {
                let mut rows = lookup(args, opts)?;
                if rows.len() == 1 {
                    rows[0].spendingtxid = None;
                    rows[0].spendingtx = None;
                }
                Ok(rows)
            })
            .is_err()
        );
        Ok(())
    }
}
