//! Private delivery workload. The harness supplies a random permutation of
//! recipients, so counts are verifiable. These are local clients, not people.
use crate::{
    MAX_ATTACHMENT, MEMO_BYTES, Memo, cold_decap_key_from_seed,
    local::{self, Session, encode},
    mix::{self, Mailbox},
    open_note, parse_public_key, public_key,
    recovery::Backup,
    seal_note,
};
use anyhow::{Result, ensure};
use rand::{RngCore, rngs::OsRng, seq::SliceRandom};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::HashSet, time::Instant};
use zeroize::Zeroizing;

pub(crate) const CLIENT: &str = "__local-payment-client";

#[derive(Serialize, Deserialize)]
enum Task {
    Register(Vec<u8>),
    Pay {
        address: Vec<u8>,
        key: Vec<u8>,
        amount: u64,
        file: usize,
    },
    Scan {
        incoming: Vec<Vec<u8>>,
        expected: u64,
        file: usize,
    },
}

pub(crate) fn client() -> Result<()> {
    let mut seed = Zeroizing::new([0u8; 64]);
    OsRng.fill_bytes(seed.as_mut());
    let saved = Backup::new(seed.as_slice())?;
    drop(seed);
    local::serve(|task| match task {
        Task::Register(address) => {
            let key = cold_decap_key_from_seed(saved.reopen()?.recover()?.as_slice().try_into()?);
            let mut receipt = Vec::<[u8; 32]>::new();
            for _ in 0..4 {
                let mut destination = [0; 32];
                OsRng.fill_bytes(&mut destination);
                mix::submit(&address, &destination)?;
                receipt.push(Sha256::digest(destination).into());
            }
            encode(&(public_key(key.encapsulation_key()), receipt))
        }
        Task::Pay {
            address,
            key,
            amount,
            file,
        } => {
            let public = parse_public_key(&key)?;
            ensure!(file <= MAX_ATTACHMENT);
            let mut blind = [0; 32];
            let mut id = [0; 32];
            OsRng.fill_bytes(&mut id);
            OsRng.fill_bytes(&mut blind);
            let payload = vec![42; file];
            let attachment = (file > 0).then_some(("application/octet-stream", payload.as_slice()));
            let memo = seal_note(&public, &id, amount, &blind, attachment)?;
            let mut bytes = id.to_vec();
            memo.encode(&mut bytes);
            mix::submit(&address, &bytes)?;
            encode(&())
        }
        Task::Scan {
            incoming,
            expected,
            file,
        } => {
            let dk = cold_decap_key_from_seed(saved.reopen()?.recover()?.as_slice().try_into()?);
            let mut mine = 0u32;
            for packet in incoming {
                ensure!(packet.len() == 32 + MEMO_BYTES);
                let (id, mut bytes) = packet.split_first_chunk::<32>().unwrap();
                if let Some(note) = open_note(&dk, id, &Memo::decode(&mut bytes)?) {
                    ensure!(
                        note.value == expected
                            && note.payload == vec![42; file]
                            && note.content_type.is_empty() == (file == 0)
                    );
                    mine += 1;
                }
            }
            ensure!(mine == 1, "recipient did not recover exactly one payment");
            encode(&mine)
        }
    })
}

pub(crate) fn measure() -> Result<()> {
    println!("disconnected delivery only, no coins or cover counted");
    for count in [4usize, 16, 64, 128] {
        let start = Instant::now();
        let mut clients = (0..count)
            .map(|_| Session::start(CLIENT))
            .collect::<Result<Vec<_>>>()?;
        let inbox = Mailbox::start(count * 4, 32)?;
        let mut keys = Vec::new();
        let mut expected = HashSet::<[u8; 32]>::new();
        for client in &mut clients {
            let (key, slots): (Vec<u8>, Vec<[u8; 32]>) =
                client.ask(&Task::Register(inbox.address()))?;
            ensure!(slots.len() == 4);
            keys.push(key);
            for slot in slots {
                ensure!(expected.insert(slot));
            }
        }
        for destination in inbox.collect()? {
            ensure!(expected.remove(&<[u8; 32]>::from(Sha256::digest(destination))));
        }
        ensure!(expected.is_empty());
        let registered = start.elapsed();
        let messages = Mailbox::start(count, 32 + MEMO_BYTES)?;
        let mut ring = (0..count).collect::<Vec<_>>();
        ring.shuffle(&mut OsRng);
        let mut receipts = vec![(0, 0); count];
        for (i, &payer) in ring.iter().enumerate() {
            let recipient = ring[(i + 1) % count];
            let amount = 10_000 + i as u64;
            let file = [0, 1, 512, MAX_ATTACHMENT][i % 4];
            receipts[recipient] = (amount, file);
            let (): () = clients[payer].ask(&Task::Pay {
                address: messages.address(),
                key: keys[recipient].clone(),
                amount,
                file,
            })?;
        }
        let incoming = messages.collect()?;
        let paid = start.elapsed() - registered;
        let mut delivered = 0u32;
        for (client, (expected, file)) in clients.iter_mut().zip(receipts) {
            delivered += client.ask::<_, u32>(&Task::Scan {
                incoming: incoming.clone(),
                expected,
                file,
            })?;
        }
        ensure!(delivered as usize == count);
        println!(
            "{count} clients   {} registrations in {} ms   {delivered} deliveries in {} ms   {} opens attempted in {} ms",
            4 * count,
            registered.as_millis(),
            paid.as_millis(),
            count * count,
            (start.elapsed() - paid - registered).as_millis()
        );
    }
    println!(
        "ingress   {} registration bytes   {} delivery bytes   {} transaction bytes",
        mix::ingress(32),
        mix::ingress(32 + MEMO_BYTES),
        mix::ingress(mix::TRANSACTION_WIDTH)
    );
    Ok(())
}
