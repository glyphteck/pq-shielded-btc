//! Protocol regression tests independent of the Bitcoin node. These cover
//! known vectors, encoding, ledger accounting and verifier selection.
use anyhow::{Result, ensure};
use bitcoin::OutPoint;
use p3_field::PrimeCharacteristicRing;
use pq_shielded_btc::{
    agg::{AggregatedBundle, aggregate_tree},
    ledger::{Envelope, Ledger, Payout, SealedNote, SpendBody, VerifierSchedule, agg_verifier_id},
    memo::{
        MAX_ATTACHMENT, MEMO_BYTES, Memo, NoteSize, cold_decap_key_from_seed, open_note, seal_note,
    },
    sha256_hash::{
        ASSET, InputNote, MAX_VALUE, NoteTree, OutputNote, commitment, compress_words, nullifier,
        owner, words_to_bytes,
    },
    single::{
        PROVER_ENTROPY_BYTES, SingleVerifier, prove_single, prove_single_multi, security_report,
        verify_single,
    },
    spend_air::{F, Sha256Spend, Sha256SpendAir},
    wallet::Wallet,
};

#[test]
fn compact_openings_bind_the_note_and_have_one_width() -> Result<()> {
    let recipient = cold_decap_key_from_seed([7; 64]);
    let key = recipient.encapsulation_key();
    let other = cold_decap_key_from_seed([8; 64]);
    let cm = [42; 32];
    let blind = [66; 32];
    let compact = NoteSize::Payment;
    let memo = compact.seal(key, &cm, 19_247, &blind, None)?;
    assert_eq!(memo.wire_len(), 1_168);
    assert_ne!(memo, compact.seal(key, &cm, 19_247, &blind, None)?);
    assert!(
        compact
            .seal(key, &cm, 1, &blind, Some(("text/plain", b"x")))
            .is_err()
    );
    let plaintext = open_note(&recipient, &cm, &memo).unwrap();
    assert_eq!((plaintext.value, plaintext.blinding), (19_247, blind));
    assert!(plaintext.content_type.is_empty() && plaintext.payload.is_empty());
    assert!(open_note(&other, &cm, &memo).is_none());
    assert!(open_note(&recipient, &[43; 32], &memo).is_none());
    let mut padded = memo.0.to_vec();
    padded.resize(MEMO_BYTES, 0);
    assert!(open_note(&recipient, &cm, &Memo(padded.into())).is_none());
    let mut short = &memo.0[..memo.wire_len() - 1];
    assert!(Memo::read(&mut short, compact).is_err());
    let note = SealedNote {
        commitment: cm,
        memo,
    };
    let mut spend = SpendBody {
        anchor: 2,
        nullifier: [41; 32],
        second_nullifier: None,
        fee: 0,
        payout: None,
        notes: vec![note.clone(), note],
    };
    let canonical = spend.encode()?;
    let mut frame = canonical.as_slice();
    assert_eq!(SpendBody::decode(&mut frame)?, spend);
    assert!(frame.is_empty());
    spend.notes[1].memo = NoteSize::Attachment.seal(key, &cm, 1, &blind, None)?;
    assert!(spend.encode().is_err());
    Ok(())
}

#[test]
fn sha256_matches_the_standard_vector_and_memos_authenticate() -> Result<()> {
    // FIPS 180-4 single-block vector for SHA-256("abc").
    use sha2::Digest as _;
    let mut block = [0u32; 16];
    block[0] = 0x6162_6380;
    block[15] = 24;
    let expected: [u8; 32] = sha2::Sha256::digest(b"abc").into();
    assert_eq!(words_to_bytes(&compress_words(block)), expected);

    let cm = [0x77u8; 32];
    let blinding = [0x99u8; 32];
    let dk = cold_decap_key_from_seed([0x55; 64]);
    let other = cold_decap_key_from_seed([0x56; 64]);
    let ek = dk.encapsulation_key();
    let bytes = vec![42; MAX_ATTACHMENT];
    for attachment in [
        None,
        Some(("text/plain", b"hello".as_slice())),
        Some(("image/png", bytes.as_slice())),
    ] {
        let memo = seal_note(ek, &cm, 1_234_567, &blinding, attachment)?;
        let mut frame = vec![];
        memo.encode(&mut frame);
        assert_eq!(frame.len(), MEMO_BYTES);
        assert_ne!(memo, seal_note(ek, &cm, 1_234_567, &blinding, attachment)?);
        let mut wire = frame.as_slice();
        assert_eq!(memo, Memo::decode(&mut wire)?);
        assert!(wire.is_empty());
        assert!(Memo::decode(&mut &frame[..MEMO_BYTES - 1]).is_err());
        let decoded = open_note(&dk, &cm, &memo).expect("owner can open");
        assert_eq!((decoded.value, decoded.blinding), (1_234_567, blinding));
        assert_eq!(
            (decoded.content_type.as_str(), decoded.payload.as_slice()),
            attachment.unwrap_or(("", &[]))
        );
        assert!(open_note(&other, &cm, &memo).is_none());
        assert!(open_note(&dk, &[0x78; 32], &memo).is_none());
        for pos in [
            0,
            1,
            15,
            23,
            24,
            40,
            41,
            56,
            63,
            64,
            79,
            1087,
            1088,
            1112,
            MEMO_BYTES - 1,
        ] {
            let mut changed = memo.clone();
            changed.0[pos] ^= 1;
            assert!(open_note(&dk, &cm, &changed).is_none());
        }
    }
    assert!(
        seal_note(
            ek,
            &cm,
            1,
            &blinding,
            Some(("image/png", &vec![0; MAX_ATTACHMENT + 1]))
        )
        .is_err()
    );
    Ok(())
}

#[test]
#[ignore = "creates single and consolidated spend proofs"]
fn single_and_consolidated_spends_match_their_statement_and_verifier() -> Result<()> {
    let mut tree = NoteTree::new();
    let sk = [0x11u8; 32];
    let own = owner(&sk);
    let blind = [0x22u8; 32];
    let cm_in = commitment(10_000, ASSET, &own, &blind)?;
    tree.append(cm_in)?;
    let root = tree.root();

    let input = InputNote {
        value: 10_000,
        sk,
        blinding: blind,
        path: tree.path(0)?,
    };
    let outputs = vec![
        OutputNote {
            value: 6_000,
            owner: [0x33u8; 32],
            blinding: [0x44u8; 32],
        },
        OutputNote {
            value: 3_000,
            owner: own,
            blinding: [0x55u8; 32],
        },
    ];
    let cms: Vec<_> = outputs
        .iter()
        .map(|o| commitment(o.value, ASSET, &o.owner, &o.blinding))
        .collect::<Result<_>>()?;
    let spend = Sha256Spend {
        anchor: 1,
        nullifier: nullifier(&cm_in, &sk),
        second_nullifier: None,
        fee: 200,
        payout_sats: 800,
        payout_recipient: [0xee; 32],
        commitments: cms,
    };
    let memo_hash = [0x77u8; 32];
    let entropy = [0x99u8; PROVER_ENTROPY_BYTES];

    // Both V1 and V2 must meet >= 128-bit conjectured FRI soundness.
    ensure!(security_report(SingleVerifier::Sha256V1, 2)?.conjectured >= 128);
    ensure!(security_report(SingleVerifier::Sha256V2, 2)?.conjectured >= 128);

    let p_v1 = prove_single(
        SingleVerifier::Sha256V1,
        &root,
        &spend,
        &memo_hash,
        &input,
        &outputs,
        &entropy,
    )?;
    let p_v2 = prove_single(
        SingleVerifier::Sha256V2,
        &root,
        &spend,
        &memo_hash,
        &input,
        &outputs,
        &entropy,
    )?;
    verify_single(SingleVerifier::Sha256V1, &root, &spend, &memo_hash, &p_v1)?;
    verify_single(SingleVerifier::Sha256V2, &root, &spend, &memo_hash, &p_v2)?;

    ensure!(verify_single(SingleVerifier::Sha256V2, &root, &spend, &memo_hash, &p_v1).is_err());
    ensure!(verify_single(SingleVerifier::Sha256V1, &root, &spend, &memo_hash, &p_v2).is_err());

    // Every field of the public statement must match.
    let mut bad_root = root;
    bad_root[0] ^= 1;
    ensure!(
        verify_single(
            SingleVerifier::Sha256V1,
            &bad_root,
            &spend,
            &memo_hash,
            &p_v1
        )
        .is_err()
    );

    let mut bad_nf = spend.clone();
    bad_nf.nullifier[0] ^= 1;
    ensure!(verify_single(SingleVerifier::Sha256V1, &root, &bad_nf, &memo_hash, &p_v1).is_err());

    let mut bad_fee = spend.clone();
    bad_fee.fee += 1;
    ensure!(verify_single(SingleVerifier::Sha256V1, &root, &bad_fee, &memo_hash, &p_v1).is_err());

    let mut bad_payout = spend.clone();
    bad_payout.payout_sats += 1;
    ensure!(
        verify_single(
            SingleVerifier::Sha256V1,
            &root,
            &bad_payout,
            &memo_hash,
            &p_v1
        )
        .is_err()
    );

    let mut bad_rcpt = spend.clone();
    bad_rcpt.payout_recipient[0] ^= 1;
    ensure!(
        verify_single(
            SingleVerifier::Sha256V1,
            &root,
            &bad_rcpt,
            &memo_hash,
            &p_v1
        )
        .is_err()
    );

    let mut bad_memo = memo_hash;
    bad_memo[0] ^= 1;
    ensure!(verify_single(SingleVerifier::Sha256V1, &root, &spend, &bad_memo, &p_v1).is_err());

    let mut bad_cm = spend.clone();
    bad_cm.commitments[0][0] ^= 1;
    ensure!(verify_single(SingleVerifier::Sha256V1, &root, &bad_cm, &memo_hash, &p_v1).is_err());

    // Check amount bounds before proving.
    let air = Sha256SpendAir::new(2)?;
    let mut overspend = outputs.clone();
    overspend[0].value += 1;
    ensure!(air.trace(&input, &overspend, 1_000).is_err());

    let mut overflow_in = input.clone();
    overflow_in.value = MAX_VALUE + 1;
    ensure!(air.trace(&overflow_in, &outputs, 1_000).is_err());

    // Wrong Merkle sibling cannot produce valid proof for `root`.
    let mut bad_path_in = input;
    bad_path_in.path[0].sibling[0] ^= 1;
    let bad_path_ok = prove_single(
        SingleVerifier::Sha256V1,
        &root,
        &spend,
        &memo_hash,
        &bad_path_in,
        &outputs,
        &entropy,
    )
    .and_then(|p| verify_single(SingleVerifier::Sha256V1, &root, &spend, &memo_hash, &p));
    ensure!(bad_path_ok.is_err(), "accepted wrong Merkle sibling");

    // Consolidate two input notes into two new outputs.
    let sk2 = [0x61u8; 32];
    let own2 = owner(&sk2);
    let blind2 = [0x62u8; 32];
    let cm_in2 = commitment(15_000, ASSET, &own2, &blind2)?;
    tree.append(cm_in2)?;
    let root2 = tree.root();
    let in0 = InputNote {
        value: 10_000,
        sk,
        blinding: blind,
        path: tree.path(0)?,
    };
    let in1 = InputNote {
        value: 15_000,
        sk: sk2,
        blinding: blind2,
        path: tree.path(1)?,
    };
    let merged_outs = vec![
        OutputNote {
            value: 20_000, // exceeds either single input (10k or 15k)!
            owner: [0x73u8; 32],
            blinding: [0x74u8; 32],
        },
        OutputNote {
            value: 4_500,
            owner: own,
            blinding: [0x75u8; 32],
        },
    ];
    let merged_cms: Vec<_> = merged_outs
        .iter()
        .map(|o| commitment(o.value, ASSET, &o.owner, &o.blinding))
        .collect::<Result<_>>()?;
    let merged_spend = Sha256Spend {
        anchor: 2,
        nullifier: nullifier(&cm_in, &sk),
        second_nullifier: Some(nullifier(&cm_in2, &sk2)),
        fee: 500,
        payout_sats: 0,
        payout_recipient: [0u8; 32],
        commitments: merged_cms,
    };
    let p_merge = prove_single_multi(
        SingleVerifier::Sha256V1,
        &root2,
        &merged_spend,
        &memo_hash,
        &[in0.clone(), in1.clone()],
        &merged_outs,
        &entropy,
    )?;
    verify_single(
        SingleVerifier::Sha256V1,
        &root2,
        &merged_spend,
        &memo_hash,
        &p_merge,
    )?;
    // The second spend marker is also part of the public statement.
    let mut bad_nf1 = merged_spend.clone();
    bad_nf1.second_nullifier.as_mut().unwrap()[0] ^= 1;
    ensure!(
        verify_single(
            SingleVerifier::Sha256V1,
            &root2,
            &bad_nf1,
            &memo_hash,
            &p_merge
        )
        .is_err()
    );
    // The inputs provide 25,000 sats including fees.
    let merge_air = Sha256SpendAir::new_multi(2, 2)?;
    let mut merged_over = merged_outs.clone();
    merged_over[0].value += 1;
    ensure!(
        merge_air
            .trace_multi(&[in0, in1], &merged_over, 500)
            .is_err()
    );
    Ok(())
}

#[test]
#[ignore = "creates a recursive proof and a single spend proof"]
fn an_aggregate_respects_the_schedule_and_spends_each_note_once() -> Result<()> {
    // One transfer and one withdrawal share a single proof.
    let alice = Wallet::new();
    let bob = Wallet::new();
    let carol = Wallet::new();
    let dep_a = alice.deposit(500_000)?;
    let dep_b = bob.deposit(800_000)?;

    let mut sched = VerifierSchedule::new();
    sched.register_single(SingleVerifier::Sha256V1, 0, Some(10))?;
    sched.register_single(SingleVerifier::Sha256V2, 10, None)?;

    let mut ledger = Ledger::open(OutPoint::null(), dep_a.clone(), sched.clone())?;
    ledger.apply_at(1, &Envelope::Deposit(dep_b.clone()))?;

    let (body_a, leaf_a) =
        alice.prove_local_transfer(&ledger, &[(carol.delivery(None), 120_000)], 5_000)?;
    let (body_b, leaf_b) = bob.prove_local_withdrawal(
        &ledger,
        Payout {
            sats: 200_000,
            recipient: [0xbb; 32],
        },
        10_000,
    )?;

    let agg2 = aggregate_tree(pq_shielded_btc::agg::Root::Balanced, &[leaf_a, leaf_b])?;
    eprintln!(
        "two-leaf proof {} bytes, verifier {} bytes",
        agg2.proof_bytes.len(),
        agg2.verifier_bytes.len()
    );
    let agg2_id = agg_verifier_id(
        pq_shielded_btc::agg::Root::Balanced,
        pq_shielded_btc::agg::Shape::Transfer,
        2,
        &agg2.verifier_bytes,
    );
    sched.register_agg(
        pq_shielded_btc::agg::Root::Balanced,
        pq_shielded_btc::agg::Shape::Transfer,
        2,
        agg2.verifier_bytes.clone(),
        5,
        None,
    )?;

    // Check both the order of the statements and the selected verifier.
    let mut bad_proof = agg2.proof_bytes.clone();
    let mid = bad_proof.len() / 2;
    bad_proof[mid] ^= 1;
    ensure!(
        AggregatedBundle::verify_portable(
            &agg2.verifier_bytes,
            &agg2.verifier_bytes,
            &bad_proof,
            &agg2.statement
        )
        .is_err()
    );

    let half = agg2.statement.len() / 2;
    let mut swapped = agg2.statement[half..].to_vec();
    swapped.extend_from_slice(&agg2.statement[..half]);
    ensure!(
        AggregatedBundle::verify_portable(
            &agg2.verifier_bytes,
            &agg2.verifier_bytes,
            &agg2.proof_bytes,
            &swapped
        )
        .is_err(),
        "accepted swapped left/right aggregated statements"
    );

    let mut bad_stmt = agg2.statement.clone();
    bad_stmt[0] += F::ONE;
    ensure!(
        AggregatedBundle::verify_portable(
            &agg2.verifier_bytes,
            &agg2.verifier_bytes,
            &agg2.proof_bytes,
            &bad_stmt
        )
        .is_err()
    );

    let mut foreign_pin = agg2.verifier_bytes.clone();
    *foreign_pin.last_mut().unwrap() ^= 1;
    ensure!(
        AggregatedBundle::verify_portable(
            &agg2.verifier_bytes,
            &foreign_pin,
            &agg2.proof_bytes,
            &agg2.statement
        )
        .is_err(),
        "accepted foreign verifier pin"
    );

    let mut l_check = Ledger::open(OutPoint::null(), dep_a.clone(), sched.clone())?;
    l_check.apply_at(1, &Envelope::Deposit(dep_b.clone()))?;

    let valid_agg = Envelope::AggBatch {
        verifier_id: agg2_id,
        spends: vec![body_a.clone(), body_b.clone()],
        proof: agg2.proof_bytes.clone(),
    };

    // The batch verifier activates at height five.
    ensure!(
        l_check
            .apply_at(4, &valid_agg)
            .unwrap_err()
            .to_string()
            .contains("not active until")
    );

    // Distinct inputs must have distinct spend markers.
    let dup_in_batch = Envelope::AggBatch {
        verifier_id: agg2_id,
        spends: vec![body_a.clone(), body_a.clone()],
        proof: agg2.proof_bytes.clone(),
    };
    ensure!(
        l_check
            .apply_at(5, &dup_in_batch)
            .unwrap_err()
            .to_string()
            .contains("duplicate nullifier")
    );

    // The statement includes Carol's encrypted memo.
    let mut mutated_body_a = body_a.clone();
    mutated_body_a.notes[0].memo.0[10] ^= 1;
    let malleated = Envelope::AggBatch {
        verifier_id: agg2_id,
        spends: vec![mutated_body_a, body_b.clone()],
        proof: agg2.proof_bytes.clone(),
    };
    ensure!(
        l_check.apply_at(5, &malleated).is_err(),
        "accepted malleated memo byte inside aggregated batch"
    );

    // A spent note stays spent across verifier profiles.
    let single_alice = alice.prove_single_withdrawal(
        SingleVerifier::Sha256V1,
        &l_check,
        Payout {
            sats: 100_000,
            recipient: [0xaa; 32],
        },
        5_000,
    )?;
    // The first profile expires at height ten.
    ensure!(
        l_check
            .apply_at(10, &single_alice)
            .unwrap_err()
            .to_string()
            .contains("sunset")
    );
    l_check.apply_at(5, &single_alice)?;
    ensure!(
        l_check
            .apply_at(6, &valid_agg)
            .unwrap_err()
            .to_string()
            .contains("spent note")
    );

    // Applying the batch to the original state accounts for the full balance.
    let mut l_clean = Ledger::open(OutPoint::null(), dep_a, sched)?;
    l_clean.apply_at(1, &Envelope::Deposit(dep_b))?;
    l_clean.apply_at(5, &valid_agg)?;
    ensure!(l_clean.balance() == 500_000 + 800_000 - 200_000 - 15_000);
    ensure!(l_clean.payouts().len() == 1 && l_clean.payouts()[0].sats == 200_000);
    ensure!(l_clean.batch_fees() == 15_000);
    ensure!(carol.one(&l_clean)?.value == 120_000);
    Ok(())
}

#[test]
fn malformed_inputs_return_errors_without_panicking() -> Result<()> {
    // Deterministic xorshift64* fuzzer: 10,000 arbitrary & structured untrusted inputs
    // must never panic and must never falsely pass verification.
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next_u64 = || -> u64 {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        state.wrapping_mul(0x2545_f491_4f6c_dd1d)
    };

    let dummy_spend = Sha256Spend {
        anchor: 1,
        nullifier: [1u8; 32],
        second_nullifier: None,
        fee: 0,
        payout_sats: 0,
        payout_recipient: [0u8; 32],
        commitments: vec![[2u8; 32], [3u8; 32]],
    };
    let dummy_stmt = vec![F::ZERO; 109];

    for i in 0..10_000usize {
        let len = match i % 5 {
            0 => (next_u64() % 16) as usize,
            1 => (next_u64() % 128) as usize,
            2 => (next_u64() % 1200) as usize,
            3 => 0,
            _ => (next_u64() % 64) as usize,
        };
        let mut buf = vec![0u8; len];
        for b in &mut buf {
            *b = (next_u64() & 0xff) as u8;
        }
        // Prefix structured tags to exercise deeper decoder branches.
        if !buf.is_empty() && i % 3 == 0 {
            buf[0] = (i % 4) as u8;
        }
        let mut s = buf.as_slice();
        let _ = Memo::decode(&mut s);
        let mut s2 = buf.as_slice();
        let _ = SpendBody::decode(&mut s2);
        let _ = Envelope::decode(&buf);

        if i < 200 {
            ensure!(
                verify_single(
                    SingleVerifier::Sha256V1,
                    &[0u8; 32],
                    &dummy_spend,
                    &[0u8; 32],
                    &buf
                )
                .is_err(),
                "fuzz input {i} passed pure SHA-256 single verifier!"
            );
            ensure!(
                AggregatedBundle::verify_portable(&buf, &buf, &buf, &dummy_stmt).is_err(),
                "fuzz input {i} passed aggregated verifier!"
            );
        }
    }

    // Sanity check: valid SealedNote round-trip with empty/zero commitment is still checked by Envelope::decode.
    let empty_note = SealedNote {
        commitment: [0u8; 32],
        memo: seal_note(
            cold_decap_key_from_seed([1; 64]).encapsulation_key(),
            &[0; 32],
            0,
            &[2; 32],
            None,
        )?,
    };
    let bad_count = Envelope::AggBatch {
        verifier_id: [0u8; 32],
        spends: vec![SpendBody {
            anchor: 1,
            nullifier: [0u8; 32],
            second_nullifier: None,
            fee: 0,
            payout: None,
            notes: vec![empty_note],
        }],
        proof: vec![],
    };
    ensure!(
        bad_count.encode().is_err(),
        "encoded unsupported recursive shape"
    );
    Ok(())
}
