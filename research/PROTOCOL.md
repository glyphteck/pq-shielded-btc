# one transaction proof for a group of bitcoin inputs

on top of [Hashstone’s signature rules](README.md#source-and-patch), the [core patch](patches/transaction-proof.patch) gives one previously undefined native witness program a spending condition. the coin chooses a program and commits to its state. all coins of this type spent in one transaction must use the same program. one proof authorizes them together. the node neither downloads the program nor maintains a list of applications or a global note database.

this is a local regtest experiment. version 3, its 32-byte length and these budgets have no assignment on public bitcoin. **never send real funds to this script.** [segwit reserves room for future upgrades](https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki#witness-program). a node without the patch does not enforce these proofs.

## funding

the [binding](binding/src/lib.rs) defines the 34-byte lock. quoted strings are ASCII. `\0` is a single zero byte.

```text
image   = 32 bytes of the zkVM image ID in digest byte order
state   = 32 bytes chosen by the application
program = SHA256("glyphteck/bitcoin/proof-lock/v1\0" || image || state)
script  = 0x53 0x20 || program
```

the wallet validates the image, the initial state, the funding source and the value. funding alone makes no claim about the chosen program. wrapped scripts and other witness program lengths keep their existing rules.

## spending

1. find every native v3/32 input by looking at the actual previous outputs. the first such input carries the four elements below. every later v3/32 input has an empty witness. native witness inputs require an empty scriptSig. ordinary inputs retain their original spending conditions.
2. walk the proof inputs in transaction order. take exactly one 32-byte state per input. recompute each lock using the same image and that input's state. require exact equality with its previous script and require that no states remain.
3. derive a single public journal from the spent coins and transaction. accept only a successful execution of the committed image with exactly that journal. the application's guest is responsible for checking the authority for **every** input in its group. bitcoin's other transaction checks still apply.

| witness index | bytes | bound |
| ---: | --- | --- |
| 0 | image ID | 32 |
| 1 | consecutive state commitments in proof-input order, no inner count | 32 per proof input |
| 2 | program-specific public data | at most 16,384 |
| 3 | one pruned recursive STARK receipt, Borsh encoding | at most 384,000 |

the first input rule only selects where to store the proof. core independently checks every input. an additional proof input can carry an empty witness because the first proof already binds its actual coin and state. the inputs need not be contiguous. different images require different transactions.

## public journal

the journal starts with the literal `glyphteck/bitcoin/proof-transaction/v1\0`, followed by the [Borsh](https://borsh.io/) encoding below. integers are little-endian. vectors have a u32 element count. fixed arrays have no length prefix. use txid bytes in bitcoin outpoint order, the reverse of the explorer display. `state` is a one-byte zero for ordinary inputs or a one-byte one followed by a 32-byte commitment for proof inputs.

```text
Coin    = amount_sats:u64, script_pubkey:Vec<u8>
Input   = txid:[u8;32], vout:u32, sequence:u32, script_sig:Vec<u8>,
          previous:Coin, state:Option<[u8;32]>
Context = image:[u8;32], version:i32, lock_time:u32,
          inputs:Vec<Input>, outputs:Vec<Coin>, data:Vec<u8>
```

the journal includes all inputs and outputs in order. the miner fee is the sum of the previous amounts minus the sum of outputs. excluding witness stacks avoids a circular commitment. the public data and state elements above enter explicitly. the node passes the stripped bitcoin transaction, its ordered previous outputs and the first proof witness to the [verifier](verifier/src/lib.rs) using bitcoin serialization. the verifier builds the journal itself.

## verification budget

[the verifier](verifier/src/lib.rs) uses [RISC Zero 3.2.0](https://github.com/risc0/risc0/releases/tag/v3.2.0) with development mode disabled. witness item 3 is the [SDK succinct receipt](https://github.com/risc0/risc0/blob/v3.2.0/risc0/zkvm/src/receipt/succinct.rs) with its claim pruned. its Borsh fields are the vector of seal words, control ID, pruned claim digest, hash name, verifier-parameter digest and control inclusion proof. the verifier bounds the word count, fixes the hash name to `poseidon2` and requires an eight-sibling path before accepting the receipt. the final control ID must be the pinned `join.zkr` or `resolve.zkr`. the latter permits [completed receipt composition](https://dev.risczero.com/api/zkvm/composition). this changes the research verifier's acceptance rule. rebuild the research daemon before using composed payments.

the node reconstructs `ReceiptClaim::ok(image, journal)` itself and matches the digest. SDK integrity verification checks the recursion proof, control root and verifier parameters. this requires unconditional success with the exact journal. raw execution segments, simulated receipts and Groth16 receipts have no encoding here. the [local producer](prover/src/lib.rs) uses 2^17-cycle segments and a 2^24-cycle session cap. the [pool and split guests](programs/src/lib.rs) and direct rolling updates request enough work for a final join even on a short execution. a composed spend finishes with a resolved assumption. the host cycle counter is only a scheduling hint. no consensus decision depends on it.

the four-byte little-endian word count is followed by that many 32-bit words. the remaining 374 bytes are the 32-byte control ID, the byte 1 for a pruned claim, its 32-byte digest, a length-prefixed nine-byte hash name, a 32-byte verifier-parameter digest, the four-byte inclusion index and a length-prefixed vector of eight 32-byte siblings. the [SDK control list](https://github.com/risc0/risc0/blob/31f6d18c3aac6032f2d1730f9886af3c2724ad6d/risc0/circuit/recursion/src/control_id.rs#L68-L70) supplies the expected join ID and the [resolve ID](https://github.com/risc0/risc0/blob/31f6d18c3aac6032f2d1730f9886af3c2724ad6d/risc0/circuit/recursion/src/control_id.rs#L168-L170). the wallet checks the same encoding before returning a witness.

the [upstream security model](https://dev.risczero.com/api/3.0/security-model) describes the execution-length information in raw segment proofs and the effect of recursion. proving time, message timing, transaction inputs and program data have their own visibility.

the journal, prefix included, is limited to 65,536 bytes. the complete core-to-verifier frame is limited to 450,560 bytes. the patch charges 5,000 units of bitcoin's signature operation budget **per proof input**, even when several inputs share a seal. the [80,000-unit block budget](https://github.com/bitcoin/bitcoin/blob/f0de87f040621468b956f01f526a43a010310501/src/consensus/consensus.h) allows at most 16 such inputs before other block and transaction limits. the [ordinary policy budget](https://github.com/bitcoin/bitcoin/blob/f0de87f040621468b956f01f526a43a010310501/src/policy/policy.h) of 16,000 units per transaction permits up to three proof inputs if other checks leave enough room. the charge is experimental. valid example timings cannot establish a worst-case bound.

## what the sample programs check

the wallet distinguishes a personal bitcoin output from a payment program's state. the [pool](programs/src/bin/shielded-pool.rs) and [split](programs/src/bin/shielded-split.rs) guests share [transaction accounting](payments/src/lib.rs). each accepts exactly one v3 state input. the generic proof rule above can bind more.

| operation | ordered inputs | who checks authorization |
| --- | --- | --- |
| open a pool or fund a split | personal v2 | the node checks the signature. the recipient's wallet checks the initial state, data and backing before accepting it |
| add another deposit | personal v2, pool v3 | the node checks the deposit signature at input zero and a transaction proof at input one |
| transfer, withdraw, issue or redeem | program v3 | the node verifies the committed program against the spend |
| spend a payout | personal v2 | the node checks a signature. the owner needs no proof, program or pool update |

**personal coins.** the [wallet](src/p2mr.rs) derives a full SHRINCS key with the unbalanced 16 structure and uses its stateless mode. the [P2MR](https://bips.dev/360/) script is `0x52 0x20 || root`. the root is the tagged TapLeaf hash of `0xc2 0x32 || script`, with no sibling. the 50-byte script is `0x30 || public_key[48] || 0xac`. under [Hashstone](https://github.com/bitcoin-hashstone/bips/blob/621d3bb8e3ccf8643a1313177a997361cb538d52/bip-tapscript-c2.md) the key length selects SHRINCS for `OP_CHECKSIG`. the witness has exactly three elements, the 5,777-byte signature beginning with `0xff`, the script and a one-byte control block `0xc3`. this is the [SHRINCSnet tapscript profile](https://shrincsnet.com/), using input zero, all previous outputs, key version 3, context `bitcoin/tapscript`, default hash type without a trailing byte and no annex. the single leaf has no alternate key path. recipients derive and compare the expected root themselves. the guest only sees the P2MR output and amount. it cannot certify the contents of an arbitrary tree.

**deposits.** the first depositor signs the opening transaction. subsequent depositors sign over the new deposit and the existing pool input, including all previous outputs and new destinations. the proof independently covers those same coins and outputs, with no witness bytes in the journal. the guest checks the previous pool state, the exact deposit, funding change and one pool successor. the incoming coin must fund the deposit and fee. the guest receives no SHRINCS signing key.

**private authorization.** the [pool](payments/src/pool.rs) checks hidden note ownership, unique spend markers, balance, fees and exact successors. the [split](payments/src/split.rs) checks issuance of two claims and a separate redemption for each. withdrawals and redemptions pay the agreed P2MR roots. a proof binds the supplied ciphertext. a recipient still has to decrypt it and check the commitment, amount and payout instructions. the prover learns its private inputs, so proving is local.

## spending from an earlier root

the [rolling application](programs/src/rolling.rs) lets a holder pay directly with one proof. alternatively, several holders can authorize payments against one confirmed state. recipients can attach them independently after the senders disconnect.

1. **funding.** one owner spends a personal P2MR coin. output zero locks the pool principal. a second output returns change and the data output contains the [opening](src/independent/funding.rs), a Borsh pool deposit. the outpoint of the personal coin spent to open the pool identifies it. wallets check the actual funding input, exact credit, change, fee, image and successor. another owner can add a deposit with their own P2MR signature and a public state proof. no existing owner signs.
2. **commitment.** the live state commits to the private pool program ID, the spend and deposit fees, the current root and balance, and a [compact Merkle history](programs/src/anchors.rs) of every accepted root and balance. each leaf identifies a program, root and balance. each live successor adds one leaf. the [wallet profile](src/independent.rs) uses version 2 transactions, final sequences, empty input scripts and zero locktime.
3. **direct payment or private authorization.** when paying directly the [rolling guest](programs/src/rolling.rs) checks the private note openings against the current root, value conservation, the spent markers, encrypted delivery commitments and the exact outputs. the same operation merges notes and withdraws. only the owner needs to be online. for a payment the recipient will settle later, the holder proves a spend using the original pool guest. its input is a virtual outpoint at index zero whose identifier commits to the pool image, chosen root and balance. it cannot spend bitcoin by itself. the certificate binds the fee, spent markers, encrypted deliveries and optional payout. the holder gives out the certificate only after local verification.
4. **[offer delivery](src/independent/receipt.rs).** the sender serializes the zero-based position and one virtual transaction with postcard into a [fixed-width frame](../delivery/src/local.rs) with a four-byte little-endian length and zero padding to 401,408 bytes. the ML-KEM-768 parcel adds 1,128 bytes. its authenticated context includes the pool ID and recipient owner. the recipient provides an independent ML-KEM public key for private authorizations. the incoming note scanner receives a different key. the recipient opens this private packet, verifies the certificate and previews the live transition. it requires exactly one additional positive note for the agreed amount and no public payout. preview preserves the confirmed checkpoint and its undo record.
5. **settling an offer.** the recipient attaches the certificate to the actual current output. the [rolling guest](programs/src/bin/shielded-rolling.rs) checks an inclusion path for the prior root and balance against the committed history. it verifies the inner program and journal with [the SDK](https://github.com/risc0/risc0/blob/31f6d18c3aac6032f2d1730f9886af3c2724ad6d/risc0/zkvm/src/guest/env/verify.rs), then applies the identical event to the **current** dictionary. both spent markers and both new commitments must be fresh. the guest derives the remaining backing, successor and exact payout. only the outer proof and its public event go into the live transaction.
6. **[recovery](src/independent/stream.rs).** a wallet reopens its seed and scans the chosen confirmed prefix. it decrypts incoming notes, discards spent notes and keeps [membership paths](payments/src/pool/paths.rs) for live commitments. updates supply paths for changed keys against the previous root. the reader checks the new root before retaining the next view. the validator keeps the current dictionary and one undo checkpoint. an older reorganization needs a new prefix scan. a withdrawal creates a personal P2MR coin. a partial withdrawal also creates an encrypted change note using the same fixed pair of private slots as a full withdrawal. the wallet verifies its own change before proving. if it removes all backing, output zero becomes that payout. a restarted holder detects its spent markers and checks the payout script against its own key. it verifies that the coin is still unspent before signing. a closed pool has no live note path.

the recipient can prove and submit alone. anyone who receives a decrypted certificate can see which earlier state it cites and try to settle that exact payment. they need no private note openings. the current coin serializes competing updates. if it changes, a builder can make a new attachment while the original state is on the selected branch and the notes are still unspent. a conflicting spend or a reorganization can invalidate the offer. there is **no offer timeout**. a sender should treat the authorization as outstanding until the spend or a conflicting spend is confirmed. a direct spend uses the current input and needs a new proof after a race. the [measurement example](examples/measure.rs) prints the public recursion control ID. a resolved assumption can reveal that a receipt was composed, even if the proof lengths match.

the history uses the [compact range](https://github.com/transparency-dev/merkle/blob/main/compact/range.go) representation of an append-only Merkle tree. the application commits directly to the ordered roots of the complete subtrees covering the prefix. this differs from the [single tree head used by certificate transparency](https://www.rfc-editor.org/rfc/rfc9162.html#section-2.1). the Borsh encoding stores an eight-byte count, four-byte vector length and one 32-byte root per set bit in the count. the app uses its own domain labels. a private path opens exactly the subtree containing the claimed position. count and position determine its length and the order of siblings. the local index retains the descendants to supply those paths. wallets prune them after each update. roots from a disconnected branch do not carry over.

bitcoin stores commitments, public spent markers, encrypted deliveries, fees, changes in backing and any withdrawals. the account paying a single visible deposit or collecting a distinctive withdrawal may be identifiable. validating the proof does not show that a recipient can decrypt the memo. independent authorizations do not imply anonymous network transport or parallel consumption of one UTXO.

## pool index and note slots

the [index](payments/src/index.rs) stores each full 32-byte note commitment with its 64-bit position and every spent marker in a common authenticated dictionary. the first 16 key bits choose a page. a sorted page retains the full keys, so two different keys in the same page coexist. empty subtrees have the zero digest. domain-separated SHA-256 binds a page to its entries and a branch to its ordered child hashes. the state root commits to the pool origin, next position and index root.

wallets replay public events to reconstruct the index. a private request opens only the selected input and update paths. sibling subtrees carry their digest. the guest checks the reconstructed root against the actual coin, verifies private membership and ownership, inserts only fresh keys and binds the exact resulting root. pruning does not make wallet history storage constant. page size and path work depend on the data.

one or two real notes can fund an internal payment. the wire always carries two sorted spend markers and two fresh, commitment-sorted encrypted notes. a one-input payment uses a separate padding domain for the second marker. zero-valued outputs have ordinary encrypted delivery and cannot fund an input. the guest verifies conservation including the fee and any public withdrawal. no value remains in the program when it closes. the split-payment example has a different public format.

| pool event | Borsh data bytes | visible fields |
| --- | ---: | --- |
| additional deposit | 5,599 | event tag, hidden owner commitment, amount, personal change root and one encrypted opening |
| internal payment | 11,182 | event tag, two 32-byte markers, two 32-byte commitments with encrypted openings and the absent payout tag |
| withdrawal | 11,222 | the same fields and a public amount and P2MR root |

each encrypted opening uses a four-byte vector length and a [5,522-byte memo](../BOUNDARIES.md#cryptographic-scope). the initial deposit uses the deposit structure directly, without the leading event tag. no public pool field identifies which note slot is change, padding or an actual payment.

## building another payment program

1. define the commitment, public event format, funding checks and how recipients recover from blocks. decide exactly which combinations of inputs the program can authorize.
2. implement a guest that checks every incoming state and private authorization, amount, fee, payout and successor. emit `env::commit_slice(&ctx.journal())` only after success.
3. compile with the [pinned compiler and kernel](tools.py). publish the image ID and source for wallet review. the [example pins](programs/images.json) live outside the node.
4. construct the spend and prove locally with [glyphteck-prover](prover/src/lib.rs). the guest receives a u32 byte length and the private request bytes. place the returned witness on the first proof input. the [example host](src/program.rs) and [offline measurement](examples/measure.rs) show both sides.
5. replay on the same binary. the node needs no guest source, compiler, proving keys or new application code. changing the proof system or increasing consensus limits would require another rule change.

```rust
let program = glyphteck_prover::Program::from_elf(&guest_elf)?;
anyhow::ensure!(program.id() == expected_image);
let ctx = glyphteck_binding::Context::from_spend(
    &tx, &spent_coins, program.id(), states.as_flattened(), &public_data,
).ok_or_else(|| anyhow::anyhow!("invalid spend context"))?;
let i = ctx.inputs.iter().position(|input| input.state.is_some())
    .ok_or_else(|| anyhow::anyhow!("missing proof input"))?;
let request = encode_private_request(&ctx, &private_inputs)?;
tx.input[i].witness = program.prove(&r0vm_path, &ctx, &request)?.witness;
```

## interoperability vector

the [two encoding vectors](binding/tests/vector.rs) use 32 copies of `11` in hex for the image. the transaction has version 2, locktime 101, empty scriptSigs and public data `616263`. amounts are in sats. txid ranges below are inclusive and in wire order.

| input | txid | vout | sequence | sats | previous script |
| ---: | --- | ---: | --- | ---: | --- |
| 0 | `00` through `1f` | 3 | `ffffffff` | 10,000 | ordinary `0020` followed by 32 copies of `33` in the first vector, proof lock with state `33` repeated 32 times in the second |
| 1 | `20` through `3f` | 7 | `fffffffe` | 20,000 | `532040553797c7342acaf28371c760c36cf1523cde22d9bd52190d1fa2ede1240af0`, state `22` repeated 32 times |

output zero sends 22,000 back to the first script. output one sends 7,000 to `0020` followed by 32 copies of `44`. the fee is 1,000. these examples specify serialization only.

| proof inputs | journal bytes | journal sha-256 |
| --- | ---: | --- |
| second | 400 | `322cc0ea2fc30c020c017f646391697a582862bedea97dc0cd78f62140dab397` |
| both | 432 | `0eb4460fceb209e80c2bd8e1abebe94c0e50195dbc98567b3e7b5024bfbe9e75` |

### public block examples

use transaction index one at the indicated heights in the [recorded round](README.md#recorded-round). reconstruct all previous outputs and select the proof input by its previous script. at heights 107–109 the P2MR signature is on input zero. the journal includes its previous coin with a zero state tag. each of these examples has exactly one proof input. compare with the [offline reader](examples/measure.rs).

| height | program | proof input index (zero-based) | journal bytes | journal SHA-256 |
| ---: | --- | ---: | ---: | --- |
| 107 | pool | 1 | 5,996 | `9c34fbbb7a30373a0e6df4b2ae30a1510903ba45722cd74042617f25e9b380b0` |
| 110 | pool | 0 | 11,442 | `40d23cb9c5ae4007b5a9bd26ae3b2969b19f1738bfba5f82bb93031d8d8d6f2d` |
| 116 | split | 0 | 11,377 | `1b83fff501958da8efd0825786c71eb46816a3077ad84411cfa13ba84e21f84f` |
| 117 | pool | 0 | 11,528 | `d6088d0e36ee31755a411cfcd781d718a77de2428b7bec28f9246b91d3ac43ad` |
| 119 | split | 0 | 333 | `1498a5b8573712942a69dd7207f2d6b8b74a288bc63a69f0a06bb5d2153e1911` |
