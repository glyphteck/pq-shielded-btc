# what the experiment establishes

## what an observer sees

in a shielded transfer, the recipient gets an encrypted note they can spend again. the sender publishes commitments to new notes and unique markers for the notes being spent. wallets can check the proof without learning which old commitments the markers spend. a withdrawal creates a visible bitcoin output.

| observer | information available |
| --- | --- |
| anyone reading stock blocks | deposits and cancellations, linked funding paths, proof sizes and counts, commitments, spend markers, encrypted messages, payout scripts and amounts, fees, timing and later spends |
| coordinator | deposit amounts, shuffled invoices grouped by amount, sender schedule, active processes, proof submissions, signing progress, public withdrawals and collections. wallet requests omit the private recipient, transfer value, note opening and attachment plaintext |
| a wallet | its own orders, sent and received amounts, attachments, keys and signing record, the shared schedule and invoice directory, and the public data |
| someone controlling the machine | plaintext input files, all wallets, unlock files, keys, private state and process timing |
| anyone reading research blocks | pool state changes, deposits, withdrawals, pool total, fees, fixed-width payment events, spend times and the separate claim program's redemptions |

**the public record can still give a payment away.** a single deposit followed by uniquely sized payouts can reveal a recipient's net gain. publishing the [test instructions](tests/rounds/forward) also reveals the route and amounts by design. knowing a schedule, an invoice key or the timing of a submission narrows the possibilities further. the [local runner](src/payments.rs) reads each order in its sending wallet process. process separation on one host provides no protection against the host.

the [published stock recording](RECEIPT.md) used a particular schedule. four funders each deposited 4.5 million sats, exchanged payments in pairs, then spent incoming notes to new recipients. each funder sampled an initial value from 1,500,001 through 2,024,288 sats. the six equal withdrawals of 3 million sats reveal each funder's net contribution to anyone who knows the test. the recording contains no sender instruction files.

the [accounting comparison](tests/rounds/private_payments.rs) holds the funding terms and payout scripts constant while changing routes and amounts. the final bitcoin payments match, while the transcript commitment changes. this comparison cannot establish indistinguishability or an anonymity set.

## bitcoin ownership

| stage on stock core | who can act |
| --- | --- |
| after deposit | each depositor has its own one-time spending key. a cancelled deposit is refunded before any notes enter the round |
| during private transfers | wallets verify and spend pending notes. no recipient can force a bitcoin payout |
| during publication | each funder pays for its own publication fragments. the first spend moves its principal and a fee share to its own reserve. mining fees and publisher income can already be paid if settlement stalls |
| preparing settlement | after checking the transcript and their own claims, all funders need a common draft. one missing signature can stop the payment |
| after releasing a contribution | retain the exact signed bytes and live signing record. a signed contribution has no guaranteed unilateral refund if another participant withholds a signature |
| after confirmation | recipients control separate one-time bitcoin outputs. a recipient can sign their own spend from restored state before the funders or publisher return. delivery is batched for the experiment |
| after a reorganization | rebuild from the confirmed chain. detaching the joint spend removes every payout. removing publication too restores the original deposits |

the joint transaction settles all withdrawals together. funding, publication and collection are separate. the [research pool](research/PROTOCOL.md) changes the withdrawal rule. the node enforces the selected program on a pool spend. a holder with its note, key, public history, current state, prover and fee budget can request an exit. competing transactions spend the same state coin, so a holder may need to rebuild the proof. neither demonstration guarantees confirmation.

## who verifies what

- **bitcoin core** checks scripts, signatures, previous outputs and value conservation. [relay policy](https://bitcoincore.org/en/releases/30.0/) can differ by node. disconnected admission says nothing about propagation.
- **the [stock reader](src/chain.rs)** reconstructs the funding graph, fragments, proof commitments, fee shares and outputs. joint signatures use [all outputs and one input](https://bips.dev/143/). the signed data output commits to the intended input roster. the reader checks that the actual input set matches it. bitcoin itself treats this commitment and the proof bytes as data.
- **the [stock wallet](src/participant.rs)** retains the one-time keys and note seed. it checks the payment against its local instruction, signs its own contribution and reopens its encrypted state. on recovery the wallet opens its redeemed notes, checks their sum against the confirmed withdrawal, compares their openings and attachments with the saved decision, and ensures it has no spendable notes left. the public reader cannot certify which person owns a hidden note.
- **the [research node](research/verifier/src/lib.rs)** verifies a recursive STARK bound to the actual transaction, previous outputs, locked program and state. users must separately check the initial deposit and program ID. public bitcoin has no obligation to enforce either experimental witness version.

## backup requirements

a stock wallet needs its note seed **and** the one-time keys for its bitcoin outputs. the [storage component](delivery/src/recovery.rs) stores an encrypted snapshot for each and keeps a separate live record. the wallet locks the live record and saves the exact request digest before signing. it saves the signed transaction before releasing it. reopening the same request returns the original bytes. a changed request or missing decision record stops signing. restoring the portable snapshot alone cannot undo a recorded decision. the research wallet derives its personal keys from a seed and signs with stateless SHRINCS under [a single Hashstone leaf](research/src/p2mr.rs).

**disposable local keys.** during creation the runner keeps encrypted snapshots, live records and the unlock files in separate locations under `~/.local/state/glyphteck-shielded-bitcoin/`. each run and participant has its own directory. the directory permissions limit access to the current account on unix. **that account can read the unlock files and control every participant.** separate processes on this machine demonstrate the wallet protocol, without providing isolation from the host. keep the entire directory private. never publish or clone it.

if creation stops, rerun the same command with the same output path and software. the round name derives from the experiment and the absolute output path. only one process can run it at a time. the runner restores the original mature funding blocks and saved keys, messages, proofs, joint drafts and completed transactions. later blocks are mined again on a new disconnected node and can have different block hashes. a changed operation cannot reuse a saved result. choosing a different filename creates an unrelated round.

successful creation replays the blocks, durably saves the public file and removes the private directory for that run. an interruption can leave private state behind. the larger research exercise resumes from the same working directory and removes its state on success. cleanup is ordinary file deletion. no secure erasure is claimed.

in the [published stock round](RECEIPT.md) the fifth depositor exits after signing and before broadcast. a new wallet process must recover the identical signed cancellation. the other wallets close before a fresh node imports the payment. new payout and publisher processes then reopen their records. in the [research exercise](research/src/funded/plan.rs) the payout owner, offline recipient and both claimants reopen on the imported chain.

a complete device loss can remove the unlock files and live signing history. restoring both the live state and snapshot to an earlier point or running independent copies of the same device is outside this protection. a deployable one-time wallet would need independently retained, rollback-resistant state.

to exercise the decision store across process exits, run

```sh
cargo run --release --locked -p glyphteck-delivery --example recovery
```

the [example](delivery/examples/recovery.rs) archives only the encrypted snapshot. one worker exits after the request is durable. the next refuses a different request. a third finishes the original operation using the archived snapshot and the live record. a fourth recovers the identical bytes after the original snapshot is gone. the last refuses a different request again. losing the live directory must stop recovery. the operation here creates a randomized encrypted memo. the funded stock round uses the same store for one-time bitcoin signatures.

the public stock file contains block hex and the witness scripts of live outputs for template checking. those scripts disclose public key material normally hidden until a P2WSH spend. the file omits private keys, backups, plaintext attachments and note openings. never fund these experimental scripts with real bitcoin.

## cryptographic scope

- the [PQSB implementation](https://github.com/EspressoSystems/PQSB/tree/3580b122962cca4089b92ae11cbd0ab1791682c5) combines hash-based one-time conditions with ordinary signature checks. level 85 names a classical target. it does not give a quantum security rating. the [local changes](joint-sighash.patch) for joint signing need independent review.
- the [reader](src/pqsb.rs) checks all public script templates, commitment uniqueness, compressed keys and signature types. core validates actual spends. neither establishes entropy quality or the absence of other signatures.
- the stock note tree uses SHA-256. its [recursive aggregate](src/agg.rs) also uses KoalaBear and Poseidon2. the optional build uses a [RISC Zero recursive STARK](https://dev.risczero.com/api/3.0/security-model) with no pairing-based proof conversion. neither demonstrates a proof of end-to-end post-quantum security or perfect zero knowledge.
- every [memo](delivery/src/lib.rs) uses [ML-KEM-768](https://csrc.nist.gov/pubs/fips/203/final), HKDF-SHA256 and [XChaCha20-Poly1305](https://docs.rs/chacha20poly1305/0.10.1/chacha20poly1305/). the note commitment and encoding domain are authenticated. a fresh encapsulation and 24-byte nonce protect each message. the 5,522 bytes cover a 1,088-byte encapsulation, nonce, 4,394-byte encrypted body and 16-byte tag. the body contains the value, blinding, private lengths, up to 255 content-type bytes, up to 4,096 file bytes and padding. payment, change and padding have the same public size. a saved recipient key can still open old messages.

## what the transport measures

```sh
cargo run --release --locked -- privacy
```

the [workload](delivery/src/measurement.rs) starts groups of 4, 16, 64 and 128 local client processes. each submits four independent registrations, then sends one encrypted message to another client. recipients scan every message and check the exact amount and payload. the harness deliberately knows the chosen recipient permutation to verify delivery. this measures message sizes, delivery, recovery and scan work. these clients have no funded bitcoin inputs.

the [relay](delivery/src/mix.rs) uses three separate loopback processes with fresh ML-KEM keys. a sender wraps a fixed-width packet for each hop. each hop authenticates the current layer, collects the complete batch and shuffles before forwarding. the stock round also sends invoice registrations, private payment proofs, withdrawal proofs and collection transactions through the relay.

the [transaction relay](regtest/src/relay.rs) collects signed bytes, with the driver using witness transaction IDs to restore the required order for deposits, publication and service collection. the joint transaction is a single assembled submission. [payout collections](src/carrier.rs) enter a common batch without an owner-specific transaction ID in the request. the driver orders them by their public previous outputs after shuffling. the two research payment programs use sequential spends of shared state. the independent final research collections travel together.

the demo does not hide traffic from its operator. a host can observe timing and files. the clients are local, relays can stop a batch and different packet classes have different sizes. no independent operators, cover traffic, remote discovery or censorship resistance have been demonstrated.

both release builds ran the same [workload](delivery/src/measurement.rs) on a shared 8 gb apple silicon mac. these are single runs at different times. host load affects the results. each pair of times gives stock first and research second, in milliseconds. registration includes client startup. delivery includes submission, shuffling and collection. scanning includes transport to every wallet and checking the decrypted contents. the client and message counts matched in the two runs.

| clients | registrations | registration ms | payments recovered | delivery ms | opens attempted | scan ms |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 4 | 16 | 222 / 100 | 4 | 34 / 19 | 16 | 7 / 1 |
| 16 | 64 | 289 / 235 | 16 | 42 / 29 | 256 | 32 / 18 |
| 64 | 256 | 1,345 / 878 | 64 | 84 / 62 | 4,096 | 322 / 256 |
| 128 | 512 | 2,027 / 1,872 | 128 | 108 / 85 | 16,384 | 998 / 836 |

each hop adds 1,128 bytes. before TCP framing the first hop receives 3,416 bytes per measurement registration, 8,938 per note including its commitment, 4,664 per stock invoice, 403,384 per stock wallet submission and 403,388 per regular transaction packet. the sixteen-fragment batch therefore sends 6,454,208 bytes to its first hop. in the delivery workload, attachment lengths 0, 1, 512 and 4,096 all have the same packet size. scanning every message avoids asking a server for a particular recipient's messages. across the group it costs one decryption attempt per wallet per message.
