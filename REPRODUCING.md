# reproducing the round

the [public replay](README.md#replay-the-public-round) checks a recorded round with stock bitcoin core. the [receipt](RECEIPT.md) describes that recording. a fresh run generates new keys, commitments, proofs, transactions and block hashes.

## verify a single transfer

the [transfer example](examples/transfer.rs) takes two disposable amounts in sats. the first funds a synthetic note and the second pays a recipient. choose a smaller payment so the sender gets change.

```sh
CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1 cargo run --release --locked --example transfer -- 100000 35000
```

this creates one new proof. the example encodes the payment, verifies it from the public bytes, rejects a repeat and checks each wallet’s balance. it never starts a node, signs a bitcoin transaction or writes a wallet. use the [recorded round](README.md#replay-the-public-round) to check bitcoin settlement without creating proofs.

## create a round

the stock runner reads a directory of local instructions. [the forwarding test](tests/rounds/forward) starts with one deposit. the first recipient spends part of the payment before settlement. each wallet receives its remaining balance in a separate public bitcoin output.

use rust, cargo, a C compiler, the [included node](BITCOIN.md#build-the-node) or upstream `bitcoind`, python 3.12 or later, git, a unix shell and a C++17 compiler available as `g++`. the [preparation script](prepare.py) verifies a pinned PQSB archive, extracts the signing modules, applies the [joint signing patch](joint-sighash.patch) and builds the signer under `target/`. see [build inputs](#build-inputs). the reference machine ran rust 1.98.1 and bitcoin core 32.1 on apple silicon.

```sh
python3 prepare.py
cargo run --release --locked -- create tests/rounds/forward ./my-round.json
cargo run --release --locked -- replay ./my-round.json
```

choose an unused output filename. setting `CARGO_BUILD_JOBS=2` and `RAYON_NUM_THREADS=2` limits parallel work. creation can take hours. the [signers](src/joint.rs) try common transaction drafts until every funder can sign. readiness counts show progress within a draft. the runner checks mempool admission, restarts wallets, exercises reorganizations and replays the result on a fresh node before saving it.

if interrupted, repeat the same command with the same input files and output path. [disposable recovery state](BOUNDARIES.md#backup-requirements) lives outside the checkout under `~/.local/state/glyphteck-shielded-bitcoin/`. keep it private. a successful run removes the recovery state. your input files remain on disk.

### write a payment plan

put `round.json` and the senders’ orders in a local directory. pass that directory after `create` and choose a new output path. [the schedule](tests/rounds/forward/round.json) sets funding and payment order. the runner shuffles invoices within each deposit amount and assigns local names. use up to 64 letters, digits, underscores or hyphens. names must be distinct even ignoring case. `round` is reserved. each wallet has one final withdrawal.

| field | meaning |
| --- | --- |
| `wallets` | a list of names and public `deposit_sats` amounts. zero means the wallet starts empty. positive amounts can differ. the runner funds miner and publisher fees separately. |
| `refunds` | deposit amounts for independent cancellation and restart checks. these deposits never enter the note ledger. use an empty list to omit cancellations. |
| `batches` | ordered groups of independent senders. the runner groups the senders in fours for the pinned recursive verifier. each remaining sender uses an individual SHA-256 proof. put dependent payments in later groups. |
| `fragments_per_funder` | publication budget per funding wallet. each fragment carries 98,000 bytes. fees cover the full padded size. a transcript that exceeds this budget cannot settle. |

each sender supplies a file named after its wallet, such as [alice.json](tests/rounds/forward/alice.json) or [bob.json](tests/rounds/forward/bob.json). add one order per appearance in the schedule, in order. `to` is a different wallet in the directory. `sats` is a positive integer. the optional `attachment` holds a content type and a byte array. a wallet with no orders needs no file.

**these are plaintext local inputs.** only the sending wallet process reads its orders. anyone with access to the directory can read them too. keep your own inputs outside the repository. the public block file contains neither the schedule nor the order files.

the [combined payment test](tests/rounds/combine) uses different deposit sizes. its recipient spends both incoming notes to send more than either note was worth. to try a different amount, change the payer’s order and leave the schedule alone. to add a payment, add the sender to a batch and put the corresponding order in that sender’s file.

### what limits a round?

- **spending.** a transfer needs positive change. a single payment can spend one or two notes. each aggregated payment spends one. each wallet must finish with one or two unspent notes and enough sats to collect a non-dust output after fees.
- **publication.** multiply the number of funders by `fragments_per_funder` and then by 98,000 to get the byte budget. it must cover every envelope and its four-byte length. funders commit to this budget before signing. raising it adds a miner fee for every extra fragment, even when it carries padding.
- **size.** the [relay](delivery/src/mix.rs) limits each batch to 16 MiB. the [file reader](regtest/src/round.rs) limits each input and the saved block file to 16 MiB.

a small round with a single funder and distinctive balances can reveal much of the payment history. compare [what an observer sees](BOUNDARIES.md#what-an-observer-sees) with what you know from the order files.

## use the reader in another wallet

the [rust example](examples/receipt.rs) exports a verified public receipt. the JSON includes settlement costs, the withdrawal outpoints and a SHA-256 digest for every data output. node progress goes to stderr.

```sh
cargo run --release --locked --example receipt -- fixtures/regtest.json > receipt.json
```

to replay a public round from another rust project, pin the library to the release below. it reads both the published fixture and rounds created from your own plans. the library returns the [confirmed amounts and original bytes](src/chain.rs) after stopping its temporary node.

```toml
[dependencies]
pq-shielded-btc = { git = "https://github.com/glyphteck/pq-shielded-btc", tag = "v0.2.0" }
```

```rust
use pq_shielded_btc::StockRound;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let file = std::env::args_os().nth(1).expect("provide a public round file");
    let receipt = StockRound::read(file)?.replay()?;
    let round = receipt.settlement;
    println!("{} transfers, {} withdrawals, {} miner sats",
             round.transfers, round.payouts.len(), round.miner_sats);
    Ok(())
}
```

pass the path to [the public round](fixtures/regtest.json) as the first argument and [compare the records](#compare-a-receipt) with your own bitcoin reader. keep your wallet accounts and private keys separate.

## measure private delivery

```sh
cargo run --release --locked -- privacy
cargo run --release --locked -p glyphteck-delivery --example recovery
```

the first command starts three loopback relays and groups of up to 128 local wallet clients. each client registers four destinations, sends one encrypted payment message to a different client and finds its own message by scanning every delivery. no bitcoin node or signing tools are needed. [what this measures](BOUNDARIES.md#what-the-transport-measures) explains why the client count cannot be read as an anonymity set. the second command exercises the [one-time decision store](BOUNDARIES.md#backup-requirements) across process exits and snapshot recovery.

## optional research checks

the first command checks [published signature vectors](RESEARCH.md#signature-compatibility) in rust and C++ with python 3.12+, cargo, git and a C++20 compiler. the second reads [current and archived SHRINCSnet blocks](research/README.md#shrincsnet-interoperability). neither needs a signet wallet. the third builds [a bitcoin core research node with Hashstone and a proof rule](research/README.md#run-the-optional-build) and replays a shared pool and a separate two-claim payment on disconnected regtest.

```sh
python3 research/run.py vectors
python3 research/run.py shrincsnet
python3 research/run.py replay research/fixtures/funded-regtest.json
```

## observations

the heights, counts and amounts below describe the [published fixture](RECEIPT.md).

| observer | evidence |
| --- | --- |
| bitcoin core during creation | [checks standard mempool admission](https://bitcoincore.org/en/doc/30.0.0/rpc/rawtransactions/testmempoolaccept/) for every non-coinbase transaction. the runner compares the txid, wtxid, virtual size and base fee with its own calculations before mining. the stock run detaches height 128 by itself, restores it and later detaches heights 112 through 138. |
| bitcoin core during replay | accepts the exact blocks on an empty node. the runner compares every remaining coin's value and script with [the confirmed output](https://bitcoincore.org/en/doc/30.0.0/rpc/blockchain/gettxout/). replay does not repeat mempool admission. |
| public reader | checks the one-time script profiles, individual inputs, claimed outputs, fees, withdrawals, proof commitments, proof verification and final backing |
| wallet during creation | recovers the private amounts and attachments, reconciles them against its invoice keys and actually spends the payouts |
| publisher during creation | spends four independent fee outputs and reports the net after those miner fees |

for an independent reproduction, record the operating system, rust and bitcoin core versions, command, public file digest and first unexpected block height. compare the note root and block hashes only for the same fixture. the [settlement checks](tests/settlement.rs) can also reconcile the fixture offline once cargo has the dependencies. run `cargo test --release --locked --test settlement` from this directory.

## how the reader derives a round

the public file carries the same `gsn1` records for all schedules. the [reader](src/plan.rs) counts the funding blocks before the coinbase maturity interval. the transaction whose last push is `gsn1` followed by byte 2 and a 32-byte digest identifies settlement. its input count gives the active funding count. each spendable output must have a matching withdrawal proof.

the excess funding coins identify deposits refunded before the round. all remaining transactions between refunds and settlement must divide into equal-length publication chains, one per active deposit. the reader reconstructs every output and fee and verifies every signature profile. it checks one collection per withdrawal and per publisher output. block positions alone confer no credit.

the [funding commitment](src/settlement.rs) includes a quote header and all funding rows. the header uses whole-sat averages, rounded down, for principal per funder and principal per withdrawal. the quoted source and reserve in the header use that average principal plus the relevant fees. each serialized row binds its actual source outpoint, output amount and scripts. the actual reserve is that funder's own principal plus a joint fee share. withdrawal amounts come from the terminal proofs.

read length-prefixed envelopes until zero padding or the end of the transcript. the final records must be individual withdrawals in ascending payout-script order, one per spendable settlement output. earlier records are payments. a single proof can use one or two input markers. an aggregate uses one per spend. payments create a recipient note and change and have no public outflow. after each verified payment envelope, bind its exact encoding into the ledger. all terminal proofs use that final ledger and root, add no notes and exhaust the funded balance. the detailed positions below refer to the published recording.

## compare a receipt

run the [receipt example](#use-the-reader-in-another-wallet). stdout contains one JSON object. the round totals include every confirmed spend except coinbase transactions. `live_sats` includes funding change and collections. `backing_sats` counts only the coins backing outstanding notes.

- `settlement` covers heights 112–128. the bitcoin payout amounts and scripts in `payouts` are public. the reader has no list of individual transfer values.
- `publications` contains five deposits, sixteen fragments and one final commitment. compare each record’s height, zero-based output index and transaction id in display order, excluding the witness from the txid.
- for `payload_bytes` and `payload_sha256`, strip the `OP_RETURN` and push-length encoding. keep the whole push, including `gsn1`. hash it once with SHA-256 and encode it in lowercase hex.

matching the 22 records tests extraction. [replay](src/carrier.rs) separately checks blocks and application proofs.

## read the blocks independently

the json field `blocks` is an array of hex-encoded, consensus-serialized bitcoin blocks from height one in ascending order. both fixtures omit genesis. the stock file also has `unspent_scripts`, a list of hex-encoded witness scripts sorted by their 32-byte P2WSH program. compare each script’s SHA-256 to its output program. spent outputs already reveal the script in the last witness item. the extra list lets a reader check the remaining script templates without any wallet keys.

for an independent [accounting check](tests/settlement.rs), follow the first five coinbase outputs through all subsequent transactions. index spendable outputs by transaction id and output number. subtract the sum of each transaction’s outputs from its total input value to obtain its miner fee. keep the publisher payments in the output sum. ignore subsequent coinbase rewards, which go to unspendable scripts. the remaining balances plus miner fees must equal 25 billion sats.

### stock publication

each deposit pushes ASCII `gsn1` followed immediately by a deposit envelope. check the amount and output script against the funding row. h110 has a real deposit envelope but the spend at h111 cancels it. only the first four deposits initialize the round, in block order.

the [publication](src/settlement.rs) at heights 112–127 consists of four sequences of four spends, ordered by the funding outpoint. the first spend creates the reserve at output zero and a transit coin at output one. follow the transit coin to the next transit output, again to a transit output, then to a service payment. the last output of each spend carries one record.

| pushed byte position | contents |
| ---: | --- |
| 0–3 | ASCII `gsn1` |
| 4 | 1 |
| 5 | global fragment number 0–15 |
| 6–37 | shared transcript digest |
| 38–98,037 | exactly 98,000 bytes of the padded transcript |

concatenate the sixteen slices in index order. verify the digest and all sixteen headers. the [transcript](src/clearing.rs) has eight `u32_le(length) || envelope` records, then zeros up to 1,568,000 bytes. the first two records are four-spend aggregates and the remaining six are single withdrawals. check that decoding and re-encoding each record reproduces the exact bytes, including lengths.

```text
field(x)   = u64_le(len(x)) || x
H(t, ...)  = SHA256(ASCII("glyphteck/pq-shielded-btc/v1/") || ASCII(t) || field(x1) || ... || field(xn))
digest     = H("transcript", padded_transcript)
roster     = concat(bitcoin_serialize(reserve_outpoint) || bitcoin_serialize(reserve_txout))
final_push = ASCII("gsn1") || 0x02 || H("distribution", digest, roster)
```

build the roster from the four reserves in publication order at heights 112, 116, 120 and 124. at height 128 compare the actual input set with the roster. check six distinct P2WSH programs in ascending byte order, 3,000,000 sats each, followed by the zero-valued final push. the commitment authenticates the roster to the application. the screening of the input set is performed by the [reader](src/chain.rs).

### note accounting

the [envelope](src/ledger.rs) uses little-endian integers. a vector carries its length in bytes as a u32. `hash` means 32 raw bytes. memo lengths are implicit. a deposit starts with byte 0, its u64 funding amount, hidden commitment input and a 5,522-byte memo. the other two encodings are

```text
single    = 1:u8, verifier_id:hash, body:vector, proof:vector
aggregate = 2:u8, verifier_id:hash, count:u16, body:vector × count, proof:vector
body      = kind:u8, anchor:u32, marker:hash, [second_marker:hash], fee:u64,
            [payout_sats:u64, payout_program:hash], slots:u8, note × slots
note      = commitment:hash, memo:[u8;5522]
```

the active payments use kind 1, one marker and two notes. the four bodies use ascending marker order and each note pair uses ascending commitment order. check anchor 4 on the first aggregate and 12 on the second. neither may pay out or charge a fee. the six kind-4 claims each have two ordered markers, anchor 20, no new notes and one 3,000,000-sat payout. compare the programs with the bitcoin outputs. require all twenty distinct spend markers and no remaining notes. the [memo layout](BOUNDARIES.md#cryptographic-scope) has no public attachment length.

the [ledger](src/ledger.rs) starts with `H("pool", bitcoin_serialize(first_active_deposit_outpoint))`. apply `H("clearing", previous_pool, plan)` with the [funding plan](src/settlement.rs) before the first layer. that plan is `gsn1`, eight little-endian u64 values (fee rate, principal, denomination, service fee, funded amount, reserve amount, fragments per payer, fragment length), then four rows. each row is the consensus-encoded deposit outpoint and output, followed by raw 32-byte programs for reserve, three transits and service. after each verified aggregate update the pool with `H("clearing", previous_pool, encoded_aggregate)`. all six withdrawals use the same resulting pool and root. use the exact [pinned verifier](#build-inputs) for both batches.

### bitcoin authorization

for the [joint spends](src/joint.rs), check transaction version one and signature type `0x81` at witness item zero and at zero-based indices `4 + 5i` and `6 + 5i` for `i` from 0 through 8. [bip 143](https://bips.dev/143/) commits each input to all outputs, its own coin and sequence and the shared locktime. the transaction’s other inputs are outside this signature commitment. the application separately checks the committed roster. individual spends use version two and type `0x01`.

use `W = 4 × base_bytes + 2 + 3929 × input_count` for the quoted maximum weight. each payer contributes `ceil(2 × ceil(W / 4) / input_count)` sats. the fixed witness allowance and whole-sat division can put the total slightly above the 2 sat/vB floor. the quote prices the four publications and a share of the joint spend in advance. all funding change is returned at deposit.

### research transactions

the [research fixture](research/README.md#recorded-round) uses a different settlement format. its only json field is `blocks`. follow the first four coinbase outputs into the pool and the fifth into the split payment. each deposit puts pool backing at output zero and returns the unused funding at output one. the opening metadata is the final output. a continuing program keeps output zero and pays withdrawals at output one. the last split claim takes output zero and closes that program. heights 106, 115 and 120–123 carry a single SHRINCS signature. at 107–109 the depositor signs input zero and the pool proof is on input one. the remaining nine transactions carry one proof on input zero. derive the input type from its previous output. v2/32 is P2MR and v3/32 is program state in this build. for each personal input, the witness item sizes are 5,777, 50 and 1 bytes. recompute [the Hashstone leaf](research/PROTOCOL.md#what-the-sample-programs-check) and compare it to the 32-byte root in the spent coin. the [research reader](research/src/funded/reader.rs) checks both image IDs, reconstructs both states and compares every fee with the quote. use [the wire description](research/PROTOCOL.md) for the exact locking script and journal.

## inspect the implementation

- [payment instructions](src/payments.rs), [batch and withdrawal rules](src/clearing.rs) and the [wire format](REPRODUCING.md#read-the-blocks-independently)
- [wallet processes](src/participant.rs), [joint signing](src/joint.rs), [wallet](src/wallet.rs), [delivery](delivery/src/lib.rs) and [one-time bitcoin keys](src/pqsb.rs)
- [local proofs and aggregation](src/agg.rs), [single spends](src/single.rs) and the [shared note tree](src/sha256_hash.rs)
- [settlement plans](src/settlement.rs), [proof verification](src/ledger.rs) and [public accounting](src/chain.rs)
- [encrypted recovery](delivery/src/recovery.rs), [batch transport](delivery/src/mix.rs), [round creation](src/carrier.rs) and the [local node](regtest/src/lib.rs)
- [personal coins](research/src/p2mr.rs), [transaction proof verifier](research/verifier/src/lib.rs), [pool](research/payments/src/pool.rs), [split payment](research/payments/src/split.rs) and [research round](research/src/funded.rs)

## build inputs

| public input | pin |
| --- | --- |
| [rust dependencies](Cargo.lock) | use cargo with `--locked` |
| [four-leaf verifier](fixtures/agg4.verifier) | sha-256 `7bdfdd4b92d1e89941b4e5e8c174525815ad2ad72042f3c388575158c573bb9e` |
| [PQSB source](https://github.com/EspressoSystems/PQSB/tree/3580b122962cca4089b92ae11cbd0ab1791682c5) | git `3580b122962cca4089b92ae11cbd0ab1791682c5` |
| [upstream source archive](https://codeload.github.com/EspressoSystems/PQSB/tar.gz/3580b122962cca4089b92ae11cbd0ab1791682c5) | sha-256 `79d528d65fe44d31b6d78f296dfc5991bda22f5172f844c08eac58c9727552fb` |

the verifier is the public byte string emitted by [aggregate_tree](src/agg.rs) for four leaves. creation compares the newly generated bytes with the embedded artifact. a publisher cannot select the verifier in the transcript.

[prepare.py](prepare.py) installs only the upstream signing modules, solver files and license into the ignored build directory. [signer.py](signer.py) uses the level-85 tag lock. [the patch](joint-sighash.patch) selects the signature type when the one-time commitments are generated and restores it with the wallet. joint payers vary their own input sequence when preparing a common timestamp. the pinned tag schedule and cutoff still apply. the signer runs in a wallet child process and reads private state from an inherited pipe. the helper has no network or node configuration.

[pqsb.rs](src/pqsb.rs) checks the script template using the digest produced by this public calculation after preparation. the zeros mark the variable public commitments and compressed public key. the calculation never signs or funds a script.

```sh
python3 -B - <<'PY'
import hashlib, sys
from prepare import PACKAGE
sys.path.insert(0, str(PACKAGE))
from qsb2 import p2wsh_tags as tags
limits, count, schedule, groups, _ = tags.LEVELS[85]
template = tags.script_of([bytes(20)] * count, bytes(33), limits, schedule, groups)
print(len(template), hashlib.sha256(template).hexdigest())
PY
```

the expected length is 2,036 bytes. the digest is `2594012feda038c8e3bef284095f4e3cf1a1a8951b1668a32036bb691548b478`.

keep reports confined to disposable regtest data. never share keys, private openings, backups, rpc cookies or wallet files. see the [boundaries](BOUNDARIES.md) for what these observations mean.
