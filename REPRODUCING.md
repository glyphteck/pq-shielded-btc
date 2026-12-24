# reproducing the round

start with the [public replay](README.md#replay-the-public-round). the fixture is public data. a fresh creation generates different keys, commitments, proofs and transaction ids. the fixed funding terms set the miner and service fee budgets.

an interrupted `create` resumes with the original output path. the [local checkpoint](BOUNDARIES.md#backup-requirements) holds disposable private wallet state outside the project. never share it. a resumed round reuses its signed transactions. newly mined block timestamps and tip hashes can change.

## observations

| observer | evidence |
| --- | --- |
| bitcoin core during creation | [checks standard mempool admission](https://bitcoincore.org/en/doc/30.0.0/rpc/rawtransactions/testmempoolaccept/) for every non-coinbase transaction. the runner compares the txid, wtxid, virtual size and base fee with its own calculations before mining. the stock run detaches height 128 by itself, restores it and later detaches heights 112 through 138. |
| bitcoin core during replay | accepts the exact blocks on an empty node. the runner compares every remaining coin's value and script with [the confirmed output](https://bitcoincore.org/en/doc/30.0.0/rpc/blockchain/gettxout/). replay does not repeat mempool admission. |
| public reader | checks the one-time script profiles, individual inputs, claimed outputs, fees, withdrawals, proof commitments, proof verification and final backing |
| wallet during creation | recovers the private amounts and attachments, reconciles them against its invoice keys and actually spends the payouts |
| publisher during creation | spends four independent fee outputs and reports the net after those miner fees |

for an independent reproduction, record the operating system, rust and bitcoin core versions, command, public file digest and first unexpected block height. compare the note root and block hashes only for the same fixture. the [settlement checks](tests/settlement.rs) can also reconcile the fixture offline once cargo has the dependencies. run `cargo test --release --locked --test settlement` from this directory.

## compare a receipt

run the [receipt example](README.md#use-the-reader-in-another-wallet). stdout contains one JSON object. the round totals include every confirmed spend except coinbase transactions. `live_sats` includes funding change and collections. `backing_sats` counts only the coins backing outstanding notes.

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

the [research fixture](research/README.md#recorded-round) uses a different settlement format. its only json field is `blocks`. follow the first four coinbase outputs into the pool and the fifth into the split payment. each deposit puts pool backing at output zero and returns the unused funding at output one. the opening metadata is the final output. a continuing program keeps output zero and pays withdrawals at output one. the last split claim takes output zero and closes that program. heights 106, 115 and 120–123 carry a single SHRINCS signature. at 107–109 the depositor signs input zero and the pool proof is on input one. the remaining nine transactions carry one proof on input zero. derive the input type from its previous output. v2/32 is P2MR and v3/32 is program state in this build. for each personal input, the witness item sizes are 5,777, 50 and 1 bytes. recompute [the Hashstone leaf](research/PROTOCOL.md#what-the-sample-programs-check) and compare it to the 32-byte root in the spent coin. the [research reader](research/src/funded.rs) checks both image IDs, reconstructs both states and compares every fee with the quote. use [the wire description](research/PROTOCOL.md) for the exact locking script and journal.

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
