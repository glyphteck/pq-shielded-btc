# shielded payments on a bitcoin core research node

the wallet uses hash-based signatures for personal bitcoin. a separate proof rule lets a shared balance move only when its payment program approves the actual bitcoin transaction. one node runs a [pool](payments/src/pool.rs), a [two-recipient payment](payments/src/split.rs) and a [rolling pool](#independent-payments). a new payment program can choose its own accounting without another node patch.

**disconnected regtest only.** [stock bitcoin core](../README.md) remains the default. a stock node does not protect these experimental outputs. never fund them with real bitcoin.

| operation | what the node checks |
| --- | --- |
| start a pool, fund a split or spend a personal payout | a [SHRINCS signature](src/p2mr.rs) on a P2MR input |
| add to a running pool | the new depositor's signature and a [proof](PROTOCOL.md) for the current pool |
| move notes, withdraw, issue or redeem claims | one proof for the program's state input |

the wallet separately checks the opening state and backing. each [wallet process](src/participant.rs) constructs its own transactions from payment instructions. it derives deposit change and the next collection key from its own seed. private notes use fixed-size [encrypted delivery](../delivery/src/lib.rs). recovery uses [a 32-byte seed](src/wallet.rs) and public history. the node learns the selected program when its coin is spent. the [wallet](programs/images.json) decides which programs to trust.

[optional build](#run-the-optional-build) · [recorded pools](#replay-the-smaller-pools) · [node source](#source-and-patch) · [measurements](#recorded-round) · [limits](#limits) · [repository map](../AGENTS.md#choose-the-project)

## shrincsnet interoperability

[SHRINCSnet](https://shrincsnet.com/) restarted on december 23, 2026. the [new chain](https://github.com/shrincsnet/web/pull/24) uses network magic `792cf696` and activates [Hashstone](https://github.com/bitcoin-hashstone/bitcoin/pull/7) at height one. P2MR removes the key path. tapscript leaf `0xc2` selects a signature scheme by key length. the [wallet](src/p2mr.rs) chooses a 48-byte SHRINCS key, a single leaf and stateless signing. the program witness for shared bitcoin remains local to this project.

for [bip 360 output and address checks](../RESEARCH.md#signature-compatibility) alone, run `python3 research/run.py addresses` from the project root. it needs python 3.12+ and two pinned public data files. it starts no node and needs no compiler.

with python 3.12+, cargo, git and a C++20 compiler, run these commands from the project root. the first checks the wallet's output encoding and downloads [pinned test answers](../RESEARCH.md#signature-compatibility) and the node source. it builds a small verification program from the same C++ code the node uses. the second reads stored public transactions. after fetching dependencies, the block reader needs no network, signing key, prover or bitcoin node.

```sh
python3 research/run.py vectors
python3 research/run.py shrincsnet
```

### hashstone

the [complete block at height 119](fixtures/hashstone-119.bin) contains both sides of the example. the [funding transaction](https://mempool.shrincsnet.com/tx/383edaa1b7275e8e5165240c71b4bbf5adcd7a4df169672ba59fc2f135243491) locks 100,000 test sats in output 2. the [spend](https://mempool.shrincsnet.com/tx/3fbf343b7967b2ea1b0d2899406daaffb586c32a48e71f1478cb9d18c8046c0c) pays out 80,000, costs 20,000 and measures 242 vB. the witness contains a 548-byte stateful signature, a 50-byte script and a 33-byte control block with one sibling. the [raw block](https://mempool.shrincsnet.com/api/block/00000082f1ef170cfe96e0c6514ccfb840b658247feafce0a4539e90bb3c8010/raw) is 3,576 bytes. its SHA-256 is `c86625184fb3640db979705b866af71b25df873ec0767fb19a1b2a296339fc86`.

on december 23 the [reader](src/shrincsnet.rs) verified this spend using the same leaf hash, transaction digest and signature verifier as the wallet. the two [reference examples](../RESEARCH.md#signature-compatibility) passed as well. the published examples use one sibling. the [local wallet](PROTOCOL.md#what-the-sample-programs-check) requires a depth-zero tree and a 5,777-byte stateless signature. no local demonstration transaction was sent to the public signet.

### archived typed leaf

the following two samples belong to the old chain, with network magic `2dae4e98`. its typed leaf also used version `0xc2`, with different key and script rules. this reader uses the historical BDK implementation for those transactions. the wallet never generates that format.

| height | transaction id | mode | signature bytes including hash type |
| ---: | --- | --- | ---: |
| 6,664 | `6bead90dcc4e6a7588ad168e58213b27956d256ad7a95fe3b9386dae56567664` | stateful | 678 |
| 6,665 | `312f87ed64b6a7a9fc904679611f111b1fe4c317f726b1d71e68c8a0a756cd02` | stateless, spending output 31 | 5,778 |

the [fixture](fixtures/shrincsnet.json) contains a funding transaction and both complete blocks, encoded as hex. its SHA-256 is `651b4323c4c8a02dd112f7dea50b1b629f3c7514646cb229878f50ec1a2d215c`.

### archived HashCover

[77ph's carrier experiment](https://github.com/77ph/shielded-bitcoin/blob/3aa931f7fa327594541599747ef0e249053f12f1/docs/POST-QUANTUM.md#L3592) on the old chain spends output zero from the preceding transaction each time. its leaf uses version `0xc0` and `OP_CHECKSHRINCS`. the [fixture](fixtures/hashcover.json) contains the funding transaction, all blocks from 8,038 through 8,042 and a separate checkpoint at 8,193. its SHA-256 is `4eb05ae80820cd2532274ce74db4e539003b37903bf872369ddbdc643817df82`.

| height | signing mode | signature bytes | payload bytes | vB | test sats paid |
| ---: | --- | ---: | ---: | ---: | ---: |
| 8,038 | stateful | 548 | 4,924 | 1,537 | 3,094 |
| 8,039 | stateful | 564 | 700 | 436 | 892 |
| 8,040 | stateful | 580 | 100 | 288 | 596 |
| 8,042 | stateless | 5,777 | 700 | 1,739 | 3,498 |
| 8,193 | stateful | 612 | 4 | 272 | 564 |

the reader compares the payload bytes at 8,039 and 8,042 directly. both have SHA-256 `d336c29d330236a8de6b10cb360be5cb903496a1871705bf514ff7f0a5ba380e`. the stateless transaction used 1,303 more vB. it needs no stateful signing counter. this pair measures the entire transaction for two concrete spends. signature lengths can differ for other keys and uses.

the first payload is a previously published envelope. the last spend carries only four bytes. block 8,041 has no transaction beyond the coinbase. heights 8,043–8,192 are omitted. the spent outpoint at 8,193 leads back to 8,042.

the [reader](src/shrincsnet.rs) checks heights, linked headers within each interval, checkpoint hashes, transaction roots, witness commitments, outpoints, revealed scripts and signatures. it checks each HashCover spend with both the [signet library](https://github.com/shrincsnet/bdk-dev/tree/6c7e049a3416cc3ff1b635511419d62daefa0aec) and the [wallet library](https://github.com/AppliedPQC/shrincs-rs/tree/3f02d684fc42b641960b6ce6a6123e31fa12b933). this checks the carriers only. the reader does not verify 77ph's note ledger, the entire signet history, the signet challenge or undisclosed branches of the trees. the signet reader prints the transaction ids so a second implementation can compare the exact spends.

## run the optional build

from the project root, use rust with cargo, python 3.12 or later, a C++20 toolchain, cmake 3.22 or later, ninja or a generator selected with `CMAKE_GENERATOR`, git and [core's build dependencies](https://github.com/bitcoin/bitcoin/blob/f3136990412781b6d7e95ee34d405712fe6559a8/doc/dependencies.md) including boost. set `CMAKE_PREFIX_PATH` if boost is outside the default search paths. initial builds fetch pinned public dependencies. limit `CARGO_BUILD_JOBS` and `RAYON_NUM_THREADS` on small machines.

```sh
python3 research/run.py replay research/fixtures/funded-regtest.json
```

replay imports the public blocks into a fresh, disconnected node. it uses neither the guest compiler nor the external prover. the [runner](run.py) builds `glyphteck-proof-regtestd` separately from the installed `bitcoind`. the [shared regtest client](../regtest/src/lib.rs) requires the expected node identity, a temporary data directory, disabled peer networking and a loopback rpc connection.

to read the same results in rust, build the node with the command below and add the printed binary's directory to your path. call `glyphteck_proof_research::funded::Round::read(path)?.replay()?`. the [reader](src/funded/reader.rs) follows the state outputs and validates each opening and all later spends. it reports the verified tip, pinned program IDs, unspent amounts and costs. a pool spend with a public payout may also contain a private payment. a reader cannot tell which recipient spent an earlier note. a consuming workspace needs the same [miniscript patch](Cargo.toml) for the signet library.

to build only the node, reproduce the program IDs or produce new payments, run the corresponding command.

```sh
python3 research/run.py node
python3 research/run.py images
python3 research/run.py create research/tests/rounds/receive.json ./my-payments.json
```

[the installer](tools.py) checks the pinned [RISC Zero compiler](https://github.com/risc0/rust/releases/tag/r0.1.97.0) and [local prover](https://github.com/risc0/risc0/releases/tag/v3.2.0) archives before extraction. the prover runs locally. creation needs an unused output filename, checks mempool admission before mining, restarts for recovery and replays on a new node before writing the fixture.

### reproduce the payment programs

`images` checks complete executable files and the [wallet image IDs](programs/images.json). a mismatch stops the command. the original pool and split identifiers remain pinned. the rolling guest also requires the [composition rule](PROTOCOL.md#verification-budget). the program uses the research workspace lock, a stripped guest profile and remapped paths.

| guest | bytes | SHA-256 of the stripped ELF |
| --- | ---: | --- |
| pool | 117,676 | `f65e96ff14455de74d2ed32c3512efd9db7428b8dccbe18d61d07bf01949de30` |
| split | 93,452 | `c9e1623dc90fbadec58e2da2a8dee241f638f247e0349aab26656e408cfce8f4` |
| rolling | 139,008 | `1c79e8585b9ca2f2c8200b39d3540f088ca8e4169980f8436d95d29705bc4dc3` |

the rolling reference build used linux x86-64. its [image id](programs/images.json) and file digest were measured separately from the original guests. an independent apple silicon build of this guest remains unverified.

the original pool and split reference build used apple silicon. five builds through four path lengths produced identical files. a linux x86-64 build using only the native distribution gave two different images. the target libraries differed, and [Cargo includes the host name in build metadata](https://github.com/rust-lang/cargo/blob/c980f4866141969fab6254a680546a277789d6f0/src/cargo/core/compiler/build_runner/compilation_files.rs#L843-L845) for build scripts and procedural macros.

the [linux build](tools.py) uses the same RV32 libraries as the reference build. it compiles a dedicated Cargo from the matching upstream source archive and normalizes that one metadata label for this guest build. the linux compiler, linker, tool architecture and prover stay native. no system tool is changed. a clean linux reproduction gave the same two files and passed both image checks. the first run needs host rust, the pinned archives, registry dependencies, disk space and time to compile Cargo. subsequent runs reuse that local tool. see [Cargo issue 13922](https://github.com/rust-lang/cargo/issues/13922).

on december 27, a linux x86-64 run of `images` took 623.31 seconds with the dedicated Cargo build and local dependency archives. a second run in the same directory took 0.93 seconds with no recompilation. both files matched the hashes above and the pinned wallet identifiers. these are build timings. a new payment requires separate proving work.

rust 1.98.1 on macOS reports a future compatibility warning for `block 0.1.6`, a dependency of `metal`.

## independent payments

the [rolling pool](PROTOCOL.md#spending-from-an-earlier-root) separates ownership of a note from the time its owner comes online. one payment spends the current pool output and creates up to two private notes. credit a payment only after it confirms on the selected branch and the receiving wallet decrypts a matching note, verifies its amount and checks that its spend marker is unused. a valid public proof alone cannot tell the recipient that its keys can open the note.

| when the sender can act | what the recipient needs |
| --- | --- |
| [direct](tests/rounds/independent-direct.json) means the sender proves and confirms the payment | the recipient can be offline. recover with a seed and validated public blocks. there is no private packet to keep |
| [offer](tests/rounds/independent.json) means the sender prepares a proof and disconnects | the recipient needs the encrypted authorization, expected amount and its own prover to settle. the sender can still spend first. after confirmation the same seed and public blocks suffice |

### check an existing payment

start with the [public costs and disclosure](../COMPARISON.md#what-did-each-history-cost). the files contain regtest blocks only. each replay starts a disconnected research node, verifies the recorded chain and checks a two-block rollback and restoration. it builds the required binaries if needed. no replay needs a wallet, sender, fresh proof or connection to a bitcoin peer.

```sh
python3 research/run.py replay-independent research/fixtures/independent-direct.json
python3 research/run.py replay-independent research/fixtures/independent-close.json
python3 research/run.py replay-independent research/fixtures/independent-forward.json
python3 research/run.py replay-independent research/fixtures/independent-sealed.json
```

to time just the verifier, run the first command below. the second separates a light observer from the node supplying its input. put [`glyphteck-proof-regtestd`](#run-the-optional-build) on the path for that command. neither measurement can establish that the intended recipient got the private instructions.

```sh
cargo run --release --locked --manifest-path research/Cargo.toml --example measure -- research/fixtures/independent-sealed.json
cargo run --release --locked --manifest-path research/Cargo.toml --example independent-scan -- research/fixtures/independent-direct.json
```

### design a payment history

each entry in `payments` supplies a deposit and either an `offer` for one recipient or a `direct` list of orders. give each receiving wallet a number starting at zero, with no gaps. reuse that number for later visits by the same wallet. a payment to one recipient leaves change. two recipients use both note slots, so the amounts must add up to the deposit less the transfer fee. plans can mix delivery methods. senders prepare their offers against the same confirmed root. direct transfers follow while the recipients are away. all senders exit before `wait_blocks` empty blocks and recipient settlement.

list `withdrawals` in the order holders return. each entry names the `recipient` and an `amount`. choose `"all"` to exit or `{"sats": 500000}` for a fixed public payout. a holder can return repeatedly or stay away. the recording needs at least one withdrawal. each remaining balance must be able to pay for a future withdrawal and personal spend.

if the holder already wants a public payout and a private payment at the same time, the [onward payment plan](tests/rounds/independent-forward.json) shows how to request both. `amount.with_payment.sats` goes to the holder's own public output. `amount.with_payment.payment` names one other recipient and their private amount. use an existing invoice number or the next unused number. the recipient can stay offline. the other private slot must hold positive, spendable change for the holder.

**combine only by choice.** the recipient can identify the exact transaction that delivered their note and see the holder's public payout alongside it. [compare the saving and disclosure](../COMPARISON.md#when-can-one-proof-cover-two-instructions) before choosing. a plain withdrawal never sends an onward payment.

the [direct plan](tests/rounds/independent-direct.json) pays two different amounts. one holder withdraws, another leaves with the same public amount, then the first returns and spends private change for a third equal withdrawal. the [closing plan](tests/rounds/independent-close.json) uses the same payment instructions but each owner withdraws the full available amount at the first visit. compare what the two histories reveal.

preview the fees, private receipt count, published proof count, withdrawals and remaining balance before starting a node or generating any proofs.

```sh
python3 research/run.py quote-independent research/tests/rounds/independent-direct.json
python3 research/run.py quote-independent research/tests/rounds/independent-close.json
python3 research/run.py quote-independent research/tests/rounds/independent-forward.json
python3 research/run.py quote-independent research/tests/rounds/independent.json
```

### generate fresh proofs

creation can take hours. choose one plan and a new output path. run the matching commands from the repository root.

```sh
CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1 python3 research/run.py independent research/tests/rounds/independent-direct.json ./direct.json
python3 research/run.py replay-independent ./direct.json
CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1 python3 research/run.py independent research/tests/rounds/independent-close.json ./closed.json
python3 research/run.py replay-independent ./closed.json
CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=4 python3 research/run.py independent research/tests/rounds/independent-forward.json ./forward.json
python3 research/run.py replay-independent ./forward.json
CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1 python3 research/run.py independent research/tests/rounds/independent.json ./independent.json
python3 research/run.py replay-independent ./independent.json
cargo run --release --locked --manifest-path research/Cargo.toml --example measure -- ./independent.json
```

**resuming an interrupted run.** if the output already exists, replay it. otherwise, wait for the first process to exit. keep the same plan, output path and [private test state](../BOUNDARIES.md#backup-requirements) and repeat the creation command. the [driver](../delivery/src/recovery.rs) keeps completed [owner transactions](src/independent/settlement.rs) for that run. it has to restart a proof interrupted in progress. after successful replay and file creation, the driver removes the disposable state. the public recording cannot restore those test keys.

use the [focused checks](../CONTRIBUTING.md#rust-checks) for a proof-free first pass. replay and measurement use only the saved public blocks. the measurement reports individual proof sizes, verification timings and transaction weights, plus the public control ID that can distinguish a composed proof. it skips node validation.

### recover after the sender leaves

for offers, the recipient opens **one packet at a time**. it checks the payer’s proof, the live spend markers and the exact credit it expects before building a transaction. processing a packet needs neither a second packet nor a service to sign or submit the payment. the wallet imports the confirmed prefix, builds its own proof against the current coin and confirms it on an isolated node. the driver relays only that public transaction. the next receiver process starts from the new prefix. the first accepted payment must invalidate a duplicate while leaving the other payment valid.

after confirmation the withdrawal, collection and change checks each import the original 32-byte research seed into a fresh encrypted record. the wallet rebuilds from validated public blocks. the local driver retains completed transaction files for retries after interruption. the recipient finds credited notes, combines them if needed and withdraws with one proof per merge or withdrawal. a further restart must discover the payout, reconstruct the key from the backup and sign a personal SHRINCS spend. a returning wallet checks that its earlier payouts were already spent and sweeps only the new one. each requested withdrawal needs a real proof. for each recipient with private change left at the end, one more restart checks that recipient’s balance and prepares a spend request without proving it. the driver compares the result with the private plan after public validation. replay disconnects the last withdrawal and spend, checks that earlier collections survived, then checks the restored branch, payout and balance.

### follow the confirmed branch

the recording contains one `blocks` list. the [wallet reader](src/independent/stream.rs) follows the actual pool output through empty blocks and other transactions after the opening. `independent::wallet_at` scans a prefix selected by height and block hash on a local research node. `witness` holds the remaining note paths and becomes `None` after the last holder closes the pool. historical `withdrawals` can include spent payouts. `Withdrawal::sweep` rechecks ownership and the unspent output on the active branch before signing.

for a client that keeps only its own note paths, `visit` supplies the same public transactions, input coins and changed paths to everyone. `WalletScan::push` checks each signature, proof and transition locally. `finish` requires output zero of the last pool transaction on the selected branch, including a terminal payout. get it from an independently validated chain. a server that supplies both the updates and the only checkpoint could omit a later payment. the validator still stores the full current index. the local builder needs access to it for fresh update paths.

a wallet can [save its progress](src/independent/stream/checkpoint.rs). call `WalletScan::checkpoint` with the device backup and the verified live output. store the encrypted bytes privately. `WalletScan::resume` takes those bytes, that backup and the same independently checked output. it restores the compact root history, unspent openings, their paths and past withdrawal records. feed it only the changes since that output. `finish` still requires an independently selected endpoint. a detached output needs a checkpoint from the surviving branch or a fresh scan. a closed pool has no state to advance.

the cache leaks its length and belongs to the device that created it. keeping it is optional. a fresh import of the same seed can recover confirmed funds by scanning without it. the one-time bitcoin keys in the stock demo require their own use records.

### what does the observer retain?

with the [research daemon](#run-the-optional-build) on the path, measure an unrelated observer. a separate process checks public records without a node, block file or full validator index. the observer clears its state after the opening and resumes from an encrypted checkpoint before processing the rest. the report separates update bytes, transaction bytes, path bytes and elapsed wallet time. linux also reports that process’s peak resident memory. the parent checks rejection of incomplete history and an incorrect path. retained paths exclude keys, openings, backing coins, program state, blocks and prover memory.

```sh
cargo run --release --locked --manifest-path research/Cargo.toml --example independent-scan -- research/fixtures/independent-sealed.json
python3 -IB examples/budget.py --round research/fixtures/independent-sealed.json
```

### what can still go wrong?

**a sealed offer is still pending.** keep it and the agreed amount until both the exact credit and its confirmation have been checked. an unrelated update cannot expire the authorization. a conflicting spend or removal of its original root by a chain reorganization can prevent settlement. the confirmed note has no refund deadline. a race at the live output can still require a new proof. a third party given a decrypted certificate could submit that particular payment. the demonstration uses no such party. the local operator can observe both wallets, the plan and the timing.

**privacy depends on the history.** public blocks contain deposits, withdrawals, fees, spent markers and encrypted deliveries. two different amounts can lead to the same public withdrawals with different change left inside the pool. the [host comparison](tests/rounds/independent.rs) checks the visible amounts and event lengths for two different allocations. it cannot establish anonymity. in the closing plan someone who knows both recipients cashed out can add each fee back to infer both payment amounts.

## compare personal signatures

the [comparison](src/p2mr/comparison.rs) spends two independent coins on the same research node. each has its own key. the first uses the pool wallet's 5,777-byte stateless signature. the second uses one 548-byte first-leaf signature. both transactions pay the same type of fresh personal output. the reader verifies the exact branch, signature, fee and unspent output.

```sh
python3 research/run.py check-signatures research/fixtures/signatures.json
python3 research/run.py signatures ./my-signatures.json
```

| [recorded spend](fixtures/signatures.json) | signature bytes | transaction vB | fee at 2 sats/vB |
| --- | ---: | ---: | ---: |
| stateless | 5,777 | 1,553 | 3,106 sats |
| first leaf of a new key | 548 | 246 | 492 sats |

the second transaction saves 2,614 sats. these are individual personal spends under the optional node rules. they exclude funding, pool proofs and future key rotation.

**would a dedicated single-key output save much?** the [december mailing list comparison](https://groups.google.com/g/bitcoindev/c/GbssgboCXTI/m/1Neg2hveCAAJ) considers putting just the key and signature in the witness. the [byte check](../tests/public_recordings.py) measures 5,834 and 605 witness bytes for our two single-leaf inputs. encoding just those keys and signatures would take 5,830 and 601 bytes. with everything else held fixed that saves 1 vB per input. the dedicated output is only a size comparison. both recorded spends use P2MR.

the first command checks the installed recording. the second signs two fresh regtest transactions. neither runs a pool prover. the signing process saves a decision bound to the mode, transaction and previous output before reporting success. a reopened wallet must reproduce the same bytes and refuse a different destination. protect the live record independently. simultaneous rollback or duplication of the seed and decision record is outside this model. there is no multi-use stateful signer in the funded wallet.

### choose a payment history

check costs first with `python3 research/run.py quote research/tests/rounds/consolidate.json`. this [local fee quote](../REPRODUCING.md#check-fees-before-proving) builds the rust client only. it reports the proof and signature counts, separates fees charged to the pool from total miner fees and checks the least affordable combination of payment ranges. on december 28 the CLI matched the fees, signatures and proofs of all three saved pool recordings. the first quote took 19.41 seconds including 19.24 seconds rebuilding the host. the two smaller plans took 0.28 and 0.24 seconds with that binary.

the [receive plan](tests/rounds/receive.json) runs a pool on its own. one wallet pays another, then goes offline. the recipient returns after a restart and withdraws. the [funded plan](tests/rounds/funded.json) adds more deposits, forwarding, a public payout during a private transfer and a separate two-claim payment. edit your own local plan to choose a different history. replay reads only the blocks.

- each entry in `deposits` funds a named wallet. the amounts can differ. the pool pays proof fees from its balance.
- `payments` run in order. each names a `from` wallet and a list of `recipients`. each recipient has a `to` name and a `range` with inclusive `min_sats` and `max_sats`. a wallet spends its one or two notes and pays the fee and any `withdrawal_sats`. for one recipient it samples an amount and keeps positive change. the plan must leave enough for later steps across the whole range.
- the [paired plan](tests/rounds/paired.json) pays two distinct recipients in one state update. both amounts and the input balance must be known exactly. the amounts must use the entire remaining value after the fee and any public withdrawal. this uses the same two encrypted note slots and the same program. one payer supplies both payments.
- `withdrawals` lists the wallets that return after a restart to collect their balances. the pool must retain enough backing for a spendable bitcoin output.
- a returning wallet can have [more than two incoming notes](tests/rounds/consolidate.json). before a payment or withdrawal, the wallet combines the two largest notes into one private note and a padded delivery until two inputs remain. each merge costs one additional pool fee and creates a visible pool update with no public payout. the runner refuses a plan that cannot cover all those fees, the final spend and any required non-dust outputs.
- include `split` to run a separate payment alongside the pool. its proof program has two claims. `first_claim_sats` allocates the first. the second receives the remainder after funding and issuance fees.
- anyone who can read a plan knows its routes and ranges. setting both endpoints equal makes an amount reproducible and reveals it to the coordinator. only the payer's wallet chooses the exact amount when the range has multiple values.

to scan the [pool](src/funded.rs) on a separate device, call `IncomingView::export_for_scanner(&owner_backup)?` on the spending device. protect the returned secret with the existing encrypted backup mechanism. give the scanner only that new backup. `IncomingView::from_backup(&view_backup)?` opens it and rejects the spending backup.

run `let (receipt, pool) = round.verified()?` once. `pool.incoming_history(&view)?` includes deposits, change and previously spent notes. the separate split program has no such view.

before collection, use `let pool = round.pool_at(height, hash)?` with a block hash you trust independently. this replays just that prefix, even if later blocks are present in the recording. it returns a view of the pool at that point. the suffix and final accounting remain unchecked. the [restart test](tests/rounds/funded.rs) also checks that an in-memory checkpoint can resume after a rollback to the block before the first payment.

to let someone track spends too, the owner can call `pool.export_tracking(&owner_backup)?`. this gives away the links between each existing receipt and its spend. protect those bytes as a separate authenticated, encrypted backup. the scanner calls `pool.tracked_balance(&view, &grant)?` against the selected history. it refuses incomplete coverage, another pool, a changed prefix or a new receipt. [what a viewing key reveals](../BOUNDARIES.md#incoming-history)

keep the saved block file within the [reader’s 16 MiB limit](../regtest/src/round.rs). for a larger recovery exercise, use [the scale runner](#exercise-a-larger-pool). if interrupted, repeat the same command with the same plan and output path. the runner reuses the original funding and completed work. keep the [disposable wallet state](../BOUNDARIES.md#backup-requirements) private. the local account has access to the unlock files.

to price a different plan, use `quote`. to make new payments, use `create` with a fresh output path. [creation](../regtest/src/round.rs) already imports the resulting blocks on a separate disconnected node, checks the proofs and reconciles the fees before saving. use `replay` for a saved file. it reads the existing evidence without generating new proofs.

```sh
python3 research/run.py quote research/tests/rounds/paired.json
python3 research/run.py quote research/tests/rounds/consolidate.json
```

### replay the smaller pools

use `examples/budget.py` to read public amounts and transaction sizes with python alone. use `research/run.py replay` for the [node and wallet checks](PROTOCOL.md#what-the-sample-programs-check). both commands read the same file.

```sh
python3 -IB examples/budget.py --round research/fixtures/funded-paired.json
python3 research/run.py replay research/fixtures/funded-paired.json
python3 -IB examples/budget.py --round research/fixtures/funded-consolidate.json
python3 research/run.py replay research/fixtures/funded-consolidate.json
```

**one update, two payees.** the [recording](fixtures/funded-paired.json) has 105 blocks. a 3,136,000 sat deposit funded one update and a later withdrawal. each cost 136,000 sats. anyone can see the withdrawal of 1,864,000 sats and the 1,000,000 sats still in the pool. knowing from the [plan](tests/rounds/paired.json) that one payee withdrew their entire note and the other kept theirs reveals both amounts. the proofs check the wallet rules. they cannot hide what the public totals and those assumptions already imply.

the opening cost 14,418 sats. the final spend cost 3,106 sats. the four transactions totalled 126,157 vB and 289,524 sats, with two personal signatures and two proofs. in a one-core cloud run, creation took 3,700.64 seconds including the internal replay. a fresh replay from the saved file took 16.75 seconds.

**three receipts and one withdrawal.** the [second recording](fixtures/funded-consolidate.json) contains 108 blocks. the [plan](tests/rounds/consolidate.json) sends 400,000 sats three times. the recipient restarts with three notes. one merge makes it possible to withdraw using the two-input rule. the merge and withdrawal each cost 136,000 sats, leaving a visible payout of 928,000 sats before collection. the pool retains 1,392,000 sats. a reader sees four updates without a payout. the plan tells us which one was a merge.

the seven transactions totalled 302,170 vB and 697,524 sats, with two signatures and five proofs. creation took 10,083.95 seconds on one cloud core. replay from the saved file took 16.77 seconds. [the same accounting tests](../tests/public_recordings.py) check both recordings without starting the node.

## exercise a larger pool

```sh
python3 research/run.py scale research/tests/rounds/recovery.json
```

the [recovery plan](tests/rounds/recovery.json) sets the number of independently funded wallets, their deposits and the payment range. the [scale run](src/scale.rs) needs at least two depositors and uses full-subsidy regtest coinbases before the first halving. the recorded exercise used 65. after funding, all wallet processes exit. a fresh node replays the chain and all wallets reopen from disk and recover their own balances. the oldest and newest depositors each pay a new recipient. the recipient spends both notes in a withdrawal, collects independently and checks its balance on both sides of a two-block rollback. after an interruption, repeat the command with the same plan file. the run discards its local state on success. expect it to take longer than the recorded round.

the [private delivery workload](../BOUNDARIES.md#what-the-transport-measures) is available without the node or prover through `python3 research/run.py privacy`.

## source and patch

the [runner](run.py) downloads one SHA-256 pinned archive of the [SHRINCSnet node](https://github.com/shrincsnet/bitcoin-dev/tree/8067cc7d2e93995eff81c93a8f2fd43a24282ccf) and applies [one local patch](patches/transaction-proof.patch) with `git apply`. the installed stock node stays untouched.

| source | revision or scope | SHA-256 of input |
| --- | --- | --- |
| [node archive](https://codeload.github.com/shrincsnet/bitcoin-dev/tar.gz/8067cc7d2e93995eff81c93a8f2fd43a24282ccf) | `8067cc7d2e93995eff81c93a8f2fd43a24282ccf` | `cf299a294b074ab7d3053c04cfb1479e412e1265077fe83d54c66e08b7b0e70d` |
| [glyphteck transaction proof patch](patches/transaction-proof.patch) | nine core files | `c013aa7237a009337631289abfa2a29908e4ca8d0a093a7e2c53f533672a1996` |

the source descends from [bitcoin core 32.99 at f313699](https://github.com/bitcoin/bitcoin/commit/f3136990412781b6d7e95ee34d405712fe6559a8) through [Hashstone's signature code](https://github.com/bitcoin-hashstone/bitcoin/commit/4e6d6e2), [its script and deployment changes](https://github.com/bitcoin-hashstone/bitcoin/tree/50004e9dcfe7e6350e0bea4981dc7e67b986c1a2) and [SHRINCSnet's custom signet timing option](https://github.com/shrincsnet/bitcoin-dev/pull/130). the [regtest client](../regtest/src/lib.rs) checks that Hashstone is active from height 1. the node also understands P-521 and secp256k1 keys. the wallet uses only SHRINCS on its personal coins.

we compared the prepared source to all 3,448 files and links in the pinned archive, including executable modes. only the nine files in the local patch differed. the patch links the [proof verifier](verifier/src/lib.rs), adds local relay policy and restricts the distinct executable to disconnected regtest. the verifier's normal rust dependency graph contains 138 packages including the verifier. this includes the pinned zkVM library used for recursive verification. the BDK wallet, proving client, guest compiler and payment logic stay outside that graph. see the [shared research lockfile](Cargo.lock), [bitcoin MIT license](COPYING-bitcoin) and [notices](../NOTICE).

## how the recorded payments worked

for an independent fee breakdown without a node or prover, run the [public reader](../examples/budget.py) from the repository root.

```sh
python3 -B examples/budget.py --round research/fixtures/funded-regtest.json
python3 -B examples/budget.py --round research/fixtures/signatures.json
```

it checks the block links, witness commitments, single-leaf P2MR openings, program image and state locks. it follows each program outpoint and counts the bytes and miner fees. an internal pool update might pay two recipients, move change or merge notes. the reader cannot tell which. use the [research node](#run-the-optional-build) to validate the signatures and proofs.

**what the blocks disclose.** in the original recording anyone can read four deposits of 4,136,000 sats, withdrawals of 1,000,000 and 3,097,443 sats before personal collection fees, and 11,630,557 sats left in the pool. the difference of 816,000 sats paid for six updates. a withdrawal is visible even when the same update includes an encrypted payment. these figures alone do not tell the reader how many recipients each internal update paid.

the amounts and roles below describe the original [public fixture](fixtures/funded-regtest.json). the replay groups pool spends by whether a public payout is present. the wallet instructions tell us which payment was forwarded.

**pool.** four separate wallets each start with 5,000,000,000 sats. each deposits 4,136,000 sats, enough for 4,000,000 sats of principal and one payment fee. the opening costs 14,418 miner sats and returns 4,995,849,582 sats as change. each subsequent depositor spends a personal coin alongside the current pool, pays 139,000 sats and gets 4,995,725,000 sats back.

each wallet chooses its payment amount privately and keeps change. the first two pay the same recipient. the third pays a new recipient. the fourth pays the first wallet and also withdraws one million sats publicly. the first recipient spends two incoming notes to make a fifth private payment to the third payment's recipient. transfers publish unique spend markers, called nullifiers. new notes, public payouts and fees must reconcile with the consumed value. the local plan reveals the roles in this workload. the later public withdrawal reveals the sum of two receipts less the exit fee.

**split.** a fifth wallet funds two independent claims. the second recipient redeems first. the first then redeems the remaining claim and closes the output. this program has no transferable notes or pool history. each recipient uses their own backup and the latest confirmed state.

**recovery.** during [creation](src/funded/plan.rs) the initial node and wallet processes stop. a fresh node imports the blocks. the offline recipient, first withdrawal owner and both claimants reopen their wallets. detaching heights 112–116 removes both of the recipient’s receipts. in this fixture, restoring those blocks recovers a combined 3,233,443 sats. the recipient withdraws 3,097,443 sats and spends the payout for 3,094,337 sats after the second fee. the four payout owners deliver their personal spends together through the [relay](../regtest/src/relay.rs). neither payment program needs another update.

## recorded round

the [fixture](fixtures/funded-regtest.json) contains 123 blocks and 18 non-coinbase transactions. the deposits at heights 107–109 require both a signature and a proof. the inputs carry nine stateless signatures, nine pool proofs and three split proofs. the file contains public blocks only. recipient decryption and wallet recovery require fresh creation.

| identifier | value |
| --- | --- |
| fixture SHA-256 | `77c9c7ac2b8948833755f98daa2b36713d5f5bf3a08f4a4678ff3563b70e14d5` |
| tip at height 123 | `3eac7bdf8a17d280591b287ff4587edc3e2203f14f71beab0c3aee0c48fa376a` |
| payment programs | [pool and split image IDs](programs/images.json) |
| node SHA-256 at creation | `18ac55297bb247c294f751023f5b8b6dea34693283cb62f1a1dac85efa6c2286` |
| node SHA-256 at release replay | `422e415e428d3af9091e20762f6e480db43aaf838f2463ba557f3f221d3efa82` |

a new run uses fresh keys and proofs. block hashes, transaction ids and payout amounts can differ. compare the public fixture and [journal digests](PROTOCOL.md#public-block-examples) for interoperability. the two node digests record local builds. after creation, we simplified how the host reads 32-byte state commitments, rebuilt both guests and replayed the same history. the two program IDs and all 12 journal digests were unchanged. node binaries also depend on the build environment.

| heights | stage | vB | miner sats paid | sats at 2 per vB |
| --- | --- | ---: | ---: | ---: |
| 106 | first pool deposit | 7,209 | 14,418 | 14,418 |
| 107–109 | three additional deposits | 176,451 | 417,000 | 352,902 |
| 110–113 | four payments including one public withdrawal | 234,737 | 544,000 | 469,474 |
| 114 | forwarded payment | 58,671 | 136,000 | 117,342 |
| 115–116 | split funding and issuance | 60,250 | 139,192 | 120,500 |
| 117 | withdrawal of recovered notes | 58,724 | 136,000 | 117,448 |
| 118–119 | two redemptions | 111,829 | 272,000 | 223,658 |
| 120–123 | four personal spends | 6,212 | 12,424 | 12,424 |
| **total** | | **714,083** | **1,671,034** | **1,428,166** |

signature-only transactions pay exactly two sats per vbyte. the [proof budget](src/chain.rs) prices 68,000 vB before proving and adds 1,500 vB for a deposit signature input. the fee is part of the statement. a shorter final proof still pays the quoted amount. each of the three later deposits measured 58,817 vB.

| disposition of five coinbase rewards | sats |
| --- | ---: |
| four funding change outputs | 19,983,024,582 |
| remaining pool output | 11,630,557 |
| four collected outputs | 5,003,673,827 |
| miner fees | 1,671,034 |
| **total** | **25,000,000,000** |

each of the twelve recursive proofs occupies 223,046 bytes, for 2,676,552 bytes in all. the prover reported between 262,144 and 655,360 total cycles per proof. the public replay verifies the proofs without regenerating them.

on an 8 gb apple M2 with two rayon threads, generating and locally checking one proof took 282.48 to 1,988.81 seconds. this was a shared machine with variable load. the run resumed from saved progress after heights 112 and 113. these times cover completed proofs only and exclude time between runs.

## measuring the verifier

the [offline reader](examples/measure.rs) uses the locked rust workspace and its host build dependencies. it needs no bitcoin node or guest compiler. run it from the project root.

```sh
cargo run --release --locked --manifest-path research/Cargo.toml --example measure -- \
  research/fixtures/funded-regtest.json
```

it reconstructs previous outputs and public journals, then serializes the same frames as the core patch. it calls the rust verifier five times on every recorded frame and reports median and maximum wall time. the timing includes frame decoding, checks against previous coins and verification of the recursive receipt. it excludes block validation, disk I/O, wallet work and proof generation. the printed journal hashes can be compared with the [public examples](PROTOCOL.md#public-block-examples).

on the same machine, the median verification took **18.079 ms** and the slowest took **23.943 ms** across 60 calls on 12 distinct frames. these are observations for this fixture and build. the reader measures valid frames only. it gives no worst-case bound or deployment recommendation. use the node replay above to check the actual chain.

## why the costs differ

the [stock baseline](../RECEIPT.md) publishes two payment aggregates and one withdrawal aggregate across 168 P2WSH pieces. it pays four recipients. the research pool uses a new proof per update and remains funded after the last withdrawal. [witness pricing](https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki#transaction-size-calculations) charges fewer weight units per byte than ordinary output data. the proof systems and settlement rules also differ.

[compare the settlement assumptions](../CONSENSUS.md#cost-of-entry). the main benefit of this rule is enforcing private accounting against a shared bitcoin balance.

## limits

- the proof system, SHRINCS profile, transaction binding and wallet composition are experimental. this demonstration provides no certification of quantum resistance, privacy or production safety. see the [proof system's security model](https://dev.risczero.com/api/3.0/security-model). the program logic relies on SHA-256 and the proof system has its own assumptions.
- the [authenticated index](PROTOCOL.md#pool-index-and-note-slots) allows more than 64 commitments. a prover supplies only the paths needed for its payment. wallet history and the spent-marker index still grow. the 65-account exercise measures one workload and gives no general capacity guarantee.
- each pool or outstanding split payment has one current outpoint. separate instances can use the same program image. two spends against the same state need ordering. the second claimant must use the latest confirmed coin. they need no other claimant's key or permission.
- bitcoin inputs, output values, fees, timing and the program revealed at spend are public. each pool spend has two markers and two encrypted note slots, including padding. the chain still shows a payout when there is one. the split hides each share at issuance. the first redemption and the remaining balance reveal the split. the small scripted example offers no anonymity estimate.
- a proof binds the ciphertext bytes. the recipient still checks decryption and commitment consistency before accepting the payment. losing the backup or receiving an unusable encrypted opening can prevent recovery. the exercise uses disposable keys and has no persistent backup service.
