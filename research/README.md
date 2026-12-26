# shielded payments on a bitcoin core research node

the wallet uses hash-based signatures for personal bitcoin. a separate proof rule lets a shared balance move only when its payment program approves the actual bitcoin transaction. one node runs both the [pool](payments/src/pool.rs) and a [two-recipient payment](payments/src/split.rs). a new payment program can choose its own accounting without another node patch.

**disconnected regtest only.** [stock bitcoin core](../README.md) remains the default. a stock node does not protect these experimental outputs. never fund them with real bitcoin.

| operation | what the node checks |
| --- | --- |
| start a pool, fund a split or spend a personal payout | a [SHRINCS signature](src/p2mr.rs) on a P2MR input |
| add to a running pool | the new depositor's signature and a [proof](PROTOCOL.md) for the current pool |
| move notes, withdraw, issue or redeem claims | one proof for the program's state input |

the wallet separately checks the opening state and backing. each [wallet process](src/participant.rs) constructs its own transactions from payment instructions. it derives deposit change and the next collection key from its own seed. private notes use fixed-size [encrypted delivery](../delivery/src/lib.rs). recovery uses [a 32-byte seed](src/wallet.rs) and public history. the node learns the selected program when its coin is spent. the [wallet](programs/images.json) decides which programs to trust.

## shrincsnet interoperability

[SHRINCSnet](https://shrincsnet.com/) restarted on december 23, 2026. the [new chain](https://github.com/shrincsnet/web/pull/24) uses network magic `792cf696` and activates [Hashstone](https://github.com/bitcoin-hashstone/bitcoin/pull/7) at height one. P2MR removes the key path. tapscript leaf `0xc2` selects a signature scheme by key length. the [wallet](src/p2mr.rs) chooses a 48-byte SHRINCS key, a single leaf and stateless signing. the program witness for shared bitcoin remains local to this project.

with python 3.12+, cargo, git and a C++20 compiler, run these commands from the project root. the first downloads [pinned test answers](../RESEARCH.md#signature-compatibility) and the node source. it builds a small verification program from the same C++ code the node uses. the second reads stored public transactions. after fetching dependencies, the block reader needs no network, signing key, prover or bitcoin node.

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

from the project root, use rust with cargo, python 3.12 or later, a C++20 toolchain, cmake 3.22 or later, ninja, git and [core's build dependencies](https://github.com/bitcoin/bitcoin/blob/f3136990412781b6d7e95ee34d405712fe6559a8/doc/dependencies.md) including boost. set `CMAKE_PREFIX_PATH` if boost is outside the default search paths. initial builds fetch pinned public dependencies. limit `CARGO_BUILD_JOBS` and `RAYON_NUM_THREADS` on small machines.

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

`images` prints the two identifiers for comparison with the reviewed [wallet pins](programs/images.json). `create` requires both matches and an unused output filename. [the installer](tools.py) verifies the [RISC Zero rust compiler](https://github.com/risc0/rust/releases/tag/r0.1.97.0) and [local prover](https://github.com/risc0/risc0/releases/tag/v3.2.0) archives with SHA-256 before extraction in the target directory. the tool pins cover apple silicon macOS and linux x86-64. the reference run used apple silicon. the [guest build](tools.py) uses the research workspace lock and a stripped profile with remapped paths. five local builds through four path lengths produced byte-identical guest executables and matching image IDs. linux has not been exercised here. rust 1.98.1 on macOS reports a future compatibility warning for `block 0.1.6`, a dependency of `metal`. the prover runs locally. creation checks mempool admission before mining, restarts for recovery and replays on a new node before writing the fixture.

### choose a payment history

the [receive plan](tests/rounds/receive.json) runs a pool on its own. one wallet pays another, then goes offline. the recipient returns after a restart and withdraws. the [funded plan](tests/rounds/funded.json) adds more deposits, forwarding, a public payout during a private transfer and a separate two-claim payment. edit your own local plan to choose a different history. replay reads only the blocks.

- each entry in `deposits` funds a named wallet. the amounts can differ. the pool pays proof fees from its balance.
- `payments` run in order. a wallet spends its one or two notes, pays the fee and any `withdrawal_sats`, then samples an amount between `min_sats` and `max_sats` inclusive and keeps the change. the plan must leave enough money for every later step across the whole range.
- `withdrawals` lists the wallets that return after a restart to collect their balances. the pool must retain enough backing for a spendable bitcoin output.
- include `split` to run a separate payment alongside the pool. its proof program has two claims. `first_claim_sats` allocates the first. the second receives the remainder after funding and issuance fees.
- anyone who can read a plan knows its routes and ranges. setting both endpoints equal makes an amount reproducible and reveals it to the coordinator. only the payer's wallet chooses the exact amount when the range has multiple values.

keep the saved block file within the [reader’s 16 MiB limit](../regtest/src/round.rs). for a larger recovery exercise, use [the scale runner](#exercise-a-larger-pool). if interrupted, repeat the same command with the same plan and output path. the runner reuses the original funding and completed work. keep the [disposable wallet state](../BOUNDARIES.md#backup-requirements) private. the local account has access to the unlock files.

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
| payment programs | [both image IDs](programs/images.json) |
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

the [stock round](../RECEIPT.md) publishes two aggregate proofs and six withdrawals across sixteen carriers. the research pool uses a new proof per update and remains funded after the last withdrawal. [witness pricing](https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki#transaction-size-calculations) charges fewer weight units per byte than ordinary output data. the proof systems and settlement rules also differ.

[compare the settlement assumptions](../CONSENSUS.md#cost-of-entry). the main benefit of this rule is enforcing private accounting against a shared bitcoin balance.

## limits

- the proof system, SHRINCS profile, transaction binding and wallet composition are experimental. this demonstration provides no certification of quantum resistance, privacy or production safety. see the [proof system's security model](https://dev.risczero.com/api/3.0/security-model). the program logic relies on SHA-256 and the proof system has its own assumptions.
- the [authenticated index](PROTOCOL.md#pool-index-and-note-slots) allows more than 64 commitments. a prover supplies only the paths needed for its payment. wallet history and the spent-marker index still grow. the 65-account exercise measures one workload and gives no general capacity guarantee.
- each pool or outstanding split payment has one current outpoint. separate instances can use the same program image. two spends against the same state need ordering. the second claimant must use the latest confirmed coin. they need no other claimant's key or permission.
- bitcoin inputs, output values, fees, timing and the program revealed at spend are public. each pool spend has two markers and two encrypted note slots, including padding. the chain still shows a payout when there is one. the split hides each share at issuance. the first redemption and the remaining balance reveal the split. the small scripted example offers no anonymity estimate.
- a proof binds the ciphertext bytes. the recipient still checks decryption and commitment consistency before accepting the payment. losing the backup or receiving an unusable encrypted opening can prevent recovery. the exercise uses disposable keys and has no persistent backup service.
