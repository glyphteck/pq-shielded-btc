# contribute to pq shielded btc

anyone can contribute code, documentation, independent measurements or an implementation in another language. you can start with one public fixture. there is no account in the payment protocol, live network or real money involved.

## first contributions

| try this | what to share |
| --- | --- |
| reproduce the [stock receipt](RECEIPT.md) on another platform | the smallest setup that worked, versions, block hash and fee total |
| read [the whole round](REPRODUCING.md#compare-a-receipt) with a different bitcoin library | compare the data outputs, lengths and digests with the receipt. share the first difference or a matching implementation |
| try a different [payment plan](REPRODUCING.md#write-a-payment-plan) | explain which balances an observer can infer from the deposits and payouts. use only disposable test data |

use the [reproduction form](https://github.com/glyphteck/pq-shielded-btc/issues/new?template=reproduction.yml) for results, including successful runs. small changes can go straight to a pull request. if you use an agent, start with [the code map](AGENTS.md), check its work yourself and submit one focused report. use [private reporting](SECURITY.md) for security concerns.

## local checks

for ordinary bitcoin changes, start with the [standalone sdk](l1/README.md#checks). [the node guide](BITCOIN.md) describes the core base, the local changes and isolated interoperability checks. keep the sdk usable without the daemon and keep experimental consensus changes inside the [research node](research/README.md).

from the project root, with rust and a native build toolchain, the accounting checks need no node, prover service or wallet. cargo fetches dependencies on first use.

```sh
cargo test --release --locked --test settlement
```

the [plan tests](tests/rounds/plan.rs) check the sender schedule and funding budget without creating proofs. the [single transfer example](REPRODUCING.md#verify-a-single-transfer) creates exactly one proof. the [combined payment test](tests/rounds/combine) generates several proofs to check that a recipient can merge two notes and spend more than either one alone. these checks need no bitcoin node or signer.

```sh
cargo test --release --locked --lib plan::tests
```

to exercise the combined payment, run

```sh
cargo test --release --locked --lib independent_orders_can_combine_unequal_receipts_and_exit
```

the [accounting checks](tests/settlement.rs) trace publication costs, funding and independent collections. the [comparison test](tests/rounds/private_payments.rs) constructs two different private payment histories with the same public payouts. generating the recursive proofs takes substantially more time and memory than replaying them.

to cover the default workspace, including proof generation and wallet recovery, run

```sh
cargo fmt --all -- --check
cargo test --release --locked --workspace -- --test-threads=1
```

the optional [research build](research/README.md#run-the-optional-build) has its own workspace and lockfile. a change to shared regtest or delivery code affects both. use the section below for the relevant replay. check [what each command proves](REPRODUCING.md#observations) before drawing conclusions.

## reproduce a result

from the repository root, with the [stock replay prerequisites](README.md#replay-the-public-round), run

```sh
cargo run --release --locked -- replay fixtures/regtest.json
```

compare the final block hash, note root, confirmed output count and miner fees with the [stock receipt](RECEIPT.md). the [reproduction notes](REPRODUCING.md) explain which observations require a new round. to work on consensus rules, follow the [separate research build](research/README.md). each experiment has its own fixture and node.

to check the Hashstone wallet profile and read older typed and HashCover spends on [SHRINCSnet](research/README.md#shrincsnet-interoperability), run the first command with python 3.12+ and cargo. compare signature kinds and byte counts. the reader uses saved blocks and needs no node or signet funds.

```sh
python3 research/run.py shrincsnet
python3 research/run.py vectors
```

the second command needs git and a C++20 compiler. it downloads [versioned test data](RESEARCH.md#signature-compatibility) and node source, checks their digests and compares the two rust libraries and the node verifier. report results separately for each revision.

the [local delivery workload](BOUNDARIES.md#what-the-transport-measures) is useful without either node. run `cargo run --release --locked -- privacy`. report the number of clients, exact packet widths, scan count and elapsed times. the process count is a workload parameter. it cannot measure how many people use the system.

two smaller experiments isolate [stock mempool policy](CONSENSUS.md#stock-policy-and-block-acceptance) and [proof verification time](research/README.md#measuring-the-verifier). both read public blocks without signing or proving.

to measure wallet recovery, use the [process restart exercise](BOUNDARIES.md#backup-requirements). the [larger pool](research/README.md#exercise-a-larger-pool) checks recovery with the wallet count in the supplied plan. include the number of restored wallets, the final position count and the collected amount. this run generates fresh keys and blocks, so its tip will differ.

for a new research wallet, start with [the byte-level example](research/PROTOCOL.md#interoperability-vector). the [binding](research/binding/src/lib.rs) and [local prover](research/prover/src/lib.rs) are independent of the sample applications. the node build and payment programs can be reproduced separately. include the node digest, guest image IDs and the heights of the relevant spends when sharing results.

```sh
python3 research/run.py node
python3 research/run.py images
cargo test --locked --release --manifest-path research/Cargo.toml -p glyphteck-binding --test vector
```

a reproduction report is useful even when everything matches. include the source revision, operating system and architecture, tool versions, which round you ran, the fixture digest and a short result. give the first height where outputs differ if applicable. publish only public data. keep private keys, wallet files, local settings and raw logs out of issues.

## contribute a change

- for larger work, explain what a user can do after the change and which part of the payment flow it affects. for a wire change, specify the encoding, the verification rule and how the reference fixture changes.
- keep stock core usable without the research build. keep the node disconnected and the funds disposable. all amounts are integer sats.
- place regression coverage beside the decision it checks. use the [accounting checks](#local-checks) when changing funding or fees.
- describe what you ran and what remains unverified. fresh creation uses random keys and proofs. compare the accounting and recovery outcome across runs. exact hashes are meaningful when replaying the same blocks.

## reuse and credit

the project uses the [Apache License 2.0](LICENSE). you retain the copyright in your contributions. contributions submitted for inclusion use the same license. identify the source and license of any third-party material you add and preserve applicable [notices](NOTICE).

keep discussion constructive and technical. send security concerns through the [private reporting channel](SECURITY.md).

## credits

the experiments build on [bitcoin core](https://github.com/bitcoin/bitcoin), [Hashstone](https://github.com/bitcoin-hashstone/bitcoin), [SHRINCSnet](https://shrincsnet.com/) and its [BDK wallet](https://github.com/shrincsnet/bdk-dev), [AppliedPQC's SHRINCS implementation](https://github.com/AppliedPQC/shrincs-rs), [shielded bitcoin research](https://github.com/77ph/shielded-bitcoin), [PQSB](https://github.com/EspressoSystems/PQSB), [rust-bitcoin](https://github.com/rust-bitcoin/rust-bitcoin), [RISC Zero](https://github.com/risc0/risc0/releases/tag/v3.2.0), [Plonky3](https://github.com/Plonky3/Plonky3) and [Plonky3 recursion](https://github.com/Plonky3/Plonky3-recursion). see the [stock lockfile](Cargo.lock) and [research lockfile](research/Cargo.lock) for pinned rust dependencies.

dependencies retain their own licenses. the separately fetched PQSB implementation is subject to its [upstream license scope](https://github.com/EspressoSystems/PQSB/blob/3580b122962cca4089b92ae11cbd0ab1791682c5/LICENSE).
