# contribute to pq shielded btc

anyone can contribute code, documentation, independent measurements or an implementation in another language. start with a public fixture. contributing requires no account in the protocol, network connection to a bitcoin node or real money.

## first contributions

| try this | what to share |
| --- | --- |
| reproduce the [stock receipt](RECEIPT.md) on another platform | the smallest setup that worked, versions, block hash and fee total |
| read [the whole round](REPRODUCING.md#compare-a-receipt) with a different bitcoin library | compare the payout outpoints, witness data, lengths and digests with the receipt. share the first difference or a matching implementation |
| try a different [payment plan](REPRODUCING.md#write-a-payment-plan) | explain which balances an observer can infer from the deposits and payouts. use only disposable test data |

use the [reproduction form](https://github.com/glyphteck/pq-shielded-btc/issues/new?template=reproduction.yml) for results, including successful runs. small changes can go straight to a pull request. if you use an agent, start with [the code map](AGENTS.md), check its work yourself and submit one focused report. use [private reporting](SECURITY.md) for security concerns.

## local checks

[ordinary node and wallet](#ordinary-bitcoin-checks) · [stock recordings](#stock-round-checks) · [candidate blocks](#candidate-blocks) · [rust workspace](#rust-checks) · [reproduction](#reproduce-a-result)

for a fresh checkout, run the [public accounting example](README.md#replay-the-public-round) first. it reads only the checked-in recording and parser. use [the full receipt](RECEIPT.md#reproduce-the-receipt) to distinguish what needs a daemon and proof verification.

run commands from the repository root. choose the smallest check for the component you changed. use python 3.12+ for the public recording tools. cargo may fetch dependencies on the first build. each workspace has its own lockfile. use `--locked` with the matching manifest.

| component | scope and entry point |
| --- | --- |
| [ordinary node](BITCOIN.md) | cmake under [bitcoin/](bitcoin/). [interoperability targets](BITCOIN.md#check-interoperability) use the built daemon and files from the enclosing repository |
| [wallet sdk](l1/Cargo.toml) | `l1/`, its [effect driver](l1/effects/) and the [invoice format](l1/invoice/). [native, javascript and escrow checks](#ordinary-bitcoin-checks) |
| [local invoices](INVOICE.md) | the [stock participant](src/channel/offline/stdio.rs) and [wallet review](l1/src/bitcoin_invoice.rs) share the format. check their [interoperability](reader/tests/invoice.rs) in the reader workspace and [role recovery](INVOICE.md#check-the-two-roles) at the root |
| [stock round](Cargo.toml) | the default is the root package. [rust checks](#rust-checks) with `--workspace` also cover [delivery](delivery/) and [regtest](regtest/) |
| [public readers](reader/Cargo.toml) | select [stock or research](reader/README.md) by package. the daemon must match the recording |
| [modified node and programs](research/Cargo.toml) | [research build](research/README.md#run-the-optional-build) uses its own daemon, programs and fixtures |
| [protocol comparisons](experiments/Cargo.toml) | [separate experiments](experiments/README.md) have their own dependencies and assumptions |

a root `cargo test --workspace` covers only the stock workspace. for a shared change, follow its consumers too. for example, the [research client](research/Cargo.toml) also uses delivery and regtest, and both [readers](reader/README.md) use l1.

### ordinary bitcoin checks

| changed area | first check | needs |
| --- | --- | --- |
| wallet review, storage or recovery | `cargo run --locked --manifest-path l1/Cargo.toml --example payment` | rust, C compiler, [in-memory hosts](l1/examples/offline/mod.rs) |
| [escrow agreement and spend rules](l1/src/bitcoin_escrow/tests.rs) | `cargo test --locked --manifest-path l1/Cargo.toml --lib bitcoin_escrow::tests` | rust and C compiler. these tests cover wallet logic, with [account integration](l1/js/README.md#escrow-host) separate |
| wallet and effect driver | `cargo test --locked --manifest-path l1/Cargo.toml --workspace` | rust and C compiler |
| node.js report parsing | `node --test l1/tests/vault.mjs` | node.js with json import attributes. the test uses [synthetic reports](l1/tests/vault.mjs) |
| javascript wallet | `node --test l1/tests/javascript.mjs` | node.js and [matching generated bindings](l1/README.md#javascript) |
| daemon, sdk or stock replay together | [choose the matching cmake target](BITCOIN.md#check-interoperability) | local core build and the prerequisites for that target |

### stock round checks

| changed area | first check | needs |
| --- | --- | --- |
| public plans and arithmetic | `python3 -IB tests/plan_amounts.py` | python |
| block accounting, payout groups or refunds | `python3 -IB tests/public_recordings.py` | python and the bundled core parser |
| signet block download and interruption handling | `python3 -IB tests/signet_transport.py` | python, curl and loopback |
| timing of deposits, disclosures or payout spends | [candidate blocks](#candidate-blocks) | python and the prebuilt stock node |
| core RPC responses and mempool observations | `CARGO_PROFILE_TEST_DEBUG=0 cargo test --locked -p glyphteck-regtest --lib` | rust and a C compiler, no proof engine |
| stock wallet input selection | [rust tests](#rust-checks) with the `selection_tests` filter | stock rust workspace |
| [offline exit review](src/channel/exit/review.rs) and [deadline budgets](src/channel/exit/plan.rs) | [rust tests](#rust-checks) with the `channel::exit::plan::tests` filter | stock rust workspace, no node |

before generating proofs, check the arithmetic of all published examples in [tests/rounds](tests/rounds). this [independent check](tests/plan_amounts.py) needs only python 3.12 or later. it enumerates possible one-note and two-note spends, tracks change and receipts, and looks for a way to close within the matching rules. it reads **all** participants’ synthetic orders together. never put private orders in the test directory.

a history counts how many payments used one or two notes in each window. an allocation counts which note values each wallet holds at the end. several histories can leave the same allocation. a feasible allocation does not establish which inputs the real wallet will select, whether the payout covers collection or whether the proofs fit. each feasible allocation must fit the [same closing frames per wallet](src/plan.rs). cover counts are per pass. the [match counts](BOUNDARIES.md#matching-public-events) compare the public events, the matching payouts left after subtracting a wallet’s own and the distinct other test wallets.

the [wallet selection tests](tests/rounds/selection.rs) run the wallet's own input selection and withdrawal policy on the same examples. they also compare input counts by window, individual payout amounts and note counts against the full recordings. these tests use synthetic balances, with no signing or proof generation. only test code reads all the orders together.

for the quickest look at public accounting, run the [independent reader](examples/budget.py) with python 3.12 or later. it follows the regtest block links, checks the [witness commitments](https://bips.dev/141/#commitment-structure) and matches native P2WSH scripts to both spent and unspent outputs. it compares the payouts to the public claims, traces cancellations and checks the refund delays in the [alternative histories](COMPARISON.md#independent-exit-experiments). the [reader tests](tests/public_recordings.py) use only public data. full validation and proof checks belong to [replay](RECEIPT.md).

```sh
python3 -B examples/budget.py --round fixtures/regtest.json
python3 -B examples/budget.py --round fixtures/receipts.json
python3 -B examples/budget.py --round fixtures/shared.json
python3 -B examples/budget.py --round fixtures/equal.json
python3 -IB examples/budget.py --round fixtures/inbox.json
python3 -IB examples/budget.py --round fixtures/offline.json
python3 -IB examples/budget.py --round research/fixtures/independent-direct.json
python3 -IB examples/budget.py --round research/fixtures/independent-close.json
python3 -IB examples/budget.py --round research/fixtures/independent-forward.json
python3 -IB examples/budget.py --round research/fixtures/independent-sealed.json
python3 -B examples/budget.py --round research/fixtures/funded-regtest.json
python3 -B examples/budget.py --round research/fixtures/funded-paired.json
python3 -B examples/budget.py --round research/fixtures/funded-consolidate.json
python3 -B examples/budget.py --round research/fixtures/signatures.json
```

### candidate blocks

if [bitcoin core is already built](BITCOIN.md#build-the-node), try the [block and rollback checks](tests/block_proposals.py). they use core’s test framework and the `test/config.ini` written by cmake. each starts one temporary, disconnected regtest node with its wallet disabled and imports only existing blocks. choose the recording for the behavior you changed.

```sh
python3 -IB tests/block_proposals.py --configfile=target/bitcoin/test/config.ini --recording regtest
```

| recording | what to check |
| --- | --- |
| `regtest`, `receipts` | [payout before publication](INDEX.md#verify-a-shielded-round-without-proving), [collection timing](BOUNDARIES.md#what-happens-after-withdrawal) and the exact pending spends when a block is detached |
| `channel`, `independent`, `exchange`, `split-flat`, `split-anchored` | [collection and timeout histories](COMPARISON.md#independent-exit-experiments), including any earlier spends that can remain pending |
| `shared`, `equal` | [deposit timing](COMPARISON.md#what-happens-when-one-participant-disappears), the common payout and independent refunds |

[block proposals](https://bips.dev/23/) let core validate different groupings of the same signed transactions without mining or changing its tip. on a split, try each distinct path first, then all paths, then a child without its parent. the separate mempool policy checks cover the root, individual deposits and collection transactions. the rollback checks switch branches on the temporary node and compare the confirmed coins and pending spends. no proposal establishes package relay, miner selection or validity of the private payment proofs.

### rust checks

the stock workspace tests check [funding and fees](tests/settlement.rs), [receipt completeness](tests/rounds/index.rs), [recovery](tests/rounds/contributions.rs), payment rules, indexing and the wallet journals. they need rust and a native build toolchain. cargo fetches dependencies on the first build. the tests reuse recorded proofs and require neither a bitcoin daemon nor the PQSB signer. the command below includes the selection tests.

**during development.** use a single test profile and target directory across edits. this command omits debug symbols and keeps assertions and integer overflow checks. to exercise just one owner, add a filter after the final `--`, for example `channel::exit::plan::tests`.

```sh
CARGO_PROFILE_TEST_DEBUG=0 cargo test --locked -j1 --workspace --lib --tests -- --test-threads=1
```

on december 28, an empty test cache on one cloud core took 4 minutes 12 seconds to compile. 115 tests then ran in 47 seconds. the cache used 4.05 GiB. the 74 ignored cases were left out. after adding a regression for two [independent refund deadlines](tests/rounds/exit_plan.rs), repeating the command with the exit planner filter rebuilt only the root crate in 13.34 seconds. the five tests took another 1.59 seconds.

**for release measurements.** if you already have a release build, reuse it. [cargo’s timing report](https://doc.rust-lang.org/cargo/commands/cargo-test.html#compilation-options) in `target/cargo-timings/cargo-timing.html` shows compilation time separately from test execution.

```sh
cargo test --release --locked --timings --workspace --lib --tests -- --test-threads=1
```

to check the root package on a warm release build, `cargo check --locked --release --lib --tests` skips the final executable build. use the package-specific formatting command below to keep [vendored recursion sources](vendor/README.md) out of the review.

in a december 27 development run, compiling release tests took 17 minutes 27 seconds. the 104 tests then ran in 1.99 seconds. reusing the target, a later library edit compiled in 2 minutes 54 seconds. a shared dependency change rebuilt six test executables in 6 minutes 4 seconds and their 106 tests ran in 2.23 seconds. timings depend on the build machine and revision. [creating a new round](REPRODUCING.md#create-a-round) adds proving and signing and can take hours.

the [signet transport check](tests/signet_transport.py) uses recorded blocks for the download tests and loopback for the curl tests. the [fee calculator](examples/budget.py) also checks the single-window publication measurements.

check the three workspace packages directly. `cargo fmt --all` also walks local dependencies, including [vendored sources](vendor/README.md) kept for comparison with upstream.

```sh
python3 -B examples/budget.py
cargo fmt -p pq-shielded-btc -p glyphteck-regtest -p glyphteck-delivery -- --check
```

**generating proofs is a separate experiment.** the five checks below build new witnesses for [single and aggregated statements](tests/adversarial.rs), [payments and change](tests/rounds/private_payments.rs) and [independent publication](tests/rounds/ordering.rs). run just the relevant case after changing the corresponding rule. to exercise all five, use the names below. running every ignored test would also request long experiments with new signing keys.

```sh
cargo test --release --locked --workspace --lib --tests -- --ignored --test-threads=1 \
  single_and_consolidated_spends_match_their_statement_and_verifier \
  an_aggregate_respects_the_schedule_and_spends_each_note_once \
  independent_publishers_and_read_only_balances \
  different_private_payments_same_six_public_withdrawals \
  independent_orders_can_combine_unequal_receipts_and_exit
```

the [comparison test](tests/rounds/private_payments.rs) constructs two histories with the same public payouts. [the combined payment](tests/rounds/combine) checks that a recipient can spend more than either receipt alone. the [single transfer example](REPRODUCING.md#verify-a-single-transfer) creates one proof.

**check independent receipt and recovery.** the [sealed invoice](tests/rounds/offline.rs) and [ordinary address](tests/rounds/inbox.rs) checks include [fee quotes](REPRODUCING.md#what-if-the-sender-disconnects) and need no node or proof generation. public replay uses stock core.

```sh
cargo test --release --locked -p glyphteck-delivery --lib -- relay_frame_preserves_exact_objects_and_rejects_nonzero_padding
cargo test --release --locked --lib -- --test-threads=1 channel::offline::tests inbox::tests
cargo test --release --locked -p glyphteck-regtest --lib -- batched_rpc_results nullable_rpc_results
cargo test --release --locked -p glyphteck-regtest --lib -- --ignored --nocapture batched_regtest_reads
cargo run --release --locked -- replay-inbox fixtures/inbox.json
cargo run --release --locked -- replay-offline fixtures/offline.json
cargo run --release --locked --example inbox-scan -- fixtures/inbox.json
```

for an existing payment, [replay public blocks and measure the verifier](research/README.md#check-an-existing-payment). the [public counter](tests/public_recordings.py) can independently reproduce the amounts and fees from those same blocks.

the [rolling pool checks](research/tests/rounds/independent.rs) exercise the new payment rules on the host. the first two commands need no daemon. the last command needs the [research node](research/README.md#run-the-optional-build) on the path. it signs a fresh disposable opening and replays existing public blocks. none of these commands generates a proof.

```sh
cargo test --release --locked --manifest-path research/Cargo.toml -p glyphteck-verifier --lib -- recursive_controls_are_in_the_pinned_sdk
cargo test --release --locked --manifest-path research/Cargo.toml --lib -- --nocapture --test-threads=1 \
  every_prefix_uses_the_same_frontier_after_pruning independent::plan::tests:: \
  onward_payment_and_exit_use_one_owner_request_after_restart \
  equal_partial_exits_preserve_different_private_balances \
  compact_slots_recover_but_the_current_rolling_guest_rejects_them \
  sealed_authorizations_require_the_pool_recipient_and_verified_spend \
  independent_receipts_follow_live_markers_and_undo a_pruned_holder_keeps_spending_across_unrelated_deposits
cargo test --release --locked --manifest-path research/Cargo.toml --lib -- --ignored --test-threads=1 \
  independent_funding_binds_the_live_coin_and_historical_receipts pruned_wallet_replays_only_the_selected_verified_prefix \
  local_recovery_matches_the_verified_stream_across_closure_and_rollback
```

the optional [research wallet checks](research/tests/rounds/wallet.rs) exercise authorization and the resulting pool state directly. they use the research workspace dependencies. there is no new program image or proof to generate here.

```sh
cargo test --manifest-path research/Cargo.toml --release --locked --lib -- --exact \
  funded::plan::tests::extra_receipts_are_priced_before_payment_or_exit \
  wallet::tests::a_returning_holder_can_merge_small_receipts_without_a_payout \
  wallet::tests::two_payees_share_one_pool_transition_and_fee \
  wallet::tests::the_scanner_and_spending_wallet_reject_each_others_backups \
  wallet::tests::pool_tracking_follows_spends_and_refuses_stale_grants \
  wallet::tests::incoming_history_checks_positions_and_needs_no_spending_key
```

with `glyphteck-proof-regtestd` on the path, [replay a wallet checkpoint](research/tests/rounds/funded.rs) from the existing research recording. the node verifies the saved proofs. this needs no prover.

```sh
cargo test --manifest-path research/Cargo.toml --release --locked --lib -- --ignored --exact \
  funded::tests::a_checked_pool_can_resume_from_before_the_first_payment
```

**test admission and recovery.** with a trusted stock `bitcoind` on the path, [these checks](tests/rounds/settlement_handoff.rs) import the funding prefix, dry-run the dependent transactions and confirm the restored package on disposable regtest. one test confirms the payout before publication and exercises recovery after an independent reward claim. other checks [remove every funder wallet](tests/rounds/contributions.rs), resume from an empty or partially occupied mempool, wait for room to check a late payout and withdraw credit after a block is detached. the [payout inventory test](tests/rounds/payouts.rs) replaces a confirming block at the same height and reuses the original signed transaction in a later block. the [collection check](tests/rounds/collections.rs) keeps the same height, transactions and remaining payouts but replaces the coinbase. the old receipt must fail on the new branch. no new payout signatures or proofs are needed.

```sh
cargo test --release --locked --lib -- --ignored --nocapture --test-threads=1 \
  stock_core_dry_runs_packages_before_a_holder_relays_them \
  stock_core_relays_the_scheduled_order_from_empty_mempool \
  stock_core_waits_for_room_to_verify_a_late_payout \
  stock_core_recovers_witnesses_even_after_the_payout_confirms \
  a_second_holder_resumes_a_live_mempool_without_duplicate_submissions \
  core_admits_reassembled_contributions stock_core_restores_the_lost_package_without_wallet_messages \
  stock_core_rechecks_a_staged_approval_before_any_signature \
  payout_inventory_follows_confirmation_and_rollback collection_receipt_needs_the_exact_confirming_branch \
  reclaim_observes_a_pending_parent_and_a_spent_reserve a_pending_review_requires_live_unspent_deposits
```

**check the watcher after a later spend.** these two regtest checks sign with new disposable ECDSA keys. they exercise [fee payment](tests/rounds/fees.rs) and [refund recovery](tests/rounds/channel.rs) without generating a payment proof or running the PQSB signer.

```sh
cargo test --release --locked --lib -- --ignored --nocapture --test-threads=1 \
  watch_a_refund_after_the_returned_coin_moves prepaid_exit_rechecks_the_branch_and_returns_spendable_change
```

**compare the two anchor policies.** the [fee experiment](COMPARISON.md#can-the-payer-leave-the-fees-to-someone-else) uses only synthetic coins on a disconnected stock node.

```sh
cargo test --release --locked -p glyphteck-regtest --lib -- --ignored --exact --nocapture \
  anchors::compare_prepaid_and_ephemeral_anchors
```

**check the bitcoin part of a split.** [the signed path test](tests/rounds/split_policy.rs) uses disposable ECDSA funding and known payouts. it compares the quoted fees to signed transactions, restores the paths and checks them in a block. it exercises no shielded transfers, PQSB signing or proof generation. use the [full trials](COMPARISON.md#generate-fresh-measurements) to test those together.

on one cloud cpu, all five [signed layouts](COMPARISON.md#compare-signed-payouts-without-repeating-a-private-round) took 4 minutes 37 seconds together. the full three-group recording with a fee anchor took 39 minutes 55 seconds. the first funding signature alone took 34 minutes 33 seconds. [replaying the recording](fixtures/split-anchored.json) took 21 seconds. start with the public reader for amounts and fees, then run only the check for the part that changed.

```sh
cargo test --release --locked --lib -- --ignored --nocapture --test-threads=1 \
  compare_signed_split_paths_on_stock_core
```

**reproduce the publication costs.** the [recordings](COMPARISON.md) contain synthetic opening credits and the stock blocks that published the transfers. the reader verifies full, detached and commitment-only variants. replay the two alternative branches of each [prefunded contract](BOUNDARIES.md#earlier-exits-on-unmodified-bitcoin) separately. these commands require stock `bitcoind`.

```sh
cargo run --release --locked --example compare
cargo test --release --locked --lib -- --ignored --nocapture --test-threads=1 \
  replay_bilateral_close_and_expiry replay_independent_channels replay_shared_exits \
  replay_conditional_exchange replay_flat_exits replay_anchored_exits replay_equal_exits \
  selected_exits_follow_the_mempool_and_then_the_confirmed_branch
```

**measure new payments.** these checks can take substantial time and memory. the first generates proofs for senders using different numbers of input notes. the remaining checks need the [prepared signer and stock daemon](REPRODUCING.md#create-a-round). each publication measurement saves a new file under `target/transfers-8.json` or `target/transfers-16.json` after replay and wallet checks. move an existing measurement first. the recovery exercise signs and confirms a deposit reclaim and a reserve reclaim on separate disconnected nodes. run one command at a time.

```sh
cargo test --release --locked --lib mixed_input_payments_settle_together_or_not_at_all -- --ignored --nocapture
cargo test --release --locked --lib measure_eight_encrypted_transfers_through_bitcoin_blocks -- --ignored --nocapture
cargo test --release --locked --lib measure_sixteen_encrypted_transfers_through_bitcoin_blocks -- --ignored --nocapture
cargo test --release --locked --lib a_returning_funder_can_reclaim_before_and_after_parent_authorization -- --ignored --nocapture
```

use [the experiment guide](COMPARISON.md#generate-fresh-measurements) for the order of dependent measurements. [the observation guide](REPRODUCING.md#observations) explains what each result establishes.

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

the project uses the [Apache License 2.0](LICENSE). you retain the copyright in your contributions. contributions submitted for inclusion use the same license. the [bitcoin core fork](BITCOIN.md#upstream-provenance-and-updates) retains its [MIT license](bitcoin/COPYING). identify the source and license of any third-party material you add and preserve applicable [notices](NOTICE).

keep discussion constructive and technical. send security concerns through the [private reporting channel](SECURITY.md).

## credits

the experiments build on [bitcoin core](https://github.com/bitcoin/bitcoin), [Hashstone](https://github.com/bitcoin-hashstone/bitcoin), [SHRINCSnet](https://shrincsnet.com/) and its [BDK wallet](https://github.com/shrincsnet/bdk-dev), [AppliedPQC's SHRINCS implementation](https://github.com/AppliedPQC/shrincs-rs), [shielded bitcoin research](https://github.com/77ph/shielded-bitcoin), [PQSB](https://github.com/EspressoSystems/PQSB), [rust-bitcoin](https://github.com/rust-bitcoin/rust-bitcoin), [RISC Zero](https://github.com/risc0/risc0/releases/tag/v3.2.0), [Plonky3](https://github.com/Plonky3/Plonky3) and [Plonky3 recursion](https://github.com/Plonky3/Plonky3-recursion). see the [stock lockfile](Cargo.lock) and [research lockfile](research/Cargo.lock) for pinned rust dependencies.

dependencies retain their own licenses. the separately fetched PQSB implementation is subject to its [upstream license scope](https://github.com/EspressoSystems/PQSB/blob/3580b122962cca4089b92ae11cbd0ab1791682c5/LICENSE).
