# reproducing the round

the [public replay](README.md#replay-the-public-round) checks a recorded round with stock bitcoin core. the [receipt](RECEIPT.md) describes that recording. a fresh run generates new keys, commitments, proofs, transactions and block hashes.

start with the [public example arithmetic and wallet selection](CONTRIBUTING.md#local-checks). use existing signed blocks to test recovery, [change collection timing](BOUNDARIES.md#what-happens-after-withdrawal) or [compare fees](COMPARISON.md). only create a fresh round when the question needs new payment evidence.

run from the repository root. see [local checks](CONTRIBUTING.md#local-checks) for the separate builds and [observations](#observations) for what each check establishes. use the [ordinary wallet guide](l1/README.md) for direct bitcoin transactions and the [reader guide](reader/README.md) to reconcile public histories in another application.

[fee estimates](#check-fees-before-proving) · [single transfer](#verify-a-single-transfer) · [new round](#create-a-round) · [recovery](#recover-a-wallet-locally) · [compare receipts](#compare-a-receipt) · [independent reading](#read-the-blocks-independently) · [build inputs](#build-inputs)

## check fees before proving

these commands use the [public stock plan](src/plan.rs) or the [local research plan](research/src/funded/plan.rs) to calculate the same fee budgets the wallets use. they compile the relevant rust client if needed. none starts a node, creates a key, builds a guest or generates a proof.

```sh
cargo run --release --locked -- quote tests/rounds/paired
cargo run --release --locked -- alternatives tests/rounds/eight
python3 research/run.py quote research/tests/rounds/consolidate.json
```

the [stock quote](src/settlement.rs) reads only `round.json`. `alternatives` prices the sixteen combinations of deposit, carrier, padding and publisher for the requested capacity. only the selected plan is used to create a round. changing the proof profile can change the capacity you need. the quote alone cannot establish that a wallet can afford its orders or that the final proofs fit.

the miner total includes deposits, publication, settlement, refunds and all collections. `participant_cost_sats` adds **net** publisher income to that total. adding gross publisher income would count the fee for collecting it twice. compare [recorded prices](COMPARISON.md) and the [fee calculation](DESIGN.md#stock-publication).

the research quote reads the entire local plan, including routes and payment ranges. `pool_fees_sats` covers payments, merges and final withdrawals. `total_miner_fees_sats` adds every deposit, personal collection and optional split. `proofs` and `signatures` count the work requested by the plan. these fees use the wallet's fixed budgets and transaction templates. actual transaction sizes still require a recording.

the [paired plan](research/tests/rounds/paired.json) uses two proofs for an update paying two people and one withdrawal. the [consolidation plan](research/tests/rounds/consolidate.json) uses five for three payments, one merge and one withdrawal. both need two personal signatures. at 136,000 sats per update the pool pays 272,000 or 680,000 sats. the corresponding [complete budgets](COMPARISON.md#payments-in-a-continuing-pool) are 289,524 and 697,524 sats.

## verify a single transfer

the [transfer example](examples/transfer.rs) takes two disposable amounts in sats. the first funds a synthetic note and the second pays a recipient. choose a smaller payment so the sender gets change.

```sh
CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1 cargo run --release --locked --example transfer -- 100000 35000
```

this creates one new proof. the example encodes the payment, verifies it from the public bytes, rejects a repeat and checks each wallet’s balance. it never starts a node, signs a bitcoin transaction or writes a wallet. use the [recorded round](README.md#replay-the-public-round) to check bitcoin settlement without creating proofs.

the example times [`Wallet::pay`](src/wallet.rs) from input selection through encrypted note creation and proving. the wallets, initial credit and invoice already exist. encoding, verification and the balance checks follow that timer.

### time a payment and withdrawal

the [wallet test](tests/rounds/outputs.rs) creates **two fresh proofs**. first a holder pays a recipient, requests a public payout and keeps private change. then the recipient restores a backup and requests a payout independently. both payouts are ledger instructions. this test uses synthetic credits and has no bitcoin spending authority.

the default release build uses the serial prover. setting `RAYON_NUM_THREADS` alone cannot enable parallel work. the root [`parallel` feature](Cargo.toml) enables only `p3-uni-stark/parallel`. the timed linux build also targeted its own cpu. use that executable only on the machine that built it.

with the locked dependencies cached, choose one build. for the default measurement omit `RUSTFLAGS` and `--features parallel`. keep compilation outside the timer.

```sh
RUSTFLAGS="-C target-cpu=native" RAYON_NUM_THREADS=4 \
  cargo test --release --offline --locked --features parallel -j1 --lib --no-run
```

set the shell variable `test_binary` to the exact executable path printed by cargo. from the repository root run the named test with GNU `timeout`.

```sh
RAYON_NUM_THREADS=4 timeout -k 3s 90s "$test_binary" \
  wallet::tests::payment_with_a_payout_leaves_the_offline_recipient_an_independent_exit \
  --ignored --exact --nocapture --test-threads=1
```

`prepare` includes wallet work and a fresh proof. the recipient restores the backup and checks the incoming amount before the withdrawal timer starts. `through verification` includes preparation, encoding, decoding and application to the ledger. `decode/verify` measures the last two steps inside that total. the process also checks duplicate rejection, restored change and the untouched balance.

one run per build on the same linux x86-64 machine with a four-core quota and rustc 1.101.0 gave these times. both used fresh randomness. the second build changed cpu targeting and parallelism together. this comparison cannot separate their effects or establish a latency guarantee.

| build and operation | prepare | decode/verify | through verification |
| --- | ---: | ---: | ---: |
| default · payment and payout | 14.736 s | 12.406 ms | 14.748 s |
| default · recipient withdrawal | 14.972 s | 3.956 ms | 14.976 s |
| parallel, native cpu · payment and payout | 4.900 s | 5.919 ms | 4.906 s |
| parallel, native cpu · recipient withdrawal | 2.910 s | 17.129 ms | 2.927 s |

the whole process took 29.747 s by default and 7.850 s with the native parallel build. peak resident memory was about 1.25 GiB in both runs. these numbers exclude bitcoin funding, signatures, settlement and confirmation. see [the funded invoice](COMPARISON.md#what-if-the-payer-leaves-before-the-receiver-checks-the-payment) for those separate costs.

to check existing proofs on the same binary, run the [receipt test](tests/rounds/index.rs) alone. it reads [the batch](fixtures/regtest.json) and [the repeated payments](fixtures/receipts.json), checks the complete history and rejects missing data. it needs no bitcoin node or wallet and creates no proofs.

```sh
RAYON_NUM_THREADS=4 timeout -k 3s 90s "$test_binary" \
  index::tests::an_included_payout_needs_the_complete_payment_history \
  --exact --test-threads=1
```

## create a round

the stock runner reads a directory of local instructions. [the recorded plan](tests/rounds/batch) exercises two payment windows and one combined withdrawal group. [the forwarding plan](tests/rounds/forward) lets a recipient pay someone else before the round closes.

use rust, cargo, a C compiler, the [included node](BITCOIN.md#build-the-node) or upstream `bitcoind`, python 3.12 or later, git, a unix shell and a C++17 compiler available as `g++`. the [preparation script](prepare.py) verifies a pinned PQSB archive, extracts the signing modules, applies the [joint signing patch](joint-sighash.patch) and builds the signer under `target/`. see [build inputs](#build-inputs).

```sh
python3 prepare.py
cargo run --release --locked -- create tests/rounds/batch ./my-round.json 4
cargo run --release --locked -- replay ./my-round.json
```

choose an unused output filename. `CARGO_BUILD_JOBS=2` and `RAYON_NUM_THREADS=2` limit parallel work. creation can take hours. wallets verify their payments and claims and [funders](src/joint.rs) prepare one shared transaction. holders save the signed ancestors and payout. the driver checks dependent packages with stock core and restarts at the funded prefix. one holder supplies the missing signed transactions. the runner exercises reorganizations and replays the result on a fresh node before saving it.

the last argument limits **new joint drafts per invocation**. here it is four. each draft can require work from every funder. the command stops with a nonzero exit after the last permitted rejection and reports the next draft. no payout signature has been released at that point. the limit covers neither the earlier proofs and deposits nor the time any single wallet spends. the protocol allows up to 4,096 numbered drafts across all attempts.

to continue, use the same input files and output path. you can change the work limit. [disposable recovery state](BOUNDARIES.md#backup-requirements) lives outside the checkout under `~/.local/state/glyphteck-shielded-bitcoin/`. keep it private. a `saved draft` message follows the encrypted write. a restart skips recorded rejections and asks each wallet to reopen any matching success before signing. success removes the recovery state. your input files remain on disk.

**if the driver is gone**, a funder that already checked the complete publication can continue checking numbered drafts. [signet recovery](INDEX.md#recovery-and-collection) separates preparing a draft, choosing a common agreement, authorizing that payout and exporting an already completed signature. the wallet never accepts a replacement plan. committing the one-use key can prevent a refund even before the signature is complete.

### write a payment plan

put `round.json` and one file per wallet in a local directory. pass that directory after `create` and choose a new output path. [the plan](tests/rounds/forward/round.json) sets funding, the number of spends in each window and the total number of payouts. the runner shuffles invoices within each deposit amount and assigns local names. use up to 64 letters, digits, underscores or hyphens. names must be distinct even ignoring case. `round` is reserved.

| field | meaning |
| --- | --- |
| `wallets` | a list of names and public `deposit_sats` amounts. zero means the wallet starts empty. positive amounts can differ. the runner funds miner and publisher fees separately. |
| `refunds` | deposit amounts for independent cancellation and restart checks. these deposits never enter the note ledger. use an empty list to omit cancellations. |
| `windows` | ordered counts of real private spends, from 1 to 32. a wallet can spend once per window. put dependent payments in later windows. one sender uses a single proof. a group uses recursive proofs grouped by number of inputs. |
| `minimum_groups` | positive minimum counts for `deposits`, `transfers` and `withdrawals`. every [visible group](BOUNDARIES.md#matching-public-events) must reach its minimum. `1` permits a unique event. |
| `deposit` | `derived` for an opening the recipient prepares using a private viewing key and a fresh public salt. `encrypted` for the ordinary public-key envelope. |
| `publisher` | `direct` when participants publish for themselves. `service` adds one 5,000 sat output per active funder and its collection. |
| `carrier` | `p2wsh` for small witness scripts or `taproot` for larger data reveals with a [key-path assumption](BOUNDARIES.md#publication-and-availability). principal always stays on P2WSH. |
| `padding` | `bucket` buys whole pieces or pages. `tight` reveals the requested capacity to within four bytes per piece, subject to a 512-byte floor. |
| `proof` | `balanced` for the baseline merge, `compact` for a smaller final proof, or `dense` for the same compact verifier with [column coding](src/packing/runs.rs). a single spend uses its own verifier. |
| `delivery` | `payment` for independent openings, `payment_change` for exactly one recipient and positive change, or `attachment` for padded messages. all payment outputs share one size for the round. |
| `withdrawals` | total public payout count. for each wallet divide the number of unspent notes by two and round up, then add the results. each payout needs its own fresh key. only the total goes into the quote. |
| `publication_bytes` | requested capacity across payments and claims. each funder buys the same whole number of [pieces](#stock-publication) and pays for all padding. a transcript over budget cannot settle. |

### private orders

each wallet supplies its own `limits` and `windows` in [one file](tests/rounds/paired/alice.json). choose the limits before making a deposit.

| private setting in `limits` | what the wallet checks |
| --- | --- |
| `max_pending_sats` | maximum principal including the initial deposit and the balance after each accepted window |
| `max_age_blocks` | last age for new activity. age is zero at the last required active deposit. on signet the wallet checks its own node’s height |
| `min_other_withdrawals` | how many matching [withdrawals](BOUNDARIES.md#matching-public-events) must remain for each payout after subtracting all this wallet’s claims. zero permits a unique payout |

after the age limit the wallet can replay an exact saved window, close or seek a refund under the original rules. a limit can stop a round, including after funding. bitcoin neither enforces these limits nor refunds anyone automatically.

`windows` has one entry per payment window. use [an empty list](tests/rounds/forward/charlie.json) to send cover, [one order](tests/rounds/forward/alice.json) for a payment with change, or [two orders](tests/rounds/paired/alice.json) for two distinct recipients with exact funding. the two orders count as one spend. `payment_change` accepts only the empty list or one order without an attachment. `to` names a different wallet in the directory. `sats` is a positive integer. an optional [attachment](tests/rounds/forward/bob.json) holds a content type and a byte array. every wallet sends the same number of frames, even if it only receives.

**these are plaintext local inputs.** only the sending wallet process reads its orders. anyone with access to the directory can read them too. keep your own inputs outside the repository. the public block file contains neither the schedule nor the order files.

the [combined payment test](tests/rounds/combine) uses different deposit sizes. its recipient spends both incoming notes to send more than either note was worth. to add another window, append its width to the plan and one entry to every wallet file. the driver checks the shuffled counts before funding. this check can’t establish that later payments will be affordable.

the [repeated payment plan](tests/rounds/receipts) shows how a wallet can exit with more than two notes. one wallet finishes with two notes, the other with four. their private [pairing decisions](src/wallet/withdrawals.rs) produce three withdrawals of 400,000 sats each. the plan requires all three to match in amount and input count. each payment window has just one sender. that makes this a recovery test with a deliberately weak transfer privacy setting.

before funding, the wallet checks which note counts the public schedule permits. a single-input payment adds one live note. a two-input payment keeps the count unchanged. three withdrawals from five live notes would expose one single-input payout and two pairs. even equal amounts cannot satisfy a minimum group of two there. when only one amount can fit, the principal must divide evenly between payouts.

before each proof window the wallets [plan their submissions](src/payments.rs) locally. the [schedule](src/visibility.rs) works backward from the accepted withdrawal groups. a wallet can rule out a choice if it holds notes that the other senders would need. all wallets, including those sending cover, must finish planning before the first proof starts. the same rule applies to planning withdrawals before issuing payout keys. a payer rechecks the age limit when its turn arrives.

the wallet also checks that the principal can be divided into the required groups in whole sats. for example, if two withdrawals use one note each and two use two notes each, a minimum of two matching events forces both subtotals to be even. an odd principal cannot work. the same reasoning applies to the remaining amount when the wallet can account for a whole group itself. these checks can rule a plan out. they cannot decide which notes other wallets hold.

two choices can work separately and fail together. once the [coordinator](src/joint.rs) has the usual shuffled contributions it checks whether the combined input counts can reach the agreed closing groups. at withdrawal it checks the public claims against the available notes, payout groups and principal. both checks happen before combining proofs. the individual proofs have already been made. the wallets still verify the result and apply their own limits.

the [public example check](CONTRIBUTING.md#local-checks) finds four possible input-count histories for the repeated receipts, leaving two different sets of notes. only the history using one input in every window permits three matching withdrawals of two notes each. this is a calculation over public test instructions. the real participant reads only its own orders.

the [circulation plan](tests/rounds/circulation) uses two deposits for eight wallets. the first two senders each pay two recipients. four recipients forward some of their balance. the last two senders each combine two notes, paying more than either note was worth. all eight wallets send and receive, with eight spends and ten recipient amounts across three windows. the [eight-funder plan](tests/rounds/eight) has the same total principal and final payout amounts, with one window and eight recipient amounts. the two plans expose different deposit groups, timing and input counts. each circulation payout consumes one note. each payout from the eight-funder plan consumes two. private payments depend on every funder until the closing transaction is signed.

`python3 -IB tests/plan_amounts.py` enumerates the feasible final allocations in these public examples. it checks the [frame limit](BOUNDARIES.md) against every wallet's payouts and prints how many slots carry cover. it also counts equal payouts, subtracts the wallet's own, and counts distinct other test wallets with a match. anyone may control multiple wallets.

### what limits a round?

- **spending.** one recipient requires positive change. two recipients use both slots, so their amounts must add up to the selected input value. each sender can spend one or two notes. the wallet first rules out input counts that would make the remaining schedule impossible. when either count fits and it holds more than two notes, it prefers a suitable pair. groups with different input counts prove against the same pre-window state.
- **closing.** with an odd number of notes the [wallet](src/wallet/withdrawals.rs) tries every distinct amount as the single-input payout. for each candidate it pairs the remaining largest and smallest notes. every payout must cover collection fees and dust. the wallet first checks whether enough slots and principal remain for its required matches. among the passing candidates it minimizes the spread in payout amounts. after a restart it reconstructs the choice from the committed payouts. a wallet at zero sends cover, as in the [paired plan](tests/rounds/paired). only the verified transcript shows how other participants actually withdrew.
- **publication.** allow four bytes plus the full encoded size of each proof envelope, including closing proofs. each parent can fund several reveals. a reveal spends up to 28 P2WSH pieces or one taproot piece. see [the witness layout](#stock-publication).
- **size.** the [relay](delivery/src/mix.rs) limits each batch to 16 MiB. the [file reader](regtest/src/round.rs) limits each input and the saved block file to 16 MiB.

a small round with a single funder and distinctive balances can reveal much of the payment history. compare [what an observer sees](BOUNDARIES.md#what-an-observer-sees) with what you know from the order files.

## what if the sender disconnects?

to operate a prefunded invoice with two independent local roles, see the [participant protocol](INVOICE.md). the host supplies authenticated peer messages and a pinned regtest history. the separate recording commands below exercise complete synthetic histories.

start with a stock `bitcoind` on the path. these commands use only [public channel blocks](fixtures/offline.json) and [public address payments](fixtures/inbox.json). they never open a wallet, sign or generate a proof. each replay starts a fresh, disconnected node and checks the spends and reorganizations. the two python commands need no node and measure bytes and fees without verifying the signatures.

```sh
cargo run --release --locked -- replay-inbox fixtures/inbox.json
cargo run --release --locked -- replay-offline fixtures/offline.json
python3 -IB examples/budget.py --round fixtures/inbox.json
python3 -IB examples/budget.py --round fixtures/offline.json
```

compare [the measurements](COMPARISON.md#what-if-the-payer-leaves-before-the-receiver-checks-the-payment). the blocks contain no private keys or invoice instructions. public replay verifies the bitcoin outcomes. it cannot demonstrate that someone received or decrypted an off-chain message.

`replay-offline` [reconstructs a signed claim from the blocks](src/channel/recording.rs). at the funded tip it times issuing a ticket and inspecting it again. the report counts local bitcoin core requests and searches of the block filters. both checks should report zero searches while the exact funding output remains unspent. after the payment is collected and the rollback is reversed, the reader must search history to identify the confirmed spend. these timings cover the signed claim alone.

**price a plan first.** these commands need no node, keys or new proofs. edit the [channel instructions](tests/rounds/offline.json) or [address instructions](tests/rounds/inbox.json) to compare different distributions.

```sh
cargo run --release --locked -- quote-offline tests/rounds/offline.json
cargo run --release --locked -- quote-inbox tests/rounds/inbox.json
```

the channel quote separates two outcomes. a successful payment pays the funding, claim and sweep fees. the timeout pays the funding and refund fees. `returned_sats` is the payer’s refund before spending it again. the inbox quote includes one independent collection per output. both report `collected_sats` after those spends. the quotes matched the actual miner fees and collections in both [recorded experiments](COMPARISON.md#independent-exit-experiments). each quote describes a private plan. keep it local.

to exercise private delivery, use the [stock setup](#create-a-round), disposable data and unused output files. both creation commands invoke the one-time signer. `offline` also generates fresh proofs. both can be expensive. the driver checks the quote before creating keys and reconciles it with the public recording before saving it.

```sh
python3 prepare.py
cargo run --release --locked -- offline tests/rounds/offline.json ./close.json
cargo run --release --locked -- replay-offline ./close.json
cargo run --release --locked -- inbox tests/rounds/inbox.json ./inbox.json
cargo run --release --locked -- replay-inbox ./inbox.json
```

| input | what changes |
| --- | --- |
| `payments_sats` in `offline` | an ordered list of up to 32 positive amounts for one recipient. their sum must cover a later spend and a non-dust output |
| `recipients[].outputs` in `inbox` | each list of amounts funds one fresh address. give a recipient several lists to pay them in separate coins. up to 32 payout addresses in all, plus sender change |
| `minimum_other_outputs` | sender’s minimum number of same-value payouts to other recipients for each coin. zero allows a single payout. a second address in the same allocation and sender change do not count |
| `capacity_sats`, `refund_blocks` in `offline` | prefunded balance and relative refund delay. leave the payer enough change for a separate spend and time to confirm. the channel checks the first claim against dust too |
| `wait_blocks` in `inbox` | empty regtest blocks mined with all wallets stopped. this simulates absence and has no effect on the spending script |

in [the channel](src/channel/offline/demo.rs), the receiver supplies an authenticated invoice before disconnecting. the sender funds the channel, sends one encrypted packet and shuts down. only the last cumulative payment gets a receiver signature. a restarted wallet checks the signed close offline, then checks the live branch before relay. the recording has `funding`, `collected` and `expired` block lists. the latter two continue the same prefix on different branches.

in [the inbox](src/inbox/demo.rs), recipients provide fresh addresses and can leave before the sender chooses amounts. the sender pays them in one transaction. each returning wallet gets the same `blocks` prefix with no sender message or other recipient's spend. its own node validates the blocks. the payout key controls the bitcoin. the recipient uses the delivery seed with `itemization` to check the private breakdown.

the sender can count matching payouts outside an allocation. the receiver cannot see the allocation list or the change label. [`minimum_other_payouts`](src/inbox.rs) excludes every address in the receiver’s own list, including spent outputs, and reserves one possible match for change. in the example the recipient with two of the three equal coins can establish **zero** additional matches under that rule. the recipient with one can establish **one**. a script count never establishes the number of distinct owners.

[`Payment::scan`](src/inbox.rs) reads block headers and compact filters for the whole interval. it locates the payments and any later spends together. for each live payment the witness reveals the script of the funding coin. a second filter pass locates those coins and verifies their actual amounts and scripts. the wallet makes no address, transaction ID or unspent-output queries. `Payment::find` selects one address.

**try recovery after shutting down the node.** this [example](examples/inbox-scan.rs) obtains validated checkpoints, stops core and calls `Payment::discover` with public data alone. it compares single-block requests, pages of 16 blocks and two complete sequential reads. the last policy makes the same requests even with an empty balance. a local cache can serve the second pass. the reader checks the same keys before and after their payouts are spent and rejects missing or incorrect source data.

```sh
cargo run --release --locked --example inbox-scan -- fixtures/inbox.json
```

in a real wallet the list of payout scripts comes from its local backup. the public benchmark reconstructs it from the later spends. a filter hit can reveal a block of interest. the wallet must choose its own validated chain and [filter checkpoints](INDEX.md), independently of the archive. verification of block data on its own cannot select the current branch or enforce all bitcoin rules.

each recipient spends one coin at a time on an isolated node. after each spend the wallet must still find every remaining payment. the driver orders the independent spends by public outpoint before submission and mines them together. `replay-inbox` imports that history, disconnects the collection block, repeats discovery using just the public scripts and reconnects the same branch. `python3 -IB examples/budget.py --round ./inbox.json` reports the public amounts and fees independently. in this demonstration, spending every payment at once reveals which output was change. see the [comparison](COMPARISON.md#what-if-the-recipient-may-stay-offline-indefinitely).

the public replays verify bitcoin outcomes. they cannot demonstrate successful decryption or reconstruct the private interaction. [what must survive a restart](BOUNDARIES.md#earlier-exits-on-unmodified-bitcoin)

## recover a wallet locally

the public replay needs no secrets. read the last row with a viewing key. the first two operations require the wallet’s own disposable state. a completed `create` removes that state.

| method | what to supply | what it returns |
| --- | --- | --- |
| [recover_pending](src/payments.rs) | the wallet’s backup with live record, original funding blocks through the last cancellation or deposit, and a window count | the note root and pending balance after exactly that many accepted windows. checks the saved proofs, pending cap and minimums for deposits and completed windows |
| [recover_settlement](src/exit.rs) | a holder’s backup with the signed package, current core blocks from height one through any exact prefix of the publication | the missing signed transactions followed by the joint spend. check the inputs and admission again with core before relay |
| [StockRound::verified](src/carrier.rs), then `view.history(&ledger)?` | the public round, stock core and an [incoming view](BOUNDARIES.md#incoming-history) | the verified receipt and ledger, then the matching notes, including spent ones |

the methods assume the caller selected the real disconnected chain. local linkage and commitment checks alone cannot decide which history bitcoin accepts. never credit a payout from a checkpoint or an unconfirmed transaction.

a wallet can use `wallet.export_tracking(&ledger)?` to disclose spend markers separately. protect the returned secret as an authenticated, encrypted backup. the scanner uses `view.tracked_balance(&ledger, &grant)?` on the same verified data. see [what the owner is disclosing](BOUNDARIES.md#incoming-history).

## use the reader in another wallet

the [rust example](examples/receipt.rs) exports a verified public receipt. the JSON includes settlement costs, matching event counts, the withdrawal outpoints and a SHA-256 digest for every data output. node progress goes to stderr.

```sh
cargo run --release --locked --example receipt -- fixtures/regtest.json > receipt.json
```

use the same revision of the library and its matching fixtures. for local development, point cargo at this checkout. the previous `v0.2.0` release predates the current witness and proof formats. a git dependency should pin the exact revision that produced the fixture.

```toml
[dependencies]
pq-shielded-btc = { path = "../pq-shielded-btc" }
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

## compare publication strategies

put [stock `bitcoind`](BITCOIN.md#build-the-node) on your path for the rust comparison. the python counter works without it.

```sh
cargo run --release --locked --example compare
python3 -B examples/budget.py
```

the [rust reader](examples/compare.rs) imports recorded blocks, verifies each payment window and compares the exact payload across carriers for the same proof. for the two modes that need a separate archive it uses the matching full recording as the archive source. the [independent counter](examples/budget.py) parses transactions and measures bytes and fees. it cannot certify a payment. [comparison notes](COMPARISON.md) explain which rows include opening credits and how to reproduce the exit, indexing and classical controls.

to check only a complete stock recording, pass `--round fixtures/regtest.json` to the python counter. the [fee replacement trial](COMPARISON.md#who-pays-for-the-bytes) checks both the original publication and one with an added fee input.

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
| bitcoin core during creation | [checks mempool admission](https://bitcoincore.org/en/doc/30.0.0/rpc/rawtransactions/testmempoolaccept/) for every non-coinbase spend. the runner compares txid, wtxid, virtual size and base fee before mining. it detaches and restores settlement, then removes the whole publication and payout chain |
| bitcoin core during replay | accepts the exact blocks on an empty node. the [reader](src/carrier.rs) reuses the submitted blocks, checks their links and both merkle roots locally, and requires the same height and tip hash as core. the runner compares every remaining coin's value and script with [the confirmed output](https://bitcoincore.org/en/doc/30.0.0/rpc/blockchain/gettxout/). replay does not repeat mempool admission. |
| public reader | checks the one-time script profiles, individual inputs, claimed outputs, fees, withdrawals, proof commitments, proof verification and final backing |
| wallet during creation | recovers the private amounts, checks them against recorded decisions and actually spends the payouts |
| paid publisher during creation | collects each service output and reports the net after miner fees. direct publication has no service outputs. |

for an independent reproduction, record the operating system, rust and bitcoin core versions, command, public file digest and first unexpected block height. compare the note root and block hashes only for the same fixture. the [settlement checks](tests/settlement.rs) can also reconcile the fixture offline once cargo has the dependencies. run `cargo test --release --locked --test settlement` from this directory.

## how the reader derives a round

the [regtest reader](src/plan.rs) counts the funding blocks before coinbase maturity. it locates the joint payout, counts its sources and payees, and follows the reserve inputs to the publication parents. excess funding coins correspond to early refunds. the first output is a reserve. a 5,000 sat P2WSH output at index one identifies paid service. the remaining output types, counts and revealed scripts determine the layout. the reader checks the entire graph, the exact fee for each spend and the remaining unspent set.

the [public index](INDEX.md) handles unrelated transactions, intervening blocks and reordered or split reveals. the light client needs an independent bitcoin checkpoint. anyone can get a transaction included without satisfying the payment protocol.

## compare a receipt

run the [receipt example](#use-the-reader-in-another-wallet). stdout contains one JSON object. round totals include every confirmed non-coinbase spend. `live_sats` includes change, refunds and collected payouts. `backing_sats` covers only the outstanding private notes.

- `settlement` counts publication parents, reveals and joint payout. its payout scripts and amounts are public. `settlement.groups` gives the observed class sizes. an independent reader can check these against its own [minimums](src/visibility.rs).
- `publications` enumerates final zero-value data outputs. compare the block height, zero-based output number, txid and actual push bytes. these short markers do not include the witness transcript.
- `payload_bytes` and `payload_sha256` cover the whole push, including its tag. exclude the `OP_RETURN` and push-length encoding. hash the rest once with SHA-256 and encode in lowercase hex.

[replay](src/carrier.rs) verifies the existing proofs and bitcoin spends. the [accounting script](examples/budget.py) starts at regtest genesis and recomputes the linked block hashes, transaction roots, [witness commitments](https://bips.dev/141/#commitment-structure), publication digest and bitcoin fees. it also checks that each remaining output in a stock round matches a supplied P2WSH script in program order. it does not execute those scripts, check the chain’s work or verify payment proofs.

## read the blocks independently

the json field `blocks` is an array of hex-encoded, consensus-serialized bitcoin blocks from height one in ascending order. both fixtures omit genesis. the stock file also has `unspent_scripts`, a list of hex-encoded witness scripts sorted by their 32-byte P2WSH program. compare each script’s SHA-256 to its output program. spent outputs already reveal the script in the last witness item. the extra list lets a reader check the remaining script templates without any wallet keys.

for an independent [accounting check](tests/settlement.rs), follow the funding coinbase outputs through all later spends. index spendable outputs by txid and output number. compute each miner fee by subtracting the total output value from the total input value. compute virtual size as the transaction weight divided by four and rounded up.

### stock publication

each deposit carries `gsn2` followed by its deposit envelope. output zero backs the note and its quoted costs. exclude cancelled deposits. the other deposit outpoints establish the opening ledger in chain order.

the [publication parents](src/witness.rs) are ordered by their funding outpoints. a parent spends one deposit and creates the reserve, the optional service output and one or more data rewards. concatenate the rewards across parents in output order. divide the requested bytes equally among funders, rounding up. the [layout](src/witness/layout.rs) covers each share as follows.

- `bucket` on P2WSH uses 3,500 bytes per piece. a taproot bucket consists of 512-byte pages. divide the requested row by 378,880 and round up for the number of taproot pieces. round each equal share up to whole pages.
- `tight` uses a maximum piece width of 3,536 bytes for P2WSH and 378,880 bytes for taproot. divide the requested row by that maximum, rounding up. divide the row by this piece count and round up to a multiple of four bytes, with a minimum of 512. every piece has that width. tighter sizing gives observers a more precise estimate of the agreed budget.

for a piece of width `w`, make `n = ceil(w/512)` data pushes. give the first `w mod n` pushes one byte more than `floor(w/n)`, and the rest exactly `floor(w/n)`. each push uses `OP_PUSHDATA2`. the total script length is `43 + w + 3n`. it reaches the 3,600-byte P2WSH policy limit at 3,536 data bytes.

a P2WSH reveal uses up to 28 consecutive inputs from one parent, each with the script as its entire witness. a taproot reveal has one input with the script and a 33-byte control block. reconstruct [its sole tapscript leaf](src/witness/program.rs) with the [bip 341](https://bips.dev/341/) point `H` as the internal key. check the tweaked output script, leaf and control block together.

the parent pays for each reveal at two sats per vB, rounded at the transaction level. divide the fee equally across its inputs, adding one sat to the first few to distribute the remainder. increasing piece width by four bytes raises the first reward by at least two sats. invert this monotone price to identify the width, then verify every output and script. the same geometry can result from different requested padding policies.

```text
OP_0 OP_IF <header> <piece data pushes> OP_ENDIF OP_1
header = "gsw1" || u8(global_piece / 28) || u8(global_piece % 28) || digest
```

`global_piece` starts at zero. the division is integer division, including for taproot. each reveal carries `"gsw1" || u8(reveal_index) || digest`. the reveal counter advances per transaction. the piece counter advances per input. recover pieces by outpoint, check the program and header, then concatenate the data pushes. neither block position nor the order of arrival at a relay determines the transcript.

```text
field(x)   = u64_le(len(x)) || x
H(t, ...)  = SHA256(ASCII("glyphteck/pq-shielded-btc/v2/") || ASCII(t) || field(x1) || ... || field(xn))
digest     = H("transcript", padded_transcript)
roster     = concat(bitcoin_serialize(reserve_outpoint) || bitcoin_serialize(reserve_txout))
final_push = ASCII("gsn2") || 0x02 || H("distribution", digest, roster)
```

build the roster in parent order. require the same reserve inputs on the joint transaction. match positive payouts in ascending program order, followed by the zero-value final push. the transcript contains `u32_le(length) || envelope` records and then zero padding.

### note accounting

the [envelope](src/ledger.rs) uses little-endian integers. each vector starts with its byte length as a u32. a hash is 32 raw bytes.

```text
encrypted = 0:u8, principal:u64, hidden:hash, opening:[u8;1168]
derived   = 3:u8, principal:u64, hidden:hash, salt:hash
single    = 1:u8, verifier_id:hash, body:vector, proof:vector
aggregate = 2:u8, verifier_id:hash, count:u16, body:vector × count, proof:vector
body      = kind:u8, anchor:u32, marker:hash, [second_marker:hash], fee:u64,
            [payout_sats:u64, payout_program:hash], slots:u8,
            [delivery_bytes:u16], note × slots
note      = commitment:hash, memo:[u8;delivery_bytes]
```

kinds 1 and 3 spend one and two notes respectively for a transfer. kinds 2 and 4 include a payout with one and two inputs respectively. only bodies with output slots include a delivery length. the [round rules](src/clearing.rs) require two ordered encrypted notes and zero fee for a payment, no new notes for a terminal claim, and one memo size across private outputs. markers are distinct across the whole ledger. the optional second marker follows the first in byte order.

`payment` uses 1,168 bytes per slot and `attachment` uses 5,522. in [`payment_change`](delivery/src/change.rs) each slot is 624 bytes. concatenate the first 544 bytes of both slots in ascending commitment order **within one spend** to recover the 1,088-byte ML-KEM capsule. each remaining 80-byte frame contains a 24-byte nonce, a 40-byte encrypted opening and a 16-byte authentication tag. the first half of the capsule always goes with the smaller commitment, regardless of the owner's role. both slots are mandatory. the ledger resolves the pair before appending either note. read the [key and privacy assumptions](BOUNDARIES.md#incoming-history) before choosing a format.

each window binds a single pre-window root. for multiple senders use one aggregate per input count, ascending by input count and then first marker. all groups are verified before the ledger credits any outputs. a group with an odd number of children duplicates the last child for proof composition only. the reader derives the expected eight-field statement from the actual ordered bodies using [the same length and layer domains](src/statement.rs) as the [pinned circuit](vendor/README.md). withdrawals all use the last payment root, grouped by input count then payout program.

for an aggregate, round the number of real bodies up to a power of two with a minimum of two. compute the [verifier id](src/ledger.rs) as `H(tag, [inputs:u8, outputs:u8], width:u32, verifier_bytes)` with the hex-decoded verifier for that shape and width. [balanced](fixtures/verifiers.json) and [compact](fixtures/compact-verifiers.json) use `agg-verifier` with distinct pins. `dense` uses the compact pins under `agg-verifier/dense`. an exact identifier selects both verifier and decoder. reject unknown identifiers.

the [compact codec](src/packing.rs) reconstructs the fixed artifact header, revision and byte count. it stores scalar words in 31 bits, presence flags in one bit and vector lengths in one byte, escaping lengths of 255 and above with `0xff` followed by a little-endian u32. read low bits first, reject nonminimal lengths, nonzero padding and trailing bytes. run the normal verifier on the reconstructed artifact. the balanced profile carries that artifact directly.

the [dense codec](src/packing/runs.rs) traverses the same fields and writes two columns in order. controls contain the flags, short lengths and both words of any escaped length. scalars contain the 31-bit field words. all counts, distances and control literals are minimally encoded unsigned base-128 integers, low group first, high bit set on every nonfinal byte. each column starts with its word count. decode each column as follows.

1. read a literal count, then that many literals. scalar literals are 31 bits each, low bit first. stop once the column is full.
2. read a backward distance and count in words. copy that run from the same column, allowing overlap, and repeat until full. reject zero distances, forward references, zero runs and overruns.
3. require the canonical greedy encoding. at each word compare with its most recent prior occurrence, taking the longest matching run if it covers at least five controls or two scalars. otherwise accumulate a literal. update the last occurrence for every word, including copies. omit an empty final literal block. the columns share one bitstream. pad only the final byte with zero bits.

limit each column to one quarter of the byte limit on the native artifact. enforce the complete native size limit too. re-encode and compare the full input before normal verification. repacking a payment changes its history commitment. successors must bind to that history. never swap formats inside an already signed round.

the [ledger](src/ledger.rs) starts at `H("pool", bitcoin_serialize(first_active_deposit_outpoint))`. apply `H("clearing", previous_pool, plan)` with the [funding plan](src/settlement.rs) before the first window. the plan is `gsn2`, eight little-endian u64 values and the ordered rows. those values are fee rate, average principal per funder, average principal per exit, service fee, quoted source and reserve for the average principal, reveals per funder and maximum data bytes per reveal. averages round down. each row includes the exact serialized deposit outpoint and output, then the 32-byte reserve program. append the 32-byte service program only when the service fee is nonzero.

each spend binds `H("statement", pool, encoded_body)`. after the whole window verifies, update the pool with `H("clearing", previous_pool, encoded_envelope)` once per envelope in order. claims use that final pool without advancing it. require every note spent and zero outstanding principal.

### bitcoin authorization

for the [joint spends](src/joint.rs), check transaction version one and signature type `0x81` at witness item zero and at zero-based indices `4 + 5i` and `6 + 5i` for `i` from 0 through 8. [bip 143](https://bips.dev/143/) commits each input to all outputs, its own coin and sequence and the shared locktime. the transaction’s other inputs are outside this signature commitment. the application separately checks the committed roster. individual spends use version two and type `0x01`.

for PQSB spends use `W = 4 × base_bytes + 2 + 3929 × input_count` for the quoted maximum weight. each payer contributes `ceil(2 × ceil(W / 4) / input_count)` sats. a fixed witness allowance and whole-sat division can put the total slightly above the 2 sat/vB floor. reveal transactions use their exact serialized weight. funding change is returned at deposit.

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
| [balanced verifier registry](fixtures/verifiers.json) | SHA-256 `4f407c8257b95322b4387f2e8950d4e6bd2c700ea6952bf8ab9a902e92d7ad77`. four relations, each at widths 2, 4, 8, 16 and 32. see the [source pins](vendor/README.md) |
| [compact verifier registry](fixtures/compact-verifiers.json) | SHA-256 `1d1c60e78ddccef1e92c7c5c2662286583a835e007ac43ae0b384f7518ce89ef`. same relations and widths with a different final merge. |
| [PQSB source](https://github.com/EspressoSystems/PQSB/tree/3580b122962cca4089b92ae11cbd0ab1791682c5) | git `3580b122962cca4089b92ae11cbd0ab1791682c5` |
| [upstream source archive](https://codeload.github.com/EspressoSystems/PQSB/tar.gz/3580b122962cca4089b92ae11cbd0ab1791682c5) | sha-256 `79d528d65fe44d31b6d78f296dfc5991bda22f5172f844c08eac58c9727552fb` |

the [compiler example](examples/verifiers.rs) generates trusted verifier material from the local spend definitions. it generates proofs and can require substantial time and memory. check its stdout against the registry before using a new build. a transaction cannot supply its own verifier.

```sh
cargo run --release --locked --example verifiers -- balanced > target/verifiers.json
cmp fixtures/verifiers.json target/verifiers.json
cargo run --release --locked --example verifiers -- compact > target/compact-verifiers.json
cmp fixtures/compact-verifiers.json target/compact-verifiers.json
```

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
