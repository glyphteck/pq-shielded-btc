# bitcoin blocks to a payment receipt

a wallet can ask for public blocks without sending an address, a viewing key or a list of notes. the [indexer](src/index.rs) keeps block headers, matching transactions and their bitcoin inclusion paths. a separate reader checks those paths, reconstructs the payment history and verifies its proofs. the reader needs an independent bitcoin checkpoint.

[cli setup](#set-up-the-cli) · [offline signet sample](#read-a-public-signet-transaction) · [stock receipt](#verify-a-shielded-round-without-proving) · [verification limits](#what-a-light-client-verifies) · [local payout search](#find-a-payout-locally) · [network access](#download-signet-blocks)

for a private payment request, start with [local invoice participants](INVOICE.md) or [inspect an invoice offline](l1/README.md#review-an-invoice-offline). keep private requests and role stores out of the public block index.

## set up the cli

run these commands once from the repository root for the examples that use `"$btc"`. use a recent rust toolchain with cargo and a C compiler. keep the examples in the same shell. if a cargo configuration overrides the target directory, set `btc` to the actual release binary. use fresh output names under `target/`. the [writer](regtest/src/round.rs) never replaces an existing receipt.

```sh
cargo build --release --locked --bin pq-shielded-btc
btc="${CARGO_TARGET_DIR:-target}/release/pq-shielded-btc"
mkdir -p target
```

the [public signet sample](#read-a-public-signet-transaction) and [stock receipt](#verify-a-shielded-round-without-proving) use local files. neither needs a daemon or keys. [downloading blocks](#download-signet-blocks) and [preparing signed transactions](#prepare-a-signet-round) are separate operations.

## read a public signet transaction

after [setting up the cli](#set-up-the-cli), check the [sample inclusion receipt](fixtures/signet-inclusion.json) for [a transaction published by 77ph](https://github.com/77ph/shielded-bitcoin/blob/0d5d54971ec917ecc3ba03751aedc09ffac94cf2/README.md#L58-L74). it uses a different payment protocol. this check reads the transaction and its witness offline. it makes no claim about the payment inside.

```sh
txid=c5437cdf8742d45b836bdd9d5f02b8f6ba0e637f3cb5791905f02b28b0e37eff
hash=000000077a8c785224e47c6817f7c99efaf2d77a57edd87543043c4ac93af953
"$btc" index tx fixtures/signet-inclusion.json signet 335323 "$hash" "$txid"
```

expect position 432 (counting from zero) and witness transaction id `98dbd8bfa4aca9d7a9fb43b352fa9cbd7431d914a6f6b19f8033b45c7dfa7e6f`. one confirmation means the receipt ends at the block containing that transaction. compare the [block hash](https://mempool.space/signet/block/000000077a8c785224e47c6817f7c99efaf2d77a57edd87543043c4ac93af953) with your own signet node.

## download signet blocks

**this step contacts a public service by default.** to reproduce the 5,187-byte file, keep the [cli and sample variables](#read-a-public-signet-transaction) in the same shell and use fresh output paths. the local index includes the watch list. the exported receipt omits it. the service sees the requesting IP, time and block range. transaction selection happens on your machine.

```sh
python3 -B signet.py target/signet.json --binary "$btc" --start 335323 --through 335323 --watch "$txid"
"$btc" index inclusion target/signet.json signet 335323 "$hash" "$txid" target/tx.json
cmp fixtures/signet-inclusion.json target/tx.json
```

the sample’s SHA-256 is `5d50042012f5e73520f6626994f6c6932a7ecc30fda13ce3eda28df0d4b724fe`. the [source block](https://mempool.space/signet/api/block/000000077a8c785224e47c6817f7c99efaf2d77a57edd87543043c4ac93af953/raw) contains 463 transactions and occupies 201,552 bytes.

[signet.py](signet.py) reads the public mempool.space signet API by default. use `--source core` for a local signet node with `bitcoin-cli` or supply an Esplora base URL. for a new file choose a start height no later than the first deposit. run again without `--start` or `--watch` to advance to a chosen height. omitting `--through` selects the source tip.

the Esplora reader uses `curl`. to send both hostname resolution and block requests through an existing local SOCKS5 listener, add `--socks5-port "$port"` on **each** read. an unavailable proxy stops the read. this option is incompatible with `--source core`. the provider still sees the requested block range. the proxy operator and traffic patterns matter. [the transport check](tests/signet_transport.py) uses local services only.

```sh
python3 -B signet.py target/signet.json --binary "$btc" --through 335324
```

the synchronizer finds a common checkpoint and requests one endpoint hash per batch of up to 32 blocks. it downloads each batch backwards using the [previous block hash in each header](https://developer.bitcoin.org/reference/block_chain.html#block-headers). it checks the header against the requested hash before following that link. the [rust reader](src/index_cli.rs) processes the staged blocks in ascending order and verifies the resulting index.

the downloader installs the new file only after the last requested height and hash agree with the source again. an interrupted download leaves the prior index at its original height. rerun the command to retry. if a fork predates the starting point, create a fresh file starting earlier. index files are bounded to 16 MiB. use short intervals.

## verify a shielded round without proving

start with [cli setup](#set-up-the-cli). the [stock recording](RECEIPT.md) contains a complete payment from deposits to collection. the full [node replay](REPRODUCING.md) is the reference for its bitcoin validity. use the published checkpoint and settlement transaction id, or obtain them independently from your node.

```sh
"$btc" index recording fixtures/regtest.json target/round.json
height=126
hash=61dee7f5a8e7344bcf8af3085fdac70c61f6052ea69219722d36e999b241f70f
settlement=b2634b29182d6101bd811c1a77b8b4cde8a99ee6fe313e3a8ab737acbc4daca0
"$btc" index receipt target/round.json regtest "$height" "$hash" "$settlement" target/payment.json
"$btc" index payment target/round.json regtest "$height" "$hash" "$settlement"
"$btc" index payment target/payment.json regtest "$height" "$hash" "$settlement"
```

the first command lists candidate settlement ids. a candidate is only a discovery hint. `index receipt` checks one settlement and writes the headers from its earliest dependency to the checkpoint. it removes the watch list and prunes both inclusion trees to the relevant transactions and coinbase in each block. `index payment` accepts either an index or that smaller receipt. the shell examples use fresh output paths.

`includedSpends` lists confirmed use of individual payout outputs by output number. the full index looks for the public [PQSB script template](src/pqsb.rs) in witnesses as it reads each block. it can find sweeps without a watch list. the [compact payment receipt](src/index.rs) deliberately omits later spending. an empty map means only that the supplied evidence contains no such spends. use the local node to check availability.

**how deep is the payment?** `settlement` describes the payout transaction. `completion` describes the last transaction the [verified reader](src/index.rs) needs to reconstruct the payment, including every data piece. use `completion.confirmations` for the depth of the whole history. if a payout is six blocks deep and the final piece lands in the latest block, the history has one confirmation. a one-block rollback can leave the payout intact and remove the payment receipt. later sweeps and service collections do not move the completion point.

**can the payout arrive on its own?** yes. after the deposits confirmed, stock core [accepted candidate blocks](CONTRIBUTING.md#candidate-blocks) containing the publication parents and payout with none of the reveals. it also accepted all the reveals before or after the payout in a single candidate. the two orderings had the same weight. the [first recording](fixtures/regtest.json) needed six reveals and the [second](fixtures/receipts.json) needed four. a payout by itself does not supply the missing encrypted notes or proofs.

the full recording occupies 1,490,691 bytes and the exported payment receipt 1,322,097 bytes including JSON encoding. this chain contains little unrelated traffic. the smaller receipt removes later sweeps and wallet selections. a reader still needs the encrypted history and withdrawal proofs.

the [rust API](src/index.rs) takes the expected network, height and hash separately.

```rust
let verified = index.verify(network, checkpoint)?;
let history = verified.payment(settlement_txid)?;
let incoming = view.history(&history.ledger)?;
```

`incoming` includes change, deposits and previously spent notes. [a separate owner grant](BOUNDARIES.md#incoming-history) is needed to track spends without the spend secret. successful verification associates public bitcoin outputs with a closed round. personal ownership still needs the local wallet record and payout key.

### rebuild the relay package from a receipt

a reader who saved a complete payment receipt can [reconstruct the package](src/index.rs) after a reorganization even if the original sender and the wallet are offline. use the independently recorded checkpoint for that receipt.

```sh
"$btc" index package target/payment.json regtest "$height" "$hash" "$settlement" target/package.json
"$btc" index package target/round.json regtest "$height" "$hash" "$settlement" target/from-round.json
cmp target/package.json target/from-round.json
```

both files from this recording are identical. each contains ten transactions in 1,276,534 bytes of JSON. the library call is `verified.payment_package(settlement_txid)?`. both interfaces use the same payment checks.

this checks the payment proofs and exports only the signed parents, the standard data spends and the signed payout. if another claimant published a piece separately, the reader rebuilds the data spends from the committed pieces. it leaves out the claimant’s other inputs, any later collection and unrelated wallet transactions. a payout without its complete data cannot produce this file.

the old checkpoint only establishes what was included on that branch. for a signet package, use [status and resume](#recovery-and-collection) against the current node and index. the wallet still needs the deposits, a conflict-free path, the missing transactions to confirm and sufficient depth on the new branch. the package can release the original payment. it cannot restore a lost spend key or select a different destination.

## what a light client verifies

1. the [header chain](src/index.rs) reaches the exact network checkpoint supplied by the caller. each header meets its declared target and the target is within the network limit.
2. the [inclusion proof](src/inclusion.rs) checks the txid tree including the coinbase. txids exclude witness data. a second tree checks the wtxids at the same positions against the coinbase's [segwit commitment](https://bips.dev/141/), with an all-zero coinbase leaf and the actual reserved value.
3. the [settlement reader](src/settlement.rs) follows each reserve to a funded deposit. the [witness reader](src/witness.rs) matches every data piece to its exact outpoint, even if someone split or combined the reward spends. missing data prevents payment verification. a bitcoin payout can exist before all data arrives.
4. the [ledger](src/ledger.rs) verifies the pinned proofs, markers and funding agreement. every expected claim must match the bitcoin payout outputs. the closed ledger has zero unallocated principal.

**trust boundary.** use an independently validating bitcoin node for the checkpoint. checking hash links and proof of work alone cannot establish the selected chain, difficulty transitions, [signet challenge](https://bips.dev/325/), valid scripts, complete transaction discovery or current unspent status. an indexer can omit an entire payment. a missing receipt proves nothing about a balance. after a reorganization, check the replacement chain before using earlier results. the standard reader does not accept mainnet here.

## find a payout locally

```sh
cargo run --release --locked --example discovery -- fixtures/regtest.json 0
```

the [example](examples/discovery.rs) takes the payout script at index zero in a public recording. it regenerates each basic filter and compares its bytes and header with stock core. `Fetch::Pages` requests a page when any filter on that page matches. the example measures one, eight and sixteen blocks per page. `Fetch::All` requests every block in order, even with zero matches. the example checks that the request list stays identical for an unrelated script.

| discovery mode | blocks requested | bytes including headers and filters |
| --- | ---: | ---: |
| one block per match | 2 | 27,843 |
| pages of 8 | 8 | 635,877 |
| pages of 16 | 14 | 661,381 |
| whole interval | 126 | 731,564 |

all four found the same payout and its later spend in [this recording](fixtures/regtest.json). the last page of 16 had only 14 blocks. most blocks in this interval are nearly empty. page size can be a poor guide to bandwidth. these figures exclude transport overhead.

the [scanner](src/index/discovery.rs) requires independently authenticated bitcoin and filter checkpoints at both ends, plus all headers and basic filters in between. [bip 157](https://bips.dev/157/) filter headers are separate from the proof-of-work chain. [bip 158](https://bips.dev/158/) basic filters cover spendable scripts and spent prevouts. they can return false positives. they omit data outputs and cannot discover an arbitrary private note. this reader tracks known scripts in non-coinbase transactions. it verifies the actual outputs and spends in the selected interval. verifying the whole round still needs its own history.

**continue a private scan.** start `History` before the earliest expected payment. keep the watched scripts fixed. `scan` checks both header chains for the new interval before requesting a block. `read` keeps just the new headers, filter checkpoints and matches until it has checked every requested block. it then appends them to the wallet history. a failed request leaves the previous history intact without copying it on each scan. a receipt in one interval and its spend in the next still match.

`export_secret` produces private plaintext for protected storage. the [example](examples/discovery.rs) passes it to a disposable encrypted record, closes the first scan and restores it at the payout block. restoration requires the expected network, starting point, ending point and scripts. it reconstructs outputs and spends from the authenticated transactions in block order. after a reorganization use `rewind` with the last common bitcoin block and filter header. a new script requires a new scan from a point before it was first used.

keep the scripts, matched transactions and saved history private. paging gives the provider clues about which blocks interest you. a full scan fixes the request list for a given interval. the provider can still see the interval, network address and request times.

## compare independent publications

```sh
cargo run --release --locked --example publishers -- create target/publishers.json
cargo run --release --locked --example publishers -- replay target/publishers.json
```

the [experiment](examples/publishers.rs) uses synthetic notes. three fee sponsors put conflicting and independent submissions into two different block orders. sponsors use ordinary signing keys and control only their publication fees. creation generates fresh proofs. replay rebuilds from the common prefix and checks the new order, including a repeated payment and missing data.

to extract inclusion evidence for one or more selected parents from an existing index, pass one parent id and mode per publication.

```sh
"$btc" index publications "$index" "$network" "$height" "$hash" "$out" "$parent" "$mode"
```

choose `full`, `detached-proofs` or `commitment`. the [receipt](src/index.rs) includes all required reveals. `Verified::published_window` extracts the payload. use `published_after_credits` for the separate issuance trial with an exact list of already authorized credits. the list cannot establish its own backing. `PublishedWindow::apply` or `apply_shards` restores and verifies the payment against the caller's ledger.

the [index](src/index.rs) follows each committed reward outpoint until the last required spend. a reveal may add a fee input, combine claims or spend them separately. the reader verifies every script and piece against the parent and the whole transcript against its digest. an ordinary transaction id does not commit to witness data. the receipt [authenticates that data](src/inclusion.rs) through the block's witness commitment. the [recording reader](src/witness.rs) also checks exact reveal transactions when reproducing the original fee quote. see [the fee replacement trial](COMPARISON.md#who-pays-for-the-bytes).

[PaymentBook::follow](src/ordering.rs) orders by the confirmed position of the last required transaction. it checks all submissions against current spent markers even when using a recent earlier root. a conflict discards the entire later window. missing archive bytes stop the interval. the reader needs a complete agreed publisher list and a trusted chain view. an inclusion receipt alone cannot establish that nothing was omitted or release any bitcoin.

## prepare a signet round

this separate workflow uses the [cli](#set-up-the-cli) and disposable public signet coins. it writes public requests and raw signed transactions. it has no broadcast command. use a separate private directory for the session, keep its name stable, and read the [recovery limits](BOUNDARIES.md#backup-requirements). the local runner models several wallets on one machine. its operator can see all orders and keys.

start with the [signer setup](REPRODUCING.md#create-a-round) and a [plan](REPRODUCING.md#write-a-payment-plan) with an empty `refunds` array. the artificial cancellation exercise belongs to regtest.

```sh
"$btc" signet invoices "$plan" "$session/invoices.json"
```

each public request specifies a signet address, integer sats and hex data. the sponsor pays the exact output at position zero and puts the supplied data in one final zero-value `OP_RETURN` push. change, if any, goes between them. the sponsor chooses its inputs and pays its own bitcoin fees. the one-time participant key controls the deposit. never give the runner sponsor keys or a wallet RPC password.

the `derived` request uses a 77-byte push including the four-byte tag. the whole data script is 80 bytes. `encrypted` uses a 1,213-byte push. a sponsor must check local data-carrier policy. neither size guarantees public relay.

after funding confirms, index the deposit interval. use the [stock 32.1 node](BITCOIN.md) with a matching `bitcoin-cli -signet` on loopback. local checks include the branch, unspent funding outputs, relevant mempool spends and admission of the proposed transactions. each wallet verifies its own deposit inclusion proof. settlement generates expensive new proofs and signatures.

```sh
python3 -B signet.py "$session/index.json" --binary "$btc" --source core --start "$first" --through "$tip"
"$btc" signet settle "$plan" "$session/invoices.json" "$session/index.json" "$session/package.json" 4
```

the last argument to `settle` and `reclaim` limits the [number of new drafts](REPRODUCING.md#create-a-round) the wallets try in this invocation. after a pause, refresh the chain view and resume with the original invoices, instructions and destination. the cap is a positive integer. a matching completed authorization can only be recovered unchanged.

the signed package lists parent transactions, data reveals and the joint transaction. separate policy checks cover each parent and reveal, and the full reserve spend together with its parents. a dry run does not guarantee future relay or confirmation. the complete package is sensitive until deliberately released.

### recovery and collection

`slot` is a zero-based session wallet index. the runner orders roles by decreasing deposit then name. funding requests use the leading slots in that order. for equal deposit amounts, instruction aliases are assigned to shuffled invoices, so a name in an order file cannot identify a particular role. commands taking a slot need only that participant’s saved records. use a new output path each time.

| available action | command after `"$btc" signet` |
| --- | --- |
| inspect private pending receipts through a chosen number of windows | `pending "$invoices" "$slot" "$index" "$through"` |
| reclaim the participant's own deposit or an authorized parent's reserve before committing the one-use key to settlement | `reclaim "$invoices" "$slot" "$index" "$destination" "$out" 4` |
| check one numbered attempt against this funder's reviewed settlement | `probe "$invoices" "$slot" "$index" "$number"` |
| record the common choice from this wallet's own successful attempts | `select "$invoices" "$slot" "$number" "$agreement"` |
| read this funder's local common agreement and signing state | `prepared "$invoices" "$slot"` |
| commit this funder's key to the exact stored settlement after checking the agreement and funding again | `authorize "$invoices" "$slot" "$index" "$agreement"` |
| export one completed funder contribution after an interrupted handoff | `contribution "$invoices" "$slot" "$out"` |
| rebuild the package from this wallet’s saved agreement and the completed funder contributions | `assemble "$invoices" "$slot" "$index" "$out" [contribution-files...]` |
| find a signed payout in the local mempool or selected chain and restore its publication from the wallet’s review | `observe "$invoices" "$slot" "$index" "$out"` |
| restore the complete previously signed package offline from any successful holder | `recover "$invoices" "$slot" "$out"` |
| check the payout and publication from a package without opening a wallet | `status "$package" "$index"` |
| prepare the next group of missing transactions with the complete package and a local signet node | `resume "$package" "$index" "$out"` |
| inspect this wallet's confirmed payouts and their current status privately | `payouts "$invoices" "$slot" "$index" "$settlement"` |
| spend one confirmed payout by its bitcoin output number | `sweep "$invoices" "$slot" "$index" "$settlement" "$vout" "$destination" "$out" "$depth"` |
| collect a confirmed `service` fee with the publisher’s own key | `fees "$invoices" "$slot" "$index" "$settlement" "$destination" "$out" "$depth"` |

**if the driver disappears during preparation**, keep the wallet records private. each funder needs its completed review of the same publication. a wallet without that review must finish the normal review first. nobody can supply a replacement payout or input.

1. run `prepared` on any funder that may have selected a draft. compare only `number` and `agreement` privately. other fields can identify the wallet. use that same choice for any remaining funders. stop if the choices disagree.
2. if nobody selected a draft, try a number from 1 to 4,096. have the funders `probe` that number, one wallet at a time or independently. each wallet checks the public history and its own saved result. a fresh attempt can take minutes. a changed tip requires an index refresh. the result survives that refresh.
3. only when every funder reports `ready` for the same number and agreement should the group `select` it. a rejection lets the group skip the rest of that attempt. the wallet refuses an untried, rejected or different draft. selection fixes the payout choice without signing anything.
4. each funder can now run `prepared` offline. the agreement binds the network, lock time, reserve roster, payouts and publication witnesses. availability and willingness to sign still depend on the other funders.

**if signing stops midway**, use the state from `prepared` to decide what the owner can do.

| local state | decision |
| --- | --- |
| `unsigned` | the key is unused. the wallet can still choose a refund or commit to the stored payout |
| `pending` | the key committed to this exact settlement input. resume it with `authorize` |
| `signed` | export the stored input with `contribution`. a second authorization is unnecessary |
| `other_spend` | the key committed to another spend. an interrupted refund can only resume with its original destination |

**`authorize` can commit the one-use key even if a peer never finishes.** use it only for the agreed payout. supply the exact common identifier, after all funders have retained the same agreement. this command takes no new payment plan. it rechecks the original publication, proofs, outputs, every unspent deposit and current node policy. it leaves the signature in the private record. `contribution` exports only a completed input. neither command broadcasts anything. a matching identifier cannot prove a peer will cooperate.

**pending receipts remain conditional.** `pending` replays exactly the prefix you select. zero means just the deposits. the wallet checks the retained envelopes and requires every active deposit to be confirmed and free of a conflicting spend at this node. it reports the checked tip, last required deposit height, private [limits](REPRODUCING.md#private-orders), whether the interval has closed and the selected balance. an older prefix can contain already forwarded money. neither a checkpoint nor a timeout entitles you to a payout. keep this output private.

refresh the index to the local node’s best block before authorizing a contribution, checking a package, reclaiming or collecting. the [wallet](src/signet.rs) reads the height and hash together from [getblockchaininfo](https://bitcoincore.org/en/doc/32.0.0/rpc/blockchain/getblockchaininfo/). it stops if core reports initial block download or its block height differs from its header height. pending-spend checks wait for [getmempoolinfo](https://bitcoincore.org/en/doc/32.0.0/rpc/blockchain/getmempoolinfo/) to report `loaded`. this means the initial load attempt finished. it cannot establish that the node saw every spend or has up-to-date peers.

a positive [gettxout](https://bitcoincore.org/en/doc/32.0.0/rpc/blockchain/gettxout/) result must name that block. a missing output carries no such evidence. the [same check](src/joint.rs) brackets the confirmed coin lookup with the node’s tip and pending spends for both a direct refund and a payout collection. if the tip changes, refresh again. a conflicting spend can still arrive after the last read. a sponsor relaying elsewhere may encounter different policy and pending transactions.

[reclaim](src/signet/refund.rs) checks for a competing spend before using a key. when the original parent is already pending or confirmed, the output file contains just the refund child. keep the signing record in case the parent disappears. a refund competes with settlement and can end the round for everyone.

**if the coordinator disappears after signing**, first check what the local node saw. `observe` looks for a spend of the first approved reserve. it checks every input in order, the payout list, the complete publication and the proofs. a funder also checks its own recorded signature. this works while the payout is in the mempool or in the current index, even if the data witnesses have yet to appear. the wallet needs its review from before signing. the node alone cannot supply missing private records.

if the payout never reached the node, use `contribution` to export a completed input from each funder. give these files only to the intended recovery party. they carry signed spending authority for this payment. direct delivery can also reveal who supplied a given input.

- if you funded the round, run `assemble` with the files from every other funder. the wallet supplies its own completed input.
- if you only received funds, run `assemble` with **all** contribution files. the wallet needs its own saved review of this payout and the original funding roster. it needs no funder’s seed.

order does not matter. the [reader](src/exit/contribution.rs) checks the roster, outputs, publication and common lock time. `assemble` asks core to check the combined spend. `observe` requires the exact spend in this node’s mempool or verified history. it can save that payout even while fees prevent relaying the remaining data. both save the original package for offline recovery. neither signs, broadcasts or credits a payment. if a contribution is missing and the transaction is unavailable, recovery stops.

**keep an independent copy.** `settle`, `assemble`, `observe` and `recover` export the same ordered list of signed bitcoin transactions. anyone with that file can publish the agreement. it contains no signing authority for any new destination. keep it private until you are willing to release the payment and keep the original even when only one piece is missing.

on a different machine, refresh the index through the selected tip and use the original file. no wallet data, participant names, signers or new proofs are needed.

```sh
"$btc" signet status "$package" "$index"
"$btc" signet resume "$package" "$index" "$out"
```

`status` checks the deposit history, payment proofs and payout agreement. it reports the selected tip, payout location and separate counts of confirmed, pending and unseen parents and data pieces. pieces are counted by outpoint, so splitting or merging reveals does not alter the total. `unseen` refers to this index and node. the report cannot establish whether an unseen transaction would pass bitcoin’s script or fee checks. `completion` stays empty until the confirmed reader verifies the entire payment. a confirmed payout alone is insufficient.

`resume` checks the same inputs and then tests relay policy. it asks core for [transactions spending these inputs](https://bitcoincore.org/en/doc/32.0.0/rpc/blockchain/gettxspendingprevout/) and checks the exact witnesses of pending parents and the payout. if someone else has claimed a data reward, it verifies the opening and rebuilds the reveals for just the unclaimed inputs.

**relay in stages.** a [dry run](https://bitcoincore.org/en/doc/32.0.0/rpc/rawtransactions/testmempoolaccept/) of each reveal with its parent can succeed even when their combined size exceeds the node’s policy. the [scheduler](src/joint/schedule.rs) reads the node’s [limits](https://bitcoincore.org/en/doc/32.0.0/rpc/blockchain/getmempoolinfo/) and [connected transactions](https://bitcoincore.org/en/doc/32.0.0/rpc/blockchain/getmempoolcluster/). it reserves space for the payout and writes only the current step in dependency order. if the node cannot check the complete payout, recovery stops before releasing any new parents. if work is deferred, wait for parent confirmations, refresh the index and run `resume` again on the **original complete package**. another holder can continue with a copy. a competing spend, changing mempool or higher fee floor can still prevent relay.

**nothing to relay can still mean unconfirmed.** keep the complete package and check again after eviction or a reorganization. mempool observations never enter the confirmed receipt. the reader needs every confirmed piece even if the payout appeared first.

keep the JSON from [payouts](src/signet/payouts.rs) private. it reports `settlement` and `completion` and groups one wallet’s `outputs`. the local node is asked about **every** public payout in transaction order. the wallet selects its own entries locally. each entry includes the bitcoin outpoint, value in sats and one status.

| status | what it means here |
| --- | --- |
| `unspent` | confirmed output, no pending spend at this node and no local signing decision |
| `signing` | the signer committed to a request. resume it with the same destination |
| `signed` | this wallet has a completed transaction absent from this node's mempool |
| `in_mempool` | this node has the exact signed transaction. confirmation is still pending |
| `other_spend` | the pending transaction differs from the local record or there is no matching decision |
| `confirmed` | the local signing record matches the included sweep byte for byte, including the witness |
| `other_confirmed` | an included spend differs from the local record or no completed local signature exists |
| `unavailable` | the node has no confirmed unspent output and the supplied index lacks its spender |

for both `sweep` and `fees`, set `depth` to the positive number of confirmations you require for the **complete payment history**. the [wallet](src/signet.rs) checks the last required transaction before reserving a destination or asking for a signature. a payout can confirm before all the data needed to check it. the [regtest case](tests/rounds/settlement_handoff.rs) uses a depth of two and holds collection until the last piece has its second confirmation. listing payouts does not authorize spending.

`sweep` takes a zero-based output number. use a separate destination for each payout. a wallet rejects reusing a collection script for another output in the same session, even after restart. this check cannot detect reuse by another wallet or session. collection tells the local node which output you are spending. later consolidation can link outputs again.

only paid publication has service outputs. for `fees`, use the zero-based funding request slot. the publisher has one separate key per request. the verified receipt lists the publisher’s fees separately from private payouts. the publishing order can differ from the key order. both collections match the exact local key, check the selected output is unspent before signing and submit the signed bytes to core for a dry run. neither operation broadcasts.

[the optional research build](research/PROTOCOL.md) tests a different rule for exits.
