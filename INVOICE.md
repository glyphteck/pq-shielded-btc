# local invoice participants

a recipient can issue a private invoice, go offline, then verify a complete bundle of payments and retain one signed close. once the bundle arrives, collection needs no further message from the payer. the recipient still has to return and confirm a claim before the refund can win.

this experiment runs on disconnected stock bitcoin core regtest. use disposable local keys and synthetic coins only. the channel uses classical signatures. the personal outputs use the existing post-quantum signing experiment. a private proof covers each increment. the close reveals the aggregate payment and return on chain, which exposes the entire amount of a one-line invoice. channel links, timing and a packet size bucket remain observable. the resulting payout is a bitcoin output. it cannot be forwarded as a private note.

## run a local role

use the [stock setup](REPRODUCING.md#create-a-round) with the prepared signer. the root executable is `pq-shielded-btc`. start it with `invoice-regtest payer` or `invoice-regtest payee`. use the absolute trusted binary, a private working directory and a restricted path containing stock `bitcoind` and `python3` 3.12 or later. keep [signer.py](signer.py), [prepare.py](prepare.py) and the prepared package under the original build source path. the [signer command](src/pqsb.rs) embeds that path.

give each operator an absolute, owner-only `HOME` and a private writable temporary directory. keep their inherited pipes private. there is no network wallet endpoint. the host chooses the branch independently, authenticates the other party, obtains real user approval and manages local process lifetime. never use a peer's claim of a balance or selected tip as authority.

the first chain request starts one [disconnected stock node](src/channel/offline/stdio/observer.rs) with loopback rpc. keep the pipe open to reuse the same verified public blocks. each chain request still supplies the complete selected prefix. if it extends the exact bytes already checked, the node validates just the new blocks and reads them back from the previous tip. a shorter or competing history starts a clean node so a removed claim cannot linger in its mempool.

the participant reopens the private store on every request and checks the tip before and after each chain operation. it never reuses a prior balance or skips authorization. closing the pipe ends the node and discards its temporary data. the role's own recovery directory persists.

the [dispatcher](src/channel/offline/stdio.rs) uses the [local frame limit](delivery/src/local.rs). a frame is a little-endian u32 byte length followed by one utf-8 json object, at most 16 mib. send one request at a time and consume exactly one response. close stdin at an idle boundary and wait for exit. on failure discard any partial frame and reopen the same role and session. keep the entire local directory after an interruption. an absent reply is ambiguous. signing can take minutes. stop the full child process group on cancellation and wait for termination before reopening.

## messages

only a new local order starts with `create`. the payer sends `{"op":"create"}`. the payee sends `{"op":"create","payments_sats":[150000,250000]}` with the intended ordered increments. omit `session`. the participant saves the keys and the destination or invoice before returning exactly `{"op":"create","session":"<64 lowercase hex>"}`. save this random locator locally before requesting any destination or sharing any invoice. creation cannot approve spending.

every subsequent request includes `op` and `session`. every successful response echoes `op`. one pipe accepts one session. on restart start directly with the saved id and the desired operation. a second `create` on the same pipe fails. on a fresh pipe it allocates an unrelated order. an interrupted creation with no returned id cannot have exposed a destination or signed a payment. never send session identifiers, local approvals, secrets, receipts, logs or private review data to the peer.

use lowercase hex for bytes, ordinary bitcoin display order for txids and block hashes, and integer sats. identifiers are 64 hex characters. `issuer` is the compressed channel public key, 66 hex characters. scripts are complete scriptPubKeys. `outpoint` contains `txid` and integer `vout`.

`chain` contains `height`, `tip` and `blocks`. supply raw block hex from height one through the independently pinned tip in order. the limit is 512 blocks and 8,000,000 combined hex characters. keep the test chain small enough to fit both exit branches. a replay sees confirmed history and the local node's own policy checks. it cannot observe another node's pending transactions.

| role and op | further request fields | reply fields or action |
| --- | --- | --- |
| payee `issue` | none | saved `issuer`, `invoice_id`, hex-encoded `invoice`, local `payments_sats` |
| payer `destination` | none | `script_pubkey` for independent prefunding |
| payer `review` | `chain`, `issuer`, `invoice_id`, `invoice`, `outpoint`, `capacity_sats`, `refund_blocks` | complete local review below |
| payer `fund` | `chain`, `review_id` | signed funding transaction after refund retention |
| payer `send` | `chain`, `review_id` | `invoice_id`, opaque sealed `packet` |
| payee `accept` | `chain`, `invoice_id`, `packet` | local payee status after verification and retention |
| either `status` | `chain` | local role status |
| payee `claim` | `chain`, `invoice_id` | signed close while eligible |
| payer `refund` | `chain`, `review_id` | signed refund when eligible |

**the invoice is readable.** anyone with its hex can recover the ordered amounts, public delivery key and payout destination. review the amounts locally. use a confidential, authenticated conversation for both directions. send only `issuer`, `invoice_id` and `invoice` to the payer and only `invoice_id` and the sealed `packet` back. keep the issuer and id pinned to the intended sender and the exact authenticated message. values supplied by an unauthenticated peer cannot establish identity.

invoices carry one to eight positive increments. the invoice limit is 8,192 hex characters and the largest packet is 6,402,256 hex characters. a [portable reader](l1/README.md#review-an-invoice-offline) checks just the request. the local payer separately checks funding, change and both exit paths.

the [payer](src/channel/offline/stdio/payer.rs) checks an actual confirmed unspent input, including coinbase maturity. `review` returns `review_id`, `issuer`, `invoice_id`, `payments_sats`, `capacity_sats`, `refund_blocks`, `outpoint`, `input_sats`, `lock_script`, `lock_sats`, `change_script`, `change_sats`, `payout_script`, `return_script`, `funding_fee_sats`, `claim_fee_sats` and `refund_fee_sats`. change is mandatory. the lock includes the claim fee. a claim and a refund are alternative spends. review all amounts, scripts, fees and delay locally before authorizing `fund`. retain the original authenticated request until review is complete.

first approval requires the reviewed tip. once approval is durable, retry with the same id and the same chain or a verified extension containing that block and the still-unspent input. the funding signer can finalize the sequence and lock time. the [funding owner](src/channel/offline/funding_plan.rs) checks the selected input and ordered outputs, then binds each refund to the actual signed outpoint. each signed transaction reply contains `txid` and `tx_hex`. the host chooses whether to relay the transaction on the isolated test chain. no command mines or broadcasts it.

## recovery and finality

preserve the whole [session store](delivery/src/recovery.rs) under `~/.local/state/glyphteck-shielded-bitcoin`, including live one-use decisions. to relocate an operator, stop its processes, move the complete private profile and retain each role and locator. the absolute path can change. the seed authenticates the role and locator on every reopen. a missing store, key or binding cannot be replaced by supplying an id. never fork or rewind the directory. a seed alone cannot restore the journals.

the [payee](src/channel/offline/stdio/payee.rs) needs the wallet, invoice, channel key and payout backup for issuance and acceptance. after acceptance the wallet's independent saved receipt and sealed close allow recovery without the original packet or channel signer. the separate payout key is still needed to spend. the payer retains the private opening with the local approval before signing. a retry uses that same opening.

status returns `state`, `invoice_id`, `confirmations`, `available_sats` and `blocks_before_refund`. payer status also returns `review_id`, null before approval. the payer's invoice id is null until approval. the original approved id and the intact store allow a payer to resume without the peer conversation.

| state | meaning |
| --- | --- |
| `destination`, `issued` | local input destination or outstanding invoice |
| `funding_pending` | approval saved, resume the identical funding decision |
| `funding_unconfirmed` | signed parent awaiting confirmation on the payer side, or a missing lock after a payee rollback |
| `funded` | live confirmed channel, check the acceptance margin before sending |
| `claim_ready` | payee holds a verified close eligible for release |
| `refund_ready`, `refund_race` | payer can reclaim or payee has reached the race boundary |
| `lock_spent`, `spent` | another spend of the lock or a spent terminal output |
| `paid`, `refunded` | confirmed unspent output with a locally recoverable unused key |

only the last row carries a positive available value and confirmation count. it describes that single terminal output, excluding funding change and other coins. `blocks_before_refund` is the remaining delay on a live lock, zero at the race boundary and null elsewhere. a new delivery requires at least one confirmation and a tip plus three blocks strictly before funding height plus delay. use a delay of at least five blocks with room for the refund in the supplied prefix limit. a reorg can move the deadline. inspect the selected chain again after every change.

## check the two roles

the [disposable writer](tests/rounds/invoice_observer.rs) emits a single synthetic `{request,expected}` example under `--nocapture`. it uses the same issue reply as the participant. it needs neither a node nor a proof. never log an actual peer's invoice.

```sh
cargo test --release --offline --locked -j1 --lib channel::offline::stdio::payee::tests::issued_invoice_has_one_portable_review -- --exact --nocapture --test-threads=1
```

the [public recording check](tests/rounds/invoice_observer.rs) uses the signed channel fixture and a disposable recovery record. it checks reuse, a one-block extension, replacement at the same height, rollback, a stale tip and the independent signed close. it needs stock `bitcoind` and cached rust dependencies. it generates no payment proof or personal signature.

```sh
cargo test --release --offline --locked -j1 --lib channel::offline::stdio::payee::tests::only_an_exact_prefix_keeps_the_invoice_observer -- --ignored --exact --nocapture --test-threads=1
```

the [two process checks](tests/invoice_stdio.rs) need the prepared signer too. the first checks creation, relocation, missing records, session isolation and exact fee review. it stops before approval. the [signed fixture check](tests/rounds/offline.rs) covers the distinction between draft and final funding ids.

```sh
cargo test --release --offline --locked --features parallel -j1 --test invoice_stdio a_review_survives_reopen_without_authorizing_funding -- --ignored --exact --nocapture --test-threads=1
```

the following opt-in case makes **one slow personal funding signature and one fresh payment proof** on disconnected regtest. it reopens the relocated payer, retries the same signed parent and delivers the sealed payment after the payer exits. it moves the payee profile after acceptance and sets the channel signer aside before claiming. it checks a confirmed claim and the competing timed refund on separate branches, then verifies the effect of each rollback. the two outcomes spend the same lock. the test stops before any sweep.

```sh
cargo test --release --offline --locked --features parallel -j1 --test invoice_stdio a_single_signed_invoice_survives_the_payer_and_both_exit_branches -- --ignored --exact --nocapture --test-threads=1
```
