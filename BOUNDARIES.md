# what the experiment establishes

the [ordinary wallet](#l1-wallet-and-escrow), [stock payment round](#bitcoin-ownership), [prefunded exits](#earlier-exits-on-unmodified-bitcoin) and [modified node](research/PROTOCOL.md) have different rules for who can spend. [who verifies what](#who-verifies-what) separates node consensus, relay policy and wallet checks.

## l1 wallet and escrow

the [ordinary wallet](l1/README.md) signs locally. the host supplies the wrapping key, durable versioned storage and a chain provider. preserve the application label, account namespace, network and encrypted records. [after an uncertain relay](l1/WALLET.md#send-and-recover), look up the same operation and reconcile the saved bytes against the current chain. a provider can omit data. ordinary bitcoin spends require inscription coverage, and the [node interoperability check](BITCOIN.md#check-interoperability) exercises the low-level signer separately.

a [single-deposit agreement](l1/src/bitcoin_escrow/mod.rs) uses ordinary bitcoin scripts on REGTEST. the [account host](l1/js/README.md#escrow-host) authenticates participants and consent. wallet signatures authorize spending. the standalone [native host](l1/src/wallet/host.rs) lacks those account proofs. keep the encrypted agreement and original identity pins available after chat removal.

a cooperative release or refund requires two wallet signatures, including when there is an arbiter. the payer can recover an unspent deposit after the agreed timeout. an earlier cooperative signature remains valid and the spends can compete. [check the confirmed spend](l1/src/bitcoin_escrow/observe.rs) again after a reorganization. an account proof, a signed funding reference or a relay response alone cannot establish settlement. the script cannot decide whether someone delivered a service.

## what an observer sees

in a shielded transfer, the recipient gets an encrypted note they can spend again. the sender publishes commitments to new notes and unique markers for the notes being spent. wallets can check the proof without learning which old commitments the markers spend. a withdrawal creates a visible bitcoin output.

| observer | information available |
| --- | --- |
| anyone reading a full stock settlement | deposits and cancellations, linked funding paths, proof sizes and counts, commitments, spend markers, encrypted messages, payout scripts and amounts, fees, timing and later spends |
| stock coordinator | deposit amounts, shuffled invoices grouped by amount, number of real spends per window, shuffled proofs, cover count, signing progress, public withdrawals and collections. the protocol omits sender turns, private destinations, transfer values, openings and plaintext attachments |
| a wallet | its own orders, sent and received amounts, attachments, keys and signing record, shared window sizes, invoice directory and public data |
| research coordinator | every route and amount range in its local plan, including exact amounts when endpoints match |
| someone controlling the machine | plaintext input files, all wallets, unlock files, keys, private state and process timing |
| anyone reading research blocks | pool state changes, deposits, withdrawals, pool total, fees, fixed-width payment events, spend times and the separate claim program's redemptions |

**the public record can still give a payment away.** a single deposit followed by uniquely sized payouts can reveal a recipient's net gain. publishing the [test instructions](tests/rounds/forward) also reveals the route and amounts by design. knowing who deposited, an invoice key or the timing of a submission narrows the possibilities further. the [local runner](src/payments.rs) reads each order in its sending wallet process. process separation on one host provides no protection against the host.

the [recorded stock plan](tests/rounds/batch) makes its private instructions public for reproducibility. it includes an independent cancellation, three active deposits, two payment windows and four equal exits. experiment inputs can identify a payment even when the block data omits the correspondence. do not publish a real wallet’s instructions.

in the [research recording](research/README.md#how-the-recorded-payments-worked), the [public reader](examples/budget.py) recovers the exact deposits, withdrawals and remaining pool balance without any viewing key. a continuing pool lets a recipient wait or spend internally. immediately withdrawing a known payment amount can still identify it.

the [accounting comparison](tests/rounds/private_payments.rs) holds the funding terms and payout scripts constant while changing routes and amounts. the final bitcoin payments match, while the transcript commitment changes. this comparison cannot establish indistinguishability or an anonymity set.

### matching public events

a wallet can decline to sign when an event stands out. the [wallet and reader](src/visibility.rs) count active deposits with the same principal and recovery method, payments in the same window with the same number of inputs, and withdrawals with the same amount and number of inputs. each list gives the sizes of the groups in ascending order. for instance, `[1, 3]` means that one event is unique and three others match. a refunded deposit cannot enlarge the active group.

the [plan](REPRODUCING.md#write-a-payment-plan) requires three minimums. before funding, the wallet checks which numbers of notes and payout shapes can fit. before proving, [each wallet](src/payments.rs) checks its own available notes and the remaining public schedule. an idle wallet checks whether the active wallets could proceed without its notes. before proving withdrawals, it accounts for its own claims when checking how many matches could still fit.

those decisions can conflict. the [coordinator](src/joint.rs) checks the combined counts from the shuffled submissions before aggregating their proofs. each wallet independently checks deposits, the actual payment windows and the complete transcript before signing. a late refusal can leave earlier data visible to participants.

`min_other_withdrawals` is private to the wallet. if three claims have the same amount and input count and two belong to you, your wallet counts one other claim. [the repeated receipts plan](tests/rounds/receipts) makes this distinction visible.

the [public test plans](tests/plan_amounts.py) let us compare counts with the test wallets that produced them. in `receipts`, a payout has two matching outputs but only one other wallet. in `batch`, `circulation` and `eight`, every matching class includes three other test wallets. in `combine`, `forward` and `paired` each payout stands alone. these are counts from feasible test allocations. only this exercise has all of the test instructions. the protocol does not give a coordinator that information.

a split can reveal just one branch. the [split wallet](src/channel/fanout.rs) can refuse to sign if any first branch discloses too many payout amounts or its own transaction has too few matching payouts. the [shared trial](tests/rounds/shared.rs) checks both the proposed history and the published group, with one invoice per participant. even separate invoices can have a common owner. the signer counts every amount in an [equal-amount split](COMPARISON.md#what-happens-when-one-participant-disappears) as disclosed. knowing the width and fee lets an observer infer the individual amount from the group balance. extra knowledge about payees or amounts can narrow other layouts too.

**these counts measure events.** one wallet can control many outputs. a payee's two withdrawals might be the only possible way to account for a known balance. timing, wallet behavior, cooperating participants and later consolidation still matter. a local policy cannot compel someone else to delete data or hide the bitcoin amounts.

### what happens after withdrawal?

the [independent reader](examples/budget.py) follows each public payout to its spending transaction. in the [stock recording](fixtures/regtest.json), all four payouts have matching amounts and input counts. each later spend also has one input, one output and the same fee. the recording mines each spend in a separate block. adding the block height to the comparison separates all four. someone who knows when a recipient collected may have an extra clue.

for new [regtest rounds](src/carrier.rs) the driver submits the independent payout spends before mining one block. service fees can be collected together later. the [reader](src/chain.rs) matches each one by the output it spends. it accepts different orders and groupings and rejects missing, repeated or unrelated spends.

in the [candidate block checks](CONTRIBUTING.md#candidate-blocks), stock core accepted the same payout spends together, in either order. the four in the first recording totalled 4,308 vB and 8,616 miner sats. the three in the second totalled 3,231 vB and 6,462 miner sats. grouping leaves their fees and individual inputs unchanged. a common height removes just the difference in block heights. transaction order and relay timing can still differ.

the [collection experiment](src/trial/collections.rs) uses the same signed transactions and varies the number of payout spends per block. it checks the exact transactions in the mempool, after mining and during a rollback. it imports the regrouped blocks into a fresh node and requires the full receipt to match apart from the tip hash. an observer can still follow each withdrawal to its spending transaction. real miners decide which transactions to include.

```sh
python3 -B examples/budget.py --round fixtures/regtest.json
cargo run --release --locked --example collections -- fixtures/regtest.json 4
cargo run --release --locked --example collections -- fixtures/receipts.json 2
```

the final argument limits the number of separate payout spends per block. the [command](examples/collections.rs) reports the number mined in each payout block and the combined size and miner fees of those spends. it uses no new proofs, payment orders or wallet keys.

## incoming history

both the [stock wallet](src/wallet.rs) and [research wallet](research/src/wallet.rs) let the owner export an `IncomingView` on the spending device. anyone holding it can read past and future messages to this key, including amounts, openings and attachments. it contains no spending secret or bitcoin signing key. protect the export in transit and at rest. the demo provides no secure transport between devices.

the stock export starts with `gsv2` and the research pool export with `grv1`. each carries a 32-byte public owner commitment and a 64-byte ML-KEM seed. stock also includes a 32-byte local viewing secret for deposits and change. the two readers reject each other’s format.

`payment_change` publicly selects a narrower class of payments. the wallet uses it only for a single recipient and positive change. it sorts by blinded commitment and marks neither slot with an owner. a payee can identify the other slot as change. an observer who knows the plan learns the expected payment type. a valid spend proves the ledger statement, without certifying the roles or that either box is readable. check receipt before accepting. neither unlinkability nor protection against network correlation has been established.

`StockRound::verified()` and the research pool's `Round::verified()` check all blocks once and return a public receipt and a ledger. keep the ledger locally for repeated scans. incoming history includes deposits, change and previously spent notes. the research scan excludes the separate claim program. **never sum incoming history to report a balance.**

a separate [tracking grant](delivery/src/tracking.rs) discloses one marker per received note. a viewer can link receipts to later spends and report the remaining private balance on the selected ledger. a [stock grant](src/wallet/tracking.rs) binds the tree prefix and ordered receipts. a [pool grant](research/src/wallet.rs) binds the pool id and the original sequence of commitments and encrypted deliveries. each is specific to one owner.

new receipts need a new grant. later spends of covered notes do not. a rollback can restore a previously spent note. a shorter or replaced prefix invalidates the grant. authenticate the handoff and trust the owner to supply correct marker associations. the scanner cannot independently derive them. a note balance excludes collection fees and says nothing about who can force settlement.

## bitcoin ownership

| stage on stock core | who can act |
| --- | --- |
| after deposit | each funder controls a distinct one-use key. the regtest runner cancels designated deposits before payment. a signet participant can recover its own deposit before authorizing publication |
| during private transfers | wallets verify and spend pending notes. no recipient can force a bitcoin payout |
| preparing settlement | each wallet checks the full history and payouts. the driver gathers matching, durable approvals from all funders before asking anyone to sign. an approved draft still conveys no bitcoin |
| after signing a parent | the only safe parent to reuse is the one already signed. it separates principal and the settlement fee share from publication rewards and service income. a signet funder can recover its reserve while the reserve key remains unused. the publication costs may already be committed |
| after committing to a joint contribution | the reserve key can now finish only the exact request. this holds even before any signature leaves the wallet. the [normal driver](src/joint.rs) collects contributions only after every wallet reports its signature saved. an interrupted group can [resume separately](INDEX.md#recovery-and-collection) |
| after releasing a contribution | a funder can export its completed input. a [recipient](src/exit/contribution.rs) with a saved review and all completed contributions can assemble the package alone. a missing signature still blocks settlement |
| after the payout reaches a node | a wallet with its prior review can [observe the payout](INDEX.md#recovery-and-collection) and save the whole package from its local mempool or confirmed index. nobody needs to send it a signature file. credit still requires the confirmed data |
| after the complete signed package reaches a wallet | a holder can restore and relay the package if the inputs remain available. regtest checks the prefix and returns the missing suffix. on [signet](INDEX.md#recovery-and-collection), anyone with the exported transactions and a local node can recover the outstanding parents, data pieces and payout without wallet state |
| after confirmation | recipients control separate one-time bitcoin outputs. use the [last required transaction](INDEX.md#verify-a-shielded-round-without-proving) to measure the depth of the whole payment. a recipient can sign their own spend from restored state before the funders or publisher return. delivery is batched for the experiment |
| after a reorganization | rebuild from the confirmed chain. detaching the joint spend removes every payout. removing publication too restores the original deposits |

the joint transaction settles all withdrawals together. funding, publication and collection are separate. the [research pool](research/PROTOCOL.md) changes the withdrawal rule. the node enforces the selected program on a pool spend. a holder with its note, key, public history, current state, prover and fee budget can request an exit. competing transactions spend the same state coin, so a holder may need to rebuild the proof. neither demonstration guarantees confirmation.

## publication and availability

- the full round publishes proofs, encrypted notes and closing evidence. a reader needs the actual historical blocks, including witness data. a pruned node can lack them.
- [P2WSH and taproot](src/witness/program.rs) carry the same transcript. the latter uses the [bip 341](https://bips.dev/341/) point `H` as an internal key for each data reward. no participant receives its secret. key-path spending is still a consensus possibility. a reward spent without its data can prevent reconstruction. only data fees enter these outputs. principal, service and final payouts remain on the separate one-time scripts. bitcoin validation does not require that a reveal accompany settlement.
- [direct publication](src/settlement.rs) assumes participants supply the transactions themselves. a service output pays an independent publisher. payment alone cannot force timely release of the data.
- a [fee sponsor](src/trial/sponsor.rs) may pay to publish synthetic credits and increase a pending reveal's fee. its ordinary key controls only its own coins. a wallet still needs the authorized credit list and all committed openings. the fee input and change are visible. a [funded package](COMPARISON.md#raise-the-fee-on-a-signed-publication) can use an existing data reward to fund a child. this changes neither the parent authorization nor the payout fee. the sponsor must have a confirmed coin and the committed reveal.
- the [detached and commitment-only experiments](src/availability.rs) leave either the proof bytes or the entire payment window with external storage. the archive must match the commitment and pass normal verification. two distinct, intact pieces out of three recover a missing piece. a corrupt pair can stop recovery. there is no guaranteed storage, retrieval service or censorship resistance. a missing archive leaves the payment unresolved.
- in [competing publication](src/ordering.rs) the reader needs a complete ordered stream, including the data for earlier anchors. it can recheck recent roots and current spent markers. different histories, omitted anchors and unresolved archives can give readers different views. rebuild from agreed credits on a fork. the trials use synthetic credits and confer no bitcoin withdrawal right.

## earlier exits on unmodified bitcoin

these [contracts](src/channel.rs) are separate prefunded experiments. bitcoin enforces transaction signatures and relative timelocks under [bip 68](https://bips.dev/68/) and [bip 112](https://bips.dev/112/). private payment proofs are checked by the participants. intermediate locks rely on classical ECDSA. the public chain exposes their capacity, times, settlement amounts and scripts when spent. each signed transaction fixes its own fee. the [optional root anchor](COMPARISON.md#raise-a-fee-without-changing-a-signed-payout) lets someone pay more in a child. an unrelated party can spend the anchor first. inclusion is uncertain and confirmation can be reversed.

| contract | first point at which a recipient can act alone | what still has to go right |
| --- | --- | --- |
| one-way channel | after accepting a fully signed cumulative claim against a confirmed lock | keep the largest claim private and confirm before the payer's refund. an old complete claim can settle a smaller amount. no revocation mechanism is assumed |
| [sealed invoice](src/channel/offline.rs) | after delivery of the entire matching packet, the recipient can check it and complete the final claim alone | the packet must arrive, the funding must remain unspent and the claim must confirm in time. a single charge is visible in full when the channel closes |
| [one-use address](src/inbox.rs) | each ordinary bitcoin output belongs to its recipient on confirmation | the chain reveals every amount and the common source. change has no fixed position. amount patterns and later spending may identify it. the encrypted lines carry no separate ownership |
| independent channels | separately for each recipient with a complete claim | the payer prefunds one visible output per recipient. each one has its own timeout |
| [flat, grouped or binary split](src/channel/fanout.rs) | after retaining a complete signed path to a verified payout, or a signed suffix below a confirmed ancestor | one or more funders lock separate coins. every required member must first cooperate. the common root must confirm before any funder refunds its own coin. once it confirms the children have no funding timeout. a reorganization can restore the race |
| [conditional exchange](src/channel/swap.rs) | the recipient or a watcher can complete the signed long claim after the short redemption confirms | monitor both locks and confirm before the earlier spend can lose to a refund. the common hash links redemptions. an observer can keep the secret even if the revealing transaction is later detached |

both a sealed invoice and a one-use address derive the receiving identity from the wallet seed and the fresh payout script hash. this keeps the same public delivery key and note owner from reappearing on different invoices. it does not hide how the parties contact each other. use a fresh channel key and a separate one-use payout key for every invoice. the seed cannot recreate those keys or decide whether they have signed.

for a sealed invoice, keep the original request, wallet, channel signing backup, live record and incoming packet through acceptance. after acceptance, keep the approved receipt independently, the encrypted signed claim and the wallet backup needed to decrypt it. a separate key derived from the wallet seed and payout script protects the signed close. an incoming viewing key cannot open it. this is sufficient for [offline inspection](src/channel/exit/review.rs). recheck the selected chain and time remaining before broadcasting. the payout has its own one-time key, unlock material and use record. losing the only signed claim before confirmation can cost the payment.

the one-use address removes the time limit and the separate claim file. the receiver still needs the payout key and its live record to spend. the wallet seed opens each statement. the backup also records the payout scripts to scan. the [reader](src/inbox.rs) checks blocks against a validated bitcoin checkpoint and a [filter header](https://github.com/bitcoin/bips/blob/master/bip-0157.mediawiki). [basic filters](https://github.com/bitcoin/bips/blob/master/bip-0158.mediawiki#contents) match both receipt and spend scripts. an archive cannot choose the wallet’s checkpoints. selective block requests can reveal payments and their funding blocks. encrypting the statement does not authenticate a human identity.

the [address transaction](src/inbox.rs) has one input, one P2WSH output per payout address, one P2WSH change output and one final zero-value `OP_RETURN`. the spendable scripts must be distinct, different from the input script and sorted by script bytes. a single push contains one 1,389-byte statement per payout in ascending ciphertext order. each uses a 1,088-byte ML-KEM-768 encapsulation, 24-byte nonce, 261 encrypted bytes and 16-byte tag. the [frame](delivery/src/local.rs) contains a four-byte length, the postcard list of amounts and zero padding. the authenticated context commits to the recipient address, input coin and ordered spendable outputs. for each of their addresses the recipient checks that exactly one statement opens and the amounts sum to that output. sort order does not encode who received change. the sender knows the entire distribution.

the [payer](src/channel/outgoing.rs) records the exact offer before returning it. a retry must match the original request. the [payee](src/channel/receipt.rs) stores encrypted offers and claims. a decision to close is final in the local record. retain the newest receipt independently to detect loss of the tail. rolling back both stores together can hide newer claims. split cosigners also need their durable decisions.

for a conditional exchange, keep a separate copy of the receipt digest. the encrypted payee record or its matching watch package holds the signed close and both outpoints. delegating it discloses both amounts, the payout and the condition. the holder can force the approved close as soon as it learns the secret. the provided watcher waits for a confirmed disclosure and checks the active branch again after a reorganization. a short refund on an alternative history cannot erase a secret that already escaped. restoring both wallets does not restore lost time.

a [watcher](src/channel/exit.rs) given a signed path and its authenticated ticket digest can check and relay that path without a signing key. it sees the visible recipients on those transactions and can choose when to broadcast them. there is no hosted watcher.

**check a backup offline.** keep the ticket digest separate from the package. use [`ticket.review(bytes, funding, expected)`](src/channel/exit/review.rs) with the agreed funding outpoints, scripts and values in transaction order and the recipient’s expected bitcoin output. the same [script builder](src/channel.rs) serves construction and review. the wallet reproduces each cooperative lock including the refund delay, checks the signatures against the exact input amounts and outputs, follows the child transactions and sums the fees. only mutual channel closes and signed splits use this format.

the review tells you what the saved transactions authorize. the digest has to come from the approved handoff. independently check who controls the destination. the review cannot establish whether the funding ever confirmed, whether another spend won, whether a refund is close or whether a node will relay the path. use `ticket.inspect` for current local status.

`ExitPlan::inspect` checks several selected tickets at the same bitcoin tip. [the planner](src/channel/exit/plan.rs) counts each shared transaction once and reports how many are in the local mempool. `ExitPlan::relay` checks the selection again and submits missing transactions in order. a rejection or a changing mempool can leave only part of the plan relayed. inspect again before retrying. giving multiple tickets to one watcher links those paths to the same request.

`ExitPlan::deadlines` groups the selected payouts by unconfirmed root, including roots already in the local mempool. each entry reports the time left before a refund can compete, the value of the selected payouts, the signed transaction and its fee. `ExitDeadline::reserve` [prices one extra child](src/trial/sponsor.rs) for a chosen rate above the base rate. it returns no quote for a root without the designated anchor. a quote neither reserves the anchor nor commits any funds. check the current branch, fee coin and anchor before relay.

after a [refund](src/channel/refund.rs), [exit](src/channel/exit.rs) or [conditional exchange](src/channel/swap.rs) confirms, a watcher [checks the resulting coin](src/channel.rs) against both the selected chain and the local mempool. it distinguishes an available coin, a pending spend and a confirmed spend. the confirmation count on a pending spend refers to the coin it consumes. a reorganization can put a spend back into the mempool. the watcher must check again before treating that coin as available.

the watcher cannot tell whether the spender is the original owner. the [signet payout inventory](INDEX.md#recovery-and-collection) can compare the whole transaction to the local signing decision. only that wallet has the decision record.

a [fee ticket](src/trial/fees.rs) discloses the parent, fee input and change to its holder. the approved child spends exactly the amount the sponsor signed. the watcher cannot redirect change, but it can broadcast early or after the fee is no longer useful. a cap applies to this one contribution. no signature expires when the wallet stops watching. competing spends, eviction or a reorganization can leave a payment pending. the [stock experiment](COMPARISON.md#raise-the-fee-on-a-signed-publication) uses a conventional fee key on a disposable local chain.

when a claim still needs to spend a deposit, `blocks_before_refund` counts upcoming blocks strictly before the first competing refund. one means the next block is the last uncontested opportunity. on a split it is the shortest window across all deposits. it disappears after the common root confirms and returns if that block is detached. the signed path tracks the actual output and its current depth, even when the same deposit confirms at a different height.

the deadline starts a race. [candidate blocks](tests/block_proposals.py) show that the payout remains valid at the first refund height. either spend can win and a block containing both is invalid. the counter gives no allowance for fee pressure, relay delay, confirmation depth or a rollback.

a payer can also retain a [signed timeout return](src/channel/refund.rs) before funding. give a watcher the refund and an independently authenticated `RefundTicket` digest. the watcher can neither move the deadline nor choose the destination. it checks the actual confirmation depth, the exact pending spend and the local fee policy before relay. it can disappear or wait too long. if the branch changes, recheck the deposit and the return. an unavailable output by itself proves no particular outcome.

a [split recipient](src/channel/fanout.rs) keeps its approved path before the last signature. if the final handoff fails, the wallet can learn the signed root from its local node’s mempool or selected chain and save it for a later reorganization. this requires the approved transaction to become visible. a missing signature, an unpublished root and a confirmed refund can each prevent collection.

## who verifies what

- **bitcoin core** checks scripts, signatures, previous outputs and value conservation. [relay policy](https://bitcoincore.org/en/releases/30.0/) can differ by node. disconnected admission says nothing about propagation.
- **the [stock reader](src/chain.rs)** reconstructs the funding graph, witness pieces, proof commitments, fee shares and outputs. joint signatures use [all outputs and one input](https://bips.dev/143/). the signed data output commits to the intended funding roster through the verified payment transcript. the reader checks that the actual input set matches. bitcoin treats the commitment and proofs as data.
- **the [light reader](INDEX.md)** checks both txid and wtxid inclusion, requires complete data for the selected payment and verifies its proofs locally. the caller supplies an independently validated bitcoin checkpoint. an indexer can omit whole rounds. inclusion alone gives no assurance about the current unspent set.
- **the [stock wallet](src/participant.rs)** retains the one-time keys and note seed. it checks the payment against its local instruction, signs its own contribution and reopens its encrypted state. on recovery the wallet opens its redeemed notes, checks their sum against the confirmed withdrawal, compares their openings and attachments with the saved decision, and ensures it has no spendable notes left. the public reader cannot certify which person owns a hidden note.
- **the [research node](research/verifier/src/lib.rs)** verifies a recursive STARK bound to the actual transaction, previous outputs, locked program and state. users must separately check the initial deposit and program ID. public bitcoin has no obligation to enforce either experimental witness version.

in the [rolling pool](research/PROTOCOL.md#spending-from-an-earlier-root), a direct payment can confirm while its recipient is offline. a pending offer requires its private packet and the agreed amount. a recovered wallet checks the sender’s proof and its own credit before proving against the live coin. the earlier root must still belong to the selected branch and the note must still be unspent. a separate pool-specific encryption key keeps the offer out of an incoming scanner’s hands. an offer has no clock expiry. the sender can still spend the note another way before confirmation.

after either kind of payment confirms, the recipient can recover from the seed and validated public history. withdrawal needs a local prover, current paths, fees and inclusion. the last withdrawal removes the pool. its personal payout can be recovered and spent without the payer. the public receipt’s control ID may distinguish a composed authorization from a direct spend. a known sender and two visible full withdrawals can reveal the amounts of both private payments.

## backup requirements

a stock wallet needs its note seed **and** the one-time keys for its bitcoin outputs. the [storage component](delivery/src/recovery.rs) stores an encrypted snapshot for each and keeps a separate live record. the wallet locks the live record and saves the exact request digest before signing. it saves the signed transaction before releasing it. reopening the same request returns the original bytes. a changed request or missing decision record stops signing. restoring the portable snapshot alone cannot undo a recorded decision. the research wallet derives its personal keys from a seed and signs with stateless SHRINCS under [a single Hashstone leaf](research/src/p2mr.rs).

**disposable local keys.** during creation the runner keeps encrypted snapshots, live records and the unlock files in separate locations under `~/.local/state/glyphteck-shielded-bitcoin/`. each run and participant has its own directory. the directory permissions limit access to the current account on unix. **that account can read the unlock files and control every participant.** separate processes on this machine demonstrate the wallet protocol, without providing isolation from the host. keep the entire directory private. never publish or clone it.

if creation stops, rerun the same command with the same output path and software. the round name derives from the experiment and the absolute output path. only one process can run it at a time. the runner restores the original mature funding blocks and saved keys, messages, proofs, joint drafts and completed transactions. later blocks are mined again on a new disconnected node and can have different block hashes. a changed operation cannot reuse a saved result. choosing a different filename creates an unrelated round.

successful regtest creation replays the blocks, durably saves the public file and removes its disposable wallet records. an interruption can leave those records on disk. a [signet session](INDEX.md#prepare-a-signet-round) deliberately retains them under the original invoice path so recovery and collection can run later. the session path alone grants no authority on another machine.

in the [regtest cancellation](src/carrier.rs) a wallet exits after signing and before broadcast. a new process restores the original signed refund from its own backup and live record. bitcoin confirmation and the later unspent checks establish the refund.

the stock wallet pins its network, active deposits in order, funding rows, window sizes, minimum group sizes, [private limits](REPRODUCING.md#private-orders) and each accepted envelope in the encrypted live record. each entry depends on the preceding ledger and note root. [recover_pending](src/payments.rs) checks the original blocks and saved proofs through exactly the window you select. a missing or inconsistent entry stops recovery. this historical view can include value already spent later. [signet pending](INDEX.md#recovery-and-collection) also checks the selected branch and live deposits. it cannot establish that settlement will happen.

once signatures are complete the [handoff](src/joint.rs) offers the exact signed transaction chain to every approved wallet. a single successful copy suffices for relay. the [relay scheduler](src/joint/schedule.rs) checks the local mempool and can defer some reveals until their parents confirm. save the entire chain even if the current step is smaller. the regtest runner reopens one holder, preferring a non-funder. [recovery](src/exit.rs) compares confirmed ancestors and witnesses and returns only missing transactions. if the handoff fails, a funder or recipient with the saved agreement can [reassemble](src/exit/contribution.rs) the signed contributions. if the payout has reached the local node, the wallet can recover it there and supply the data from its own review. a missing signature, changed deposit, conflicting prefix or spent input can prevent recovery. no participant can compel another to finish signing.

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
- all stock [root profiles](src/agg.rs) share leaf and intermediate parameters. `compact` spends more work on the last merge than `balanced`. they have distinct verifier pins. `dense` reuses the compact pins with a different [lossless encoding](src/packing/runs.rs) and a separate identifier. a shared conjectural target at one layer is insufficient to establish equivalent system security. tighter publication padding reveals a more precise upper bound on the transcript size.
- [note delivery](delivery/src/lib.rs) uses [ML-KEM-768](https://csrc.nist.gov/pubs/fips/203/final), HKDF-SHA256 and [XChaCha20-Poly1305](https://docs.rs/chacha20poly1305/0.10.1/chacha20poly1305/). an independently sealed frame has a fresh 1,088-byte encapsulation, a 24-byte nonce and a 16-byte tag. the encoding domain and note commitment are authenticated. encrypted stock deposits and payment-only outputs encrypt 40 bytes for value and blinding, totaling 1,168 bytes. attachment mode encrypts 4,394 bytes with private lengths, up to 255 content-type bytes, up to 4,096 payload bytes and padding, totaling 5,522 bytes. the research path uses the larger frame. a stock round uses one visible size for all internal outputs, including change. the choice of size is public. a later compromise of the recipient key exposes earlier messages.
- the optional stock [`payment_change` format](delivery/src/change.rs) encapsulates once to the recipient and uses a separate key for change. the payer derives this key with HKDF-SHA256 from the local viewing secret, using the public capsule as salt and a dedicated label. both 40-byte openings use independent nonces, the new delivery domain and their individual commitment. the scanner tries both keys and checks each successfully opened note against the wallet owner and commitment. a missing half prevents both openings. anyone who obtains that viewing secret and the public owner commitment can recover derived credits and prior change.
- `derived` [deposits](src/wallet.rs) reconstruct the blinding with HKDF-SHA512 using a fresh 32-byte public salt and a dedicated viewing secret, bound to the owner and public amount. the owner prepares the invoice and a funder can pay it. another wallet cannot generate such a deposit using only the public inbox. this saves bytes on public credits only. every private payment and its change still carry encrypted delivery.

## what the transport measures

```sh
cargo run --release --locked -- privacy
```

the [workload](delivery/src/measurement.rs) starts groups of 4, 16, 64 and 128 local client processes. each submits four independent registrations, then sends one encrypted message to another client. recipients scan every message and check the exact amount and payload. the harness deliberately knows the chosen recipient permutation to verify delivery. this measures message sizes, delivery, recovery and scan work. these clients have no funded bitcoin inputs.

the [relay](delivery/src/mix.rs) uses three separate loopback processes with fresh ML-KEM keys. a sender wraps a fixed-width packet for each hop. each hop authenticates the current layer, collects the complete batch and shuffles before forwarding. the stock round also sends invoice registrations, private payment proofs, withdrawal proofs and collection transactions through the relay.

the [transaction relay](regtest/src/relay.rs) collects signed bytes, with the driver using witness transaction IDs to restore the required order for deposits, publication and service collection. one reopened holder submits the missing signed ancestors and joint transaction. [payout collections](src/carrier.rs) enter a common batch without an owner-specific transaction ID in the request. the driver orders them by their public previous outputs after shuffling. the two research payment programs use sequential spends of shared state. the independent final research collections travel together.

in the [stock payment windows](src/joint.rs), each wallet submits one independently shuffled activity bit before funding and one 400,000-byte frame per window at payment time. idle wallets send encrypted cover. the driver waits for every wallet to finish planning before starting proof work. each planning response signals readiness without amounts or input counts. the driver collects the whole group before reading wallet replies and discards cover after shuffling. cover creates no on-chain event. the workload below predates this behavior.

the [stock quote](src/plan.rs) fixes a payout count without naming owners. each wallet pairs its notes locally into one or more payouts, or records an empty close. a missing record stops recovery. withdrawal and collection use the same number of shuffled slots per wallet, with encrypted cover in unused slots. the [frame limit](src/plan.rs) uses only the public schedule and the counts of deposits, live notes and payouts. each pass fits the relay's message budget. the runner requires exactly the quoted number of exits and checks that every note was spent. after handoff, even a wallet with no payout can supply the saved bitcoin transactions.

each invoice starts with at most one note. if every funder pays in the first window, none of those notes survive. a transfer can deliver at most one new note per invoice, including change. the [wallet](src/payments.rs) enforces distinct recipients locally. the public proof does not certify that different people control those invoices. a wallet that cannot fit its payouts refuses the close. it never asks for extra slots that would reveal its balance distribution.

a [collection](src/joint.rs) carries one signed sweep and its next witness script. the 6,144-byte frame fits 4,025 bytes for the transaction, 2,036 for the script and the message headers. a proof frame remains 400,000 bytes. every wallet prepares its entire batch before the relay opens, including empty slots. the public stage determines the frame width. each submission gets fresh encryption.

three relay layers add 3,384 bytes to either frame at the first hop. for four wallets with four collection slots each, this means 152,448 bytes into the first relay, including cover. using the proof width for those sixteen slots would take 6,454,144 bytes. these figures describe the current packet format. they exclude connection overhead and later hops. neither affects bitcoin transaction size.

the demo does not hide traffic from its operator. a host can observe work time, files and pipes. the clients are local, relays can stop a batch and different packet classes have different sizes. the schedule offers no continuous cover between windows. independent operators, remote discovery and censorship resistance remain untested.

in the earlier transport measurement, both release builds ran the same [workload](delivery/src/measurement.rs) on a shared 8 gb apple silicon mac. these are single runs at different times. host load affects the results. each pair of times gives stock first and research second, in milliseconds. registration includes client startup. delivery includes submission, shuffling and collection. scanning includes transport to every wallet and checking the decrypted contents. the client and message counts matched in the two runs.

| clients | registrations | registration ms | payments recovered | delivery ms | opens attempted | scan ms |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 4 | 16 | 222 / 100 | 4 | 34 / 19 | 16 | 7 / 1 |
| 16 | 64 | 289 / 235 | 16 | 42 / 29 | 256 | 32 / 18 |
| 64 | 256 | 1,345 / 878 | 64 | 84 / 62 | 4,096 | 322 / 256 |
| 128 | 512 | 2,027 / 1,872 | 128 | 108 / 85 | 16,384 | 998 / 836 |

each hop adds 1,128 bytes. before TCP framing the first hop receives 3,416 bytes per measurement registration, 8,938 per measurement note including its commitment, 4,664 per stock invoice, 403,384 per stock wallet submission and 403,388 per regular transaction packet. in the delivery workload, attachment lengths 0, 1, 512 and 4,096 all have the same packet size. scanning every message avoids asking a server for particular recipients. it costs one decryption attempt per wallet per message.
