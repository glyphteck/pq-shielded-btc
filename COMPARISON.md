# what does a payment cost?

first decide what the recipient should be able to do if the other parties disappear. a compact publication, a signed claim and a confirmed bitcoin payout buy different things.

| goal | implementation to try | main cost or condition |
| --- | --- | --- |
| verify every private payment from bitcoin history | [stock round](REPRODUCING.md#create-a-round) with `compact`, `direct` and `p2wsh` | recipient needs the signed close. commitments, spend markers, encrypted notes, openings for public credits and proof bytes are published |
| pay less for that history | use `taproot` for [data rewards](src/witness/program.rs) only | fewer outputs and inputs. a [key path](BOUNDARIES.md#publication-and-availability) remains on the data rewards |
| recover your own deposits without sending yourself a ciphertext | choose [derived deposits](src/wallet.rs) | recipient prepares an invoice from a viewing secret. public amount, commitment and random salt are enough to recover it with the secret |
| minimize publication while keeping the same wallet checks | [detached proofs or commitments](src/availability.rs) | additional data must be retrieved and verified before crediting. these are payment experiments, with no funded closing protocol |
| collect without further signatures from a payer | [one-way channels](src/channel.rs) | prefund the capacity, protect the largest signed claim and confirm before the refund deadline. intermediate locks use ECDSA |
| let recipients publish their own payout path | [pre-signed splits](src/channel/fanout.rs) | everyone signs first. a flat close reveals all payouts. grouped and binary paths can defer other payouts |
| keep private balances open and withdraw with a proof | [research pool](research/README.md) | requires new bitcoin rules and an up-to-date proof against the current pool coin |

[stock measurements](#eight-transfers-on-stock-bitcoin) · [total cost](#price-a-whole-round) · [continuing pool](#payments-in-a-continuing-pool) · [independent exits](#independent-exit-experiments) · [reproduction](#check-the-measurements)

## eight transfers on stock bitcoin

a virtual byte (vB) is a unit of block space. for these recordings, a miner charges two sats per vB. the service fee, if selected, is 5,000 sats **per publication parent**, independent of its size. the following rows use one parent, one initial note per payer and two encrypted outputs per payment. each payer already has a synthetic opening balance. the paid and direct variants publish identical payment data within a proof profile.

| proof | carrier | publisher | total vB | vB per payment | miner sats | service sats |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| [balanced](fixtures/transfers-8.json) | P2WSH | service | 43,206 | 5,400.750 | 86,412 | 5,000 |
| [balanced](fixtures/taproot-transfers-8.json) | taproot | service | 38,750 | 4,843.750 | 77,500 | 5,000 |
| [compact](fixtures/compact-transfers-8.json) | P2WSH | service | 35,398 | 4,424.750 | 70,796 | 5,000 |
| [compact](fixtures/compact-taproot-transfers-8.json) | taproot | service | 31,669 | 3,958.625 | 63,338 | 5,000 |
| [compact](fixtures/direct-transfers-8.json) | P2WSH | direct | 35,355 | 4,419.375 | 70,710 | 0 |
| [compact](fixtures/direct-taproot-transfers-8.json) | taproot | direct | 31,626 | 3,953.250 | 63,252 | 0 |

### where the extra bytes went

the [independent counter](examples/budget.py) measures the original P2WSH parent and both reveals. fractions below are contributions to the total. bitcoin rounds each transaction up only at the end.

| item | vB |
| --- | ---: |
| 128,892 proof bytes | 32,223.00 |
| sixteen 1,168-byte encrypted messages | 4,672.00 |
| public bodies, commitments and envelope framing | 242.75 |
| **framed payment data** | **37,137.75** |
| 43 reward outputs and 43 reveal inputs | 3,612.00 |
| fixed parent bytes, including the one-time authorization, reserve and service output | 1,119.50 |
| reveal witness framing, script opcodes and headers | 732.00 |
| unused capacity | 487.25 |
| other reveal base bytes | 116.00 |
| transaction rounding | 1.50 |
| **signed publication** | **43,206.00** |

at 4,615 vB each, eight payments have a budget of 36,920 vB. even the framed data alone exceeded that budget. moving the original proof into a single larger taproot script saved 4,456 vB. **the larger gain came from shrinking the proof.** the new final merge produced 106,072 native proof bytes and [lossless packing](src/packing.rs) took those down to 101,031 bytes. sixteen encrypted messages and the other body fields still occupy 19,659 bytes. the [new verifier](fixtures/compact-verifiers.json) is distinct from the balanced one. the comparison uses one fresh proof per profile. individual proofs and signing times vary.

the two direct compact publications carry the same 120,690 bytes. selecting P2WSH in place of taproot costs 3,729 vB across the batch and keeps the data rewards free of a taproot key path. direct publication eliminates one 43-byte service output and its fee. someone still needs to submit the data.

the [dense transport](src/packing/runs.rs) splits the same compact proof into field words and control information. repeated runs only refer to words already in that proof. the reader restores and verifies every original byte. data outside bitcoin is unnecessary. the two wire formats commit to different histories after the payment. the comparison takes each one from the same initial state.

the [padding choice](src/witness/layout.rs) is independent. a whole bucket hides variation within 3,500 bytes per P2WSH piece or 512 bytes per taproot page. a tight fit rounds each piece up to the next four bytes, with a floor of 512. for the same fee rate a shorter proof saves money only when the purchased capacity shrinks. the fixed fee for each output and input explains why losing one whole piece can matter.

dense packing brought the same 106,072 native bytes down to 99,965. the full payment window fit into 119,624 bytes, with zero slack in the tight taproot recording. a 1,120 vB parent and a 30,202 vB reveal cost **31,322 vB**, or **3,915.25 vB per payment**. that saves 27.5% relative to the original 43,206 vB. preparing the one-time parent signature took 3,726 seconds on a shared cloud worker in this trial. generating a new payment proof was unnecessary.

the tight P2WSH publication of the same bytes used 34,549 vB, or 4,318.625 vB per transfer. choosing that data script cost 6,454 more sats across eight payments and avoided the taproot key path. preparing its fresh parent signature took 761 seconds. individual signing times vary too much to infer a speed advantage for either carrier.

### compare with 77ph

[77ph's published Plonky2 benchmark](https://github.com/77ph/shielded-bitcoin/blob/f35d6be559f6b3472553459113b7617c82079b4c/docs/POST-QUANTUM.md#L2332-L2356) reports **4,615–4,705 vB per transfer** on a modified node using P2MR and SHRINCS. its two payment envelopes each include sixteen mints, eight transfers and 17,408 ciphertext bytes. the payments above deliver 18,688 encrypted bytes and omit issuance. the figures cannot support a like-for-like win on their own.

an [earlier eight-transfer example](https://github.com/77ph/shielded-bitcoin/blob/f35d6be559f6b3472553459113b7617c82079b4c/docs/POST-QUANTUM.md#L3246-L3290) used 165 vB to commit and 31,292 vB to reveal, or 3,932.125 vB each. that envelope carried statements and a proof. the later experiment includes encrypted delivery and issuance. keep the two targets separate.

the [paired trial](tests/rounds/measurement.rs) gives each payer two opening notes. these publications use identical note commitments, debit markers, native payment proof and sixteen encrypted deliveries. the reader knows the approved credits independently and rejects an incomplete or changed prefix. encrypted credits take 19,408 bytes including framing. when a recipient prepares its own credits the salt-based format takes 1,232 bytes. in both cases the funding value is public.

the stock taproot trial with encrypted credits, direct publication and bucket padding used **36,261 vB**, or **4,532.625 vB per transfer**. at 2 sats/vB the entire publication cost 72,522 miner sats, with no service fee. this is about 1.8–3.7% below the reported range. the extra cost of our parent is still there. a smaller payload more than covered it.

| eight payments with opening records | stock compact | 77ph smaller run | 77ph larger run |
| --- | ---: | ---: | ---: |
| payment and opening data | 138,850 bytes | 146,011 bytes | 148,891 bytes |
| data alone at witness weight | 34,712.50 vB | 36,502.75 vB | 37,222.75 vB |
| reveal including framing and padding | 35,141 vB | 36,757 vB | 37,477 vB |
| parent | 1,120 vB | ≈163 vB | ≈163 vB |
| total | 36,261 vB | ≈36,920 vB | ≈37,640 vB |

the two reference parent sizes follow from the reported per-transfer figures, multiplied by eight, less the reported reveal sizes. against the smaller run, we spent about 957 vB more on the parent and 174.25 vB more on reveal overhead. the data itself saved 1,790.25 vB. that leaves a net saving of about **659 vB per batch**.

the 138,850 bytes consist of 99,527 packed proof bytes, 18,688 encrypted delivery bytes, 19,408 opening bytes and 1,227 other bytes. another 414 bytes filled the last page. on the shared worker proof generation took 1,550 seconds and the one-time parent authorization took 4,514 seconds. these are elapsed times for one recording. the reference study also reports much shorter proving times on different hardware and for different statements.

with the same approvals for the opening credits and the same payment proof, a [tighter taproot publication](fixtures/tight-issued-transfers-8.json) took **35,891 vB**, or **4,486.375 vB per payment**. the [P2WSH version](fixtures/tight-issued-p2wsh-transfers-8.json) took 39,610 vB, or 4,951.25 each. changing the funding and exit guarantees can have a much larger effect on a holder than the difference in publication costs.

this comparison prices synthetic credits inside a publication. bitcoin funding, reserves, withdrawal proofs, individual payout keys and later collections belong to the [funded test](RECEIPT.md). the two systems differ in their proof assumptions, proving resources, client replay and bitcoin authorization.

### one recipient and change

[77ph asked](https://github.com/77ph/shielded-bitcoin/blob/f35d6be559f6b3472553459113b7617c82079b4c/docs/POST-QUANTUM.md#L2368-L2373) how to omit the second encapsulation without tagging the sender’s output. the [stock wallet](src/wallet.rs) can send one payment and encrypt change to its own viewing secret. the two slots remain equal in size. eight private transfers carry **9,984 encrypted bytes** in place of 18,688. observers learn the class of payment. use the larger format for two different recipients or to keep that choice private.

the payment proof authenticates the ciphertexts, so changing delivery requires a fresh proof. the byte count above is the encoded delivery size alone. the [repeated payment plan](tests/rounds/receipts) exercises this choice in a full round. it is outside the eight-transfer publication benchmark. see [what the recipient can recover](BOUNDARIES.md#incoming-history).

### what can leave the chain?

these alternatives use the compact one-input payment window above. the [archive](src/availability.rs) is separately authenticated. the reader verifies the same original proof after reassembly. a missing archive blocks acceptance. a commitment does not entitle anyone to a bitcoin payout.

| publication | bytes before padding | external bytes | direct P2WSH vB | direct taproot vB |
| --- | ---: | ---: | ---: | ---: |
| full history | 120,690 | 0 | [35,355](fixtures/direct-transfers-8.json) | [31,626](fixtures/direct-taproot-transfers-8.json) |
| encrypted bodies and a proof reference | 19,700 | 101,035 | [6,992](fixtures/direct-detached-transfers-8.json) | [6,261](fixtures/direct-detached-taproot-transfers-8.json) |
| commitment only | 41 | 120,690 | [1,129](fixtures/direct-commitment-transfers-8.json) | same output |

in the second row, the public commitments, spent markers and encrypted notes still take space. moving only the proof off chain cuts the direct taproot publication to **1,565.25 sats per payment** at two sats per vB. the last row uses a data output without a reveal. each payment accounts for **282.25 sats**. neither figure includes storage and distribution of the archive.

add 43 vB and 5,000 service sats to publish through a service in any of these cases. [P2WSH with a detached proof](fixtures/detached-transfers-8.json), [taproot with a detached proof](fixtures/detached-taproot-transfers-8.json) and [a single commitment](fixtures/commitment-transfers-8.json) use that agreement.

[two of three pieces](src/availability.rs) can reconstruct the archive if one location is unavailable. the detached proof needs three pieces of 50,519 bytes each. the commitment needs three pieces of 60,346 bytes each. each piece has a one-byte index. this adds storage and distribution costs. secrets and signing state stay with the wallets. see [publisher ordering and reorganization](INDEX.md#compare-independent-publications).

## price a whole round

```sh
cargo run --release --locked -- alternatives tests/rounds/eight
```

the [plan](tests/rounds/eight/round.json) sets one payment window, eight deposits and eight payouts. each participant supplies the same data capacity. changing a carrier can round that capacity up. the [planner](src/settlement.rs) holds the requested bytes, proof and delivery choices constant and varies who prepares the opening, how data is published and padded and whether a service is paid. it never generates a proof. a plan that does not fit cannot settle. a finished run pays for the reserved bytes including any padding.

the cost borne by participants equals **all miner fees plus publisher income after collection**. with the original paid taproot plan and encrypted credits, the quoted miner total of 225,104 sats includes 17,232 sats for publisher collections. add 22,768 net publisher sats to get 247,872. using direct publication saves the gross 40,000 sats paid to the service, including its collections, plus 688 sats of output space in the parents. the direct quote is 207,184 sats.

the [counter](examples/budget.py) reads public blocks without a wallet or node. it checks the active principal against the payouts and matches each claimed amount and script to its bitcoin output. compare the two recordings to see which amounts repeat, how many inputs each transfer uses and whether collection combines coins. the counter does not check proof validity or identify wallet owners.

it separates the cost of deposits, publication, settlement, collections and the cancellation exercise. the smaller capacity quote holds the rate fixed. changing capacity would require new funding.

```sh
python3 -B examples/budget.py --round fixtures/regtest.json
python3 -B examples/budget.py --round fixtures/receipts.json
```

## payments in a continuing pool

the [optional node](research/README.md#replay-the-smaller-pools) lets a recipient keep notes in the pool after another recipient withdraws. one proof can pay two people if the sender needs no change. a merge can also cost one proof without paying anyone.

| research recording | updates before withdrawal | charged to pool, including withdrawal | all miner fees | total vB |
| --- | ---: | ---: | ---: | ---: |
| [two recipients](research/fixtures/funded-paired.json) | 1 | 272,000 sats | 289,524 sats | 126,157 |
| [three receipts and a merge](research/fixtures/funded-consolidate.json) | 4 | 680,000 sats | 697,524 sats | 302,170 |

the full cost includes opening the pool and spending the public withdrawal once. the wallet budgets 136,000 sats for each proof in these plans. at exactly 2 sat/vB, the same transactions would cost 252,314 and 604,340 sats respectively. the difference comes from reserving room for each proof before it is made. those payments require the experimental rules. the [stock measurements](#eight-transfers-on-stock-bitcoin) cover a different set of operations.

## independent exit experiments

the [one-way trial](tests/rounds/channel.rs) makes eight successive payments to the same payee. a single complete claim covers them all. the [separate-lock trial](fixtures/independent.json) opens several channels in one transaction. a missing payee cannot hold up another. the [split trial](tests/rounds/fanout.rs) closes a different private ledger with an agreement over every destination. the [conditional trial](tests/rounds/swap.rs) exercises both redemption and refund of two linked bitcoin contracts.

the conditional exchange also tests a lost connection. the payer reopens the original authorization. the recipient can leave a [watcher](src/channel/swap.rs) the signed claim before funding the second leg. it can find the disclosure and return the exact transaction to relay without access to the wallet. the watcher can learn the two amounts, who gets paid on chain and the hash linking both contracts. the test uses a separate timeout history. a real disclosure cannot be made secret again.

the [shared funding trial](tests/rounds/shared.rs) uses the same [eight payment instructions](tests/rounds/eight) as the ordinary joint plan. each contributor locks principal plus a share of the common fees. the contributors can recover individually on timeout. after everyone signs, one payee can publish the shared spend and its own subgroup using a [watcher](src/channel/exit.rs). the remaining group can wait once the shared spend confirms. the private proofs stay with the participants. public replay verifies the bitcoin paths and amounts only.

these are alternative funding agreements. no experiment makes a private note in the ordinary joint round independently redeemable before authorization. a complete claim, the time left to confirm it, expiry recovery and the [backup assumptions](BOUNDARIES.md#earlier-exits-on-unmodified-bitcoin) matter more than the smallest fee.

### what happens when one participant disappears?

| stock recording | what the payee keeps | if someone is missing | miner fees for funding and claims |
| --- | --- | --- | ---: |
| [one channel](fixtures/channel.json) | one signed cumulative close for eight updates | the payee can publish alone. if the payment never closes the payer can refund after 12 blocks | 2,240 + 494 sats |
| [eight independent channels](fixtures/independent.json) | one signed close per payee | seven payees collected while the eighth stayed offline. the payer recovered that last lock after 24 blocks | 2,842 + 8 × 494 sats for all eight |
| [one deposit and a flat split](fixtures/split-flat.json) | one transaction paying every member | any holder of the complete transaction can publish it before the payer refunds at 24 blocks | 2,240 + 1,392 sats |
| [one deposit and an anchored split](fixtures/split-anchored.json) | the signed root and one branch paying a group of three | the root must beat the refund. a sponsor can raise the fee with a separate child | 2,240 + 902 + 3 × 526 sats |
| eight deposits with [mixed](fixtures/shared.json) or [equal](fixtures/equal.json) groups | the signed common root and one child covering four payouts | a single payee can relay its path before the first refund. once the root confirms, another group can wait | 2,656 + 4,530 + 2 × 666 sats |
| [two conditional payments](fixtures/exchange.json) | a signed close that the other payment can unlock | the short claim reveals the secret for the long claim. if neither closes, the parties refund separately | 4,480 + 302 + 530 sats |

the [replay](tests/rounds/channel.rs) checks collection and timeout against the same funding transaction for each channel experiment. in the separate channel recording seven claims plus the timeout cost 3,742 sats after funding. the refund alone cost 284 sats. each successful channel history also includes one later spend of a payout for 2,154 sats. that spend is excluded from the table. these agreements expose separate balances on bitcoin. neither implements a general private payment between arbitrary members of a group.

**all transactions on each branch.** the [independent reader](examples/budget.py) checks that both paths spend the same funded outputs and that at least one pair of transactions conflicts. each fee total includes the common funding once. the two channel histories and the flat split each include one later spend of 2,154 sats on the successful path.

| recording | funded outputs with a different first spend | collection path, miner sats | timeout path, miner sats |
| --- | ---: | ---: | ---: |
| one channel | 1 of 1 | 4,888 | 2,524 |
| eight independent channels | 1 of 8 | 8,948 | 6,584 |
| one deposit and a flat split | 1 of 1 | 5,786 | 2,648 |
| one deposit and an anchored split | 1 of 1 | 6,874 | 2,648 |
| eight deposits and two groups | 8 of 8 | 8,518 | 5,776 |
| two conditional payments | 2 of 2 | 5,312 | 5,070 |

in the independent recording, seven recipients collect on both paths. only the last channel changes hands. in the eight-deposit recording the same root transaction spends all eight deposits together. the timeout path returns those deposits separately. the count refers to bitcoin outputs. a person may control several of them.

**the first refund block.** on each recording, [bitcoin core](tests/block_proposals.py) rejected the first refund one block early. at the deadline it accepted the original claim or the refund in separate candidate blocks and rejected both orders of the pair in one block. a payee needs time to confirm before that race. broadcasting at the last opportunity gives no guarantee.

**what survived a rollback?** in the [stock core check](CONTRIBUTING.md#candidate-blocks) the two independent channel histories share 109 blocks. the eighth payment confirmed at 110. the first recipient then spent their payout at 111. replacing those blocks with the timeout history removed the eighth payment. the first recipient’s spend was still valid and returned to the mempool. the confirmed balance therefore included a coin that was already being spent. counting only confirmed spends would have missed it.

```sh
for name in channel independent split-flat split-anchored shared equal exchange
do
  python3 -B examples/budget.py --round "fixtures/$name.json"
done
```

**a public link between two claims.** [the exchange replay](tests/rounds/swap.rs) reads 105 shared blocks. the successful branch spends 5,312 sats in all. the timeout branch costs 5,070 sats. the same secret is visible in both successful claims. the observer can link these legs even without the private payment record.

**eight funders, two possible outcomes.** the [shared recording](fixtures/shared.json) contains 116 common funding blocks. a payee first relayed the root and one group. the other group waited until after the original refund window. paying all eight cost 8,518 sats, including funding. on a separate branch each depositor could refund its own lock for 390 sats. funding and eight refunds cost 5,776 sats. no payment can be claimed on both histories.

**who can go first?** the [independent reader](examples/budget.py) follows each payout back to the common root. each of the eight paths in this recording costs 5,196 miner sats for two transactions, before any later collection. four recipients share each path. in [candidate blocks](CONTRIBUTING.md#candidate-blocks), core accepted either path alone or both together, and rejected either child without its parent. paying the second group adds just 666 sats because the first path already paid for the root. the count of visible payouts excludes unopened balances. their values can still give amounts away.

**what if four holders need to leave?** there are 70 ways to choose four of the eight payouts. only two selections keep all four on the same branch. the other 68 require both branches, paying 5,862 sats and exposing all eight outputs. these are counts of possible selections. actual withdrawal behavior could favor particular groups. the [wallet](src/channel/exit/plan.rs) checks the paths it was given. the [independent reader](examples/budget.py) counts all selections from the recorded transactions.

**the oldest deposit sets the deadline for the common root.** the [reader](examples/budget.py) matches each recorded refund to the funded script and checks its [block delay](https://bips.dev/68/) against the [refund branch](https://bips.dev/112/). the deposits confirmed at heights 109 through 116. each allowed a refund after 24 blocks, so the first refund could confirm at 133. after height 116 there were **16 blocks** (117 through 132) for the root to confirm before that race. the root confirmed at 117 and spent all eight deposits. the second child could then wait until 142. a reorganization that removes the root would make the original deadlines matter again. this measures when the recorded transactions could compete. it does not predict when a miner will confirm one.

**what if the deposits confirm together?** stock core [accepted a proposed block](CONTRIBUTING.md#candidate-blocks) at height 109 with the same eight signed deposits in either order. that would leave **23 blocks** for the shared payout to confirm. seven deposits can also fit alone, but the common root requires the eighth. if just one waits until 116, the window is back to 16. the deadlines follow the first and last confirmations. submitting the transactions together cannot guarantee those heights.

**the two recordings pay the same amounts.** every recipient asked for at least three other equal payouts in its own transaction. the [mixed grouping](fixtures/shared.json) left two with zero matches and six with two. the wallet now refuses that arrangement. all eight met their minimum in the [equal grouping](fixtures/equal.json). the miner fees stayed the same on both paths. the [test](tests/rounds/shared.rs) also checks amounts before the signers agree.

**eight funders on the ordinary joint path.** a separate run on december 27 stopped after 12 hours 35 minutes including shutdown. 57 complete drafts were rejected. the longest ready prefix covered three funders. the wallets completed 87 individual preparations including one for draft 58. no joint payout was authorized. this sample measures the cost of waiting for agreement, and gives no estimate of the success probability. [bound a new attempt](REPRODUCING.md#create-a-round) and keep the recovery files.

**what the wallets send.** the [eight-funder plan](tests/rounds/eight) leaves sixteen notes for eight payouts. each wallet can hold at most eight notes and needs at most four pairs. using this bound cuts the withdrawal and collection passes from 64 slots each to 32 each, including 24 cover slots per pass. at 400,000 bytes per withdrawal and 6,144 per collection, that halves the closing payload to 12,996,608 bytes. including payment frames, the [schedule](tests/plan_amounts.py) gives 16,196,608 bytes for this plan and 12,849,152 for [circulation](tests/rounds/circulation). these are calculated frame sizes before transport overhead. they exclude registration, approvals, proof publication and other traffic. the bitcoin fees are unchanged.

a [flat split](src/channel/fanout.rs) requires one transaction for everyone. a binary tree reduces the number of individual payouts revealed on the first path. grouped splits let the first payee publish the root and one group. the root still shows group amounts, and signing peers see the full payout list. none of these shapes hides an eventual bitcoin payout.

**one payer, eight payments and change.** the [flat recording](fixtures/split-flat.json) locks 181,392 sats at block 102. the first path pays nine outputs of 20,000 sats at 103. the agreement makes the payer’s change look like a payment by amount. all nine amounts and scripts are public. one recipient spends again at 104, leaving 17,846 sats. on the other path a single refund returns 180,984 sats at 126. only the participants can verify the [private transfers](tests/rounds/fanout.rs) that preceded the split.

**the same payouts in three groups.** the [anchored recording](fixtures/split-anchored.json) locks 182,720 sats at block 102. the first path needs two transactions, 710 vB and 1,428 miner sats. it makes three payouts public. the other two group balances are visible immediately. their recipients wait until blocks 129 and 130, beyond the original refund height of 126. the first branch is safe from that refund while the root stays confirmed. all four split transactions total 1,234 vB and 2,480 miner sats. the separate 240 sat anchor remains unspent in this recording.

the [public reader](examples/budget.py) counts all 84 ways to select three of these nine payouts. three selections publish just one group for 1,428 sats. 54 publish two groups for 1,954 sats. the other 27 publish all nine payouts for 2,480 sats. a wallet’s limit on the first exit does not cap what several exits together reveal. the fee anchor has its own recognizable script and never counts as a matching payout.

**when does one payment stand out?** `groups` fills branches in payout script order. a branch can include a single payment of one amount even when several other branches contain that amount. `equal_groups` waits for verified withdrawal claims and assigns equal amounts to the same child transaction. the original funding scripts, fees and refund rights stay fixed. the roster must divide evenly and each amount must fill whole groups. an incompatible close stops before anyone signs it. depositors can still use their separate refunds at expiry.

a [wallet](src/channel/fanout.rs) gives `Session::review` and `Session::approve` its own `DisclosureLimits`. one limit caps the number of payout amounts any first exit can reveal from the layout, including amounts inferred from equal groups. the other sets a minimum number of matching payouts in the transaction that pays this invoice. fee anchors and unspent groups never count as matches. the signer checks both before releasing a signature. outside information can still reveal more.

**matching outputs and hiding amounts are separate goals.** the [independent reader](examples/budget.py) counts assignments of the same payouts to the recorded group sizes. each recipient is distinct. rearranging payouts within a transaction has no effect on the count.

```sh
python3 -IB examples/budget.py --round fixtures/shared.json
python3 -IB examples/budget.py --round fixtures/equal.json
```

the two groups of four allow 70 assignments by size alone. 32 leave someone without a match, 36 give everyone one match and only two give everyone three matches. those two swap the positions of the groups.

what can someone tell from the root outputs? assume they know the eight withdrawal amounts, four per group and the 666 sat fee per child. the [independent check](tests/public_recordings.py) also fixes the visible group totals.

| layout | root outputs in sats | assignments consistent with both totals | other equal outputs for each recipient |
| --- | --- | ---: | --- |
| [mixed](fixtures/shared.json) | 920,666 and 1,080,666 | 16 | two payouts with zero, six with two |
| [equal](fixtures/equal.json) | 840,666 and 1,160,666 | 1 | three for all eight |
| [two amounts per group](tests/rounds/split_policy.rs), signed split | 1,000,666 and 1,000,666 | 36 | one for all eight |

subtract each 666 sat fee and divide by four. anyone who knows the equal-group rule, width and fee can infer withdrawals of 210,000 and 290,000 sats. the second group waited 25 blocks, but its amount was visible when the root confirmed. the counts describe arrangements of withdrawals. they cannot establish who sent which private payment or how many independent people were involved.

`two_amounts` puts two different denominations in each group, in equal numbers. each must occur at least twice. here four payouts become visible on the first path. the unopened balance gives the sum of two denominations. it leaves many pairs possible if the list is unknown. an observer with the full withdrawal list can infer the other group’s amounts. the 36 assignments count only alternatives consistent with the totals, before using script order or any additional clues. this option could satisfy a request for one match, while the [eight-wallet orders](tests/rounds/eight) require three.

### compare signed payouts without repeating a private round

the [split check](CONTRIBUTING.md#local-checks) starts from known payouts. stock core 32.1 confirmed all five transaction sets on disconnected regtest. these are measured split costs before funding costs, personal sweeps or optional fee increases. one disposable source funds the locks in each case. the last case exercises eight separate locks in one funding transaction. it does not reproduce eight independent deposits or establish that the private orders agreed to close.

| signed layout | payouts | locks | signatures | transactions | actual vB | miner sats | anchor sats |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| flat | 9 | 1 | 9 | 1 | 693 | 1,392 | 0 |
| three groups | 9 | 1 | 18 | 4 | 1,221 | 2,454 | 0 |
| binary | 9 | 1 | 29 | 8 | 1,898 | 3,818 | 0 |
| binary with anchor | 9 | 1 | 29 | 8 | 1,911 | 3,844 | 240 |
| two amounts in each of two groups | 8 | 8 | 72 | 3 | 2,904 | 5,862 | 0 |

the first four rows divide the same value among nine equal outputs. the last uses the eight amounts in the assignment comparison. actual signature lengths may vary. the miner fee was set before signing.

to compare exits, pass the recipient count, funder count, refund delay in blocks, maximum number of individual amounts disclosed by any first path and minimum number of **other** equal payouts the layout must guarantee. the [estimator](examples/exits.rs) prices both fixed fees and fee anchors. it treats a layout as eligible only if it meets both requirements. a `null` result means none qualifies. a specific close can have more matches than the layout guarantees.

```sh
cargo run --release --locked --example exits -- 9 1 24 3 0
cargo run --release --locked --example exits -- 8 8 24 4 0
cargo run --release --locked --example exits -- 8 8 24 4 1
cargo run --release --locked --example exits -- 8 8 24 4 3
cargo run --release --locked --example exits -- 8 8 24 8 3
```

`visible_partitions` shows the number of beneficiaries behind each remaining output after one path. `[1,1,1,3,3]` means three individual payouts and two balances for three people each. `most_public_payouts` counts the individual outputs. `max_disclosed_amounts` also includes individual amounts implied by the equal-amount rule. these counts assume a known graph and fee schedule. other information may reveal more. `guaranteed_other_payouts` only applies to a compatible close.

| recipients | funders | amount limit | minimum others | lowest eligible split cost | with anchor | after one path |
| ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 9 | 1 | 3 | 0 | 2,454 sats | 2,720 sats | `[1,1,1,3,3]` |
| 8 | 8 | 4 | 0 | 5,862 sats | 6,128 sats | `[1,1,1,1,4]` |
| 8 | 8 | 4 | 1 | 5,862 sats | 6,128 sats | `[1,1,1,1,4]` |
| 8 | 8 | 4 | 3 | no layout | no layout | — |
| 8 | 8 | 8 | 3 | 5,862 sats | 6,128 sats | `[1,1,1,1,4]` |

these are **split budgets** using conservative signature sizes. a quoted layout can still fail when the actual payout amounts arrive. funding, collection, refunds and optional fee increases are separate. the earliest refund deadline limits the time available to confirm the common root.

### raise a fee without changing a signed payout

the first split has a deadline. a refund can take its place. once the root confirms, the other splits can wait. [both agreements](src/channel/fanout.rs) prepay every split fee. the `anchor` agreement also buys an optional fee increase on the root.

a [pay-to-anchor output](https://bitcoincore.org/en/releases/28.0/) adds 13 vB to the root. at two sats per vB the group budgets 26 additional miner sats and 240 sats in the output. the total increase in the funding requirement is **266 sats per group**. anyone can spend that output. it stays unspent if no one uses it. a sponsor can spend it with another confirmed coin to raise the package rate. count the 240 sats once when working out what the sponsor needs to add.

the [anchored trial](tests/rounds/fanout.rs) checks ordinary collection, timeout recovery and a separate child paying for the root. a new sponsor signs the child. the original funding, split transactions and final payout spend must remain byte-identical. the fee input is public. a competing spend of the anchor can prevent the planned child. the root can still be published alone.

on two stock core 32.1 replays the signed 448 vB root paid 902 sats. a fresh sponsor transaction paid 2,158 sats, using the 240 sat anchor plus 1,918 sats from the sponsor. the children measured 163 and 164 vB. both packages met the 5 sat/vB target. the second paid exactly 3,060 sats for 612 vB with the sponsor capped at the quoted 1,918 sats. the root and final sweep stayed unchanged. the sponsor transaction runs on a separate regtest branch and is excluded from the recorded collection total.

**how much should the sponsor keep?** the [planner](src/channel/exit/plan.rs) prices a child once per unconfirmed root, even if all nine payouts need it. its [quote](src/trial/sponsor.rs) sizes the child at 164 vB with a maximum-length signature. at 5 sat/vB the sponsor pays up to 1,918 sats and needs a confirmed coin of at least 2,248 sats to keep 330 sats in change. at 10 sat/vB the corresponding figures are 4,978 and 5,308 sats. these are alternative bids. an already confirmed root needs neither to beat a refund.

a [watcher](src/trial/fees.rs) can hold the signed child in advance. the sponsor chooses a confirmed input, an address it controls for change and a maximum extra fee. it signs the exact outputs. the watcher gets the parent and child, plus an approval digest to keep separately. it can see and publish both transactions. the sponsor's signing key stays with the sponsor.

### can the payer leave the fees to someone else?

[py-pqln](https://github.com/ZeusLN/py-pqln/blob/9547430b57cef0d97024601a17ef9e6cf7d0aac1/README.md) uses zero-fee commitments in one channel experiment. we isolated the [bitcoin relay rules](regtest/src/anchors.rs) on stock core 32.1. each test deposit and its sponsor input had the same combined value. both paid the same recipient 100,000 sats and returned identical sponsor change.

| source of the 1,000 sat package fee | prepaid v2 | ephemeral v3 |
| --- | ---: | ---: |
| miner fee in the parent | 300 | 0 |
| anchor value spent by the child | 240 | 0 |
| drawn from the sponsor’s input | 460 | 1,000 |
| ordinary collection while the parent is pending | accepted in dry run | rejected |

the parent was 109 vB, the fee child 137 vB and the later collection 96 vB in both cases. the collection paid a separate 200 sats. the scripts were synthetic `P2WSH(OP_TRUE)` on a disconnected chain. these sizes measure policy examples only.

the prepaid parent could also pass admission with the collection and no sponsor. for v3 the dry run rejected the zero-fee parent. [package submission](https://github.com/bitcoin/bitcoin/blob/v32.1/test/functional/mempool_ephemeral_dust.py#L94-L120) accepted it with the fee child. the ordinary v2 collection had to wait for confirmation under [TRUC policy](https://bips.dev/431/). that introduces a dependency on a live fee source precisely when the recipient wants to leave. the signed split keeps its prepaid root.

## check the measurements

use [stock bitcoin core](BITCOIN.md#build-the-node) and run from the repository root. the following commands verify existing data. they do not generate new proofs. the python counter uses the included bitcoin test framework and needs no running node.

```sh
cargo run --release --locked --example compare
python3 -B examples/budget.py
cargo test --release --locked --lib -- --ignored --nocapture --test-threads=1 \
  replay_bilateral_close_and_expiry replay_independent_channels replay_shared_exits \
  replay_conditional_exchange replay_flat_exits replay_equal_exits
```

[the rust reader](examples/compare.rs) reports one JSON object per recording. compare note roots across carriers for the same window. within each encoding the payment bytes must agree. across encodings, the reader checks the same native payment proof, encrypted bodies and note root. the python counter separately totals transaction fees and weights. [local block discovery](INDEX.md#find-a-payout-locally) can measure scanning bandwidth.

### who pays for the bytes?

```sh
cargo run --release --locked --example compare -- --sponsor 5
```

the [fee sponsor](src/trial/sponsor.rs) reads the same direct publications and recreates their data outputs on fresh, disconnected stock nodes. a disposable ECDSA input funds only the publication. the reported difference in parent size prices the choice of fee key. the encrypted deliveries, proof, opening credits and data scripts must remain the same. the sponsor never holds the backing bitcoin. this comparison cannot lower the cost of signing a reserve in the funded round.

the command also tests confirmation at a higher fee. after the parent confirms, one history mines the ordinary reveals at two sats per vB. on another, the sponsor submits the first reveal, adds its own confirmed input and change, then replaces the unconfirmed transaction at the requested rate. the argument `5` applies to this reveal alone. the report gives the extra sats and both transaction sizes. a commitment without a reveal has no replacement result.

the [reader](INDEX.md#compare-independent-publications) must recover identical bytes, payments, note root and pool state from both histories. the second input and change are public and can link a fee payer to the data. higher fees cannot guarantee inclusion. this exercise signs disposable bitcoin transactions and verifies existing proofs.

### raise the fee on a signed publication

```sh
cargo run --release --locked --example accelerate -- fixtures/regtest.json 0 5 100000
```

[the package test](src/trial/package.rs) starts with a funded stock recording and a fully signed payout. select a publication parent by its zero-based row and choose a package rate in sats per vB and a cap in sats on the sponsor’s additional contribution. a sponsor pays for the unconfirmed parent and its first reveal together. one of the existing data rewards provides the link for [child pays for parent](https://github.com/bitcoin/bitcoin/blob/v32.1/doc/policy/packages.md). the additional fee covers the rate increase on both transactions and the added input and change.

the alternate history includes a new regtest subsidy for the sponsor and waits for it to mature. the node checks package admission and mines the parent and child together. the reader checks the unchanged signed parent, original settlement, note root and all payout coins through a new receipt. the experiment stops before collecting those payouts. this rate applies to one package. other reveals and the joint transaction retain their original fees. this measures local policy and cost. it predicts neither propagation nor confirmation time.

the watcher checks the active chain and pending spends each time. it can submit the pair, add just the child to a pending parent, or leave a pending package alone. it declines to pay after the parent has already confirmed alone. [the change test](tests/rounds/fees.rs) also spends the returned change, checks the refund deadline and rolls the chain back across the fee payment. a holder of the signed bytes can bypass the watcher's timing checks.

in the recorded [five-transfer round](RECEIPT.md), the first parent and its first reveal reached 5 sats/vB for an additional **89,693 sats** from the sponsor. publication and joint settlement together cost 431,660 miner sats on that branch, up from 341,967. the 3,528 vB parent paid 7,056 sats. the first reveal grew from 26,183 to 26,294 vB, and its fee rose from 52,366 to 142,059 sats. the original signed settlement paid the same four recipients. these figures exclude deposits and collections. a new disposable signature can change the final size slightly.

the signed fee handoff for that pair was 107,505 bytes, including the publication data. in a separate [small exit test](tests/rounds/fees.rs) the handoff was 591 bytes and cost the sponsor 983 sats. the sponsor then spent its change. these are two different transactions. handoff size counts bytes passed to the watcher off chain.

### generate fresh measurements

follow [signer preparation](REPRODUCING.md#create-a-round). use a disposable disconnected node and unused output paths. these operations can run for hours. the measurement tests write public recordings. check each destination before starting. do not distribute local wallet files. run each experiment in dependency order.

```sh
measure_round() {
    cargo test --release --locked --lib "$1" -- --ignored --nocapture --test-threads=1
}
measure_round republish_balanced_eight
measure_round measure_compact_eight
measure_round republish_compact_eight
measure_round republish_direct_eight
measure_round republish_direct_taproot_eight
measure_round publish_detached_eight
measure_round publish_detached_taproot_eight
measure_round publish_commitment_eight
measure_round publish_direct_external_eight
measure_round measure_issued_eight
measure_round republish_derived_eight
measure_round republish_combined_eight
measure_round republish_issued_wsh_eight
measure_round republish_derived_wsh_eight
measure_round republish_combined_wsh_eight
measure_round republish_dense_eight
measure_round republish_tight_payments
measure_round republish_tight_issued
```

`republish_balanced_eight` uses the bundled balanced proof. the other republications read the new compact or paired recordings under `target/`. each publication signs a fresh fee transaction. for comparison with a new balanced proof see [the baseline generators](CONTRIBUTING.md#local-checks).

for a new comparison against those bundled baselines, start with unused measurement filenames. link the two public recordings into the output directory after the commands above. a freshly generated balanced window has different ciphertexts and cannot stand in for the public proof used in the taproot comparison.

```sh
ln fixtures/transfers-8.json target/transfers-8.json
ln fixtures/transfers-16.json target/transfers-16.json
cargo run --release --locked --example compare -- target
```

to exercise the settlement contracts separately, use the same helper. these trials need unused output filenames under `target/`. for an existing recording use the [replay commands](CONTRIBUTING.md#local-checks).

```sh
measure_round compare_bilateral_close_and_expiry
measure_round compare_independent_channels
measure_round verify_conditional_exchange_and_refunds
measure_round sign_flat_exits
measure_round sign_tree_exits
measure_round sign_grouped_exits
measure_round sign_anchored_exits
measure_round sign_equal_exits
```

the [single-deposit trials](tests/rounds/fanout.rs) retain the deposit credit, payment envelopes and withdrawals with the individual wallet records. rerun the same trial after an interruption with the same checkout, output path and intact local state. both readers check every restored envelope. changing a request cannot reuse the previous answer. a successful run leaves only the public blocks. use a fresh output for a new trial.

see also [both classical proof controls and live historical signet data](experiments/README.md), [the optional consensus build](research/README.md) and [references and limits](RESEARCH.md).
