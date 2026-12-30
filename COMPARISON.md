# what does a payment cost?

first decide what the recipient should be able to do if the other parties disappear. a compact publication, a signed claim and a confirmed bitcoin payout buy different things.

| goal | implementation to try | main cost or condition |
| --- | --- | --- |
| verify every private payment from bitcoin history | [stock round](REPRODUCING.md#create-a-round) with `compact`, `direct` and `p2wsh` | recipient needs the signed close. commitments, spend markers, encrypted notes, openings for public credits and proof bytes are published |
| pay less for that history | use `taproot` for [data rewards](src/witness/program.rs) only | fewer outputs and inputs. a [key path](BOUNDARIES.md#publication-and-availability) remains on the data rewards |
| recover your own deposits without sending yourself a ciphertext | choose [derived deposits](src/wallet.rs) | recipient prepares an invoice from a viewing secret. public amount, commitment and random salt are enough to recover it with the secret |
| minimize publication while keeping the same wallet checks | [detached proofs or commitments](src/availability.rs) | additional data must be retrieved and verified before crediting. these are payment experiments, with no funded closing protocol |
| collect without further signatures from a payer | [one-way channels](src/channel.rs) | prefund the capacity, protect the largest signed claim and confirm before the refund deadline. intermediate locks use ECDSA |
| check and close a batch after the sender goes offline | [sealed invoice](#what-if-the-payer-leaves-before-the-receiver-checks-the-payment) | the receiver verifies the private proofs from a delivered packet. the final payout is public and has to beat the refund |
| stay offline without a refund deadline | [one-use addresses](#what-if-the-recipient-may-stay-offline-indefinitely) | no payment proof or separate packet. each bitcoin amount is public. keep the one-use payout keys and their signing records |
| let recipients publish their own payout path | [pre-signed splits](src/channel/fanout.rs) | everyone signs first. a flat close reveals all payouts. grouped and binary paths can defer other payouts |
| receive a private balance while offline and withdraw alone | [direct research payment](research/README.md#independent-payments) | requires new bitcoin rules. the sender confirms the payment. recover from a seed and validated blocks, then prove the withdrawal locally |
| choose when to settle a private offer after the sender leaves | [sealed research offer](research/README.md#independent-payments) | same new rules. keep the packet and prove settlement against the current pool coin. until then the sender can still spend the note |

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

### can a holder spend again after someone else withdraws?

the [direct plan](research/tests/rounds/independent-direct.json) starts with a 3,136,000 sat deposit. the transfer costs 136,000 sats and delivers private notes of 1,400,000 and 1,600,000 sats. both recipients are offline. the three visits below happen after the sender leaves and 24 empty blocks pass.

| private test instructions | starting balance | public withdrawal | proof fee | private change |
| --- | ---: | ---: | ---: | ---: |
| second wallet | 1,600,000 | 500,000 | 136,000 | 964,000 |
| first wallet | 1,400,000 | 500,000 | 136,000 | 764,000 |
| second wallet returns | 964,000 | 500,000 | 136,000 | 328,000 |

each visit starts from the original seed and validated blocks. a new process rediscovers the payout and signs a separate personal spend. the third visit spends the change from the first, with another owner’s withdrawal in between. the two private remainders add up to the 1,092,000 sats still backing the pool. the final recovery check prepares another withdrawal for each remaining note without proving or submitting it.

the public history reveals the opening, fees, withdrawals, later personal spends and remaining pool balance. the private instructions identify the returning owner. three equal withdrawals alone cannot establish that three different people participated. this experiment uses a single test driver that knows every instruction.

### can the final holder spend after the pool closes?

yes, on the research node. the [closing plan](research/tests/rounds/independent-close.json) uses the same two payments. this time each recipient takes everything in one visit. the first withdraws 1,264,000 sats and spends that payout. the second withdraws 1,464,000 sats, leaving only a personal output. a fresh wallet rediscovers that payout from the seed and confirmed history, then spends it without the sender or the first recipient. a fresh node disconnects the last two blocks, verifies the restored pool and first collection, then restores the original tip.

**the full exit exposes more.** given that these were complete exits of one note each, the public amounts plus their 136,000 sat withdrawal fees give the two private amounts exactly. partial withdrawals leave a remainder that could belong to different people. the chain alone does not tell us how many separate people used these test wallets.

### can the sender leave before confirmation?

in the [sealed plan](research/tests/rounds/independent.json), two owners each deposit 3,000,000 sats. they separately authorize payments of 900,000 and 1,100,000 sats from the same confirmed pool state. each delivers a 402,536-byte encrypted packet. the recipient has to settle each packet before relying on it. the owner could still spend the note first.

both senders stop before the receiver begins. at height 129 the first authorization settles. at 130 the recipient proves that the second authorization belongs to an earlier root in the same history. current spend markers allow it to settle once. the recipient then recovers both notes, withdraws 1,864,000 sats and collects 1,860,894. sender change totaling 3,728,000 remains in the pool.

the payment authorizations can be prepared independently. making them final still takes successive spends of one shared coin. a transaction that loses a race for that coin needs a new proof against the new state. a historical authorization survives only while its root is on the chosen branch and its inputs remain unspent.

### what did each history cost?

these [public block files](research/README.md#check-an-existing-payment) cover different histories. the totals include opening the pool, funding it, transferring, withdrawing and spending each payout once. the public withdrawal is the amount before that personal spend. the fee column counts each miner fee once, including fees paid outside the pool. the two private authorizations in the sealed run never appear on chain.

| recording | transactions | public withdrawals in sats | collected in sats | left in pool in sats | total vB | miner fees in sats |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [direct with change](research/fixtures/independent-direct.json) | 8 | 3 × 500,000 | 1,490,682 | 1,092,000 | 246,711 | 567,736 |
| [direct with full exits](research/fixtures/independent-close.json) | 6 | 1,264,000 + 1,464,000 | 2,721,788 | 0 | 186,391 | 428,630 |
| [onward payment and withdrawal](research/fixtures/independent-forward.json) | 10 | 500,000 + 264,000 + 1,464,000 + 228,000 | 2,443,576 | 0 | 306,945 | 706,842 |
| [sealed offers](research/fixtures/independent-sealed.json) | 6 | 1,864,000 | 1,860,894 | 3,728,000 | 243,645 | 564,524 |

the direct payment with change and the sealed run each publish four proofs totaling 892,184 bytes. the sealed run needs fewer personal spends, but the recipient proves two settlements before withdrawing. comparing only total fees would miss that work. the full exit publishes three proofs totaling 669,138 bytes. these are different uses of the pool, so dividing each total by two would give a misleading price per payment.

### when can one proof cover two instructions?

a holder who already wants to withdraw can also pay one offline recipient. the [wallet](research/src/independent/settlement.rs) uses the two encrypted slots for the invoice and exact change. the public payout belongs to the holder. once the [recipient supplies an invoice](research/tests/rounds/independent-forward.json), they can go offline. the holder spends alone. the recipient can associate that particular payment with the public payout. keeping the actions separate avoids that direct association, though timing can still link them.

the [host comparison](research/tests/rounds/independent.rs) starts both paths with the same payments. one holder spends 1,400,000 sats, sends 400,000 privately and withdraws 500,000 publicly. all three holders later exit. the opening and four personal spends are identical in cost. the full exits deliberately test recovery. anyone who can identify the new recipient's entire 264,000 sat withdrawal and knows the 136,000 sat fee can infer their original payment.

| instructions | public proof requests over the whole history | private change in sats | last gross withdrawal in sats | total fees in sats |
| --- | ---: | ---: | ---: | ---: |
| pay, then withdraw · quoted | 6 | 228,000 | 92,000 | 842,842 |
| pay and withdraw together · measured | 5 | 364,000 | 228,000 | 706,842 |

**one less proof saved 136,000 sats against the separate quote.** only the [combined history](research/fixtures/independent-forward.json) was mined. at block 128 the holder paid the offline recipient and withdrew in one 58,724 vB transaction. the recipient recovered the note, withdrew at 130 and collected 260,894 sats at 131. the other holder exited next. the payer restored the 364,000 sat change from a seed and confirmed blocks, closed the pool at 134 and collected 224,894 sats at 135. a fresh node rolled back the last two blocks and restored the same tip.

the [fee rule](research/src/chain.rs) charges for 68,000 vB per update before the receipt exists. the five receipts totaled 1,115,230 bytes. at 2 sats/vB the ten transactions would cost 613,890 sats by size, 92,952 below the fees paid. combining avoids a separate 11,182-byte event and its proof while keeping the usual 11,222-byte withdrawal event. a comparable [separate payment](research/fixtures/independent-direct.json) cost 58,671 vB. the live pool still has one shared output. other holders' sealed offers still require separate settlements.

### what does the light client do?

the [isolated observer](research/examples/independent-scan.rs) received a stream of public transactions and update paths. it checked signatures, proofs and balances, saved a checkpoint after the opening, restored it and checked the final output. it had no wallet notes in these runs. for an open pool, its 73 retained path bytes exclude the keys, openings, backing coin, root history, payout history and code. the process had no node, private payment plan or full validator index. the parent driver still used a full node to supply the stream and select the endpoint. framed bytes cover opening and update messages. the restart and final checkpoint messages, network traffic and chain synchronization are outside that count. wallet time excludes checkpoint restoration.

| recording | public transactions checked by observer | framed bytes | update paths included | wallet checks | observer peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| direct with change | 5 | 950,183 | 628 bytes | 114.222 ms | 5,004 KiB |
| direct with full exits | 4 | 715,514 | 495 bytes | 109.174 ms | 5,072 KiB |
| onward payment and withdrawal | 6 | 1,185,332 | 1,327 bytes | 274.384 ms | 5,076 KiB |
| sealed offers | 5 | 950,413 | 616 bytes | 136.271 ms | 5,008 KiB |

after the final withdrawal the observer keeps no note path. output zero of the final pool transaction is the personal payout, even after the owner spends it. the checkpoint identifies a point in history. wallet software must separately check that a payout remains unspent.

the [owner](research/src/independent/trial.rs) actually receiving money has additional work. direct recovery took 8.145–9.237 s per visit including a fresh node. its single live note used 214–246 path bytes. the sealed recipient recovered two notes with 321 path bytes in 9.624 s including the node. the direct wallet’s optional encrypted checkpoints took 611–811 bytes. the last one included two prior payouts. a checkpoint still needs a verified starting point and a current endpoint.

### what takes time?

the [proof measurements](research/examples/measure.rs) use existing public receipts. the median is over five checks per receipt on linux x86-64. proving and verifying are separate operations. the creation time includes funding, private work, local mining, restarts and rollback. peak RSS is the maximum for a process during creation. the direct and sealed runs used a single prover thread. these small regtest histories give no phone or mainnet sync benchmark.

| recording | private proofs | public proofs | time proving | wall time for creation | peak RSS | median verification |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| direct with change | 0 | 4 | 9,636.30 s | 9,770.355 s | 1,502,092 KiB | 27.748 ms |
| direct with full exits | 0 | 3 | 4,144.66 s | 1,743.767 s resumed | 1.44 GiB resumed | 28.897 ms |
| onward payment and withdrawal | 0 | 5 | 6,581.61 s | 6,725.991 s | 1,515,704 KiB prover | unmeasured |
| sealed offers | 2 | 4 | 13,177.44 s | 13,280.153 s | 1,502,768 KiB | 25.299 ms |

**the onward payment ran without interruption.** one prover used four threads. the first payment took 1,287.81 s, the combined spend took 1,386.42 s and the three remaining exits took 1,529.63, 1,617.49 and 760.26 s. each wallet recovery including a fresh node took 8.331–10.169 s. separate public replay with rollback took 12.874 s.

**the full exit ran across interruptions.** the driver reused the transfer already proved in 2,487.47 s on one thread. the two withdrawals finished in 1,046.09 s and 611.10 s with four threads, one prover at a time. the proof total includes the three completed proofs. the resumed wall time and memory cover only the successful continuation. neither figure includes the lost work from two sessions that stopped during the first withdrawal. these times do not measure a speedup on an identical workload.

each receipt took 223,046 bytes. on the direct run proving took 2,151.56 s for the payment and 2,404.80, 2,489.24 and 2,590.70 s for withdrawals. the sealed run needed a 1,201.54 s deposit proof, 1,686.17 and 1,653.60 s for the private authorizations, 2,705.63 and 3,050.82 s for the settlements and 2,879.68 s for the withdrawal. the public control ID distinguishes the two composed settlements (`resolve.zkr`) from the other proofs (`join.zkr`). equal receipt size alone does not hide that difference.

## independent exit experiments

the [one-way trial](tests/rounds/channel.rs) makes eight successive payments to the same payee. a single complete claim covers them all. the [separate-lock trial](fixtures/independent.json) opens several channels in one transaction. a missing payee cannot hold up another. the [split trial](tests/rounds/fanout.rs) closes a different private ledger with an agreement over every destination. the [conditional trial](tests/rounds/swap.rs) exercises both redemption and refund of two linked bitcoin contracts.

the conditional exchange also tests a lost connection. the payer reopens the original authorization. the recipient can leave a [watcher](src/channel/swap.rs) the signed claim before funding the second leg. it can find the disclosure and return the exact transaction to relay without access to the wallet. the watcher can learn the two amounts, who gets paid on chain and the hash linking both contracts. the test uses a separate timeout history. a real disclosure cannot be made secret again.

the [shared funding trial](tests/rounds/shared.rs) uses the same [eight payment instructions](tests/rounds/eight) as the ordinary joint plan. each contributor locks principal plus a share of the common fees. the contributors can recover individually on timeout. after everyone signs, one payee can publish the shared spend and its own subgroup using a [watcher](src/channel/exit.rs). the remaining group can wait once the shared spend confirms. the private proofs stay with the participants. public replay verifies the bitcoin paths and amounts only.

these are alternative funding agreements. no experiment makes a private note in the ordinary joint round independently redeemable before authorization. a complete claim, the time left to confirm it, expiry recovery and the [backup assumptions](BOUNDARIES.md#earlier-exits-on-unmodified-bitcoin) matter more than the smallest fee.

### what if the payer leaves before the receiver checks the payment?

the [sealed invoice](REPRODUCING.md#what-if-the-sender-disconnects) gives the recipient all cumulative offers but asks for exactly one recipient signature. the [sample instructions](tests/rounds/offline.json) combine two payments into a 40,000 sat claim. the recipient checked both after the sender stopped. the [public blocks](fixtures/offline.json) show the combined payout and the payer’s 20,000 sat return.

| step | measured result on disconnected core 32.1 |
| --- | ---: |
| prepare and seal both offers after funding | 28.868 s, 801,128 bytes |
| decrypt and verify after the sender exited | 2.427 s |
| restore and check a signed claim without a node | 0.871 ms, 142-byte receipt and 1,696-byte encrypted package |
| funding | 1,120 vB, 2,240 sats |
| public claim | 246 vB, 494 sats |
| later spend | 1,077 vB, 2,154 sats |
| complete collection, including funding | 2,443 vB, 4,888 sats |
| alternative refund, including funding | 1,261 vB, 2,524 sats |

the recipient collected 37,846 sats after the personal spend. the other branch returned 60,210 sats to the sender at the first eligible block, 12 blocks after funding. replay checked both rollbacks. the offline recovery time covers reviewing the saved claim alone. the recipient still has to check the active branch, confirm before the refund and protect its separate payout key and one-use record. the channel itself uses conventional signatures.

on december 28 the one-time funding and collection signatures took 689.1 s and 509.4 s respectively. creating the recording took 1,303.758 s with a peak process RSS of 1,307,568 KiB. this linux run used an already built binary. replaying both public branches with the updated reader took 41.077 s and reached 56,104 KiB peak process RSS.

### what if the recipient may stay offline indefinitely?

a [one-use address](REPRODUCING.md#what-if-the-sender-disconnects) gives the recipient a confirmed bitcoin output. there is no channel, refund window or separate proof to retrieve. **each bitcoin amount is public.** an encrypted statement explains what one output pays for. its line items cannot be spent separately.

the [plan](tests/rounds/inbox.json) pays one person 80,000 sats and another 40,000 sats. the [public blocks](fixtures/inbox.json) show three equal outputs of 40,000 sats, change and three encrypted statements of 1,389 bytes each. the payment omits the grouping by person. the sender, the test plan and later spending can reveal it. in particular, confirming all three separate spends in the final block identifies the remaining change.

on december 28 both recipients came back after 24 empty blocks on disconnected core 32.1. they recovered from their own backups. the three separate spends and initial payment took **8,619 vB and 17,238 sats** in total. independent replay restored the original tip after disconnecting the collection block and then after removing the payment and all its successors. the recipients collected 113,538 sats.

| step | size | miner fees | time in the one-time signer |
| --- | ---: | ---: | ---: |
| payment with all statements | 5,388 vB | 10,776 sats | 886.1 s |
| three separate spends | 3,231 vB | 6,462 sats | 1,476.6 s, 152.5 s and 982.0 s |

the complete run took 3,548.305 s on linux with a peak process RSS of 59,092 KiB, excluding compilation. signing time varied widely. the full public replay, including a fresh node and both rollbacks, took 13.060 s with a peak process RSS of 58,824 KiB.

#### which blocks does a recipient need?

the [archive scan](examples/inbox-scan.rs) uses the confirmed prefix just before collection. it knows the payout scripts and validated checkpoints. all three policies read 126 headers and filters totaling 10,222 bytes before framing. one pass finds payouts and later spends. the second verifies the source coins. here the same payment block also spends the source, so both passes request it. the table counts the block bytes separately from the headers and filters.

| archive requests | block reads | block bytes | distinct blocks | block bytes with a cache | local scan |
| --- | ---: | ---: | ---: | ---: | ---: |
| one block at a time | 3 | 17,382 | 2 | 8,821 | 2.564 ms |
| pages of 16 blocks | 48 | 27,597 | 32 | 15,631 | 2.407 ms |
| read every block twice | 252 | 73,938 | 126 | 36,969 | 2.825 ms |

all policies recovered the same three unspent outputs and found none after collection. the full scan also requested exactly the same blocks in the same order for an unrelated script. selective requests tell a remote archive which blocks interested the client. a small page limits that disclosure to a range only when the entire page is fetched. none of these checks hides network timing.

these are single linux measurements on small synthetic regtest blocks with core stopped and the archive in memory. they exclude header and filter acquisition, checkpoint validation, statement decryption and signing. checking one script through local core RPC during replay took 764–765 ms. the [reader](src/inbox.rs) rejected a mismatched checkpoint before requesting any blocks and rejected both an incorrect response and a withheld funding block. [reproduce the scan](REPRODUCING.md#what-if-the-sender-disconnects)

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
