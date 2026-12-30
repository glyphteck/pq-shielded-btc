# what stock bitcoin confirmed

**five private transfers ended in four public withdrawals.** three funders committed 3,000,000 test sats of principal. one transaction paid 750,000 sats to each of four recipients. the recipients collected their own outputs before the publisher came back online.

this [specific plan](tests/rounds/batch) tests settlement and recovery. equal payouts make the accounting easy to check. deposits and withdrawals remain public. a funder can still prevent settlement by withholding a signature. see [who can spend](BOUNDARIES.md#bitcoin-ownership).

## reproduce the receipt

for a quick comparison, use the [python reader](examples/budget.py) on the [public recording](fixtures/regtest.json). compare the file digest, tip, transaction ids, transcript digest, output count and balances with the receipt below. checking a recording for internal consistency does not authenticate its source or establish a valid proof.

```sh
python3 -IB examples/budget.py --round fixtures/regtest.json
```

for full replay, use the [stock prerequisites](README.md#replay-the-public-round) and put [bitcoin core](BITCOIN.md#build-the-node) on the path. the shell redirection below replaces `receipt.json`. use a new filename to keep an earlier result. these commands import the recording into a temporary disconnected node and check the existing proofs. no wallet data or proof generation is required.

```sh
cargo run --release --locked -- replay fixtures/regtest.json
cargo run --release --locked --example receipt -- fixtures/regtest.json > receipt.json
```

| public check | value |
| --- | --- |
| recording SHA-256 | `f5b5a8443a2c210dc20abaa24ffbdb46ddd9005304ab59557a5d54c6d8622069` |
| tip at height 126 | `61dee7f5a8e7344bcf8af3085fdac70c61f6052ea69219722d36e999b241f70f` |
| [transcript digest](REPRODUCING.md#stock-publication) | `cfa09cab274244f378a0555d863f1a052e8b203d0af61b55995373b56d97b13a` |
| joint txid at height 119 | `b2634b29182d6101bd811c1a77b8b4cde8a99ee6fe313e3a8ab737acbc4daca0` |
| joint witness txid | `7ba8a6672414e0aa67e52c27ac14064127f75f3d7d6e30f350393da420642a29` |
| note root | `afa25b2c9c43742eb4caf14def24b1a7515fe53a78ae2ae0e57488e34faab98f` |
| commitments and spend markers | 13 each |
| unspent outputs | 12 holding 19,999,622,017 sats |
| outstanding notes and reserves | 0 each |

the [public counts](BOUNDARIES.md#matching-public-events) are `deposits [3]`, `transfers [[3], [2]]` and `withdrawals [4]`. the refunded coin is outside the active group. all four withdrawals spend two notes each.

a [light client](INDEX.md#verify-a-shielded-round-without-proving) verified this payment against the tip above. [stock core 32.1](CONSENSUS.md) admitted all 22 spends under its local policy and accepted all 126 mined blocks. a receipt confers no ownership.

## what each step cost

the miner received **377,983 sats** for all 22 transactions. publishing the complete history and settling the payouts accounted for 341,967 sats. the publisher received a further 15,000 sats from the funders. the miner total already includes the fees for collecting this service income. the publisher retained 8,538 sats. participants paid **386,521 sats** in total costs, counting all miner fees and the publisher's net income once.

the [public reader](examples/budget.py) traces the unused deposit at height 108 to its own refund at height 109. those two transactions cost 6,850 sats. excluding that separate exercise leaves **379,671 sats** for the active round, including all four payout collections. the quote and the table below include the cancellation.

| heights | stage | vB | miner sats |
| --- | --- | ---: | ---: |
| 105–107 | three participating deposits | 7,044 | 14,088 |
| 108–109 | separate deposit and cancellation | 3,425 | 6,850 |
| 110–112 | three parents committing the history | 10,584 | 21,168 |
| 113–118 | six witness reveals | 157,098 | 314,196 |
| 119 | joint payout | 3,300 | 6,603 |
| 120–123 | four recipients collect | 4,308 | 8,616 |
| 124–126 | publisher collects three fees | 3,231 | 6,462 |
| **all** | **22 transactions** | **188,990** | **377,983** |

the quote uses 2 sats/vB. each joint input pays the same rounded fee share, with a conservative witness size. that adds three sats over the measured size at that rate. each recipient kept 747,846 sats after collection. the publisher kept 8,538 sats net.

the first four coinbases funded 20,000,000,000 sats. four change outputs, one cancellation refund, four collected withdrawals and three collected fees account for the remaining value. add the miner fees to recover the starting total. later coinbase rewards use unspendable outputs. [independent accounting checks](tests/settlement.rs)

## what the reader verified

the wallets spent three notes in the first window and two in the second. each payment created two new encrypted notes. four two-input withdrawals then consumed the eight remaining notes in one proof.

| group | real spends | envelope bytes | proof bytes |
| --- | ---: | ---: | ---: |
| first payment window | 3 | 135,327 | 127,932 |
| second payment window | 2 | 142,539 | 137,596 |
| withdrawals | 4 | 128,459 | 127,932 |
| **total** | **9** | **406,325** | **393,460** |

the three length prefixes bring the used space to 406,337 bytes. the plan reserved 588,000 bytes across 168 pieces, leaving 181,663 padding bytes. the [witness reader](src/witness.rs) reconstructs every piece from a bitcoin outpoint. the 11 data outputs separately carry four deposit messages, six reveal markers and one settlement commitment.

**a smaller quote is a projection.** 39 pieces per funder would have held these particular bytes in 409,500 bytes. with other costs held constant, the [calculator](examples/budget.py) estimates 235,812 sats for publication and 278,431 miner sats overall. the recorded funders paid for 56 pieces each. changing the budget requires a new funding agreement, proofs and signatures.

## what recovery demonstrated

the three funders reached a common draft on attempt 15 after 3,762 seconds. all four wallets saved the complete signed package. one holder restored the payment on a fresh disconnected node. the wallets recovered all four withdrawals and spent them independently. undoing the last 17 blocks removed the publication, settlement and collections, then restoring those blocks restored the same tip.

the [recovery checks](tests/rounds/settlement_handoff.rs) replayed this same round on stock core 32.1. a holder with the signed package and an empty mempool relayed seven transactions in one block and the remaining three in the next. with parents already in the mempool, the node admitted three missing reveals immediately and three after confirmation. the wallet checks which transactions are already present before each step. local relay limits and competing transactions can change this schedule.

the payout and the last data can confirm at different heights. in one replay, a third party claimed a data reward and the payout confirmed while some data was missing. the holder reconstructed the missing reveals. the reader credited the [payment history](INDEX.md) only once every part was confirmed. removing the last required block removed that credit again. a holder who had lost the last handoff also recovered the approved payout from the node without contacting the funders.

the [returning funder test](tests/rounds/signet.rs) also passed on two disconnected stock nodes. one confirmed a direct refund of the deposit. the other confirmed the previously signed parent and a refund from its reserve. both cases ended **before** the funder committed the reserve key to settlement. [run the recovery checks](CONTRIBUTING.md#local-checks)

**before the common draft.** the [preparation tests](tests/rounds/contributions.rs) used the public inputs to exercise a lost coordinator, a rejected attempt and a refund interrupted after recording its intent. a wallet with its completed review and a saved successful attempt could recover its exact input. the tests used the original signature bytes to reproduce the handoff. they did not create a second payment.

the original round took about 2 hours 20 minutes to create on a four-core cloud worker. finding a common draft and signing individual spends dominated this run. timings vary substantially. checking the public recording skips that work.

## several receipts to one wallet

a [second recording](fixtures/receipts.json) follows [five dependent transfers](tests/rounds/receipts) between two wallets. one participant funded 1,200,000 sats. the other spent an incoming note before settlement and later collected two outputs. the settlement paid three equal outputs of 400,000 sats. this is an example of why **three equal payouts do not establish three different owners**. the public transfers form five separate windows of one.

| stage | transactions | miner sats |
| --- | ---: | ---: |
| deposit | 1 | 4,696 |
| publication parent | 1 | 2,498 |
| reveals | 4 | 660,168 |
| payout | 1 | 2,422 |
| independent collections | 3 | 6,462 |
| **total** | **10** | **676,246** |

the direct taproot recording used 338,123 vB across 111 blocks. both wallets reopened their stored notes and attachments. the runner detached and restored nine blocks. this round published a separately proved history for each dependency. the [payment window measurements](#publication-benchmarks) below use independent transfers.

the five transfer proofs used 479,045 bytes. one proof covered the three withdrawals in 102,767 bytes. envelope data and proofs occupied 589,222 bytes in all. six lengths added 24 bytes. the plan reserved 1,310,720 bytes, leaving **721,474 bytes of padding**. the cost of that unused space is included above. a smaller reservation priced against the same payload would cost 313,030 sats. that is a quote. it would require a new round to measure.

| public check | value |
| --- | --- |
| recording SHA-256 | `60f801fe1bb3cc05db6ffb3e02306eea79dc1d3c0b4af32d5e9ae8aaaa959d97` |
| settlement at height 108 | `0db1c71ab2b04b04369d541d944d59f154b7c1037529bc7b53a6432208812222` |
| joint witness txid | `6d3e2b3ffebd1ed1895c4e1748e722b0515da845226bc2e33c697c6919ce7dc7` |
| transcript digest | `ccbf3cb721905ceb65e3b65e3c966f6c5ab6d0a88731880e0915bba35e2b5b36` |
| unspent outputs | 4 holding 4,999,323,754 sats |
| tip at height 111 | `3d464837b1bae53a53ba6001cd8929a8572af514c203a82e35b56f4122399e8a` |
| note root | `e73ea1640bb994d84ba122006f5814f8fe735d07f6d9f5a757e3a7c9d648753b` |

```sh
cargo run --release --locked -- replay fixtures/receipts.json
python3 -B examples/budget.py --round fixtures/receipts.json
```

the recording SHA-256 is `60f801fe1bb3cc05db6ffb3e02306eea79dc1d3c0b4af32d5e9ae8aaaa959d97`.

## publication benchmarks

the original balanced measurements isolate the bitcoin cost of publishing a single payment window. the initial note balances are synthetic. the private transfers, ciphertexts, aggregate proof and bitcoin transactions are real regtest data. each measurement uses a mature test coin to pay for one parent and the witness reveals. deposits, settlement signatures, withdrawals and collections are outside this comparison.

| what the block reader found | [8 transfers](fixtures/transfers-8.json) | [16 transfers](fixtures/transfers-16.json) |
| --- | ---: | ---: |
| aggregate proof bytes | 128,892 | 128,892 |
| encrypted delivery bytes | 18,688 | 37,376 |
| complete envelope bytes | 148,547 | 168,163 |
| framed window bytes | 148,551 | 168,167 |
| published bytes including padding | 150,500 | 171,500 |
| parent vB | 2,969 | 3,227 |
| reveal vB | 40,237 | 45,835 |
| total publication vB | 43,206 | 49,062 |
| **vB per transfer** | 5,400.75 | 3,066.375 |
| miner sats | 86,412 | 98,124 |
| publisher sats | 5,000 | 5,000 |

each additional transfer carries two 1,168-byte encrypted messages. the group shares a single proof. a dependent payment still needs another window. these figures assume simultaneous independent sends and enough participants to fill the group.

[77ph’s eight-payment experiment](https://github.com/77ph/shielded-bitcoin/blob/f35d6be559f6b3472553459113b7617c82079b4c/docs/POST-QUANTUM.md#L2332-L2356) reported 4,615–4,705 vB per transfer on a modified node using Plonky2, P2MR and SHRINCS. it also carried sixteen mints. in the original eight-payment measurement above the framed window alone weighs 37,137.75 vB at witness rates. the signed transactions add 6,068.25 vB. removing all of that overhead would still leave more than 4,615 vB per transfer.

the [compact proof](fixtures/compact-transfers-8.json) reduces 128,892 proof bytes to 101,031 in a fresh eight-transfer window. both carry sixteen full encrypted notes. the [controlled comparisons](COMPARISON.md) price a carrier change using exactly the same proof and ciphertexts. compare published opening credits and backed transactions separately.

[replay the measurements](tests/rounds/measurement.rs) on stock core or check the sizes and fees with the separate [python reader](examples/budget.py). neither command generates proofs.

```sh
cargo run --release --locked --example compare
python3 -B examples/budget.py
```

the hashes below identify the original balanced P2WSH measurements.

| transfers | file SHA-256 | note root |
| ---: | --- | --- |
| 8 | `c2eb78b6e2b0b8384ac4aac4fc30869b0b6d60d30ea09c2a22d4084f2f9ad9ed` | `8bac8c8f1d30d7d7b2fb9d92a42c72ab7d52790532cc6296c5b0528bca597cbb` |
| 16 | `bd8076c19d4987078ca0a2c4fd8cc27ef9464cf1a3cb52079e9ad6dbc9ce115d` | `2778a26228c03fb0ae979024d594af33faa7b10a5ff0c93cfd5632adf24b648a` |

[recovery instructions](INDEX.md#recovery-and-collection) · [stock and research rules](CONSENSUS.md) · [what observers learn](BOUNDARIES.md#what-an-observer-sees)
