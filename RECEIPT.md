# stock bitcoin core receipt

**eight private transfers settled into six public outputs.** four funders put in 18,000,000 test sats of principal. at height 128 one transaction paid the six owners 3,000,000 sats each. publication and settlement cost **3,181,452 miner sats and 20,000 publisher sats**. that is 17.79% of the principal before funding and collection.

the private transfers depend on all four funders completing settlement. this is a fixed regtest workload. the [visibility and recovery limits](BOUNDARIES.md) apply even if every number below matches.

## reproduce the receipt

see the [prerequisites](README.md#replay-the-public-round) and run these commands from the root of the repository.

```sh
cargo run --release --locked -- replay fixtures/regtest.json
cargo run --release --locked --example receipt -- fixtures/regtest.json > receipt.json
```

| public check | value |
| --- | --- |
| [fixture](fixtures/regtest.json) SHA-256 | `2f07850a9f5ce7308223012d43274cb17788b0035dc1e3ade229fb7d978406a7` |
| block 138 | `47452b2b050cb9ec9957f723714fb3d87c0ca73bf1ed5c298ebacf1c0e241dd5` |
| note root | `b0572273a8147ce181757df786b661f92fd54ad5d5c88cb8ddf7160d8477f840` |
| [transcript digest](REPRODUCING.md#stock-publication) | `c74d1f26a55370fc31e407f1ad7a5b2c4ce8b2dffded88cad3e463e1bd9c9ce8` |
| joint txid at 128 | `441ef35462943d8323c0183dc79d240fcb7175c44b3e9f6e68e2aa205f465e3d` |
| commitment and spend-marker counts | 20 each |
| unspent outputs | 16 holding 24,996,727,834 sats |
| outstanding notes and reserve coins | 0 each |

## what bitcoin confirmed

| heights | stage | vB | miner sats paid | sats at 2 per vB |
| --- | --- | ---: | ---: | ---: |
| 106–109 | four participating deposits | 26,808 | 53,616 | 53,616 |
| 110–111 | fifth deposit and cancellation | 7,779 | 15,558 | 15,558 |
| 112–127 | sixteen proof carriers | 1,586,316 | 3,172,632 | 3,172,632 |
| 128 | joint bitcoin transaction | 4,409 | 8,820 | 8,818 |
| 129–134 | six owners spend their withdrawals | 6,462 | 12,924 | 12,924 |
| 135–138 | publisher spends four service payments | 4,308 | 8,616 | 8,616 |
| **all** | **33 transactions** | **1,636,082** | **3,272,166** | **3,272,164** |

start with the first five coinbase outputs of 5,000,000,000 sats each. the 16 remaining outputs consist of five funding changes, the cancellation refund, six collected withdrawals and four collected service payments. their sum plus miner fees equals 25,000,000,000 sats. later coinbase rewards go to unspendable scripts. [check the numbers without a node](tests/settlement.rs).

## who paid for publication

each active deposit put 5,300,363 sats under a one-time script. the first publication spend reserved 4,502,205 sats, enough for the principal and a 2,205-sat share of the joint fee. the four carrier spends cost 793,158 sats per payer. each payer's fourth transaction also paid a 5,000-sat service output. after collecting those outputs the publisher retained 11,384 sats. the [fee calculation](REPRODUCING.md#bitcoin-authorization) reserves space for a maximum-size witness.

heights 112–128 used 1,590,725 vB. the 22 pushes across the full round carried 1,596,480 bytes. five deposits and one settlement commitment account for six of those pushes. the other sixteen each contain a 38-byte header and 98,000 bytes of the transcript.

| transcript record | envelope bytes | proof bytes |
| --- | ---: | ---: |
| four private payments · layer 1 | 432,139 | 387,468 |
| four private payments · layer 2 | 433,259 | 388,588 |
| withdrawal 1 | 101,280 | 101,121 |
| withdrawal 2 | 100,512 | 100,353 |
| withdrawal 3 | 100,320 | 100,161 |
| withdrawal 4 | 99,360 | 99,201 |
| withdrawal 5 | 98,016 | 97,857 |
| withdrawal 6 | 100,896 | 100,737 |
| **total** | **1,465,782** | **1,375,486** |

the eight length fields add 32 bytes. 102,186 zero bytes complete the 1,568,000-byte transcript. the whole transcript is posted even if the final payout stalls. individual envelope lengths are public.

## recovery and withdrawals

the cancelling funder closed its wallet after signing, recovered the same cancellation and received 4,999,984,442 sats including its deposit change. no cancelled note entered the payment round.

after publication, removing block 128 alone restored all four reserves. the reader refused to count the proposed withdrawals as settled. after restoration a fresh node imported the first 128 blocks. the two new recipients reopened and signed first, while the funders and publisher were offline. all six owners recovered two receipts each. the new recipients also checked their 512-byte and 4,096-byte attachments.

the six independent transactions at heights 129–134 spend outputs 0–5 in order. each owner received 2,997,846 sats after its collection fee. the publisher then spent its four outputs. detaching the last 27 blocks restored the four active deposits. restoring those blocks restored the same final accounting.

public replay checks the confirmed records. the restart, private decryption and rollback observations come from [fresh creation](src/carrier.rs).

## timing for this run

the run resumed twice, after joint drafts 2 and 9. using the same path preserved the five deposits, cancellation, proofs, sixteen publication spends and completed draft decisions. the original proof work took 7.35 and 7.65 seconds for the local payments, 130.40 and 115.49 seconds for aggregation, and 89.67 seconds for the six withdrawal proofs. these timings add up to 350.56 seconds of proof work.

the four payers agreed on draft 20. joint preparation through the last completed draft in each run took 5,051.6 seconds in total. that excludes pauses and partially completed attempts at interruption. the last invocation took 4,636.66 seconds before replay. this overlaps the draft timing and includes recovery and collection. signing time depends on the particular keys and transactions. [public replay](REPRODUCING.md) requires no signing or proving. these timings on an 8 gb apple silicon mac give no latency guarantee.
