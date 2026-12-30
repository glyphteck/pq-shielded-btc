# pq shielded btc

**if i pay you today, should i be able to follow your money tomorrow?**

bitcoin lets two people transact without asking permission. the public record can also reveal who they work for, who they support and where they spend. that record may outlast the cryptography protecting their keys.

we want people to be able to verify bitcoin for themselves, keep their payment history private and spend their savings years later. this project explores how far we can get with today's bitcoin rules and what a change to those rules could buy.

[replay a payment](#replay-the-public-round) · [ordinary node and wallet](#ordinary-bitcoin) · [compare costs and exits](COMPARISON.md) · [explore the research](RESEARCH.md) · [code map](AGENTS.md)

**use disposable keys and disconnected regtest for evaluation.** the ordinary wallet can sign real transactions. read the [security boundaries](BOUNDARIES.md) before choosing an example.

## what can stay private?

inside a shielded round, a payment creates [encrypted notes](delivery/src/lib.rs). the recipient finds them locally, can combine two of them and can pay someone else before the round closes. a transfer has two encrypted outputs. they can represent a payment and change or payments to two different people.

a public [proof](src/clearing.rs) lets other wallets check authorization, conservation of value and one-time use without a list of senders, recipients and amounts for the internal payments. wallets combine many transfers and withdrawals into a few proofs. in a full round the [bitcoin transactions](src/witness.rs) carry the entire encrypted history, including those proofs. holders can give a scanner [read access](BOUNDARIES.md#incoming-history) without permission to spend.

**the edges are public.** bitcoin shows deposits, payouts, fees and timing. even equal amounts can stand out if one withdrawal spends a different number of notes. a wallet can [require matching events](BOUNDARIES.md#matching-public-events) before it signs. one person can own several of those events. the local demonstration runs all wallets on one machine whose operator can see the inputs.

## when is the money yours?

**on ordinary bitcoin**, wallets check the proofs. each funder must sign the same transaction paying out the round. until then a recipient holds a conditional claim. [each wallet](REPRODUCING.md#private-orders) can cap the amount and time it will risk and require matching payouts beyond its own. with the [complete signed package](BOUNDARIES.md#bitcoin-ownership), a holder can relay the transactions independently if the funding still stands. after confirmation each recipient controls one or more separate bitcoin outputs.

**what if the sender disappears?** a [prefunded channel](src/channel/offline.rs) lets the sender deliver several private payments together and disconnect. the recipient checks each one, keeps a signed close and must confirm it before the refund deadline. a [pre-signed split](src/channel/fanout.rs) gives several recipients separate paths to their payouts. both use conventional signatures while funds are locked. see the [local invoice walkthrough](INVOICE.md) for the payer and payee roles on disconnected regtest. the [portable wallet](l1/README.md#review-an-invoice-offline) can inspect the invoice before any funding decision.

**what if everyone goes offline?** a sender can pay [one-use bitcoin addresses](src/inbox.rs) directly. each recipient can find and spend their own outputs later, with no refund deadline. the sender can split different totals across equal-sized payments and encrypts the breakdown for each output. **each bitcoin amount is public.** the transaction omits the grouping by recipient. timing, change and later spends can still give it away. [try both cases](REPRODUCING.md#what-if-the-sender-disconnects) · [compare the backups](BOUNDARIES.md#earlier-exits-on-unmodified-bitcoin)

**in the optional research build**, a modified bitcoin core verifies private payments against a shared bitcoin balance. a sender can pay [offline recipients](research/README.md#independent-payments) directly or leave a sealed authorization they can settle later. after confirmation the recipient can recover from a seed and validated blocks, then prove a withdrawal alone. deposits and withdrawals are public. each update still spends one shared output. [replay the payments](research/README.md#check-an-existing-payment) on disconnected regtest or [read the proposed rule](research/PROTOCOL.md).

## why post-quantum?

someone can save encrypted payments now and try to read them years from now. the stock round and research pool use ML-KEM-768 for note delivery. the stock round combines one-time hash-based spending conditions with ordinary ECDSA checks. the research build uses SHRINCS for personal coins. **neither demonstrates end-to-end post-quantum security or anonymity.** [assumptions](BOUNDARIES.md#cryptographic-scope) · [prior work](RESEARCH.md)

## replay the public round

from the repository root, start with the [independent reader](examples/budget.py). it uses python 3.12 or later and bitcoin core’s bundled parser. it checks the recorded block links and witness commitments, counts payments and matches withdrawals to bitcoin outputs. it skips signature and proof verification.

```sh
python3 -IB examples/budget.py --round fixtures/regtest.json
```

look for **3 funders, 5 transfers and 4 exits**. the [recorded totals](RECEIPT.md#reproduce-the-receipt) include a separate cancellation. this step needs no daemon, rust build or wallet.

for full replay, install [rust and cargo](https://rustup.rs/) and a C compiler. put the [included daemon](BITCOIN.md#build-the-node) or [upstream bitcoin core](https://bitcoincore.org/en/download/) on your path as `bitcoind`.

```sh
cargo run --release --locked -- replay fixtures/regtest.json
```

a temporary disconnected node imports the blocks. the reader verifies the existing proofs, bitcoin fees and payouts without wallet keys or new proof generation. [the standalone reader](reader/README.md) also reconciles the results with the l1 parser.

with the same daemon on your path, compare recorded publication strategies. the second command only [quotes a plan](REPRODUCING.md#check-fees-before-proving) and works without a daemon.

```sh
cargo run --release --locked --example compare
cargo run --release --locked -- alternatives tests/rounds/eight
```

the [comparison](COMPARISON.md) keeps publication separate from real funding and withdrawal. it also shows how much information a wallet would have to recover elsewhere if only a commitment were published.

for a smaller first step, [check a public signet transaction offline](INDEX.md#read-a-public-signet-transaction) or [estimate fees](REPRODUCING.md#check-fees-before-proving).

[write a payment plan](REPRODUCING.md#write-a-payment-plan) · [verify one payment receipt](INDEX.md#verify-a-shielded-round-without-proving) · [use the rust reader](reader/README.md) · [try the research build](research/README.md) · [compare the rules](CONSENSUS.md)

## ordinary bitcoin

the repository also contains a [full source fork of bitcoin core 32.1](BITCOIN.md) and a [bitcoin wallet sdk](l1/README.md) for rust and javascript. the normal node keeps bitcoin's consensus and relay rules. the wallet can discover payments through your node, sign locally, track confirmations and recover after a chain reorganization. the [single-deposit escrow](BOUNDARIES.md#l1-wallet-and-escrow) requires a participating account host and runs only on regtest. experimental shielded rules stay separate.

[build the node](BITCOIN.md#build-the-node) · [try the wallet offline](l1/WALLET.md) · [check them together](BITCOIN.md#check-interoperability)

## build with us

try a different payment history, check the receipt with your own bitcoin reader or help [reduce fees and improve recovery](DESIGN.md). use the [code map](AGENTS.md#choose-the-project) to find the owner and [focused checks](CONTRIBUTING.md#local-checks) for each workspace. [contributions](CONTRIBUTING.md) are welcome. please [report security concerns privately](SECURITY.md).

[Apache License 2.0](LICENSE) · [bitcoin core license](bitcoin/COPYING) · [notices](NOTICE) · [credits](CONTRIBUTING.md#credits)
