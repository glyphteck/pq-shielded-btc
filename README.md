# pq shielded btc

**if i pay you today, should i be able to follow your money tomorrow?**

bitcoin lets us transact without asking permission. a public record that lasts forever can also reveal who we work for, who we support and where we spend.

we want a bitcoin payment to be easy for anyone to verify, private to the people involved and safe to spend years later. the recipient should be able to leave, come back and spend their money without asking the sender for help.

## ordinary bitcoin

this repository includes a [full source fork of bitcoin core 32.1](BITCOIN.md) and a [bitcoin wallet sdk](l1/README.md) for rust and javascript. the node keeps bitcoin’s consensus and relay rules. it can run on its own. the wallet can discover payments through your node, sign locally, track confirmations and recover after a chain reorganization.

[build the node](BITCOIN.md#build-the-node) · [try the wallet offline](l1/WALLET.md) · [check them together](BITCOIN.md#check-interoperability)

the [shielded payment experiment](#what-can-stay-private) adds encrypted notes and proofs on top of ordinary bitcoin. a separate [research build](research/README.md) explores what changes when nodes enforce the proofs. **both experiments use disconnected regtest. use disposable keys and test coins.**

## what can stay private?

your wallet finds [encrypted notes](delivery/src/lib.rs) by scanning public data with your key. you can spend part of a payment, keep the change or combine it with another payment.

[proofs](src/clearing.rs) let anyone check that spending was authorized and the amounts balance. a unique marker lets wallets spot a second spend of the same note. neither check requires publishing the recipient or amount of an internal transfer.

deposits, withdrawals, fees and timing remain public. sometimes those clues alone give a payment away. [what each observer sees](BOUNDARIES.md#what-an-observer-sees)

## when is the money yours?

**without a soft fork**, wallets verify the proofs. you can spend a note again within a round. settlement still needs every funder’s signature on one bitcoin transaction. any funder can hold it up. once that transaction confirms, you control your own bitcoin output. [settlement and fees](RECEIPT.md)

**in the optional research build**, a modified bitcoin core checks a proof every time someone spends from a shared pool. you can return after being offline, recover your note from a backup and the chain, and withdraw without contacting the sender. you need current pool data, a prover and fees. [the proposed rule](research/PROTOCOL.md)

## why post-quantum?

someone can save encrypted payments today and try to read them years from now. the keys protecting savings may need to last even longer.

both experiments use ML-KEM for note encryption keys. the no-fork experiment combines one-time hash-based spending conditions with ECDSA. the research build uses SHRINCS signatures for personal coins. **neither build establishes anonymity or end-to-end post-quantum security.** [assumptions](BOUNDARIES.md#cryptographic-scope) · [research](RESEARCH.md)

## replay the public round

install [rust and cargo](https://rustup.rs/) and a C compiler. put the [included daemon](BITCOIN.md#build-the-node) or [upstream bitcoin core](https://bitcoincore.org/en/download/) on your path as `bitcoind`. then run

```sh
cargo run --release --locked -- replay fixtures/regtest.json
```

a temporary node imports the blocks. the reader checks the proofs and payouts without wallet keys. compare the result with the [published receipt](RECEIPT.md).

[try one shielded transfer](REPRODUCING.md#verify-a-single-transfer) · [create your own round](REPRODUCING.md#create-a-round) · [use the rust reader](REPRODUCING.md#use-the-reader-in-another-wallet) · [run the research build](research/README.md) · [compare the bitcoin rules](CONSENSUS.md)

the [standalone reader](reader/README.md) also checks the receipt against the wallet sdk’s block parser. it needs no private keys and generates no new proofs.

## build with us

try a different payment history, check the receipt with your own bitcoin reader or help reduce the cost of independent recovery. [contributions](CONTRIBUTING.md) are welcome. please [report security concerns privately](SECURITY.md).

[Apache License 2.0](LICENSE) · [bitcoin core license](bitcoin/COPYING) · [notices](NOTICE) · [credits](CONTRIBUTING.md#credits)
