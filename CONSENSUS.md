# how much needs to change in bitcoin?

**the reason to change consensus here is independent withdrawal.** in the shared round on stock bitcoin each funder must authorize the final payout. for a shared pool to pay a recipient on its own proof, bitcoin must also enforce what the proof says about the actual spend, including how much remains for everyone else.

## what changes in the research build?

the [build script](research/run.py) starts from [SHRINCSnet’s fork of bitcoin core 32.99 with Hashstone](research/README.md#source-and-patch) and applies a [local proof patch](research/patches/transaction-proof.patch). this produces a separate bitcoin core executable restricted to disconnected regtest. it implements two spending rules.

1. **personal bitcoin.** a [P2MR](https://bips.dev/360/) output has one [Hashstone](https://github.com/bitcoin-hashstone/bitcoin/pull/7) tapscript leaf. a [SHRINCS signature](research/src/p2mr.rs) authorizes the spend. only the key owner signs a personal payout collection. see the [signet examples](research/README.md#shrincsnet-interoperability).
2. **shared bitcoin.** a local witness v3 program commits to a program image and its state. the node reconstructs a [public statement](research/PROTOCOL.md#public-journal) from the actual transaction, previous coins and committed state. one proof shows the program approved that transition. the ordinary bitcoin UTXO set orders updates. there is no list of approved applications or note database in the node.

the local patch adds 48 lines and removes three across nine core files. the [rust verifier](research/verifier/Cargo.toml) adds a substantial dependency. any deployment would need agreement on encoding, resource limits, verification semantics, policy and activation. **the witness version and budgets are local experimental choices. never send funds to them on bitcoin.**

the conceptual minimum for shared state in this design is a transaction-bound authorization rule. a general proof program could also authorize single owners. using a dedicated signature for frequent personal spends keeps that operation smaller. the implemented combination makes no claim to be a minimal soft fork. one node handles the original pool, a [two-recipient claim program](research/payments/src/split.rs) and the [rolling application](research/PROTOCOL.md#spending-from-an-earlier-root). the application commits to a compact history of accepted roots and checks spent markers in the current state. a single live UTXO still orders payments.

**which node accepts the new proof?** the research verifier now admits the SDK's resolved composition control ID alongside the original join. both require the exact successful unconditional claim. this is a change to the experimental node’s verification rules, even though the C++ patch is unchanged. a research binary built with the earlier verifier cannot replay the new composed spends. the stock daemon is unaffected.

## how close without a fork?

| property | [stock round](RECEIPT.md) | [research round](research/README.md) |
| --- | --- | --- |
| who holds principal? | individual funders until the joint payment confirms | one state output backs the pool until withdrawal |
| who checks transfers? | wallets and public readers | each upgraded node verifies the program proof |
| what if a funder leaves? | before signing, the payment can stall. a holder of the complete signed package can relay it without the funders if its inputs remain available | a recipient can submit its own proof against current state |
| what becomes public? | funding paths, proof records, final payouts and later spends | each state update, commitments, spend markers, pool balance, deposits and withdrawals |
| what does a returning wallet need? | blocks, note seed, one-time keys and retained signing records | blocks, a 32-byte seed and the agreed program. a new proof needs access to a prover |
| personal spend | one-time [PQSB](BOUNDARIES.md#cryptographic-scope) script with ECDSA checks | stateless SHRINCS in the pool. [separate stateful control](research/src/p2mr/comparison.rs) |

stock publication commits each [piece of the payment history](REPRODUCING.md#stock-publication) to a native P2WSH or taproot data output. a conforming reveal publishes the bytes in the witness. wallets require the full script and [opening](src/witness/program.rs). [bip 141](https://bips.dev/141/) counts that payload at one weight unit per byte. parents, reserve inputs and deposit and settlement markers have their own costs. each transaction still has to meet the [standard weight limit](bitcoin/src/policy/policy.h) and local [relay policy](https://bitcoincore.org/en/releases/30.0/). mining one transaction per block is a test schedule.

## stock policy and block acceptance

use an unmodified `bitcoind` on your path. from the project root this [reader](regtest/examples/stock-policy.rs) starts a fresh, disconnected stock node for each file. before importing each block it asks `testmempoolaccept` about that block's original non-coinbase transaction. it then submits the mined block and reads the complete chain back byte for byte. this command requires neither the patched node nor a prover.

```sh
cargo run --release --locked -p glyphteck-regtest --example stock-policy -- \
  fixtures/regtest.json research/fixtures/funded-regtest.json
```

the table records the results of replaying the public fixtures on a disconnected stock node.

| core 32.1, standard policy | would admit to mempool | accepted mined blocks |
| --- | ---: | ---: |
| [stock payments](RECEIPT.md) | 22 of 22 | 126 of 126 |
| research payments | 0 of 18 | 123 of 123 |

all 18 research spends returned `bad-txns-nonstandard-inputs`. [stock policy](https://github.com/bitcoin/bitcoin/blob/v32.1/src/policy/policy.cpp#L234) discourages spending unknown witness programs. [segwit](https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki#witness-program) leaves room to add spending restrictions later. old nodes can accept these mined blocks without knowing the proposed rule. they enforce **neither the new signature nor the proof** on those coins. the research node checks both and has corresponding local policy changes.

this checks compatibility on two specific valid histories. it cannot establish compatibility for all blocks, real-world propagation, network support or activation. the stock recording in this table uses P2WSH throughout. the [other carriers](COMPARISON.md) have separate measurements. installing just the research wallet on today's bitcoin network would leave the proposed output unprotected.

## does this use PIPEs?

no. the [shielded bitcoin paper](https://eprint.iacr.org/2026/2749) describes private transfers using encrypted notes, public spend markers and proofs. the [authors distinguish](https://delvingbitcoin.org/t/shielded-bitcoin-private-transfers-on-the-bitcoin-l1/2912/1) those transfers from the mechanism that brings bitcoin into and out of the system.

[bitcoin PIPEs v2](https://eprint.iacr.org/2026/186) proposes using witness encryption to make access to a bitcoin signing key depend on satisfying a condition. bitcoin would see a standard schnorr signature. that proposal alone would leave an elliptic-curve signature in the spending path.

our stock wallets can spend pending notes again inside the round. each funder must sign a joint transaction paying the final balances on bitcoin. a wallet that receives the complete package can try to confirm it independently. the research build enforces the shared program directly. [related work](RESEARCH.md#comparing-private-payments) compares the assumptions.

bitcoin nodes also have local relay limits. bitcoin core [introduced cluster policy in 31.0](https://bitcoincore.org/en/releases/31.0/). connecting otherwise independent unconfirmed parents through one payout can put their data transactions in the same cluster. [our scheduler](src/joint/schedule.rs) reads the node’s settings, counts connected transactions once and stages the work across blocks if necessary. a different relay schedule leaves the signed agreement and consensus rules intact.

[earlier exits](BOUNDARIES.md#earlier-exits-on-unmodified-bitcoin) are possible with existing bitcoin scripts when the users agree a specific payout in advance. check the locked capacity, signature rules, remaining time to confirm and what happens if a signer stops before reaching agreement. none of these contracts can take an arbitrary new private ledger state and release that balance on demand.

## why these rules?

a proof verifier must know **what was proved**. checking some valid execution is insufficient if a spender can choose a different payout transaction. the [2023 OP_ZKP discussion](https://www.mail-archive.com/bitcoin-dev%40lists.linuxfoundation.org/msg12601.html) already proposed using a transaction hash as a public input. the [OP_STARK_VERIFY draft](https://delvingbitcoin.org/t/proposal-op-stark-verify-native-stark-proof-verification-in-bitcoin-script/2056/1) instead describes a Stone verifier that leaves the connection to the transaction to the surrounding script. this prototype uses a RISC Zero execution proof with an explicit transaction binding. it implements neither opcode.

| candidate | what it provides | remaining requirement for this experiment |
| --- | --- | --- |
| [P2MR](https://bips.dev/360/) | removes taproot's elliptic-curve key path | private authorization and enforcement of the next pool state |
| a new post-quantum signature | authorizes a spend by a key holder | a shared balance still needs rules for individual claims, conservation and withdrawals |
| [CTV](https://bips.dev/119/) | precommits to transaction templates, including the outputs hash | later payees and values are chosen privately after funding |
| [CCV](https://bips.dev/443/) | constrains contracts, amounts and state commitments | checking the private transition that connects the commitments |
| [CAT in tapscript](https://bips.dev/347/) | concatenates byte strings for more expressive scripts | a practical verifier and transaction binding within limits, plus [taproot's key path](https://bips.dev/341/) remains |

## cost of entry

the [stock receipt](RECEIPT.md) covers two payment windows and a complete close. the [research receipt](research/README.md#recorded-round) includes private payments, two public withdrawals from a continuing pool and a separate two-recipient program. compare equivalent work before claiming a cost advantage.

proof carrier pricing, proof size and withdrawal rules are independent variables. a different pricing rule can reduce a fee without changing spending authority. a transaction-bound verifier can change spending authority even if fees rise.

## what this establishes

- **spending authority.** the research coinbase outputs and collections use a single SHRINCS leaf, with no elliptic-curve spending key on this particular route. existing bitcoin would still have to meet its existing spending conditions to migrate.
- **cryptographic scope.** see [the signing, delivery and proof components](BOUNDARIES.md#cryptographic-scope). each has separate assumptions. neither round establishes end-to-end post-quantum security.
- **privacy.** wallets choose intermediate values. the example defines who trades, and final bitcoin payouts remain public. [observer visibility](BOUNDARIES.md#what-an-observer-sees) includes the operator and host.
- **availability.** the [authenticated index](research/payments/src/index.rs) lets the wallet prove selected paths. rebuilding the index still needs history. two claims can compete for one state output. a later spender may need to generate another proof. storage growth, throughput and confirmation under contention remain open.
