# working on pq shielded btc

read [the overview](README.md) and [what each component verifies](BOUNDARIES.md) before editing. run commands from the repository root unless a guide says otherwise. inspect `git status --short --branch` and `git diff` before changing shared files.

**use public fixtures, disposable keys and disconnected regtest only.** keep peer networking off. never open a personal wallet, send funds or submit reports automatically. [private reporting](SECURITY.md) covers security concerns.

## choose the project

| working on | first stop | smallest example or check |
| --- | --- | --- |
| ordinary bitcoin node | [fork and upstream delta](BITCOIN.md#upstream-provenance-and-updates), [local integration](bitcoin/contrib/glyphteck/) | [build and check the node](BITCOIN.md#build-the-node) |
| l1 wallet, providers, inscriptions or escrow | [native wallet](l1/WALLET.md), [javascript hosts](l1/js/README.md), [escrow](BOUNDARIES.md#l1-wallet-and-escrow) | [offline payment](l1/examples/payment.rs), [wallet checks](CONTRIBUTING.md#ordinary-bitcoin-checks) |
| local regtest invoices | [payer and payee](INVOICE.md), [role commands](src/channel/offline/stdio.rs), [offline review](l1/README.md#review-an-invoice-offline) | [compare writer and reader](reader/tests/invoice.rs), [role checks](INVOICE.md#check-the-two-roles) |
| shielded payments on ordinary bitcoin | [cli](src/main.rs), [library](src/lib.rs), [code owners below](#choose-the-owner) | [read a public recording](RECEIPT.md#reproduce-the-receipt) |
| verifying history in another application | [disconnected readers](reader/README.md), [checkpointed receipts](INDEX.md#verify-a-shielded-round-without-proving) | [public fixture](fixtures/regtest.json), [node.js report](l1/js/vault.js) |
| modified consensus | [research runner](research/run.py), [rules](research/PROTOCOL.md) | [research replay](research/README.md#run-the-optional-build) |
| comparisons with other protocols | [separate studies](experiments/README.md), [research review](RESEARCH.md) | [published measurements](COMPARISON.md) |

the root cargo workspace covers the stock round, [delivery](delivery/src/lib.rs) and [regtest](regtest/src/lib.rs). choose the [right manifest and checks](CONTRIBUTING.md#local-checks) for other projects. the ordinary node is built with cmake. preserve the [upstream source and notices](BITCOIN.md#upstream-provenance-and-updates) and [vendored pins](vendor/README.md). use this repository’s [contributing guide](CONTRIBUTING.md), including when a bundled upstream readme assumes a different working directory or source tree.

## choose the owner

| question | start here |
| --- | --- |
| where does an ordinary payment resume? | [review and journal](l1/src/bitcoin_journal.rs), [native wallet](l1/src/wallet.rs), [js actions](l1/js/actions.js), [reorg checks](BITCOIN.md#check-interoperability) |
| how does an app select its savings wallet? | [explicit role and creation](l1/WALLET.md), [native wallet](l1/src/wallet.rs). the [public round reader](reader/README.md) has no personal wallet access. |
| how is a single escrow deposit recovered? | [agreement](l1/src/bitcoin_escrow/agreement.rs), [funding](l1/src/bitcoin_escrow/funding.rs), [settlement](l1/src/bitcoin_escrow/settlement.rs), [chain observation](l1/src/bitcoin_escrow/observe.rs) |
| what can a light client verify? | [index cli](src/index_cli.rs), [checkpoint](src/index.rs), [inclusion](src/inclusion.rs), [offline signet sample](INDEX.md#read-a-public-signet-transaction) |
| what did bitcoin confirm? | [public replay](src/carrier.rs), [accounting](src/chain.rs), [index and receipts](INDEX.md), [receipt example](examples/receipt.rs) |
| who pays, signs and receives change? | [settlement](src/settlement.rs), [joint signing](src/joint.rs), [participant](src/participant.rs) |
| who can see private transfers? | [plan](src/plan.rs), [public groups](src/visibility.rs), [wallet instructions](src/payments.rs), [round rules](src/clearing.rs), [comparison test](tests/rounds/private_payments.rs) |
| how do public proposals compare? | [research review](RESEARCH.md), [signature vectors](research/examples/shrincs-vectors.rs), [node verifier](research/examples/hashstone-vectors.cpp), [Hashstone and archived signet blocks](research/src/shrincsnet.rs) |
| what does a note prove? | [ledger](src/ledger.rs), [single spend](src/single.rs), [aggregation](src/agg.rs), [pinned recursion source](vendor/README.md) |
| what survives a restart? | [wallet](src/wallet.rs), [pending windows](src/payments.rs), [signed settlement](src/exit.rs), [missing handoff](src/exit/contribution.rs), [relay scheduling](src/joint/schedule.rs), [pending spends](regtest/src/mempool.rs), [storage](delivery/src/recovery.rs) |
| where can we reduce fees? | [comparison and reproduction](COMPARISON.md), [proof transport](src/packing.rs), [segwit layout](src/witness/layout.rs), [fee assumptions](DESIGN.md#3-paying-for-the-full-history) |
| how can a payee leave? | [withdrawals](src/wallet/withdrawals.rs), [claims](src/channel/receipt.rs), [payer retries](src/channel/outgoing.rs), [split exits](src/channel/fanout.rs), [watcher](src/channel/exit.rs), [timeout return](src/channel/refund.rs), [fees and disclosure](examples/exits.rs) |
| how does a recipient recover without a sender? | [sealed claims](src/channel/offline.rs), [one-use payments](src/inbox.rs), [public block access](examples/inbox-scan.rs), [rolling pool](research/src/independent.rs), [wallet scan](research/src/independent/stream.rs) |
| what information does a wallet need? | [two note slots](delivery/src/allocation.rs), [archives](src/availability.rs), [publication order](src/ordering.rs), [script discovery](src/index/discovery.rs) |
| what would change in bitcoin? | [rule comparison](CONSENSUS.md), [transaction binding](research/binding/src/lib.rs), [programs](research/payments/src/lib.rs) |

## make a reproducible change

- keep the default build independent of the research node and prover. amounts use integer sats. keep proof checks, bitcoin consensus and mempool policy distinct.
- begin with a [focused check](CONTRIBUTING.md#local-checks). the python reader checks public accounting. full replay needs a trusted local daemon. [fresh creation](REPRODUCING.md#create-a-round) can take hours and writes private wallet state. keep generated output outside tracked fixtures.
- for a wire change, update the format description, its reader and the corresponding fixture together. regenerate fixtures using the documented commands. never edit hashes, verifier pins or measured results to silence a mismatch.
- keep [offline signet inclusion](INDEX.md#read-a-public-signet-transaction) separate from downloads and signing. `signet.py` and `tests/signet_history.py` contact a public service by default. use the [loopback transport check](tests/signet_transport.py) for local work.
- include the changed behavior, commands run and any remaining uncertainty in the handoff. keep secrets, local paths and raw logs out of shared output.
