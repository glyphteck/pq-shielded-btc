# working on pq shielded btc

read [the overview](README.md) and [what each component verifies](BOUNDARIES.md) before editing. start with the smallest relevant public example. use disposable keys and disconnected bitcoin regtest for all local checks. the ordinary node and wallet sdk are separate from experimental payment and consensus rules.

## choose the owner

| question | start here |
| --- | --- |
| how do ordinary transactions and reorgs work? | [l1 wallet and providers](l1/README.md), [node and interoperability checks](BITCOIN.md) |
| how does a separate app verify a shielded history? | [disconnected readers](reader/README.md) |
| what did bitcoin confirm? | [public replay](src/carrier.rs), [accounting](src/chain.rs), [receipt example](examples/receipt.rs) |
| who pays, signs and receives change? | [settlement](src/settlement.rs), [joint signing](src/joint.rs), [participant](src/participant.rs) |
| who can see private transfers? | [plan](src/plan.rs), [wallet instructions](src/payments.rs), [round rules](src/clearing.rs), [comparison test](tests/rounds/private_payments.rs) |
| how do public proposals compare? | [research review](RESEARCH.md), [signature vectors](research/examples/shrincs-vectors.rs), [node verifier](research/examples/hashstone-vectors.cpp), [Hashstone and archived signet blocks](research/src/shrincsnet.rs) |
| what does a note prove? | [ledger](src/ledger.rs), [single spend](src/single.rs), [aggregation](src/agg.rs) |
| what survives a restart? | [wallet](src/wallet.rs), [delivery](delivery/src/lib.rs), [recovery](delivery/src/recovery.rs) |
| what would change in bitcoin? | [rule comparison](CONSENSUS.md), [transaction binding](research/binding/src/lib.rs), [programs](research/payments/src/lib.rs) |

## make a reproducible change

- keep the default build independent of the research node and prover. amounts use integer sats. keep proof checks, bitcoin consensus and mempool policy distinct.
- use the [focused checks](CONTRIBUTING.md#local-checks). begin with a public fixture. generating a fresh round can take hours and creates disposable wallet state.
- for a wire change, update the format description, its reader and the corresponding fixture together. regenerate fixtures using the documented commands. never edit hashes, verifier pins or measured results to silence a mismatch.
- work only on local test data. keep peer networking off. never read a personal wallet, send funds or submit reports automatically. follow [private reporting](SECURITY.md) for security concerns.
- include the changed behavior, commands run and any remaining uncertainty in the handoff. keep secrets, local paths and raw logs out of shared output.
