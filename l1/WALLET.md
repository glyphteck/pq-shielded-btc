# native bitcoin wallet

the [rust wallet](src/wallet.rs) creates bip86 taproot addresses, discovers outputs and journals reviewed bitcoin payments, inscription publications and inscription transfers. the same command machine validates funding, signs locally and reconciles interrupted sends. an application supplies a chain reader and relay, a versioned ciphertext store and a wrapping key. no service account is required.

use `wallets`, `create` and `rename` for inventory. a savings view calls `savings_wallet(false)` to find the single designated wallet and `savings_wallet(true)` only on explicit creation. concurrent creators join the record under the manifest's conditional write. a name or position in the list conveys no authority. call `address` to reserve a receive address, `inventory` for integer satoshi totals and funding choices from one scan, and `inscriptions` for indexed items. an incomplete index returns the unknown outpoints. those amounts remain in the owned balance and cannot fund an ordinary spend.

## try a payment offline

from this directory, run

```sh
cargo run --locked --example payment
```

the [example](examples/payment.rs) opens an empty store, creates a wallet, issues two regtest addresses and assigns a synthetic mature output to the first. it reviews a 10,000-sat self-payment, signs it and hands the bytes to an in-memory relay. the wallet then reopens the same encrypted records and checks the observed transaction against the bytes it saved. the [fixture](examples/offline/mod.rs) simulates chain and index observations. it never starts a node, contacts peers, broadcasts on a network or writes keys to disk. never fund its disposable addresses.

## connect an application

- implement [storage](src/wallet/storage.rs) with durable conditional writes. `Reference::id()` identifies the object. send only the credential required for each operation to the selected object service. never log either capability. return `None` on read only for a missing object. `expected: None` on write means create only. use `Write::Conflict` for a definite version conflict and `Write::Unknown` for a lost reply. the wallet authenticates a readback before continuing an ambiguous update.
- implement [chain](src/wallet/chain.rs) for one network. supply complete address history counts, current outputs, transaction bytes including witnesses, and canonical block hashes. distinguish an unavailable query from a transaction absent from both the chain and mempool. relay only the supplied signed bytes.
- provide a recursive ord index on that chain for spending. the wallet reconciles the response against raw transactions and canonical block hashes. coverage still depends on the index. missing coverage makes an output ineligible for ordinary spending. the classification covers inscriptions only.
- call `Wallet::open` with a dedicated high-entropy 32-byte storage key, `glyphteck_bitcoin::DEFAULT_APPLICATION`, a stable [application label](README.md) and account namespace, `bitcoin::Network::Regtest` or `bitcoin::Network::Bitcoin`, and both hosts. the network must have block one. each wallet pins that block along with genesis. a new regtest chain needs its own wallet.
- if an integration supplies a custom application label, preserve it with the backup. reopening with a different label changes the storage locator and inscription keys while leaving ordinary bip86 addresses unchanged.
- keep the key, application label, namespace and complete encrypted store recoverable. the key alone cannot regenerate the randomly created wallet seeds or signed operations. prevent rollback of the persisted records across process restarts. the in-memory example is disposable.

## asynchronous hosts

open a [session](src/wallet.rs) with the same key, application, namespace and network as `Wallet::open`. serialize commands for the account. a [task](src/wallet/io.rs) starts with `step(None)`. resolve exactly the returned request and feed back `step(Some(result))` until completion. a failed provider call returns an error to the task so the journal can reconcile a lost broadcast. drop the paused task on cancellation and retire the session when its account locks. reopening consults the encrypted journal.

for an esplora provider, pass the task to [connect](src/wallet/esplora.rs) before the first step. keep object credentials and provider requests separate. perform bounded reads against the selected chain or its configured ord index. post the supplied signed hex once to `/tx`. return the actual status and bytes, including a missing transaction's 404. the adapter validates observations and matches the transaction id. a host without an index leaves classification unknown.

for a payment-only view supply the selected wallet id to `send`, `operations`, `operation`, `cancel` and `resume`. the general wallet leaves that scope absent. initial discovery and retirement require the same stored chain identity on every device. `inspect_for_deletion` selects both networks for every wallet, including wallets outside the savings view. a host must honor each `Select` or fail. after explicit account deletion approval, `retire` fences the reviewed revision, repeats the inspection under the acquired lease and marks dispatch only for an unchanged empty account. a later attempt can rejoin a dispatched lease. an uncertain server outcome must never clear that fence.

## send and recover

1. use `create` once, then `wallets` to find the same wallet after restart. `address` reserves a new receive index. for an ordinary payment, select confirmed, mature outputs marked `spendable_as_bitcoin` by `utxos`.
2. choose a fresh 16-byte operation id for each payment draft. retain it before calling `prepare_payment` with that id, explicit outpoints, a positive sat/vbyte rate and a maximum total fee in whole sats. if preparation is interrupted, first read the same wallet and network journal. retry with the same id only after a complete read confirms absence and the draft is unchanged. `prepare_publication` binds the file and both transaction fees. `prepare_transfer` requires separate fee inputs. no preparation sends funds.
3. show the exact `review.terms()`, including network, destination, inputs, asset details, amount, fees and total debit. record the operation id. pass that review to `send` only after approval. the wallet rechecks funding, persists the signed bytes and reservations, then attempts broadcast.
4. after an interruption, inspect `operation(id)` or `operations()` on the same network. a prepared operation needs its original approval and can still be cancelled. use `resume(id)` for signed or pending work. it can relay only the retained transaction. never create a replacement payment to handle a lost response.
5. a relay acknowledgement leaves the operation pending. `resume` checks the exact witness and the provider's current block hash at the reported height. if a confirmed transaction changes placement, reconcile the same id again. contradictory evidence keeps the inputs reserved and the signed bytes intact. inspect `conflict_proof` for a competing spend. these checks still depend on the provider's view of the chain.

keep blocking transports and signing off the ui thread. the chain and index may observe queried addresses and outpoints. these are ordinary bitcoin transactions. the separate shielded regtest experiments have their own settlement and trust [boundaries](../BOUNDARIES.md).
