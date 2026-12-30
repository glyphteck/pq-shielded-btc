# recursion dependency

the stock prover uses [Plonky3-recursion at 3a69ba61f713c8400b14eb3d8f0e52caa13512c7](https://github.com/Plonky3/Plonky3-recursion/tree/3a69ba61f713c8400b14eb3d8f0e52caa13512c7). this directory includes the upstream workspace manifest, library packages, test utilities, their examples and tests, readme and both [MIT](plonky3/LICENSE-MIT) and [Apache 2.0](plonky3/LICENSE-APACHE) license files. cargo resolves the three direct circuit dependencies from this tree. the separate Plonky3 field and proof crates remain in the lockfile.

the upstream readmes also link to chapters under `book/`. this import omits that folder. use the [book at the pinned revision](https://github.com/Plonky3/Plonky3-recursion/tree/3a69ba61f713c8400b14eb3d8f0e52caa13512c7/book) for those references. the [import inventory](#review-the-import) lists the paths kept here.

## what changed

two source files differ from that revision. the additions adapt the [hashed statement patch](https://github.com/77ph/shielded-bitcoin/blob/0d5d54971ec917ecc3ba03751aedc09ffac94cf2/experiments/plonky3-transfer/hashed-statement.patch) and [batch prototype](https://github.com/77ph/shielded-bitcoin/blob/0d5d54971ec917ecc3ba03751aedc09ffac94cf2/experiments/plonky3-transfer/sb_batch.rs) by PostCryptum Research, copyright 2026, under [Apache 2.0](../LICENSE).

- [circuit builder](plonky3/circuit/src/builder/circuit_builder.rs) hashes an ordered pair of verified child statements. a domain tag identifies the layer. each child carries its original field count and zero padding to a whole extension-field element. a one-input payment statement contains 109 base-field elements, so grouping by four without padding would lose a field.
- [prepared recursion](plonky3/recursion/src/prepared/trusted.rs) exposes that composition through a typed constructor. the prepared child verifiers are still pinned. this project uses a finite tree, without a cyclic verifier or a common secret witness.

[the independent fold](../src/statement.rs) starts with each public spend, the active ledger anchor and the hash of its complete body. the [ledger](../src/ledger.rs) derives the expected eight-field result before verifying a root proof. source reuse does not imply that the upstream authors endorse this adaptation. it needs independent review.

## review the import

point `P3` at a local, unmodified checkout of the linked revision. from the repository root, these commands check the file list and print the source changes without downloading or running the library.

```sh
mkdir -p target
rev=3a69ba61f713c8400b14eb3d8f0e52caa13512c7
test "$(git -C "$P3" rev-parse HEAD)" = "$rev"
files="Cargo.toml LICENSE-APACHE LICENSE-MIT README.md circuit circuit-prover poseidon-circuit-cols poseidon1-circuit-air poseidon2-circuit-air recursion test-utils"
git -C "$P3" ls-tree -r --name-only "$rev" -- $files | LC_ALL=C sort > target/upstream-files
(cd vendor/plonky3 && find . -type f | sed 's,^\./,,') | LC_ALL=C sort | diff -u target/upstream-files -
while IFS= read -r path
do
    git -C "$P3" show "$rev:$path" | diff -u - "vendor/plonky3/$path"
done < target/upstream-files
```

the two source changes are expected. an upstream update requires regenerating both the [balanced](../fixtures/verifiers.json) and [compact](../fixtures/compact-verifiers.json) verifier registries with the [offline compiler](../REPRODUCING.md#build-inputs) and repeating the independent round replay. changing a dependency hash alone is insufficient.
