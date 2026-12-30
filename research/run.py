"""Build the optional disconnected node from Bitcoin Core and run a public round."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import urllib.request

ROOT = Path(__file__).resolve().parent
# SHRINCSnet #130 is Hashstone #7 on Bitcoin Core 32.99 with custom signet timing.
SHRINCSNET = "8067cc7d2e93995eff81c93a8f2fd43a24282ccf"
ARCHIVE_SHA256 = "cf299a294b074ab7d3053c04cfb1479e412e1265077fe83d54c66e08b7b0e70d"
PATCH = ROOT / "patches/transaction-proof.patch"
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
JOBS = os.environ.get("CARGO_BUILD_JOBS", "2")


def dependency(filename, url, checksum):
    path = TARGET / filename
    if not path.exists():
        with urllib.request.urlopen(url, timeout=120) as response:
            data = response.read()
        if sha256(data).hexdigest() != checksum:
            raise ValueError(f"unexpected download hash for {filename}")
        path.write_bytes(data)
    if sha256(path.read_bytes()).hexdigest() != checksum:
        raise ValueError(f"unexpected hash for {path}")
    return path


def core_source():
    # Start from the exact public node tree. The stock installation stays untouched.
    archive = dependency(
        f"bitcoin-dev-{SHRINCSNET}.tar.gz",
        f"https://codeload.github.com/shrincsnet/bitcoin-dev/tar.gz/{SHRINCSNET}",
        ARCHIVE_SHA256,
    )
    digest = sha256(bytes.fromhex(ARCHIVE_SHA256))
    digest.update(sha256(PATCH.read_bytes()).digest())
    build = TARGET / f"core-{digest.hexdigest()[:20]}"
    build.mkdir(exist_ok=True)
    source = build / "source"
    if not source.exists():
        with tempfile.TemporaryDirectory(dir=build) as tmp:
            with tarfile.open(archive) as package:
                package.extractall(tmp, filter="data")
            upstream = Path(tmp) / f"bitcoin-dev-{SHRINCSNET}"
            # Keep git apply independent of the enclosing checkout.
            env = dict(os.environ, GIT_CEILING_DIRECTORIES=tmp)
            subprocess.run(["git", "apply", PATCH], env=env, cwd=upstream, check=True)
            upstream.rename(source)
    return source, build / "build"


def cargo(package):
    subprocess.run(
        ["cargo", "build", "--package", package, "--locked", "--release",
         "--jobs", JOBS, "--target-dir", TARGET],
        cwd=ROOT, check=True,
    )


def node():
    source, build = core_source()
    cargo("glyphteck-verifier")
    release = TARGET / "release"
    subprocess.run(
        ["cmake", "-S", source, "-B", build, "-G", os.environ.get("CMAKE_GENERATOR", "Ninja"),
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_CXX_FLAGS_RELEASE=-O1",
         f"-DGLYPHTECK_PROOF_LIBRARY={release / 'libglyphteck_verifier.a'}",
         "-DENABLE_WALLET=OFF", "-DENABLE_IPC=OFF", "-DBUILD_TESTS=OFF",
         "-DBUILD_CLI=OFF", "-DBUILD_TX=OFF", "-DBUILD_UTIL=OFF",
         "-DBUILD_BITCOIN_BIN=OFF"],
        check=True,
    )
    subprocess.run(
        ["cmake", "--build", build, "--target", "bitcoind", "--parallel", JOBS],
        check=True,
    )
    binary = build / "bin/glyphteck-proof-regtestd"
    if not binary.is_file():
        raise FileNotFoundError(binary)
    print(f"research node {binary}", flush=True)
    print(f"node sha256 {sha256(binary.read_bytes()).hexdigest()}", flush=True)
    return binary


def address_vectors():
    """Check public tree, output and address data with the bundled Core readers."""
    import sys
    sys.path.insert(0, str(ROOT.parent / "bitcoin/test/functional"))
    from test_framework.script import CScript, OP_2, taproot_tree_helper
    from test_framework.segwit_addr import encode_segwit_address

    def scripts(node):
        if isinstance(node, list):
            return [scripts(child) for child in node]
        return node["id"], bytes.fromhex(node["script"]), node["leafVersion"]

    source = "https://raw.githubusercontent.com/bitcoin/bips/79c931ea252c154f3afee2e2ca2c174f329e97cc/bip-0360/ref-impl/common/tests/data"
    tables = [
        ("p2mr_construction.json", "6d14251b5812b8c1c990f473db8014aeda892bbbd7fa91659fab116e0e05cdf5"),
        ("p2mr_pqc_construction.json", "a576c784a52dcd0cf93437c2783dffd34a622cff2c4dfbc61d319eeccc16f758"),
    ]
    outputs = []
    rejected = 0
    for filename, digest in tables:
        path = dependency(f"bip360-{digest}.json", f"{source}/{filename}", digest)
        cases = json.loads(path.read_bytes())
        if cases["version"] != 1:
            raise ValueError("unexpected address vector version")
        for case in cases["test_vectors"]:
            given, expected = case["given"], case["expected"]
            tree = given.get("scriptTree")
            if given.get("internalPubkey") is not None or tree is None:
                if not expected.get("error"):
                    raise ValueError(f"unexpected construction result for {case['id']}")
                rejected += 1
                continue
            leaves, root = taproot_tree_helper([scripts(tree)])
            parts = case["intermediary"]
            paths = [(bytes([v | 1]) + path).hex() for _, v, _, path, _ in leaves]
            script = CScript([OP_2, root]).hex()
            address = encode_segwit_address("bc", 2, root)
            if (root.hex() != parts["merkleRoot"]
                    or [leaf.hex() for *_, leaf in leaves] != parts["leafHashes"]
                    or paths != expected["scriptPathControlBlocks"]
                    or script != expected["scriptPubKey"]
                    or address != expected["bip350Address"]):
                raise ValueError(f"wrong address data for {case['id']}")
            outputs.append({"root": root.hex(), "script": script, "address": address})
    if (len(outputs), rejected) != (14, 3):
        raise ValueError("incomplete BIP 360 tables")
    print(f"BIP 360   {len(outputs)} output constructions   {rejected} invalid inputs   checked")
    return outputs


def vectors():
    addresses = address_vectors()
    # Data only. The two upstream CSV digests come from signatures_valid.csv.fp
    # at the corresponding revisions of SHRINCS/shrincs-bip.
    notes = "https://raw.githubusercontent.com/anthropics/crypto-notes/a9d52cd52f439085d5bcb306a8c318cd258878e9/notes/000011-bitcoin-upgrade/scripts/vectors"
    current = "https://raw.githubusercontent.com/AppliedPQC/shrincs-rs/3f02d684fc42b641960b6ce6a6123e31fa12b933/tests"
    hashstone = "https://raw.githubusercontent.com/bitcoin-hashstone/bips/621d3bb8e3ccf8643a1313177a997361cb538d52/bip-tapscript-c2"
    tables = [
        (f"{notes}/verify.csv", "551072cd9ad749e32e3d5cb2edfec543f37c378dd08d86dcef7d12562e77a30f"),
        (f"{notes}/verify_long.csv", "77a1322b5d40b48e2f01631e96d14089688a3f4d19418a12c21b69069fb3c7e3"),
        ("https://raw.githubusercontent.com/21Fruits/shrincs-c/9d3bad8ceaad871062ed0b11308594de934a8aaa/test/vectors/authors/signatures_valid.csv", "d63891b6bbc7076b8e7b2b7e8c8e6a8ed346d45f1b2f77c2d37f49a9e21c364a"),
        (f"{current}/upstream/signatures_valid.csv", "7db1e21015b7bba6b8b70dc9e547038472ef9c86644086ffaf93d5c8154cd279"),
        (f"{current}/kat.json", "6974512d23a7f2404564193447ba15d7472472ac9b350fb5c605d09ba2a4d92a"),
        (f"{hashstone}/test-vectors.json", "e95ab161ba9947f15cfe127ff19bd408a40b03d63850fe846b39f1a9961c64a3"),
    ]
    files = [
        dependency(f"shrincs-{digest}{Path(url).suffix}", url, digest)
        for url, digest in tables
    ]
    # Compile only the upstream verifier and its SHA-256 dependency. No daemon,
    # wallet, signing keys or proof toolchain is required for the comparison.
    source, _ = core_source()
    src = source / "src"
    with tempfile.TemporaryDirectory(dir=TARGET) as tmp:
        verifier = Path(tmp) / "hashstone-vectors"
        subprocess.run([
            # This standalone reader links the portable translation unit only.
            # Core's node build owns CPU dispatch and the SIMD object files.
            os.environ.get("CXX", "c++"), "-std=c++20", "-O2",
            "-DDISABLE_OPTIMIZED_SHA256", "-I", src,
            ROOT / "examples/hashstone-vectors.cpp", src / "crypto/shrincs.cpp",
            src / "crypto/sha256.cpp", "-o", verifier,
        ], check=True)
        subprocess.run([
            "cargo", "run", "--release", "--locked", "--package", "glyphteck-proof-research",
            "--example", "shrincs-vectors", "--jobs", JOBS, "--target-dir", TARGET,
            "--", verifier, *files,
        ], cwd=ROOT, check=True, input=json.dumps(addresses).encode())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("privacy", help="measure encrypted delivery across local wallet processes")
    commands.add_parser("quote", help="check the pool fee budget without proving").add_argument("plan", type=Path)
    commands.add_parser("quote-independent", help="price independent payments and exits without proving").add_argument("plan", type=Path)
    commands.add_parser("scale", help="fund independent accounts and redeem on a restarted node").add_argument("plan", type=Path)
    commands.add_parser("node", help="build just the generic research node")
    commands.add_parser("addresses", help="check published BIP 360 examples with the bundled Core parser")
    commands.add_parser("vectors", help="check wallet outputs, both Rust libraries and the Hashstone C++ verifier")
    commands.add_parser("shrincsnet", help="check Hashstone and archived signet spends offline")
    commands.add_parser("images", help="build all payment programs, verify their IDs against the wallet pins and print them")
    for action in ("create", "independent"):
        create = commands.add_parser(action)
        create.add_argument("plan", type=Path)
        create.add_argument("recording", type=Path)
    for action in ("replay", "replay-independent", "signatures", "check-signatures"):
        commands.add_parser(action).add_argument("recording", type=Path)
    args = parser.parse_args()
    if hasattr(args, "plan") and not args.plan.is_file():
        parser.error("provide a local plan file")
    if args.action in ("replay", "replay-independent", "check-signatures") and not args.recording.is_file():
        parser.error("replay requires a public recording")
    if args.action in ("create", "independent", "signatures") and (
            args.recording.exists() or not args.recording.parent.is_dir()):
        parser.error("choose an unused filename in an existing directory")

    TARGET.mkdir(parents=True, exist_ok=True)
    if args.action == "addresses":
        address_vectors()
        return
    if args.action == "vectors":
        return vectors()
    env = {name: value for name, value in os.environ.items() if not name.startswith("RISC0_")}
    if args.action in ("node", "create", "replay", "scale", "signatures", "check-signatures",
                       "independent", "replay-independent"):
        binary = node()
        env["PATH"] = str(binary.parent) + os.pathsep + env["PATH"]
    if args.action == "node":
        return
    if args.action in ("create", "images", "scale", "independent"):
        from tools import build_programs
        programs, prover = build_programs(TARGET, JOBS)
        env["GLYPHTECK_PROGRAMS"] = str(programs)
        env["GLYPHTECK_PROVER"] = str(prover)
    cargo("glyphteck-proof-research")
    command = [TARGET / "release/glyphteck-proof-research", args.action]
    if hasattr(args, "plan"):
        command.append(args.plan.resolve())
    if hasattr(args, "recording"):
        command.append(args.recording.resolve())
    subprocess.run(command, env=env, check=True)


if __name__ == "__main__":
    main()
