"""Replay the public signet-dev-3 demonstration with the pinned upstream verifier.

This separate opt-in test reads four public blocks. There is no wallet, key
generation, transaction submission or request for an address or transaction.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from signet import DEFAULT_SOURCE, Source

# Block hash and SHA-256 of the full binary block, including all witnesses.
BLOCKS = {
    335320: (
        "00000004b23958420fed57d08e91097ab047b756fcb07a90d24e8761fe0aace9",
        "4de640e3e5b527b700d46118e04cb6dc9d3e5ea4ca8ea1111b62d1a2e9f96579",
    ),
    335321: (
        "0000000b21995251976bb596c39b60715817d1c4b60a0519bea8a373c21a0b8e",
        "0993cd3e53fc2d94ba273f7791846c40da51eab5198b5f975b6562fa368cceb4",
    ),
    335322: (
        "0000000004178c89c408de1d2e078141ece88947b6cea165e2e25d8b7a3e5d6f",
        "4ae3e24d3cf04ae1b946009c45e8ad16566f75d83a86cc8644f8d81dde67b11e",
    ),
    335323: (
        "000000077a8c785224e47c6817f7c99efaf2d77a57edd87543043c4ac93af953",
        "76fe3372988559c812bdde570e321e1f2b3dd9ccc46cb4d501d51caf3ec6e762",
    ),
}
PROFILE = ROOT / "experiments/fixtures/signet-dev-3.json"
PROFILE_HASH = "1a7858516b1c1a5ed2de340a602377f0ee8d56483bbd673d32147dc213142b9e"
MINT = "49a5db36592b97dc17737a2ca8ee94ab8781413eb23a6558ee2840236b9cd725"
TRANSFER = "c5437cdf8742d45b836bdd9d5f02b8f6ba0e637f3cb5791905f02b28b0e37eff"


def replay(binary, directory):
    tip = max(BLOCKS)
    command = [binary, PROFILE, directory, str(tip), BLOCKS[tip][0]]
    report = json.loads(subprocess.check_output(command))
    events = {e["txid"]: e for e in report["events"]}
    if not (report["through"] == tip and report["hash"] == BLOCKS[tip][0]
            and report["public_test_setup"] and report["halt"] is None
            and events[MINT]["height"] == 335321 and events[MINT]["kind"] == "mint"
            and events[MINT]["public_sats"] == 20_000
            and events[TRANSFER]["height"] == tip and events[TRANSFER]["kind"] == "transfer"
            and events[TRANSFER]["public_sats"] == 0 and events[TRANSFER]["position"] == 432
            and events[TRANSFER]["envelope_bytes"] == 700):
        raise ValueError("different signet history")
    # A matching checkpoint alone cannot validate the retrieved block body.
    path = directory / f"{tip}.bin"
    data = bytearray(path.read_bytes())
    data[-1] ^= 1
    path.write_bytes(data)
    result = subprocess.run(command, capture_output=True)
    if result.returncode <= 0 or b"panicked" in result.stderr:
        raise ValueError("expected a clean rejection of the altered block")
    print(json.dumps(report, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path,
                        default=ROOT / "experiments/target/release/examples/signet")
    parser.add_argument("--source", default=DEFAULT_SOURCE)
    parser.add_argument("--socks5-port", type=int)
    args = parser.parse_args()
    if not args.binary.is_file():
        parser.error("build the signet example in experiments first")
    if sha256(PROFILE.read_bytes()).hexdigest() != PROFILE_HASH:
        raise ValueError("changed signet profile")
    source = Source(args.source, args.socks5_port)
    with TemporaryDirectory() as tmp:
        directory = Path(tmp)
        for height, (block_hash, digest) in BLOCKS.items():
            raw = source.block(block_hash)
            if sha256(raw).hexdigest() != digest:
                raise ValueError(f"changed signet block at {height}")
            (directory / f"{height}.bin").write_bytes(raw)
        replay(args.binary, directory)


if __name__ == "__main__":
    main()
