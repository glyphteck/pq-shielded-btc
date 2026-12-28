#!/usr/bin/env python3
"""Index public signet blocks. No wallet access, signing or broadcasting."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from urllib.parse import urlsplit

DEFAULT_SOURCE = "https://mempool.space/signet/api"
BATCH = 32
MAX_BLOCK = 4_000_000


def digest(value):
    value = value.strip().lower()
    if not re.fullmatch("[a-f0-9]{64}", value):
        raise ValueError("invalid bitcoin hash")
    return value


class Source:
    def __init__(self, provider, socks5_port=None):
        self.proxy = []
        if provider == "core":
            if socks5_port is not None:
                raise ValueError("core reads use the local signet node")
        else:
            url = urlsplit(provider)
            local = url.hostname in ("localhost", "127.0.0.1") and url.port
            if (not url.hostname or url.username is not None or url.query or url.fragment
                    or not provider.isascii() or "\\" in provider
                    or any(ord(ch) <= 32 for ch in provider)
                    or not (url.scheme == "https" or (url.scheme == "http" and local))):
                raise ValueError("choose core or a signet Esplora API")
            if socks5_port is not None:
                if not 1 <= socks5_port <= 65535:
                    raise ValueError("invalid local proxy port")
                # Proxy DNS as well as traffic. Override NO_PROXY and never
                # issue a direct retry after a failed tunnel.
                self.proxy = ["--proxy", f"socks5h://127.0.0.1:{socks5_port}", "--noproxy", ""]
        self.provider = provider.rstrip("/")

    @staticmethod
    def core(*args):
        return subprocess.check_output(["bitcoin-cli", "-signet", "-rpcconnect=127.0.0.1", *map(str, args)], text=True).strip()

    def api(self, path, limit=128):
        # One transport for direct and proxied reads. Ignore user config,
        # refuse redirects and cap the body even for chunked responses.
        cmd = ["curl", "--disable", "--silent", "--fail", "--globoff", "--max-time", "40",
               "--user-agent", "pq-shielded-btc/signet", "--write-out", "%{http_code}",
               *self.proxy, "--url", self.provider + path]
        with subprocess.Popen(cmd, stdout=subprocess.PIPE) as client:
            packet = client.stdout.read(limit + 4)
            if len(packet) > limit + 3:
                client.kill()
                raise ValueError("oversized response")
            if client.wait() or packet[-3:] != b"200":
                raise ValueError("signet read failed")
        return packet[:-3]

    def height(self):
        return int(self.core("getblockcount") if self.provider == "core" else self.api("/blocks/tip/height"))

    def block_hash(self, height):
        if self.provider == "core":
            return digest(self.core("getblockhash", height))
        return digest(self.api(f"/block-height/{height}").decode("ascii"))

    def block(self, block_hash):
        if self.provider == "core":
            raw = bytes.fromhex(self.core("getblock", block_hash, 0))
        else:
            raw = self.api("/block/" + block_hash + "/raw", MAX_BLOCK)
        if not 80 < len(raw) <= MAX_BLOCK:
            raise ValueError("invalid block size")
        if sha256(sha256(raw[:80]).digest()).digest()[::-1].hex() != block_hash:
            raise ValueError("wrong block header")
        return raw


def run(binary, *args):
    return json.loads(subprocess.check_output([binary, "index", *map(str, args)]))


def ancestor(binary, path, source, through):
    checkpoints = run(binary, "checkpoints", path)
    # The common prefix is monotone. A second branch check precedes commit.
    lo, hi = -1, len(checkpoints)
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        item = checkpoints[mid]
        if item["height"] <= through and item["hash"] == source.block_hash(item["height"]):
            lo = mid
        else:
            hi = mid
    if lo < 0:
        raise ValueError("reorganization predates the index. start a new file earlier")
    return checkpoints[lo]


def sync(binary, path, source, start, through, watch):
    if through is None:
        through = source.height()
    if path.exists():
        if start is not None or watch:
            raise ValueError("start and watch apply only when creating a new index")
        before = ancestor(binary, path, source, through)
    else:
        if start is None or start < 1 or through < start:
            raise ValueError("specify the first height with --start")
        before = {"height": start - 1, "hash": source.block_hash(start - 1)}
    current = path if path.exists() else None
    with tempfile.TemporaryDirectory(dir=path.parent) as directory:
        root = Path(directory)
        while True:
            last = min(through, before["height"] + BATCH)
            end_hash = source.block_hash(last)
            # Follow the previous-block hash in each checked header. Only
            # the batch endpoint needs a height lookup. Rust reads the
            # blocks in ascending order and verifies the actual contents.
            expected = end_hash
            for height in range(last, before["height"], -1):
                raw = source.block(expected)
                (root / f"{height}.bin").write_bytes(raw)
                expected = raw[4:36][::-1].hex()
            if expected != before["hash"]:
                raise ValueError("batch does not connect to the previous checkpoint")
            result = root / f"index-{last}.json"
            command = ["extend", current] if current else ["build"]
            receipt = run(binary, *command, "signet", before["height"], before["hash"],
                          last, root, result, *([] if current else watch))
            if receipt["indexedThrough"] != {"height": last, "hash": end_hash}:
                raise ValueError("block data does not reach the requested tip")
            for block in root.glob("*.bin"):
                block.unlink()
            if current and current != path:
                current.unlink()
            current = result
            if last == through:
                if source.block_hash(last) != end_hash:
                    raise ValueError("chain changed during sync, retry")
                os.replace(result, path)
                return receipt
            before = receipt["indexedThrough"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("index", type=Path)
    parser.add_argument("--start", type=int, help="first height for a new index")
    parser.add_argument("--through", type=int, help="stop at this height, inclusive")
    parser.add_argument("--watch", type=digest, action="append", default=[],
                        help="locally include an additional public txid")
    parser.add_argument("--source", default=DEFAULT_SOURCE, help="core or a signet Esplora base URL")
    parser.add_argument("--socks5-port", type=int, help="route all Esplora reads and DNS via this local SOCKS5 port")
    parser.add_argument("--binary", default=Path(__file__).resolve().parent / "target/release/pq-shielded-btc")
    args = parser.parse_args()
    print(json.dumps(sync(args.binary, args.index, Source(args.source, args.socks5_port),
                          args.start, args.through, args.watch), indent=2))


if __name__ == "__main__":
    main()
