"""Loopback only. Real curl transport, no access to a signet node or wallet."""
from contextlib import contextmanager
from io import BytesIO
import json
import os
from pathlib import Path
import socket
import sys
from tempfile import TemporaryDirectory
import threading
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "bitcoin/test/functional"))
from signet import BATCH, Source, sync
from test_framework.messages import CBlockHeader


@contextmanager
def endpoint(answer):
    errors = []
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        sock.listen(1)
        sock.settimeout(5)

        def serve():
            try:
                with sock.accept()[0] as link:
                    link.settimeout(5)
                    with link.makefile("rb") as wire:
                        answer(link, wire)
            except Exception as error:
                errors.append(error)

        worker = threading.Thread(target=serve)
        worker.start()
        try:
            yield sock.getsockname()[1]
        finally:
            worker.join(7)
            if worker.is_alive():
                raise RuntimeError("loopback read stalled")
            if errors:
                raise errors[0]


def http(link, reader, status=b"200 OK", body=b"42"):
    if reader.readline() != b"GET /blocks/tip/height HTTP/1.1\r\n":
        raise ValueError("wrong HTTP request")
    while reader.readline().strip():
        pass
    link.sendall(b"HTTP/1.1 " + status + b"\r\nConnection: close\r\n\r\n" + body)


def request(link, reader):
    if reader.read(1) != b"\x05" or 0 not in reader.read(reader.read(1)[0]):
        raise ValueError("wrong SOCKS greeting")
    link.sendall(b"\x05\x00")
    if reader.read(4) != b"\x05\x01\x00\x03":
        raise ValueError("expected a SOCKS domain request")
    return reader.read(reader.read(1)[0]), int.from_bytes(reader.read(2), "big")


class SignetSync(unittest.TestCase):
    """Exercise the downloader with public blocks. Rust owns full verification."""

    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / "index.json"
        self.source = Source("https://blocks.invalid")
        self.blocks = {}
        self.ids = {}
        data = json.loads((ROOT / "fixtures/regtest.json").read_text())
        for height, line in enumerate(data["blocks"][:BATCH + 2], 1):
            block = bytes.fromhex(line)
            header = CBlockHeader()
            header.deserialize(BytesIO(block))
            if height == 1:
                self.ids[0] = f"{header.hashPrevBlock:064x}"
            self.ids[height] = header.hash_hex
            self.blocks[header.hash_hex] = block
        self.enterContext(patch.object(self.source, "block_hash", side_effect=self.ids.__getitem__))
        self.enterContext(patch.object(self.source, "api", side_effect=self.fetch))
        self.enterContext(patch("signet.run", side_effect=self.index))

    def fetch(self, path, limit):
        _, kind, key, raw = path.split("/")
        self.assertEqual((kind, raw), ("block", "raw"))
        return self.blocks[key]

    def index(self, binary, cmd, *args):
        # Stand in for the Rust process only at its file boundary. Check
        # every staged file and preserve the original bytes on failure.
        if cmd == "checkpoints":
            return [json.loads(args[0].read_text())]
        if cmd == "extend":
            old, *args = args
            self.assertEqual(json.loads(old.read_text())["height"], args[1])
        else:
            self.assertEqual(cmd, "build")
        network, start, parent, end, folder, result = args
        self.assertEqual((network, parent), ("signet", self.ids[start]))
        for height in range(start + 1, end + 1):
            self.assertEqual((folder / f"{height}.bin").read_bytes(), self.blocks[self.ids[height]])
        tip = {"height": end, "hash": self.ids[end]}
        result.write_text(json.dumps(tip))
        return {"indexedThrough": tip}

    def test_one_lookup_per_batch_plus_both_endpoints(self):
        last = BATCH + 2
        result = sync(None, self.path, self.source, 1, last, [])
        self.assertEqual([call.args[0] for call in self.source.block_hash.call_args_list],
                         [0, BATCH, last, last])
        self.assertEqual(self.source.api.call_count, last)
        self.assertEqual(json.loads(self.path.read_text()), result["indexedThrough"])
        self.assertEqual(result["indexedThrough"]["height"], last)

    def test_interrupted_second_batch_preserves_prior_index(self):
        self.path.write_text(json.dumps({"height": 0, "hash": self.ids[0]}))
        prior = self.path.read_bytes()
        def interrupt(path, limit):
            if path == f"/block/{self.ids[BATCH + 1]}/raw":
                raise TimeoutError("lost connection")
            return self.fetch(path, limit)

        with patch.object(self.source, "api", side_effect=interrupt), self.assertRaises(TimeoutError):
            sync(None, self.path, self.source, None, BATCH + 2, [])
        self.assertEqual(self.path.read_bytes(), prior)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])
        result = sync(None, self.path, self.source, None, BATCH + 2, [])
        self.assertEqual(result["indexedThrough"]["height"], BATCH + 2)

    def test_wrong_header_or_disconnected_batch_is_rejected(self):
        self.source.block_hash.side_effect = [self.ids[2], self.ids[1]]
        with self.assertRaisesRegex(ValueError, "previous checkpoint"):
            sync(None, self.path, self.source, 1, 1, [])
        self.source.block_hash.side_effect = [self.ids[0], self.ids[1]]
        self.blocks[self.ids[1]] = self.blocks[self.ids[2]]
        with self.assertRaisesRegex(ValueError, "wrong block header"):
            sync(None, self.path, self.source, 1, 1, [])
        self.assertFalse(self.path.exists())

    def test_reorganization_before_install_discards_download(self):
        self.source.block_hash.side_effect = [self.ids[0], self.ids[1], self.ids[2]]
        with self.assertRaisesRegex(ValueError, "chain changed"):
            sync(None, self.path, self.source, 1, 1, [])
        self.assertFalse(self.path.exists())


class SignetTransport(unittest.TestCase):
    def test_proxy_resolves_and_never_retries_directly(self):
        def relay(link, reader):
            self.assertEqual(request(link, reader), (b"localhost", 13123))
            link.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x01")
            http(link, reader)

        def reject(link, reader):
            self.assertEqual(request(link, reader), (b"blocks.invalid", 443))
            link.sendall(b"\x05\x05\x00\x01\x7f\x00\x00\x01\x00\x01")

        with patch.dict(os.environ, {"NO_PROXY": "*", "no_proxy": "*"}):
            with endpoint(relay) as port:
                self.assertEqual(Source("http://localhost:13123", port).height(), 42)
            with endpoint(reject) as port, self.assertRaises(ValueError):
                Source("https://blocks.invalid", port).height()

    def test_reads_are_bounded_and_redirects_fail(self):
        with patch.dict(os.environ, {"no_proxy": "*"}):
            with endpoint(http) as port:
                self.assertEqual(Source(f"http://127.0.0.1:{port}").height(), 42)
            for status, body in [(b"302 Found", b"1"), (b"200 OK", b"1" * 129)]:
                with endpoint(lambda s, r: http(s, r, status, body)) as port, self.assertRaises(ValueError):
                    Source(f"http://127.0.0.1:{port}").height()

    def test_network_choices_are_explicit(self):
        for provider, port in [
            ("core", 9050), ("http://localhost:9000@outside.invalid", None),
            ("http://example.invalid", 9050), ("https://blocks.invalid", 65536),
            ("https://blocks.invalid", 0), ("https://blocks.invalid?key=not-a-key", None),
        ]:
            with self.assertRaises(ValueError):
                Source(provider, port)


if __name__ == "__main__":
    unittest.main()
