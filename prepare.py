"""install the upstream segwit signer under cargo's ignored build directory."""
from hashlib import sha256
from pathlib import Path
import os
import shutil
import subprocess
import tarfile
import urllib.request

REVISION = "3580b122962cca4089b92ae11cbd0ab1791682c5"
DIGEST = "79d528d65fe44d31b6d78f296dfc5991bda22f5172f844c08eac58c9727552fb"
CACHE = Path(__file__).resolve().parent / "target" / "pqsb"
PACKAGE = CACHE / REVISION
MODULES = {"__init__", "check", "ecc", "p2wsh", "p2wsh_pins", "p2wsh_tags",
           "predicate", "script", "solver", "tx"}


def prepare():
    CACHE.mkdir(parents=True, exist_ok=True)
    archive = CACHE / f"{REVISION}.tar.gz"
    if not archive.exists():
        url = f"https://codeload.github.com/EspressoSystems/PQSB/tar.gz/{REVISION}"
        with urllib.request.urlopen(url, timeout=90) as response:
            data = response.read()
        if sha256(data).hexdigest() != DIGEST:
            raise ValueError("unexpected PQSB source archive")
        archive.write_bytes(data)
    if sha256(archive.read_bytes()).hexdigest() != DIGEST:
        raise ValueError("unexpected PQSB source archive")
    base = f"PQSB-{REVISION}/"
    with tarfile.open(archive) as source:
        for entry in source:
            if not entry.isfile():
                continue
            path = Path(entry.name.removeprefix(base + "pqai-btc-everything/implementation-app/"))
            if entry.name == base + "LICENSE":
                path = Path("LICENSE")
            elif path.parent == Path("qsb2"):
                if path.suffix != ".py" or path.stem not in MODULES:
                    continue
            elif path.parent != Path("solver"):
                continue
            dst = PACKAGE / path
            dst.parent.mkdir(parents=True, exist_ok=True)
            with source.extractfile(entry) as src, dst.open("wb") as out:
                shutil.copyfileobj(src, out)
    subprocess.run(
        ["git", "apply", Path(__file__).resolve().with_name("joint-sighash.patch")],
        env=dict(os.environ, GIT_CEILING_DIRECTORIES=str(CACHE)), cwd=PACKAGE, check=True,
    )
    subprocess.run(["sh", "solver/build.sh"], cwd=PACKAGE, check=True)


if __name__ == "__main__":
    prepare()
