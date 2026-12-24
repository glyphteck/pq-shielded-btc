"""Local, versioned RISC Zero guest compiler and prover used only by create."""

from hashlib import sha256
from pathlib import Path
import os
import platform
import subprocess
import tarfile
import tempfile
import urllib.request

RUST = "r0.1.97.0"
ZKVM = "3.2.0"
# SHA-256 digests from the respective upstream release assets.
PLATFORMS = {
    ("Darwin", "arm64"): (
        "aarch64-apple-darwin",
        "85070d82aebbe8e1027e75f2cd0c781f5c82c0ae7e06697218be9d8b71dec15d",
        "1fa4bc9dbd27aa550e1582957528caac51269bcfa9e145282a41d89c2da18e02",
    ),
    ("Linux", "x86_64"): (
        "x86_64-unknown-linux-gnu",
        "100b597d605b706bec94e1d32bfaaf5851df8d75173f986d4b56a3e90916be53",
        "76a7b1459ebbf5ec664f8ab4d7b8d69735eaa993ec0fa444156e581aec03dbfc",
    ),
}
ROOT = Path(__file__).resolve().parent


def digest(archive):
    hasher = sha256()
    with archive.open("rb") as file:
        while chunk := file.read(1 << 20):
            hasher.update(chunk)
    return hasher.hexdigest()


def install(cache, url, expected):
    archive = cache / expected
    destination = cache / f"{expected}.tools"
    if destination.exists():
        return destination
    if not archive.exists():
        print(f"fetching {url}", flush=True)
        with tempfile.TemporaryDirectory(dir=cache) as work:
            download = Path(work) / "download"
            with urllib.request.urlopen(url, timeout=180) as response, download.open("wb") as out:
                while data := response.read(1 << 20):
                    out.write(data)
            if digest(download) != expected:
                raise ValueError(f"unexpected digest for {url}")
            download.rename(archive)
    if digest(archive) != expected:
        raise ValueError(f"unexpected digest for {archive}")
    with tempfile.TemporaryDirectory(dir=cache) as work:
        extracted = Path(work) / "release"
        with tarfile.open(archive) as package:
            package.extractall(extracted, filter="data")
        extracted.rename(destination)
    return destination


def toolchain(target):
    cache = target / "risc0-tools"
    cache.mkdir(parents=True, exist_ok=True)
    key = (platform.system(), platform.machine())
    if key not in PLATFORMS:
        raise RuntimeError(f"no pinned local prover for {key}")
    triple, compiler_hash, prover_hash = PLATFORMS[key]
    compiler = install(cache, f"https://github.com/risc0/rust/releases/download/{RUST}/rust-toolchain-{triple}.tar.gz", compiler_hash)
    prover = install(cache, f"https://github.com/risc0/risc0/releases/download/v{ZKVM}/cargo-risczero-{triple}.tgz", prover_hash)
    return compiler / "bin", prover / "r0vm"


def build_programs(target, jobs):
    tools, prover = toolchain(target)
    arch = "riscv32im-risc0-zkvm-elf"
    build = target / "payment-programs"
    env = os.environ.copy()
    env["RUSTC"] = str(tools / "rustc")
    # The guest ABI and memory layout are those of risc0-build 3.0.8.
    cargo_home = Path(env.get("CARGO_HOME", Path.home() / ".cargo")).resolve()
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join([
        "-C", "passes=lower-atomic", "-C", "link-arg=-Ttext=0x00200800",
        "-C", "link-arg=--fatal-warnings", "-C", "panic=abort",
        "--cfg", 'getrandom_backend="custom"',
        f"--remap-path-prefix={ROOT}=/research",
        f"--remap-path-prefix={cargo_home}=/cargo",
    ])
    subprocess.run([
        tools / "cargo", "build", "--locked", "--profile", "guest",
        "--package", "glyphteck-programs", "--features", "guest", "--bins",
        "--target", arch, "--target-dir", build, "--jobs", jobs,
    ], cwd=ROOT, env=env, check=True)
    return build / arch / "guest", prover
