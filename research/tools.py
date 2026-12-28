"""Pinned RISC Zero guest compiler, target libraries and local prover."""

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
GUEST = "riscv32im-risc0-zkvm-elf"
# The host toolchains ship distinct builds of the same RV32IM libraries.
# Select one target sysroot for the reviewed program identities on every host.
GUEST_DISTRIBUTION = PLATFORMS[("Darwin", "arm64")]
CARGO_REV = "c980f4866141969fab6254a680546a277789d6f0"
CARGO_ARCHIVE = "74431490023e3fbcd6bb72abf09cf54b0339b850bc49e1b2446c88a1be54ea9b"


def digest(archive):
    hasher = sha256()
    with archive.open("rb") as file:
        while chunk := file.read(1 << 20):
            hasher.update(chunk)
    return hasher.hexdigest()


def verified_archive(cache, url, expected):
    archive = cache / expected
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
    return archive


def install(cache, url, expected):
    destination = cache / f"{expected}.tools"
    if destination.exists():
        return destination
    archive = verified_archive(cache, url, expected)
    with tempfile.TemporaryDirectory(dir=cache) as work:
        extracted = Path(work) / "release"
        with tarfile.open(archive) as package:
            package.extractall(extracted, filter="data")
        extracted.rename(destination)
    return destination


def rust_url(triple):
    return f"https://github.com/risc0/rust/releases/download/{RUST}/rust-toolchain-{triple}.tar.gz"


def guest_sysroot(cache, compiler, compiler_hash):
    triple, expected, _ = GUEST_DISTRIBUTION
    if compiler_hash == expected:
        return compiler
    destination = cache / f"{expected}.{GUEST}"
    if destination.exists():
        return destination
    # Only the target libraries cross hosts. Keep the compiler, linker,
    # build scripts, proc macros and prover native.
    archive = verified_archive(cache, rust_url(triple), expected)
    libraries = Path("lib", "rustlib", GUEST, "lib")
    with tempfile.TemporaryDirectory(dir=cache) as work:
        extracted = Path(work) / "sysroot"
        with tarfile.open(archive) as package:
            for member in package:
                if member.isfile() and Path(member.name).parent == libraries:
                    package.extract(member, extracted, filter="data")
        if not any((extracted / libraries).glob("libcore-*.rlib")):
            raise ValueError(f"missing {GUEST} libraries")
        extracted.rename(destination)
    return destination


def guest_cargo(cache, triple, compiler):
    """Use the reference Cargo metadata namespace for RV32 builds only."""
    canonical = GUEST_DISTRIBUTION[0]
    if triple == canonical:
        return compiler / "bin" / "cargo"

    # rust-lang/cargo#13922. Host-unit hashes propagate through build
    # scripts and proc macros to target crates. Use one stable label for
    # that metadata hash. The compiler, linker and host ABI stay native.
    before = "bcx.rustc().host.hash(hasher);"
    after = f'"{canonical}".hash(hasher);'
    recipe = sha256((CARGO_ARCHIVE + before + after).encode()).hexdigest()
    driver = cache / f"cargo-{recipe}"
    if driver.is_file():
        return driver
    url = f"https://codeload.github.com/rust-lang/cargo/tar.gz/{CARGO_REV}"
    archive = verified_archive(cache, url, CARGO_ARCHIVE)
    with tempfile.TemporaryDirectory(dir=cache) as work:
        with tarfile.open(archive) as package:
            package.extractall(work, filter="data")
        source = Path(work) / f"cargo-{CARGO_REV}"
        unit = source / "src/cargo/core/compiler/build_runner/compilation_files.rs"
        text = unit.read_text()
        if text.count(before) != 1:
            raise ValueError("unexpected Cargo metadata source")
        unit.write_text(text.replace(before, after))
        build = Path(work) / "build"
        subprocess.run([
            "cargo", "build", "--locked", "--jobs", "1", "--package", "cargo",
            "--bin", "cargo", "--target-dir", build,
        ], cwd=source, env=dict(os.environ, CARGO_PROFILE_DEV_DEBUG="0", CARGO_INCREMENTAL="0"),
           check=True)
        (build / "debug" / "cargo").rename(driver)
    return driver


def toolchain(target):
    cache = target / "risc0-tools"
    cache.mkdir(parents=True, exist_ok=True)
    key = (platform.system(), platform.machine())
    if key not in PLATFORMS:
        raise RuntimeError(f"no pinned local prover for {key}")
    triple, compiler_hash, prover_hash = PLATFORMS[key]
    compiler = install(cache, rust_url(triple), compiler_hash)
    sysroot = guest_sysroot(cache, compiler, compiler_hash)
    cargo = guest_cargo(cache, triple, compiler)
    linker = compiler / "lib" / "rustlib" / triple / "bin" / "rust-lld"
    prover = install(cache, f"https://github.com/risc0/risc0/releases/download/v{ZKVM}/cargo-risczero-{triple}.tgz", prover_hash)
    return compiler / "bin" / "rustc", cargo, sysroot, linker, prover / "r0vm"


def build_programs(target, jobs):
    rustc, cargo, sysroot, linker, prover = toolchain(target)
    build = target / "payment-programs" / cargo.name
    env = os.environ.copy()
    env["RUSTC"] = str(rustc)
    # The guest ABI and memory layout are those of risc0-build 3.0.8.
    cargo_home = Path(env.get("CARGO_HOME", Path.home() / ".cargo")).resolve()
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join([
        "--sysroot", str(sysroot), "-C", f"linker={linker}",
        "-C", "passes=lower-atomic", "-C", "link-arg=-Ttext=0x00200800",
        "-C", "link-arg=--fatal-warnings", "-C", "panic=abort",
        "--cfg", 'getrandom_backend="custom"',
        f"--remap-path-prefix={ROOT}=/research",
        f"--remap-path-prefix={cargo_home}=/cargo",
    ])
    subprocess.run([
        cargo, "build", "--locked", "--profile", "guest",
        "--package", "glyphteck-programs", "--features", "guest", "--bins",
        "--target", GUEST, "--target-dir", build, "--jobs", jobs,
    ], cwd=ROOT, env=env, check=True)
    return build / GUEST / "guest", prover
