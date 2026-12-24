"""one disposable regtest key per invocation. private state only crosses a pipe."""
import json
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from prepare import PACKAGE

sys.path.insert(0, str(PACKAGE))
from qsb2 import p2wsh_tags as tags, solver
from qsb2.tx import parse_tx

LEVEL = 85
JOINT = 0x81  # BIP 143 SIGHASH_ALL | ANYONECANPAY


def generate(sighash):
    # Every opening committed into the lock already includes its BIP 143 type.
    lock = tags.TagLock.level(LEVEL, sighash=sighash)
    if lock.spend_vsize(bytes(34)) != 1077:
        raise ValueError("unexpected signer weight")
    return tags.to_json(lock, "regtest")


def restore():
    state = json.loads(sys.stdin.readline())
    limits, count, schedule, joins, cap = tags.LEVELS[LEVEL]
    if (state["lock"], state["network"], state["spent_by"], tuple(state["limits"]),
        len(state["scalars"]), state["schedule"], state["joins"], state["cap"]) != (
            "p2wsh-tags", "regtest", None, limits, count, schedule, joins, cap):
        raise ValueError("unexpected signer state")
    return tags.from_json(state)


def prepare_input(lock, tx, amount, path):
    """Find an admissible sequence for this public draft. Never release a witness here."""
    def accept(_, result):
        tx.inputs[0].sequence = int(result["b"])
        plan = lock.try_tx(tx, amount)
        if plan and lock.items_ok(tx, amount, plan):
            return tx.inputs[0].sequence
        return None

    cpu = solver.is_cpu(path)
    batch = solver.CPU_FULL_BATCH if cpu else solver.FULL_LOAD_BATCH
    args = ["--max-hits", 1 << 30]
    if not cpu:
        args.extend(["--batch", batch])
    work = solver.job(lock, tx, amount, start=0, count=1 << 32)
    sequence, _, _ = solver._run_until(path, [work], args, batch, accept)
    return sequence


def spend(operation):
    lock = restore()
    request = json.load(sys.stdin)
    tx = parse_tx(bytes.fromhex(request["tx"]))
    if len(tx.inputs) != 1 or tx.inputs[0].witness or tx.inputs[0].script_sig:
        raise ValueError("expected only the wallet’s own unsigned input")
    path = solver.default_solver()
    if not path:
        raise RuntimeError("run prepare.py before creating a round")
    amount = request["sats"]
    # Version one makes the input's sequence independent of relative timelocks.
    # A joint signing request only needs our own previous output and ALL outputs.
    tx.sighash = lock.sighash
    if tx.sighash != (JOINT if tx.version == 1 else 1):
        raise ValueError("wrong signing mode for the funded script")
    if tx.version == 1:
        if operation == "prepare":
            return prepare_input(lock, tx, amount, path)
        solution = lock.try_tx(tx, amount)
        if not solution or not lock.items_ok(tx, amount, solution):
            raise ValueError("unprepared contribution")
    elif tx.version == 2 and operation == "sign":
        solution, _, _ = solver.search(lock, tx, amount, path)
    else:
        raise ValueError("unexpected signing profile")
    tx.inputs[0].witness = lock.witness(tx, amount, solution)
    return tx.serialize().hex()


if __name__ == "__main__":
    op = sys.argv[1]
    if op in ("generate", "generate-joint"):
        reply = generate(JOINT if op == "generate-joint" else 1)
    elif op == "restore":
        reply = restore().script.hex()
    elif op in ("prepare", "sign"):
        with tempfile.TemporaryDirectory() as directory, solver.signing_jobs(directory + "/lock"):
            reply = spend(op)
    else:
        raise ValueError("unknown operation")
    json.dump(reply, sys.stdout, separators=(",", ":"))
