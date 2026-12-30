"""Read public payment groups, byte counts and miner fees from block recordings.

No node, wallet, signature checks or proof system. Use trusted recordings only.
The projections hold all other serialized sizes fixed. See DESIGN.md.
"""
import argparse
from collections import Counter
from functools import cache
from hashlib import sha256
from io import BytesIO
from itertools import combinations, groupby
import json
from pathlib import Path
import sys
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bitcoin/test/functional"))
from test_framework.blocktools import MAX_STANDARD_TX_WEIGHT, WITNESS_COMMITMENT_HEADER, get_witness_script
from test_framework.messages import CBlock, CTxOut, ser_compact_size, ser_string
from test_framework.key import H_POINT, TaggedHash
from test_framework.script import (
    CScript, OP_CHECKSEQUENCEVERIFY, OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_DROP, OP_ELSE, OP_ENDIF,
    OP_FALSE, OP_IF, OP_RETURN, OP_TRUE, SEQUENCE_LOCKTIME_MASK, taproot_construct,
)
from test_framework.script_util import PAY_TO_ANCHOR, script_to_p2wsh_script


# Reference widths in delivery/src/layout.rs and research/binding/src/lib.rs.
CAPSULE = 1_088
MAX_DATA = 16 * 1024
MAX_JOURNAL = 64 * 1024


def recording(path):
    return json.loads((ROOT / path).read_text())


# The regtest checkpoint in Bitcoin Core's kernel/chainparams.cpp.
REGTEST_GENESIS = 0x0F9188F13CB7B2C71F2A335E3A4FC328BF5BEB436012AFCA590B1A11466E2206


def check_witness(block):
    """Validate BIP 141's coinbase commitment with Core's test framework."""
    coinbase = block.vtx[0]
    prefix = bytes([OP_RETURN, 36]) + WITNESS_COMMITMENT_HEADER
    # BIP 141 selects the last matching output. Trailing data is permitted.
    commitment = next((out.scriptPubKey for out in reversed(coinbase.vout)
                       if len(out.scriptPubKey) >= 38 and out.scriptPubKey.startswith(prefix)), None)
    if commitment is None:
        if any(not tx.wit.is_null() for tx in block.vtx):
            raise ValueError("missing witness commitment")
        return
    if len(coinbase.vin) != 1 or len(coinbase.wit.vtxinwit) != 1:
        raise ValueError("missing coinbase witness")
    stack = coinbase.wit.vtxinwit[0].scriptWitness.stack
    if len(stack) != 1 or len(stack[0]) != 32:
        raise ValueError("wrong witness reserved value")
    expected = get_witness_script(block.calc_witness_merkle_root(), int.from_bytes(stack[0], "little"))
    if not commitment.startswith(expected):
        raise ValueError("wrong witness commitment")


def is_p2wsh(output):
    return len(output.scriptPubKey) == 34 and output.scriptPubKey.startswith(b"\x00\x20")


def check_stock_input(tx, pos, source):
    if is_p2wsh(source):
        if tx.vin[pos].scriptSig or pos >= len(tx.wit.vtxinwit):
            raise ValueError("expected a native witness")
        stack = tx.wit.vtxinwit[pos].scriptWitness.stack
        if not stack or script_to_p2wsh_script(stack[-1]) != source.scriptPubKey:
            raise ValueError("witness script differs from funded output")


def input_value(tx, coins, check=check_stock_input):
    """Consume each outpoint once and check its opening against the funding script."""
    value = 0
    for pos, entry in enumerate(tx.vin):
        source = coins.pop((entry.prevout.hash, entry.prevout.n), None)
        if source is None:
            raise ValueError("unknown or already spent output")
        check(tx, pos, source)
        value += source.nValue
    return value


def history(blocks, coins, parent=REGTEST_GENESIS, *, check=check_stock_input):
    """Follow one branch from its own copy of the previously funded outputs."""
    rows = []
    for offset, raw in enumerate(blocks, 1):
        wire = BytesIO(bytes.fromhex(raw))
        block = CBlock()
        block.deserialize(wire)
        if wire.read() or not block.vtx or block.calc_merkle_root() != block.hashMerkleRoot:
            raise ValueError("incomplete block or wrong transaction root")
        if block.hashPrevBlock != parent:
            raise ValueError(f"disconnected branch at block +{offset}")
        check_witness(block)
        parent = block.hash_int
        for pos, tx in enumerate(block.vtx):
            if pos:
                value = input_value(tx, coins, check)
                fee = value - sum(o.nValue for o in tx.vout)
                if fee < 0:
                    raise ValueError("negative fee")
                rows.append((offset, tx, fee))
            txid = tx.txid_int
            for n, output in enumerate(tx.vout):
                if output.scriptPubKey.startswith(bytes([OP_RETURN])):
                    continue
                if (txid, n) in coins:
                    raise ValueError("repeated live output")
                coins[txid, n] = output
    return parent, rows


def transactions(blocks):
    _, rows = history(blocks, {})
    return [(tx, fee) for _, tx, fee in rows]


def assignments(values, widths, subtotals=None):
    """Labelled payouts per group, optionally fixing each group's visible net value."""
    if (sum(widths) != len(values) or not widths or min(widths) < 1 or len(values) > 16
            or (subtotals is not None and len(subtotals) != len(widths))):
        raise ValueError("invalid split dimensions")

    @cache
    def distribute(buckets, group):
        target = None if subtotals is None else subtotals[group]
        if group + 1 == len(widths):
            if target is not None and sum(v * n for v, n in buckets) != target:
                return Counter()
            return Counter({min(n for _, n in buckets) - 1: 1})
        # Choose distinct payouts, including when their amounts match.
        labels = [i for i, (_, n) in enumerate(buckets) for _ in range(n)]
        totals = Counter()
        for chosen in combinations(range(len(labels)), widths[group]):
            here = Counter(labels[i] for i in chosen)
            if target is not None and sum(buckets[i][0] * n for i, n in here.items()) != target:
                continue
            left = tuple(sorted((v, n - here[i]) for i, (v, n) in enumerate(buckets) if n > here[i]))
            least = min(here.values()) - 1
            for other, ways in distribute(left, group + 1).items():
                totals[min(least, other)] += ways
        return totals

    # For a width-only comparison, groups of equal multiplicity are
    # interchangeable. Collapse those cache keys without merging buckets.
    buckets = ((0 if subtotals is None else v, n) for v, n in Counter(values).items())
    return distribute(tuple(sorted(buckets)), 0)


def split_paths(rows):
    """Follow every possible first exit in a recorded, fully opened split.

    Keys are payout outpoints. Each value is just the signed ancestors needed
    to create it, including the common root. The optional fee anchor and later
    spends of individual payouts are outside the split.
    """
    _, root, _ = rows[0]
    if sum(map(is_p2wsh, root.vout)) < 2 or any(not o.nValue for o in root.vout):
        # Bilateral claims have a zero-valued marker. A short redemption
        # or a refund only pays one output.
        return {}
    paths = {}
    for _, tx, _ in rows:
        top = tx is root
        if top:
            path = ()
        else:
            source, = tx.vin
            point = (source.prevout.hash, source.prevout.n)
            if point not in paths:
                raise ValueError("unrelated split input")
            if len(tx.vout) == 1:
                continue  # separate collection
            path = paths.pop(point)
        for n, output in enumerate(tx.vout):
            if top and n == len(tx.vout) - 1 and output.scriptPubKey == PAY_TO_ANCHOR:
                continue
            if not is_p2wsh(output) or output.nValue <= 0:
                raise ValueError("unexpected split output")
            paths[tx.txid_int, n] = (*path, tx)

    # The public scripts give the size of each subtree. An unopened
    # subtree is a group balance and must never count as one recipient.
    width = Counter(tx.txid_int for path in paths.values() for tx in path)
    for _, tx, _ in rows:
        if tx.txid_int not in width:
            continue
        for witness in tx.wit.vtxinwit:
            script = CScript(witness.scriptWitness.stack[-1])
            ops = list(script)
            if tx is root:
                if not ops or ops[0] != OP_IF or OP_ELSE not in ops:
                    raise ValueError("missing split refund")
                ops = ops[1:ops.index(OP_ELSE)]
            n = width[tx.txid_int]
            if (n < 2 or len(ops) != 2 * n
                    or ops[1::2] != [OP_CHECKSIGVERIFY] * (n - 1) + [OP_CHECKSIG]
                    or not all(isinstance(key, bytes) and len(key) == 33 for key in ops[::2])):
                raise ValueError("incomplete split or wrong signing group")
    return paths


def selection_costs(rows, paths):
    """Count shared ancestors once. A published step can pay unselected holders too."""
    if not 1 <= len(paths) <= 16:
        raise ValueError("invalid split dimensions")
    fees = {tx.txid_int: fee for _, tx, fee in rows}
    recipients = Counter(point[0] for point in paths)
    # Selecting another payout in the same branch does not change the
    # transaction set. Keep the multiplicity of these different choices.
    choices = Counter({(0, frozenset()): 1})
    for path in paths.values():
        required = frozenset(tx.txid_int for tx in path)
        extra = Counter()
        for (n, steps), count in choices.items():
            extra[n + 1, steps | required] += count
        choices.update(extra)
    costs = {n: Counter() for n in range(1, len(paths) + 1)}
    for (n, steps), count in choices.items():
        if n:
            fee = sum(fees[t] for t in steps)
            shown = sum(recipients[t] for t in steps)
            costs[n][len(steps), fee, shown] += count
    return costs


def show_paths(rows, paths):
    costs = selection_costs(rows, paths)
    (transactions, total, _), = costs[len(paths)]
    print(f"all split steps | transactions {transactions} | {total:,} miner sats")
    for (n, sats, shown), count in sorted(costs[1].items()):
        print(f"  possible first exits | payouts {count} | transactions {n}, {sats:,} miner sats, "
              f"{shown} of {len(paths)} individual outputs visible")
    for chosen in range(2, len(paths)):
        if len(costs[chosen]) > 1:
            for (n, sats, shown), count in sorted(costs[chosen].items()):
                print(f"  selecting {chosen} payouts | {count} ways | transactions {n}, "
                      f"{sats:,} miner sats, {shown} individual outputs visible")


def compare_groups(rows, paths):
    """Compare group sizes alone with group sizes plus the visible root amounts."""
    if any(len(path) != 2 for path in paths.values()):
        return
    _, root, _ = rows[0]
    fees = {tx.txid_int: fee for _, tx, fee in rows}
    by_output = {path[1].vin[0].prevout.n: path[1] for path in paths.values()}
    children = [by_output[n] for n in sorted(by_output)]
    widths = [len(tx.vout) for tx in children]
    values = [out.nValue for tx in children for out in tx.vout]
    subtotals = [root.vout[n].nValue - fees[by_output[n].txid_int] for n in sorted(by_output)]
    for condition, totals in [(f"keeping widths {widths}", None),
                              (f"also keeping the net group amounts {subtotals}", subtotals)]:
        result = assignments(values, widths, totals)
        print(f"{condition} | possible assignments of payouts {result.total()}")
        for peers, ways in sorted(result.items()):
            print(f"  minimum other equal payouts in the same transaction {peers} | assignments {ways}")
    counts = Counter(values)
    width = widths[0]
    child_fees = {fees[tx.txid_int] for tx in children}
    # When the known list contains just two equally frequent amounts,
    # each balanced child has the same net value. Count labelled outputs.
    if (len(set(widths)) == len(child_fees) == 1 and width >= 4 and width % 2 == 0
            and len(counts) == 2 and len(set(counts.values())) == 1):
        fee, = child_fees
        net = sum(counts) * (width // 2)
        ways = assignments(values, widths, [net] * len(widths))
        print(f"calculated two-amount groups | each root output {net + fee:,} sats | "
              f"{ways.total()} assignments consistent with those totals")
    if len(set(widths)) == len(child_fees) == 1 and all(n % width == 0 for n in counts.values()):
        fee, = child_fees
        roots = sorted(sats * width + fee for sats, n in counts.items() for _ in range(n // width))
        print(f"calculated root outputs for equal groups at {fee:,} sats per child | {roots}")
        print(f"  implied individual amounts | {[(n - fee) // width for n in roots]} sats for each payout in the respective group")


class RefundWindow(NamedTuple):
    funded: int
    collected: int
    first_refund: int
    refunded: int


def refund_delay(tx):
    """Match the one-input, block-delayed refund used by these contracts."""
    if tx.version < 2 or tx.nLockTime or len(tx.vin) != 1 or len(tx.wit.vtxinwit) != 1:
        raise ValueError("wrong refund transaction")
    delay = tx.vin[0].nSequence
    # The wallet uses the exact block count without any flags (BIP 68).
    if not 1 <= delay <= SEQUENCE_LOCKTIME_MASK:
        raise ValueError("expected a block delay")
    stack = tx.wit.vtxinwit[0].scriptWitness.stack
    if len(stack) != 3 or stack[1] != b"":
        raise ValueError("wrong refund witness")
    script = CScript(stack[-1])
    # Match the refund arm of the public witness script, including the
    # minimally encoded delay. Bitcoin Core checks the full script.
    ops = list(script)
    if len(ops) < 8 or ops[0] != OP_IF or not isinstance(ops[-3], bytes) or len(ops[-3]) != 33:
        raise ValueError("wrong refund script")
    arm = CScript([OP_ELSE, delay, OP_CHECKSEQUENCEVERIFY, OP_DROP, ops[-3], OP_CHECKSIG, OP_ENDIF])
    if not script.endswith(arm):
        raise ValueError("refund delay differs from funded script")
    return delay


def alternatives(data):
    """Check that the two histories compete for the same funded outputs."""
    coins = {}
    tip, prefix = history(data["funding"], coins)
    if not prefix:
        raise ValueError("missing funding")
    start = len(data["funding"])
    heights = {tx.txid_int: height for height, tx, _ in prefix}
    paths = {}
    spends = {}
    for name in ("collected", "expired"):
        _, rows = history(data[name], coins.copy(), tip)
        paths[name] = rows
        spends[name] = {(i.prevout.hash, i.prevout.n): (start + offset, tx)
                        for offset, tx, _ in rows for i in tx.vin}

    paid, returned = spends["collected"], spends["expired"]
    funded = coins.keys() & paid.keys()
    if not funded or funded != coins.keys() & returned.keys():
        raise ValueError("branches must spend the same funded outputs")
    # A common first transaction can also split into conflicting children.
    conflicts = {p for p in paid.keys() & returned.keys()
                 if paid[p][1].txid_int != returned[p][1].txid_int}
    if not conflicts:
        raise ValueError("no conflicting spends between branches")
    windows = []
    for point in funded & conflicts:
        height = heights[point[0]]
        confirmed, refund = returned[point]
        if not is_p2wsh(coins[point]):
            raise ValueError("expected a funded P2WSH contract")
        first = height + refund_delay(refund)
        if confirmed < first:
            raise ValueError("premature refund")
        windows.append(RefundWindow(height, paid[point][0], first, confirmed))
    return prefix, paths, len(funded), sorted(windows)


def output_amounts(tx):
    """An anchor is distinguishable by script, even at the same value."""
    amounts, anchors = Counter(), []
    for output in tx.vout:
        if output.scriptPubKey == PAY_TO_ANCHOR:
            anchors.append(output.nValue)
        elif output.nValue:
            amounts[output.nValue] += 1
    return amounts, anchors


def branches(data):
    """Count the common funding once on each mutually exclusive path."""
    def totals(rows):
        return sum(fee for _, _, fee in rows), sum(tx.get_vsize() for _, tx, _ in rows)

    prefix, paths, funded, windows = alternatives(data)
    opening, size = totals(prefix)
    print(f"common funding | {len(prefix)} tx, {size:,} vB, {opening:,} miner sats")
    print(f"funded outputs with a different first spend | {len(windows)} of {funded}")
    for window in windows:
        print(f"  funding {window.funded} | collected {window.collected} | "
              f"first refund block {window.first_refund} | refunded {window.refunded}")
    for name, rows in paths.items():
        extra, more = totals(rows)
        print(f"{name} including funding | {size + more:,} vB, {opening + extra:,} miner sats")
        for offset, tx, fee in rows:
            amounts, anchors = output_amounts(tx)
            visible = ", ".join(f"{n} × {s:,}" for s, n in sorted(amounts.items()))
            matches = sorted(n - 1 for n in amounts.values() for _ in range(n))
            print(f"  block +{offset} | {len(tx.vin)} in, {fee:,} fee, outputs in sats | {visible}")
            for sats in anchors:
                print(f"    separate fee anchor | {sats:,} sats")
            print(f"    other non-anchor outputs of the same amount | {matches}")
        if name == "collected" and (exits := split_paths(rows)):
            show_paths(rows, exits)
            compare_groups(rows, exits)


def envelopes(transcript):
    """Retain public bodies and count opaque proof bytes."""
    data = BytesIO(transcript)

    def read(n):
        field = data.read(n)
        if len(field) != n:
            raise ValueError("short transcript field")
        return field

    def number(n):
        return int.from_bytes(read(n), "little")

    records = []
    while len(transcript) - data.tell() >= 4:
        start = data.tell()
        size = number(4)
        if size == 0:
            data.seek(start)
            break
        tag = number(1)
        if tag not in (1, 2):
            raise ValueError("unexpected envelope")
        read(32)  # verifier id
        count = 1 if tag == 1 else number(2)
        bodies = [read(number(4)) for _ in range(count)]
        if not all(bodies):
            raise ValueError("empty spend body")
        kinds = {body[0] for body in bodies}
        if len(kinds) != 1 or not kinds <= {1, 2, 3, 4}:
            raise ValueError("unexpected spend shapes")
        kind = kinds.pop()
        proof = number(4)
        read(proof)
        if data.tell() != start + 4 + size:
            raise ValueError("unexpected envelope size")
        records.append((kind, bodies, proof))
    used = data.tell()
    if any(data.read()):
        raise ValueError("unexpected padding")
    return used, records


PIECE = 3_500
TAP_LIMIT = 740 * 512
WSH_LIMIT = 3_600 - 43 - 7 * 3
GROUP = 28


def service_sats(tx):
    output = tx.vout[1]
    if output.nValue == 5000 and is_p2wsh(output):
        return output.nValue
    return 0


def first_data(tx):
    return 1 + bool(service_sats(tx))


def layout(size, taproot, tight):
    """Independent width quote for a single row."""
    cap = TAP_LIMIT if taproot else WSH_LIMIT if tight else PIECE
    unit = 4 if tight else 512 if taproot else PIECE
    pieces = (size + cap - 1) // cap
    units = (size + pieces * unit - 1) // (pieces * unit)
    return pieces, max(units * unit, 512)


def chunks(width, taproot):
    if width % 4 or not 512 <= width <= (TAP_LIMIT if taproot else WSH_LIMIT):
        raise ValueError("invalid piece width")
    count = (width + 511) // 512
    short, longer = divmod(width, count)
    return [short + (i < longer) for i in range(count)]


def carrier_budget(pieces, *, first, width, taproot):
    """Independent quote for a single parent and all its reveals at 2 sat/vB."""
    outputs = first + pieces
    parent_base = 4 + 1 + 41 + len(ser_compact_size(outputs)) + outputs * 43 + 4
    weight = 4 * parent_base + 2 + 3_929
    if weight > MAX_STANDARD_TX_WEIGHT:
        raise ValueError("oversized parent")
    vbytes = (weight + 3) // 4
    marker = CScript([OP_RETURN, bytes(37)])
    group, control = (1, len(ser_string(bytes(33)))) if taproot else (GROUP, 0)
    pushes = [bytes(n) for n in chunks(width, taproot)]
    script = CScript([OP_FALSE, OP_IF, bytes(38), *pushes, OP_ENDIF, OP_TRUE])
    for start in range(0, pieces, group):
        count = min(pieces - start, group)
        base = 4 + len(ser_compact_size(count)) + 41 * count + 1 + 8 + len(ser_string(marker)) + 4
        weight = 4 * base + 2 + count * (1 + len(ser_string(script)) + control)
        if weight > MAX_STANDARD_TX_WEIGHT:
            raise ValueError("oversized reveal")
        vbytes += (weight + 3) // 4
    return 2 * vbytes


def commitment(tag, *fields):
    data = b"".join(len(field).to_bytes(8, "little") + field for field in fields)
    return sha256(b"glyphteck/pq-shielded-btc/v2/" + tag + data).digest()


def recover(parents, spends):
    """Read by outpoint. Reconstruct either witness program with Core’s test framework."""
    (offset,) = {first_data(tx) for tx in parents}
    first, pos = spends[(parents[0].txid_int, offset)]
    script = first.wit.vtxinwit[pos].scriptWitness.stack[0]
    digest = list(CScript(script))[2][6:]
    pieces, reveals = [], set()
    program = parents[0].vout[offset].scriptPubKey[:2]
    for parent in parents:
        for output_index, output in enumerate(parent.vout[offset:], start=offset):
            tx, pos = spends[(parent.txid_int, output_index)]
            reveals.add(tx.txid_int)
            stack = tx.wit.vtxinwit[pos].scriptWitness.stack
            script = stack[0]
            if program == b"\x00\x20":
                if len(stack) != 1 or output.scriptPubKey != script_to_p2wsh_script(script):
                    raise ValueError("uncommitted data script")
            elif program == b"\x51\x20":
                h = bytes.fromhex(H_POINT)
                tree = taproot_construct(h, [("data", script)])
                if output.scriptPubKey != tree.scriptPubKey or stack[1:] != [bytes([0xc0 | tree.negflag]) + h]:
                    raise ValueError("uncommitted taproot leaf")
            else:
                raise ValueError("unknown publication")
            first, branch, header, *data, end, result = list(CScript(script))
            expected = b"gsw1" + bytes(divmod(len(pieces), GROUP)) + digest
            # The Core script reader returns OP_0 as an empty data push.
            if (first, branch, end, result) != (b"", OP_IF, OP_ENDIF, 1) or header != expected:
                raise ValueError("unexpected publication script")
            lengths = list(map(len, data))
            if lengths != chunks(sum(lengths), program == b"\x51\x20"):
                raise ValueError("invalid push widths")
            if pieces and len(pieces[0]) != sum(map(len, data)):
                raise ValueError("unequal piece sizes")
            if script != CScript([OP_FALSE, OP_IF, header, *data, OP_ENDIF, OP_TRUE]):
                raise ValueError("noncanonical data script")
            pieces.append(b"".join(data))
    transcript = b"".join(pieces)
    if commitment(b"transcript", transcript) != digest:
        raise ValueError("wrong transcript digest")
    return digest, transcript, reveals


class Index:
    """Keep the active coins and the spending links from one pass over the blocks."""

    def __init__(self, blocks):
        self.live = {}
        self.tip, rows = history(blocks, self.live)
        self.records = {}
        self.heights = {}
        self.spends = {}
        for height, tx, fee in rows:
            txid = tx.txid_int
            if txid in self.records:
                raise ValueError("repeated transaction")
            self.records[txid] = tx, fee
            self.heights[txid] = height
            for pos, entry in enumerate(tx.vin):
                point = entry.prevout.hash, entry.prevout.n
                if point in self.spends:
                    raise ValueError("repeated spend")
                self.spends[point] = tx, pos

    def settlement(self):
        joint = None
        for tx, _ in self.records.values():
            script = tx.vout[-1].scriptPubKey
            if script.startswith(bytes([OP_RETURN])):
                _, payload = CScript(script)
                if payload.startswith(b"gsn2\x02"):
                    if joint is not None or len(payload) != 37:
                        raise ValueError("unexpected distribution")
                    joint, distribution = tx, payload[5:]
        if joint is None:
            raise ValueError("missing distribution")
        return joint, distribution

    def check_scripts(self, scripts):
        # A raw script is useful evidence only when it hashes to an output
        # that still exists. Match in program order, as in the public receipt.
        programs = sorted(output.scriptPubKey for output in self.live.values())
        expected = [script_to_p2wsh_script(bytes.fromhex(raw)) for raw in scripts]
        if len(programs) != len(set(programs)) or programs != expected:
            raise ValueError("unspent outputs differ from the supplied script evidence")


def measurement(count, prefix=""):
    """Count all carrier inputs and outputs, with any published opening records."""
    path = f"fixtures/{prefix}transfers-{count}.json"
    change = prefix.startswith("tight-change-")
    credit_policy = (prefix.removeprefix("dense-").removeprefix("tight-")
                     .removeprefix("change-").removesuffix("p2wsh-"))
    paired = credit_policy in ("issued-", "combined-", "derived-")
    data = recording(path)
    index = Index(data["blocks"])
    records, spends = index.records, index.spends
    parent, parent_fee = next(iter(records.values()))
    if bool(service_sats(parent)) == (paired or prefix.startswith(("direct-", "dense-", "tight-"))):
        raise ValueError("publisher differs from label")
    _, transcript, reveals = recover([parent], spends)
    if set(records) != reveals | {parent.txid_int}:
        raise ValueError("unexpected measurement transactions")
    credits = [bytes.fromhex(h) for h in data["synthetic_deposits"]]
    tag, recovery = (3, 32) if credit_policy == "derived-" else (0, CAPSULE + 24 + 40 + 16)
    if len(credits) != count * (1 + paired) or any(
        len(c) != 1 + 8 + 32 + recovery or c[0] != tag for c in credits
    ):
        raise ValueError("wrong synthetic credit list")
    credit_bytes = 0
    if credit_policy in ("issued-", "derived-"):
        opening = b"".join(len(c).to_bytes(4, "little") + c for c in credits)
        if not transcript.startswith(opening):
            raise ValueError("publication omitted or changed a credit")
        credit_bytes = len(opening)
    wire = transcript[credit_bytes:]
    used, [(kind, bodies, proof)] = envelopes(wire)
    transfers = len(bodies)
    if kind != (3 if paired else 1) or transfers != count or wire[4] != 2:
        raise ValueError("unexpected aggregate arity or count")
    # One length prefix, aggregate tag, verifier ID, count and proof length.
    # Each body has a length, kind, anchor, marker, fee, note count, width
    # and two 32-byte commitments in addition to its encrypted deliveries.
    delivery = used - proof - (4 + 1 + 32 + 2 + 4) - count * (4 + 1 + 4 + 32 * (1 + paired) + 8 + 1 + 2 + 64)
    capsules = 1 if change else 2
    if delivery != count * (capsules * CAPSULE + 2 * (24 + 40 + 16)):
        raise ValueError("unexpected encrypted payment size")
    cost = parent_fee + sum(records[txid][1] for txid in reveals)
    pieces = len(parent.vout) - first_data(parent)
    taproot = parent.vout[first_data(parent)].scriptPubKey[:2] == b"\x51\x20"
    if taproot != ((paired and not prefix.endswith("p2wsh-")) or prefix in ("dense-", "tight-") or "taproot" in prefix):
        raise ValueError("carrier differs from label")
    width = len(transcript) // pieces
    if (pieces, width) != layout(credit_bytes + used, taproot, prefix.startswith("tight-")):
        raise ValueError("unexpected measurement padding")
    if cost != carrier_budget(pieces, first=first_data(parent), width=width, taproot=taproot):
        raise ValueError("publication price differs from quote")
    size = sum(tx.get_vsize() for tx, _ in records.values())
    print(f"\n{prefix or 'balanced-p2wsh'} {count} transfers | {proof:,} proof bytes, {delivery:,} delivery bytes, {credit_bytes:,} credit bytes, {credit_bytes + used:,} framed")
    print(f"publication | {parent.get_vsize():,} parent + {size - parent.get_vsize():,} reveal vB")
    print(f"{size / count:,.3f} vB per transfer | {cost:,} miner sats + {service_sats(parent):,} service sats")
    # Express the full charge in weight units so sub-vbyte components
    # reconcile exactly, including each transaction's rounding.
    units = {
        "proof": proof,
        "delivery": delivery,
        "other frame": used - proof - delivery,
        "opening credits": credit_bytes,
        "padding": len(wire) - used,
        "parent fixed": parent.get_weight() - 4 * 43 * pieces,
        "reward outputs": 4 * 43 * pieces,
        "reveal inputs": sum(4 * 41 * len(records[t][0].vin) for t in reveals),
        "other reveal base": sum(4 * (len(records[t][0].serialize_without_witness())
                                     - 41 * len(records[t][0].vin)) for t in reveals),
        "reveal witness framing": sum(records[t][0].get_weight() -
            4 * len(records[t][0].serialize_without_witness()) for t in reveals) - len(transcript),
        "rounding": 4 * size - sum(tx.get_weight() for tx, _ in records.values()),
    }
    if sum(units.values()) != size * 4 or min(units.values()) < 0:
        raise ValueError("weight does not reconcile")
    print("vB | " + " | ".join(f"{name} {wu / 4:,.2f}" for name, wu in units.items()))
    return wire[:used]


def external(count, prefix, wire):
    """Reassemble missing bytes from the independent full recording."""
    index = Index(recording(f"fixtures/{prefix}transfers-{count}.json")["blocks"])
    records, spends = index.records, index.spends
    parent, _ = next(iter(records.values()))
    _, [(kind, bodies, proof)] = envelopes(wire)
    width = len(bodies)
    if kind != 1 or width != count or proof == 0 or bool(service_sats(parent)) == prefix.startswith("direct-"):
        raise ValueError("unexpected external trial")
    if prefix.removeprefix("direct-") == "commitment-":
        tag, archive, projection = 2, wire, b""
        if len(records) != 1 or len(parent.vout) != first_data(parent) + 1 or parent.vout[-1].nValue:
            raise ValueError("unexpected commitment transaction")
        op, data = CScript(parent.vout[-1].scriptPubKey)
        if op != OP_RETURN:
            raise ValueError("missing archive commitment")
        quote = 2 * ((4 * len(parent.serialize_without_witness()) + 2 + 3929 + 3) // 4)
    else:
        tag = 1
        archive = wire[-4-proof:]
        projection = (len(wire) - 4 - proof).to_bytes(4, "little") + wire[4:-4-proof] + bytes(4)
        _, data, reveals = recover([parent], spends)
        if set(records) != reveals | {parent.txid_int}:
            raise ValueError("unexpected external spends")
        pieces = len(parent.vout) - first_data(parent)
        taproot = parent.vout[first_data(parent)].scriptPubKey[:2] == b"\x51\x20"
        if taproot != ("taproot" in prefix):
            raise ValueError("wrong external carrier")
        quote = carrier_budget(pieces, first=first_data(parent), width=len(data) // pieces, taproot=taproot)
    header = b"gsa1" + bytes([tag]) + len(archive).to_bytes(4, "little")
    expected = header + commitment(b"availability", header, wire) + projection
    if not data.startswith(expected) or any(data[len(expected):]) or (tag == 2 and expected != data):
        raise ValueError("wrong archive or commitment")
    size = sum(tx.get_vsize() for tx, _ in records.values())
    cost = sum(sats for _, sats in records.values())
    if cost != quote:
        raise ValueError("external publication quote mismatch")
    print(f"\n{prefix.rstrip('-')} | {len(expected):,} public bytes, {len(archive):,} external bytes")
    print(f"{size:,} vB | {size / count:,.3f} per transfer | {cost:,} miner sats + {service_sats(parent):,} service sats")
    return len(archive), size


def deposit_terms(tx):
    if (len(tx.vin) != 1 or len(tx.vout) != 3 or not all(map(is_p2wsh, tx.vout[:2]))
            or tx.vout[-1].nValue):
        raise ValueError("wrong deposit outputs")
    op, raw = CScript(tx.vout[-1].scriptPubKey)
    if op != OP_RETURN or raw[:4] != b"gsn2" or len(raw) < 13:
        raise ValueError("expected a funded deposit")
    tag = raw[4]
    amount = int.from_bytes(raw[5:13], "little")
    if not amount or len(raw) != {0: 45 + 1168, 3: 45 + 32}.get(tag):
        raise ValueError("wrong deposit form")
    return amount, tag


def cancellations(index, active):
    """Follow each unused deposit to its own refund. Never classify by remainder."""
    cancelled = set()
    for txid, (tx, _) in index.records.items():
        # Stock recordings start at genesis. Only coinbases are outside records.
        if txid in active or tx.vin[0].prevout.hash in index.records:
            continue
        deposit_terms(tx)
        if (txid, 0) not in index.spends:
            raise ValueError("missing cancellation")
        refund, _ = index.spends[txid, 0]
        if len(refund.vin) != 1 or len(refund.vout) != 1 or not is_p2wsh(refund.vout[0]):
            raise ValueError("expected an independent cancellation")
        cancelled.update((txid, refund.txid_int))
    return cancelled


def public_groups(records, parents, joint, batches):
    """Read only the public edge amounts and spend shapes of a stock round."""
    openings = Counter()
    for parent in parents:
        source, = parent.vin
        if source.prevout.n:
            raise ValueError("wrong deposit output")
        deposit, _ = records[source.prevout.hash]
        openings[deposit_terms(deposit)] += 1

    notes = live = len(parents)
    markers = set()
    windows = []
    claims = {}
    widths = set()
    bodies = (body for _, group, _ in batches for body in group)
    for anchor, group in groupby(bodies, key=lambda b: int.from_bytes(b[1:5], "little")):
        if anchor != notes or claims:
            raise ValueError("wrong payment or exit anchor")
        shapes = Counter()
        consumed = 0
        for body in group:
            inputs = 1 + (body[0] > 2)
            consumed += inputs
            offset = 5 + 32 * inputs
            ids = [body[i:i + 32] for i in range(5, offset, 32)]
            if ids != sorted(set(ids)) or markers.intersection(ids):
                raise ValueError("repeated or unordered marker")
            markers.update(ids)
            if body[offset:offset + 8] != bytes(8):
                raise ValueError("unexpected note fee")
            tail = body[offset + 8:]
            if body[0] in (1, 3):
                width = int.from_bytes(tail[1:3], "little")
                if tail[:1] != b"\x02" or not width or len(tail) != 3 + 2 * (32 + width):
                    raise ValueError("wrong payment slots")
                widths.add(width)
                shapes[inputs] += 1
            else:
                amount = int.from_bytes(tail[:8], "little")
                program = tail[8:40]
                if len(tail) != 41 or tail[-1] or not amount or program in claims:
                    raise ValueError("invalid or repeated payout")
                claims[program] = amount, inputs
        if consumed > live or (shapes and claims):
            raise ValueError("wrong spend count or mixed payment and exit")
        created = 2 * shapes.total()
        notes += created
        live += created - consumed
        if shapes:
            windows.append(shapes)

    if not windows or len(widths) != 1 or not claims or live:
        raise ValueError("incomplete payment history")
    expected = [(b"\x00\x20" + key, sats) for key, (sats, _) in sorted(claims.items())]
    outputs = [(out.scriptPubKey, out.nValue) for out in joint.vout[:-1]]
    if outputs != expected or joint.vout[-1].nValue:
        raise ValueError("payouts differ from withdrawal claims")
    principal = sum(n * amount for (amount, _), n in openings.items())
    if sum(sats for _, sats in outputs) != principal:
        raise ValueError("deposits and payouts disagree")
    return openings, windows, [claims[key] for key in sorted(claims)], notes, len(markers)


def show_groups(openings, windows, payouts, commitments, markers):
    print(f"commitments | {commitments}, spent markers | {markers}")
    print("visible groups | each count measures events. one wallet may appear multiple times.")
    for (amount, tag), count in sorted(openings.items()):
        method = "derived" if tag == 3 else "encrypted"
        print(f"deposit | {count} × {amount:,} sats, {method}")
    for i, shapes in enumerate(windows, 1):
        print(f"payment window {i} | {shapes[1]} one-input, {shapes[2]} two-input")
    for (amount, inputs), count in sorted(Counter(payouts).items()):
        print(f"withdrawal | {count} × {amount:,} sats, {inputs}-input")


def show_collection(payouts, spending, records, heights):
    """Refine the same payout groups with public facts from the later spends."""
    shape = []
    timing = []
    for claim, tx in zip(payouts, spending, strict=True):
        key = (claim, len(tx.vin), len(tx.vout), records[tx.txid_int][1])
        shape.append(key)
        timing.append((key, heights[tx.txid_int]))
    for label, groups in [
        ("withdrawal amount and note count", payouts),
        ("also same spend input count, output count and fee", shape),
        ("also spent in the same block", timing),
    ]:
        print(f"  {label} | group sizes {sorted(Counter(groups).values())}")


def stock(data):
    blocks = data["blocks"]
    index = Index(blocks)
    index.check_scripts(data["unspent_scripts"])
    records, spends, heights = index.records, index.spends, index.heights
    joint, distribution = index.settlement()

    parents = [records[i.prevout.hash][0] for i in joint.vin]
    if any(i.prevout.n != 0 for i in joint.vin):
        raise ValueError("wrong reserve")
    (offset,) = {first_data(tx) for tx in parents}
    (pieces,) = {len(tx.vout) - offset for tx in parents}
    digest, transcript, reveals = recover(parents, spends)
    roster = b"".join(
        entry.prevout.serialize() + parent.vout[0].serialize()
        for entry, parent in zip(joint.vin, parents)
    )
    if len(digest) != 32 or commitment(b"distribution", digest, roster) != distribution:
        raise ValueError("wrong distribution commitment")
    used, batches = envelopes(transcript)
    visible = public_groups(records, parents, joint, batches)
    payments = [(len(b), p) for kind, b, p in batches if kind in (1, 3)]
    exits = [(len(b), p) for kind, b, p in batches if kind in (2, 4)]
    transfers = sum(n for n, _ in payments)
    payouts = sum(n for n, _ in exits)
    if payouts != len(joint.vout) - 1:
        raise ValueError("wrong payout count")
    publication = {p.txid_int for p in parents} | reveals
    paid = sum(records[t][1] for t in publication)
    taproot = parents[0].vout[offset].scriptPubKey[:2] == b"\x51\x20"
    width = len(transcript) // (len(parents) * pieces)
    if paid != len(parents) * carrier_budget(pieces, first=offset, width=width, taproot=taproot):
        raise ValueError("witness costs differ from the quote")
    total = sum(fee for _, fee in records.values())
    vsize = sum(tx.get_vsize() for tx, _ in records.values())
    service = sum(map(service_sats, parents))
    incoming = {tx.vin[0].prevout.hash for tx in parents}
    spending = [spends[(joint.txid_int, n)][0] for n in range(payouts)]
    sweeps = {tx.txid_int for tx in spending}
    collection = {spends[(p.txid_int, 1)][0].txid_int for p in parents if service_sats(p)}
    cancelled = cancellations(index, incoming)
    components = {
        "deposits": incoming,
        "publication": publication,
        "settlement": {joint.txid_int},
        "payout sweeps": sweeps,
        "publisher sweeps": collection,
        "cancellation exercise": cancelled,
    }
    if set.union(*components.values()) != records.keys():
        raise ValueError("unaccounted stock transaction")
    if sum(map(len, components.values())) != len(records):
        raise ValueError("overlapping fee categories")
    print(f"stock recording | funders {len(parents)}, transfers {transfers}, exits {payouts}")
    print(f"tip at height {len(blocks)} | {index.tip:064x}")
    print(f"settlement at height {heights[joint.txid_int]} | {joint.txid_hex}")
    print(f"witness transaction id | {joint.wtxid_hex}")
    print(f"unspent | {len(index.live)} outputs, {sum(o.nValue for o in index.live.values()):,} sats")
    show_groups(*visible)
    combined = sum(len(records[t][0].vin) > 1 for t in sweeps)
    print(f"collection | {len(sweeps)} transactions, {combined} with additional inputs")
    show_collection(visible[2], spending, records, heights)
    print(f"{used:,} bytes used, {len(transcript) - used:,} padding, digest {digest.hex()}")
    for label, groups in [("transfer", payments), ("exit", exits)]:
        print(f"{label} | proof count {len(groups)}, {sum(p for _, p in groups):,} proof bytes")
    print(f"publication | {len(parents)} parents, {len(reveals)} reveals, {paid:,} miner sats")
    print(f"all spends | {vsize:,} vB, {total:,} miner sats, {service:,} gross service sats")
    retained = service - sum(records[t][1] for t in collection)
    if retained < 0:
        raise ValueError("collection costs exceed the service payment")
    participant_cost = total + retained
    print(f"all costs | {retained:,} net service sats, {participant_cost:,} participant sats")
    if cancelled:
        active_cost = participant_cost - sum(records[t][1] for t in cancelled)
        print(f"active round excluding separate cancellations | {active_cost:,} participant sats")
    if transfers:
        print(f"per transfer including all recorded costs | {participant_cost / transfers:,.3f} sats")
    for name, ids in components.items():
        if ids:
            size = sum(records[t][0].get_vsize() for t in ids)
            miner = sum(records[t][1] for t in ids)
            print(f"{name} | {len(ids)} tx, {size:,} vB, {miner:,} miner sats")
    print("same number of funding rows at 2 sat/vB, excluding service")
    print("                 pieces/row    capacity    publication sats    all miner sats")
    row = (used + len(parents) - 1) // len(parents)
    for label, (n, width) in [("recorded", (pieces, width)), ("bucket quote", layout(row, taproot, False)),
                              ("tight quote", layout(row, taproot, True))]:
        budget = len(parents) * carrier_budget(n, first=offset, width=width, taproot=taproot)
        capacity = len(parents) * n * width
        print(f"{label:16} {n:10} {capacity:11,} {budget:19,} {total - paid + budget:17,}")
    print("a different capacity requires new funding, proofs and signatures.")


def check_research_input(tx, pos, source):
    """Check the exact single-leaf and single-state openings used in the recordings."""
    if tx.vin[pos].scriptSig or pos >= len(tx.wit.vtxinwit):
        raise ValueError("expected a research witness")
    stack = tx.wit.vtxinwit[pos].scriptWitness.stack
    if len(stack) == 3:
        signature, leaf, control = stack
        if (not signature or len(leaf) != 50 or leaf[0] != 48
                or leaf[-1] != OP_CHECKSIG or control != b"\xc3"):
            raise ValueError("unexpected personal leaf")
        expected = b"\x52\x20" + TaggedHash("TapLeaf", b"\xc2" + ser_string(leaf))
    elif len(stack) == 4:
        image, state, event, receipt = stack
        if (len(image) != 32 or len(state) != 32 or not 1 <= len(event) <= MAX_DATA
                or not 1 <= len(receipt) <= 384_000):
            raise ValueError("unexpected state opening")
        expected = b"\x53\x20" + sha256(b"glyphteck/bitcoin/proof-lock/v1\0" + image + state).digest()
    else:
        raise ValueError("unexpected research input")
    if source.scriptPubKey != expected:
        raise ValueError("research witness differs from funded output")


class InboxReport(NamedTuple):
    payments: tuple[int, ...]
    change: int
    collected: int
    waiting: int
    encrypted_bytes: int
    vbytes: int
    fees: int


def inbox_report(rows):
    """Check the public address trial, inferring change only from the later spends."""
    (paid, parent, _), *spends = rows
    payouts, statement = parent.vout[:-1], parent.vout[-1]
    scripts = [out.scriptPubKey for out in payouts]
    if (not 1 <= len(spends) <= 32 or len(payouts) != len(spends) + 1
            or any(not is_p2wsh(out) or out.nValue <= 0 for out in payouts)
            or scripts != sorted(set(scripts))):
        raise ValueError("unexpected address payment")
    op, raw = CScript(statement.scriptPubKey)
    width = CAPSULE + 24 + 16 + 4 + 1 + 8 * 32
    if (op != OP_RETURN or statement.nValue or not isinstance(raw, bytes)
            or len(raw) != width * len(spends)
            or CScript([op, raw]) != statement.scriptPubKey):
        raise ValueError("wrong statement encoding")
    frames = [raw[i:i + width] for i in range(0, len(raw), width)]
    if frames != sorted(set(frames)):
        raise ValueError("duplicate or unordered statement")
    available = dict(enumerate(payouts))
    totals = []
    collected = 0
    end = spends[0][0]
    for height, tx, _ in spends:
        point = tx.vin[0].prevout
        if (height <= paid or height != end or point.hash != parent.txid_int
                or point.n not in available or len(tx.vout) != 1 or not is_p2wsh(tx.vout[0])
                or tx.vout[0].scriptPubKey in scripts):
            raise ValueError("collection does not spend a separate payout")
        scripts.append(tx.vout[0].scriptPubKey)
        totals.append(available.pop(point.n).nValue)
        collected += tx.vout[0].nValue
    change, = available.values()
    return InboxReport(tuple(sorted(totals)), change.nValue, collected, end - paid - 1, len(raw),
                       sum(tx.get_vsize() for _, tx, _ in rows), sum(fee for _, _, fee in rows))


def block_report(blocks):
    """Select the payment rules from the actual previous outputs."""
    kinds = set()

    def check(tx, pos, source):
        stock = is_p2wsh(source)
        kinds.add(stock)
        if stock:
            check_stock_input(tx, pos, source)
            if len(tx.vin) != 1 or len(tx.wit.vtxinwit[pos].scriptWitness.stack) != 50:
                raise ValueError("expected a one-use stock output")
        else:
            check_research_input(tx, pos, source)

    _, rows = history(blocks, {}, check=check)
    if len(kinds) != 1:
        raise ValueError("empty or mixed payment recording")
    return inbox_report(rows) if kinds == {True} else research_report(rows)


class ResearchReport(NamedTuple):
    groups: dict[str, Counter]
    deposits: tuple[int, ...]
    withdrawals: tuple[int, ...]
    backing_sats: int


def research_report(rows):
    """Measure public transaction shapes, without assuming a count of private payments."""
    pins = {bytes.fromhex(value): name for name, value in recording("research/programs/images.json").items()}
    # Both pool programs create a v3 output with a personal change output.
    # Only the subsequent spend reveals which pinned program was selected.
    programs = {}
    for _, tx, _ in rows:
        for entry, witness in zip(tx.vin, tx.wit.vtxinwit, strict=True):
            stack = witness.scriptWitness.stack
            if len(stack) == 4:
                programs[entry.prevout.hash, entry.prevout.n] = pins.get(stack[0])
    key, state, data = b"\x52\x20", b"\x53\x20", bytes([OP_RETURN])
    openings = {
        (key,): ("personal spend", None),
        (state, key, data): ("pool opening", "pool"),
        (state, data): ("split funding", "split"),
    }
    updates = {
        ("pool", 0, (3, 4), (state, key)): "pool deposit",
        ("pool", 1, (4,), (state,)): "internal pool update",
        ("pool", 1, (4,), (state, key)): "pool withdrawal",
        ("pool", 1, (4,), (key,)): "pool withdrawal",
        ("split", 0, (4,), (state,)): "split issuance",
        ("split", 1, (4,), (state, key)): "split redemption",
        ("split", 1, (4,), (key,)): "split redemption",
    }
    groups = {}
    deposits, withdrawals = [], []
    backing = 0
    live = {}
    for height, tx, fee in rows:
        stacks = [w.scriptWitness.stack for w in tx.wit.vtxinwit]
        shape = tuple(map(len, stacks))
        outputs = tuple(data if o.scriptPubKey.startswith(data) and not o.nValue
                        else o.scriptPubKey[:2] if len(o.scriptPubKey) == 34 else None
                        for o in tx.vout)
        if shape == (3,):
            stage, program = openings.get(outputs, (None, None))
            if program == "pool":
                program = programs.get((tx.txid_int, 0))
                if program not in ("pool", "rolling"):
                    raise ValueError("unrevealed or unknown pool program")
            if program in live:
                raise ValueError("repeated program opening")
        elif shape in ((4,), (3, 4)):
            image, _, event, _ = stacks[-1]
            program = pins.get(image)
            source = tx.vin[-1].prevout
            if live.pop(program, None) != (source.hash, source.n):
                raise ValueError("unexpected program or state outpoint")
            family = "pool" if program == "rolling" else program
            stage = updates.get((family, event[0], shape, outputs))
        else:
            raise ValueError("unexpected research witness layout")
        if not stage:
            raise ValueError(f"unknown program transaction at {height}")
        if program in ("pool", "rolling"):
            after = tx.vout[0].nValue if outputs[0] == state else 0
            if outputs[0] == state and after <= 0:
                raise ValueError("empty pool successor")
            if stage in ("pool opening", "pool deposit"):
                if after <= backing:
                    raise ValueError("deposit did not increase backing")
                deposits.append(after - backing)
            else:
                payout = 0
                if stage == "pool withdrawal":
                    payout = tx.vout[-1].nValue
                    if payout <= 0:
                        raise ValueError("empty pool withdrawal")
                    withdrawals.append(payout)
                if backing != after + fee + payout:
                    raise ValueError("pool balance does not reconcile")
            backing = after
        if outputs[0] == state:
            live[program] = (tx.txid_int, 0)
        costs = groups.setdefault(stage, Counter())
        costs.update(transactions=1, signatures=shape.count(3), proofs=shape.count(4),
                     signature_bytes=sum(len(s[0]) for s in stacks if len(s) == 3),
                     receipt_bytes=sum(len(s[3]) for s in stacks if len(s) == 4),
                     vbytes=tx.get_vsize(), miner_sats=fee)
    return ResearchReport(groups, tuple(deposits), tuple(withdrawals), backing)


def show_blocks(blocks):
    report = block_report(blocks)
    if isinstance(report, InboxReport):
        print(f"stock address payment | {len(blocks)} blocks | signatures and itemization unchecked")
        print(f"outputs spent after {report.waiting} intervening blocks (sats) | {list(report.payments)}")
        print(f"remaining output | {report.change:,} sats | collected | {report.collected:,} sats")
        print(f"encrypted statements | {report.encrypted_bytes:,} bytes")
        print(f"total | {1 + len(report.payments)} tx, {report.vbytes:,} vB, {report.fees:,} miner sats")
        return
    groups = report.groups
    print(f"research recording | {len(blocks)} blocks | signature and proof validity unchecked")
    if report.deposits:
        print(f"visible deposits (sats) | {list(report.deposits)}")
        print(f"visible withdrawals before personal fees (sats) | {list(report.withdrawals)}")
        print(f"remaining pool backing | {report.backing_sats:,} sats")
    totals = sum(groups.values(), Counter())
    for stage, c in [*groups.items(), ("total", totals)]:
        print(f"{stage} | {c['transactions']} tx, {c['vbytes']:,} vB, {c['miner_sats']:,} miner sats | "
              f"signatures {c['signatures']}, proofs {c['proofs']}")
    print(f"witness elements | signatures {totals['signature_bytes']:,} bytes, "
          f"receipts {totals['receipt_bytes']:,} bytes")
    print(f"difference from 2 sats/vB | {totals['miner_sats'] - 2 * totals['vbytes']:,} sats")


def research():
    """A proposed batch format. Keep key encapsulations in the proof input."""
    pins = json.loads((ROOT / "research/programs/images.json").read_text())
    for tx, fee in transactions(recording("research/fixtures/funded-regtest.json")["blocks"]):
        if len(tx.vin) != 1 or len(tx.vout) != 1 or not tx.wit.vtxinwit:
            continue
        stack = tx.wit.vtxinwit[0].scriptWitness.stack
        if (
            len(stack) == 4
            and stack[0].hex() == pins["pool"]
            and tx.vout[0].scriptPubKey[:2] == b"\x53\x20"
        ):
            break
    else:
        raise ValueError("missing internal pool spend")
    event = stack[2]
    # Event::Spend, two markers, two (commitment, Borsh memo) pairs, no payout.
    offset = 1 + 2 * 32
    frames = []
    for _ in range(2):
        offset += 32
        length = int.from_bytes(event[offset:offset + 4], "little")
        if length <= CAPSULE:
            raise ValueError("missing encrypted memo body")
        frames.append(length - CAPSULE)
        offset += 4 + length
    if event[0] != 1 or event[offset:] != b"\x00" or frames[0] != frames[1]:
        raise ValueError("unexpected internal event")
    print(f"\nresearch recording | {len(event):,} event bytes, {len(stack[3]):,} receipt bytes")
    print(f"one payment | {tx.get_vsize():,} vB, {fee:,} sats paid")
    print("projected sizes at fixed receipt length, no exits")
    print("payments     data    payload   journal    weight        vB   data/journal/weight fit")

    # Context::journal for this single proof input with one successor, one
    # zero-value data output and an empty scriptSig. Borsh counts use four bytes.
    header = len(b"glyphteck/bitcoin/proof-transaction/v1\0") + 32 + 4 + 4
    inputs = 4 + (32 + 4 + 4 + 4) + (8 + 4 + 34) + (1 + 32)
    outputs = 4 + (8 + 4 + 34) + (8 + 4)
    frame = sum(frames)
    tx.vout.append(CTxOut())
    count = 1
    while True:
        # Use dummy lengths in memory only. This is not a signed or valid spend.
        data = 4 + count * (len(event) - frame)
        payload = count * frame
        stack[2] = bytes(data)
        tx.vout[-1].scriptPubKey = CScript([OP_RETURN, bytes(payload)])
        journal = header + inputs + outputs + len(tx.vout[-1].scriptPubKey) + 4 + data
        weight = tx.get_weight()
        fits = data <= MAX_DATA and journal <= MAX_JOURNAL and weight <= MAX_STANDARD_TX_WEIGHT
        print(f"{count:8} {data:8,} {payload:10,} {journal:9,} {weight:9,} {tx.get_vsize():9,}   {fits}")
        if not fits:
            break
        count += 1


def publications():
    """Compare the measured carriers independently of any completed settlement."""
    def payment_bodies(wire):
        used, [(_, _, proof)] = envelopes(wire)
        return wire[37:used - proof - 4]

    for label in ["", "compact-"]:
        original = measurement(8, label)
        if original != measurement(8, label + "taproot-"):
            raise ValueError("different proof, spend or encrypted delivery")
        if label == "compact-":
            dense = measurement(8, "dense-")
            if payment_bodies(original) != payment_bodies(dense):
                raise ValueError("dense encoding changed the payment")
            for name in ("tight-", "tight-p2wsh-"):
                if measurement(8, name) != dense:
                    raise ValueError("padding changed the payment")
            for label in ["direct-", "direct-taproot-"]:
                if original != measurement(8, label):
                    raise ValueError("publisher changed the payment bytes")
            for label in ["", "direct-"]:
                for mode in ["detached-", "detached-taproot-", "commitment-"]:
                    external(8, label + mode, original)
    measurement(16)
    issued = measurement(8, "issued-")
    for variant in ("derived-", "combined-", "issued-p2wsh-", "derived-p2wsh-", "combined-p2wsh-"):
        if measurement(8, variant) != issued:
            raise ValueError("credit policy changed a paired payment")
    packed = measurement(8, "tight-issued-")
    if payment_bodies(packed) != payment_bodies(issued) or packed != measurement(8, "tight-issued-p2wsh-"):
        raise ValueError("dense encoding changed a paired payment")

    def minted(label):
        raw = json.loads((ROOT / f"fixtures/{label}-transfers-8.json").read_text())
        return [bytes.fromhex(c)[1:41] for c in raw["synthetic_deposits"]]
    if any(minted("issued") != minted(label) for label in
           ("derived", "combined", "issued-p2wsh", "derived-p2wsh", "combined-p2wsh",
            "tight-issued", "tight-issued-p2wsh")):
        raise ValueError("different credit amounts or hidden owners")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--round", type=Path, metavar="FILE",
                        help="read public amounts, spend shapes and fees in a stock or research regtest recording")
    args = parser.parse_args()
    if args.round is not None:
        raw = (ROOT / args.round).read_bytes()
        print(f"recording SHA-256 | {sha256(raw).hexdigest()}")
        data = json.loads(raw)
        if set(data) == {"blocks"}:
            show_blocks(data["blocks"])
        elif "blocks" in data:
            stock(data)
        else:
            branches(data)
    else:
        stock(recording("fixtures/regtest.json"))
        publications()
        research()
