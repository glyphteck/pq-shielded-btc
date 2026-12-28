"""Independent arithmetic for the small, published examples only.

This reads every participant's test instructions together. Never give it
a private wallet. It checks existence, not the wallet's selection strategy,
proofs, signatures, publication space, dust, funding fees or confirmation.
"""

from collections import Counter
from itertools import combinations, product
import json
from pathlib import Path


def inputs(notes, orders):
    """Leave positive change for one payee, exact funding for two."""
    if not orders:
        yield notes, 0
        return
    target = sum(order["sats"] for order in orders)
    for width in (1, 2):
        for selected in combinations(range(len(notes)), width):
            change = sum(notes[i] for i in selected) - target
            if (len(orders) == 1 and change > 0) or (len(orders) == 2 and change == 0):
                rest = tuple(n for i, n in enumerate(notes) if i not in selected)
                yield rest + ((change,) if change else ()), width


def withdrawals(notes):
    """Every partition into pairs with at most one leftover single."""
    if not notes:
        yield ()
    elif len(notes) % 2:
        for i, value in enumerate(notes):
            for tail in withdrawals(notes[:i] + notes[i + 1:]):
                yield ((value, 1), *tail)
    else:
        for i in range(1, len(notes)):
            for tail in withdrawals(notes[1:i] + notes[i + 1:]):
                yield ((notes[0] + notes[i], 2), *tail)


def matching_payouts(balances, plan, limits):
    """Compare public matches with the distinct test wallets behind them.

    The wallet can subtract its own payouts. Only this offline exercise
    has the instructions from every wallet and can count distinct owners.
    """
    matches = set()
    for chosen in product(*(withdrawals(notes) for notes in balances)):
        counts = Counter(claim for claims in chosen for claim in claims)
        if not counts or counts.total() != plan["withdrawals"]:
            continue
        if min(counts.values()) < plan["minimum_groups"]["withdrawals"]:
            continue
        wallets = [Counter(claims) for claims in chosen]
        if any(counts[claim] - mine < policy["min_other_withdrawals"]
               for claims, policy in zip(wallets, limits, strict=True)
               for claim, mine in claims.items()):
            continue
        holders = Counter(claim for claims in wallets for claim in claims)
        for claims in wallets:
            for claim, mine in claims.items():
                matches.add((counts[claim] - 1, counts[claim] - mine, holders[claim] - 1))
    return matches


def check(path):
    plan = json.loads(path.read_text())
    files = {p.stem: p for p in path.parent.glob("*.json") if not p.is_symlink() and p != path}
    names = [spec["name"] for spec in plan["wallets"]]
    if len(set(name.lower() for name in names)) != len(names):
        raise ValueError("duplicate wallet")
    wallets = [json.loads(files[name].read_text()) for name in names]
    limits = [wallet["limits"] for wallet in wallets]
    start = tuple((w["deposit_sats"],) if w["deposit_sats"] else () for w in plan["wallets"])
    principal = sum(map(sum, start))
    floor = plan["minimum_groups"]
    if any(minimum < 1 for minimum in floor.values()) or not plan["windows"]:
        raise ValueError("missing windows or invalid minimum")
    if any(sum(n) < 0 for n in start) or min(Counter(n for n in start if n).values(), default=0) < floor["deposits"]:
        raise ValueError("insufficient matching deposits")

    if any(sum(notes) > limit["max_pending_sats"] for notes, limit in zip(start, limits, strict=True)):
        raise ValueError("deposit exceeds pending limit")

    # The same final notes can follow visibly different input counts.
    states = {(start, ())}
    windows = zip(plan["windows"], *(w["windows"] for w in wallets), strict=True)
    for step, (width, *orders) in enumerate(windows, 1):
        # Make receipts available only after every sender selected its inputs.
        received = [[] for _ in names]
        for sender, group in zip(names, orders, strict=True):
            targets = {order["to"] for order in group}
            if len(group) > 2 or len(group) != len(targets) or sender in targets:
                raise ValueError("invalid payment recipients")
            if plan["delivery"] == "payment_change" and len(group) > 1:
                raise ValueError("payment needs a change slot")
            for order in group:
                if order["sats"] <= 0:
                    raise ValueError("invalid payment amount")
                received[names.index(order["to"])].append(order["sats"])
        after = set()
        for state, profile in states:
            choices = (inputs(notes, group) for notes, group in zip(state, orders, strict=True))
            for choice in product(*choices):
                counts = Counter(n for _, n in choice if n)
                if not counts or counts.total() != width or min(counts.values()) < floor["transfers"]:
                    continue
                balances = tuple(tuple(sorted((*rest, *arrivals)))
                                 for (rest, _), arrivals in zip(choice, received, strict=True))
                if sum(map(sum, balances)) != principal:
                    raise ValueError("unbalanced payment window")
                if all(sum(b) <= cap["max_pending_sats"] for b, cap in zip(balances, limits, strict=True)):
                    after.add((balances, (*profile, (counts[1], counts[2]))))
        if not after:
            raise ValueError(f"no feasible allocations after window {step}")
        states = after
    allocations = {state for state, _ in states}
    valid = {state: matches for state in allocations
             if (matches := matching_payouts(state, plan, limits))}
    if not valid:
        raise ValueError("no allocation meets the withdrawal rules")
    histories = {profile for _, profile in states}
    closing = {profile for state, profile in states if state in valid}
    print(f"{path.parent.name} | {len(closing)}/{len(histories)} input-count histories, "
          f"{len(valid)}/{len(allocations)} final allocations meet withdrawal rules")
    # Enumerate possible wallet sizes from public counts alone. The first
    # window consumes all original notes if all funders pay. Each payment
    # can then deliver at most one note per wallet, including change.
    payments = len(names) * len(plan["windows"])
    payouts = plan["withdrawals"]
    funders = sum(bool(notes) for notes in start)
    max_notes = sum(plan["windows"]) + int(plan["windows"][0] < funders)
    for live in sorted({sum(map(len, state)) for state in valid}):
        pairs = live - payouts
        capacity = max(n + single
                       for n in range(pairs + 1)
                       for single in range(min(1, payouts - pairs) + 1)
                       if 2 * n + single <= max_notes)
        for state in valid:
            if sum(map(len, state)) != live:
                continue
            if any((len(notes) + 1) // 2 > capacity for notes in state):
                raise ValueError("wallet needs more withdrawal frames than scheduled")
        closing_slots = len(names) * capacity
        print(f"  payment frames {payments} ({payments - sum(plan['windows'])} cover) | "
              f"withdrawal and collection frames {closing_slots} each "
              f"({closing_slots - payouts} cover each)")
    for public, external, roles in sorted(set().union(*valid.values())):
        print(f"  other matching payouts {public} | excluding own {external} | "
              f"distinct other test wallets {roles}")


if __name__ == "__main__":
    root = Path(__file__).with_name("rounds")
    examples = sorted(root.glob("*/round.json"))
    if root.is_symlink() or not examples:
        raise ValueError("missing public examples")
    for path in examples:
        if path.is_symlink() or path.parent.is_symlink():
            raise ValueError("expected a local public example")
        check(path)
