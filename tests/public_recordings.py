"""Small checks of the public reader. No signing, proof generation or node."""
from collections import Counter
from io import BytesIO
from math import comb
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "examples"))
import budget
from test_framework.messages import CBlock, CTxOut


def recorded_payment():
    for raw in budget.recording("fixtures/regtest.json")["blocks"]:
        block = CBlock()
        block.deserialize(BytesIO(bytes.fromhex(raw)))
        if len(block.vtx) > 1:
            return block
    raise ValueError("missing payment block")


class PublicRecordings(unittest.TestCase):
    def test_witness_is_checked_separately_from_txids(self):
        block = recorded_payment()
        budget.check_witness(block)
        root = block.calc_merkle_root()
        block.vtx[1].wit.vtxinwit[0].scriptWitness.stack.pop()
        self.assertEqual(block.calc_merkle_root(), root)
        with self.assertRaisesRegex(ValueError, "wrong witness commitment"):
            budget.check_witness(block)

    def test_last_matching_commitment_allows_a_suffix(self):
        block = recorded_payment()
        outputs = block.vtx[0].vout
        original = outputs[-1].scriptPubKey
        earlier = CTxOut(0, original[:6] + bytes(32))
        outputs.insert(0, earlier)
        outputs[-1].scriptPubKey = original + b"\x00"
        budget.check_witness(block)
        outputs.append(earlier)
        with self.assertRaisesRegex(ValueError, "wrong witness commitment"):
            budget.check_witness(block)

    def test_live_script_evidence_matches_both_histories(self):
        for name in ("regtest", "receipts"):
            with self.subTest(recording=name):
                data = budget.recording(f"fixtures/{name}.json")
                index = budget.Index(data["blocks"])
                scripts = data["unspent_scripts"]
                index.check_scripts(scripts)
                for other in (scripts[1:], scripts[::-1], [*scripts, scripts[0]]):
                    with self.assertRaisesRegex(ValueError, "script evidence"):
                        index.check_scripts(other)

    def test_spent_script_must_match_each_funded_output(self):
        prefix, paths, _, _ = budget.alternatives(budget.recording("fixtures/shared.json"))
        root = paths["collected"][0][1]
        coins = {(tx.txid_int, n): out for _, tx, _ in prefix
                 for n, out in enumerate(tx.vout)}
        live = coins.copy()
        value = budget.input_value(root, live)
        self.assertEqual(value, 2005862)
        with self.assertRaisesRegex(ValueError, "already spent"):
            budget.input_value(root, live)
        root.wit.vtxinwit[-1].scriptWitness.stack[-1] += b"\x00"
        with self.assertRaisesRegex(ValueError, "differs from funded output"):
            budget.input_value(root, coins)

    def test_public_inbox_has_three_independently_collected_outputs(self):
        data = budget.recording("fixtures/inbox.json")
        self.assertEqual(list(data), ["blocks"])
        report = budget.block_report(data["blocks"])
        self.assertIsInstance(report, budget.InboxReport)
        self.assertEqual(report.payments, (40_000,) * 3)
        self.assertEqual((report.waiting, report.encrypted_bytes), (24, 4_167))
        self.assertEqual((report.vbytes, report.fees), (8_619, 17_238))
        self.assertEqual(report.collected, 113_538)
        self.assertEqual(report.change + report.collected + report.fees, 5_000_000_000)
        # All three payouts exist before any later spend. Their private
        # grouping and invoice line count cannot be read from these blocks.
        with self.assertRaises(ValueError):
            budget.block_report(data["blocks"][:-1])

    def test_sealed_channel_only_one_branch_can_collect(self):
        data = budget.recording("fixtures/offline.json")
        self.assertEqual(list(data), ["funding", "collected", "expired"])
        prefix, paths, locks, windows = budget.alternatives(data)
        self.assertEqual((len(prefix), locks, len(windows)), (1, 1, 1))
        self.assertEqual(windows[0].first_refund - windows[0].funded, 12)
        self.assertEqual(windows[0].first_refund, windows[0].refunded)
        paid, spent = paths["collected"]
        self.assertEqual(paid[1].vout[0].nValue, 40_000)
        self.assertEqual(spent[1].vout[0].nValue, 37_846)
        for branch, vbytes, sats in [("collected", 2_443, 4_888), ("expired", 1_261, 2_524)]:
            rows = prefix + paths[branch]
            self.assertEqual(sum(tx.get_vsize() for _, tx, _ in rows), vbytes)
            self.assertEqual(sum(fee for _, _, fee in rows), sats)

    def test_independent_receipts_and_owner_exits(self):
        # Count public transitions. Forwarding a private payment during a
        # withdrawal adds no separate update or receipt to the recording.
        for name, deposits, exits, left, updates, vbytes, fees in [
            ("direct", (3_136_000,), (500_000,) * 3, 1_092_000, 1, 246_711, 567_736),
            ("close", (3_136_000,), (1_264_000, 1_464_000), 0, 1, 186_391, 428_630),
            ("forward", (3_136_000,), (500_000, 264_000, 1_464_000, 228_000), 0, 1, 306_945, 706_842),
            ("sealed", (3_000_000,) * 2, (1_864_000,), 3_728_000, 2, 243_645, 564_524),
        ]:
            with self.subTest(recording=name):
                data = budget.recording(f"research/fixtures/independent-{name}.json")
                self.assertEqual(list(data), ["blocks"])
                report = budget.block_report(data["blocks"])
                self.assertEqual(report.deposits, deposits)
                self.assertEqual(report.withdrawals, exits)
                self.assertEqual(report.backing_sats, left)
                self.assertEqual(report.groups["internal pool update"]["transactions"], updates)
                self.assertEqual(report.groups["personal spend"]["transactions"], len(exits))
                all_costs = sum(report.groups.values(), Counter())
                self.assertEqual(all_costs["proofs"], len(deposits) - 1 + updates + len(exits))
                self.assertEqual(all_costs["receipt_bytes"], 223_046 * all_costs["proofs"])
                self.assertEqual(all_costs["signatures"], len(deposits) + len(exits))
                self.assertEqual(all_costs["transactions"], len(deposits) + updates + 2 * len(exits))
                self.assertEqual(report.groups["personal spend"]["miner_sats"], 3_106 * len(exits))
                self.assertEqual((all_costs["vbytes"], all_costs["miner_sats"]), (vbytes, fees))
                self.assertEqual(sum(deposits), left + sum(exits) + 136_000 * (updates + len(exits)))

    def test_programs_and_personal_outputs_reconcile_without_a_prover(self):
        data = budget.recording("research/fixtures/funded-regtest.json")
        report = budget.block_report(data["blocks"])
        self.assertEqual(report.deposits, (4_136_000,) * 4)
        self.assertEqual(report.withdrawals, (1_000_000, 3_097_443))
        self.assertEqual(report.backing_sats, 11_630_557)
        groups = report.groups
        self.assertEqual(sum(groups.values(), Counter()), Counter(
            transactions=18, signatures=9, proofs=12, signature_bytes=51993,
            receipt_bytes=2676552, vbytes=714083, miner_sats=1671034))
        self.assertEqual(groups["internal pool update"]["transactions"], 4)
        self.assertEqual(groups["pool withdrawal"]["transactions"], 2)
        self.assertEqual(groups["split redemption"]["transactions"], 2)
        comparison = budget.recording("research/fixtures/signatures.json")
        personal = budget.block_report(comparison["blocks"])
        self.assertEqual((personal.deposits, personal.withdrawals, personal.backing_sats), ((), (), 0))
        self.assertEqual(personal.groups, {
            "personal spend": Counter(transactions=2, signatures=2, signature_bytes=6325,
                                      vbytes=1799, miner_sats=3598),
        })

    def test_funded_payments_balance_before_and_after_collection(self):
        # These two public examples have a single opening, one withdrawal
        # and one personal sweep. A merge and a payment have the same
        # public update shape. Only the test plan tells which is which.
        for name, deposit, internal, gross, left, vbytes, total in [
            ("paired", 3_136_000, 1, 1_864_000, 1_000_000, 126_157, 289_524),
            ("consolidate", 3_000_000, 4, 928_000, 1_392_000, 302_170, 697_524),
        ]:
            with self.subTest(recording=name):
                blocks = budget.recording(f"research/fixtures/funded-{name}.json")["blocks"]
                report = budget.block_report(blocks)
                self.assertEqual(report.deposits, (deposit,))
                self.assertEqual(report.withdrawals, (gross,))
                self.assertEqual(report.backing_sats, left)
                groups = report.groups
                self.assertEqual(groups["internal pool update"]["transactions"], internal)
                self.assertEqual(groups["pool withdrawal"]["transactions"], 1)
                self.assertEqual(groups["personal spend"]["transactions"], 1)
                fees = groups["internal pool update"]["miner_sats"] + groups["pool withdrawal"]["miner_sats"]
                self.assertEqual(fees, (internal + 1) * 136_000)
                self.assertEqual(left + gross + fees, deposit)
                all_costs = sum(groups.values(), Counter())
                self.assertEqual((all_costs["proofs"], all_costs["signatures"]), (internal + 1, 2))
                self.assertEqual((all_costs["vbytes"], all_costs["miner_sats"]), (vbytes, total))

    def test_cost_of_the_personal_script_and_control_byte(self):
        # Same signature and key. Compare the recorded single-leaf
        # witness with a proposed two-item stack at the byte level only.
        blocks = budget.recording("research/fixtures/signatures.json")["blocks"]
        sizes = []
        for tx, _ in budget.transactions(blocks):
            witness, = tx.wit.vtxinwit
            signature, script, control = witness.scriptWitness.stack
            self.assertEqual((len(script), len(control)), (50, 1))
            key = script[1:-1]
            compact = (budget.ser_compact_size(2) + budget.ser_string(key)
                       + budget.ser_string(signature))
            sizes.append((len(signature), len(witness.serialize()), len(compact)))
        self.assertEqual(sizes, [(5777, 5834, 5830), (548, 605, 601)])

    def test_research_openings_must_match_the_spent_coins(self):
        blocks = budget.recording("research/fixtures/funded-regtest.json")["blocks"]
        coins = {}
        tip, _ = budget.history(blocks[:105], coins)
        _, rows = budget.history(blocks[105:107], coins.copy(), tip, check=budget.check_research_input)
        (_, opening, _), (_, deposit, _) = rows
        first = opening.vin[0].prevout
        owner = coins[first.hash, first.n]
        state = opening.vout[0]
        for tx, pos, prevout in ((opening, 0, owner), (deposit, 1, state)):
            budget.check_research_input(tx, pos, prevout)
            witness = tx.wit.vtxinwit[pos].scriptWitness.stack
            witness[1] = witness[1][:1] + bytes([witness[1][1] ^ 1]) + witness[1][2:]
            with self.assertRaisesRegex(ValueError, "differs from funded output"):
                budget.check_research_input(tx, pos, prevout)

    def test_separate_cancellation_follows_the_deposit(self):
        data = budget.recording("fixtures/regtest.json")
        index = budget.Index(data["blocks"])
        funding = {txid for txid, (tx, _) in index.records.items()
                   if tx.vin[0].prevout.hash not in index.records}
        active = {txid for txid in funding if len(index.spends[txid, 0][0].vout) > 1}
        refunded, = funding - active
        pair = budget.cancellations(index, active)
        self.assertEqual(pair, {refunded, index.spends[refunded, 0][0].txid_int})
        self.assertEqual(sum(index.records[t][1] for t in pair), 6850)
        with self.assertRaisesRegex(ValueError, "independent cancellation"):
            budget.cancellations(index, set())
        del index.spends[refunded, 0]
        with self.assertRaisesRegex(ValueError, "missing cancellation"):
            budget.cancellations(index, active)

    def test_competing_paths_spend_the_same_funding(self):
        cases = {"channel": (1, 1), "independent": (8, 1),
                 "shared": (8, 8), "equal": (8, 8), "exchange": (2, 2), "split-flat": (1, 1),
                 "split-anchored": (1, 1)}
        for name, expected in cases.items():
            with self.subTest(recording=name):
                data = budget.recording(f"fixtures/{name}.json")
                _, _, funded, windows = budget.alternatives(data)
                self.assertEqual((funded, len(windows)), expected)
                with self.assertRaisesRegex(ValueError, "no conflicting spends"):
                    budget.alternatives(dict(data, expired=data["collected"]))
                with self.assertRaisesRegex(ValueError, "same funded outputs"):
                    budget.alternatives(dict(data, expired=data["expired"][:-1]))

    def test_split_paths_price_every_recipient_without_later_collections(self):
        for name, leaves, routes, cost in [("shared", 8, 2, 5196), ("equal", 8, 2, 5196),
                                          ("split-flat", 9, 1, 1392), ("split-anchored", 9, 3, 1428)]:
            with self.subTest(recording=name):
                _, paths, _, _ = budget.alternatives(budget.recording(f"fixtures/{name}.json"))
                rows = paths["collected"]
                fees = {tx.txid_int: fee for _, tx, fee in rows}
                exits = budget.split_paths(rows)
                self.assertEqual(len(exits), leaves)
                self.assertEqual(len({p[-1].txid_int for p in exits.values()}), routes)
                for (txid, n), path in exits.items():
                    self.assertEqual(path[-1].txid_int, txid)
                    self.assertTrue(budget.is_p2wsh(path[-1].vout[n]))
                    self.assertEqual(sum(fees[t.txid_int] for t in path), cost)
                if routes > 1:
                    # Remove each signed branch separately, keeping ancestors
                    # and siblings. Later individual sweeps are not branches.
                    graph = {t.txid_int for path in exits.values() for t in path}
                    for missing in {path[-1].txid_int for path in exits.values()}:
                        partial = [r for r in rows if r[1].txid_int in graph - {missing}]
                        with self.assertRaisesRegex(ValueError, "incomplete split"):
                            budget.split_paths(partial)
                    with self.assertRaisesRegex(ValueError, "incomplete split"):
                        budget.split_paths(rows[:1])
                else:
                    self.assertEqual(budget.split_paths(rows[:1]), exits)

    def test_shared_exits_pay_for_each_ancestor_once(self):
        for name in ("shared", "equal"):
            _, branches, _, _ = budget.alternatives(budget.recording(f"fixtures/{name}.json"))
            rows = branches["collected"]
            costs = budget.selection_costs(rows, budget.split_paths(rows))
            for n in range(1, 9):
                within = 2 * comb(4, n)
                self.assertEqual(costs[n], Counter({
                    (2, 5196, 4): within,
                    (3, 5862, 8): comb(8, n) - within,
                }))
        with self.assertRaisesRegex(ValueError, "invalid split dimensions"):
            budget.selection_costs([], dict.fromkeys(range(17)))

    def test_anchored_exits_keep_the_fee_output_separate(self):
        _, branches, _, _ = budget.alternatives(budget.recording("fixtures/split-anchored.json"))
        rows = branches["collected"]
        costs = budget.selection_costs(rows, budget.split_paths(rows))
        self.assertEqual(costs[9], {(4, 2480, 9): 1})
        self.assertEqual(costs[3], {(2, 1428, 3): 3, (3, 1954, 6): 54, (4, 2480, 9): 27})
        root = rows[0][1]
        self.assertEqual(budget.output_amounts(root), ({60526: 3}, [240]))
        root.vout[0].nValue = 240
        self.assertEqual(budget.output_amounts(root), ({60526: 2, 240: 1}, [240]))

    def test_refunds_follow_each_funding_height(self):
        for name in ("shared", "equal"):
            data = budget.recording(f"fixtures/{name}.json")
            _, _, _, windows = budget.alternatives(data)
            self.assertEqual(windows, [budget.RefundWindow(h, 117, h + 24, h + 24)
                                       for h in range(109, 117)])
            # Only the root must beat the earliest refund.
            self.assertEqual(min(w.first_refund for w in windows) - len(data["funding"]) - 1, 16)
        exchange = budget.recording("fixtures/exchange.json")
        _, _, _, legs = budget.alternatives(exchange)
        self.assertEqual(legs, [budget.RefundWindow(103, 108, 127, 127),
                                budget.RefundWindow(105, 107, 115, 115)])

    def test_refund_delay_must_match_the_script(self):
        _, paths, _, _ = budget.alternatives(budget.recording("fixtures/channel.json"))
        tx = paths["expired"][0][1]
        self.assertEqual(budget.refund_delay(tx), 12)
        tx.vin[0].nSequence += 1
        with self.assertRaisesRegex(ValueError, "differs from funded script"):
            budget.refund_delay(tx)
        for n in (0, 12 | 1 << 22, 12 | 1 << 31):
            tx.vin[0].nSequence = n
            with self.assertRaisesRegex(ValueError, "expected a block delay"):
                budget.refund_delay(tx)

    def test_equal_groups_improve_local_matches_but_disclose_each_amount(self):
        for name, matches, assignments in [("shared", [0] * 2 + [2] * 6, 16), ("equal", [3] * 8, 1)]:
            with self.subTest(recording=name):
                prefix, paths, _, _ = budget.alternatives(budget.recording(f"fixtures/{name}.json"))
                self.assertEqual(sum(fee for _, _, fee in prefix), 2656)
                (_, root, cost), *groups = paths["collected"]
                self.assertEqual(cost + sum(fee for _, _, fee in groups), 5862)
                amounts, peers, net = [], [], []
                for _, tx, fee in groups:
                    values = [o.nValue for o in tx.vout]
                    counts = Counter(values)
                    amounts.extend(values)
                    peers.extend(counts[v] - 1 for v in values)
                    total = root.vout[tx.vin[0].prevout.n].nValue - fee
                    net.append(total)
                    self.assertEqual(sum(values), total)
                    if name == "equal":
                        self.assertEqual(values, [total // 4] * 4)
                self.assertEqual(sorted(amounts), [210_000] * 4 + [290_000] * 4)
                self.assertEqual(sorted(peers), matches)
                self.assertEqual(budget.assignments(amounts, [4, 4], net).total(), assignments)

    def test_public_group_totals_restrict_the_same_set_of_payouts(self):
        values = [210_000, 290_000] * 4
        visible = Counter()
        for count in range(5):
            first = count * 210_000 + (4 - count) * 290_000
            result = budget.assignments(values, [4, 4], [first, sum(values) - first])
            self.assertEqual(result.total(), comb(4, count) ** 2)
            visible.update(result)
        self.assertEqual(visible, budget.assignments(values, [4, 4]))
        self.assertEqual(budget.assignments(values, [4, 4], [920_000, 1_080_000]), {0: 16})
        self.assertEqual(budget.assignments(values, [4, 4], [840_000, 1_160_000]), {3: 1})
        self.assertEqual(budget.assignments(values, [4, 4], [1_000_000] * 2), {1: 36})
        self.assertFalse(budget.assignments(values, [4, 4], [840_000, 1_160_001]))
        self.assertFalse(budget.assignments(values, [4, 4], [839_999, 1_160_001]))
        with self.assertRaisesRegex(ValueError, "invalid split dimensions"):
            budget.assignments(values, [4, 4], [840_000])

    def test_group_assignments_preserve_individual_recipients(self):
        # Choose k of the first amount and 4-k of the second. For each
        # k there are C(4,k)^2 choices for the first group.
        expected = Counter()
        for k in range(5):
            least = min(n for n in (k, 4 - k) if n) - 1
            expected[least] += comb(4, k) ** 2
        self.assertEqual(budget.assignments([1, 2] * 4, [4, 4]), expected)
        self.assertEqual(budget.assignments([1] * 7, [2, 2, 3]), {1: 210})
        self.assertEqual(budget.assignments(range(7), [3, 2, 2]), {0: 210})


if __name__ == "__main__":
    unittest.main()
