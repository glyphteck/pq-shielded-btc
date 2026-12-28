"""Test payment timing with public stock transactions and no mining.

Proposals are alternative blocks on a disconnected regtest node. No
wallets, signing, proof generation, proof verification or transaction relay.
"""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "examples"))
import budget
from test_framework.blocktools import add_witness_commitment, create_block
from test_framework.messages import COIN
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


def available_blocks(heights, delays):
    """Require one confirmation per deposit. Exclude the first refund block."""
    first_refund = min(h + d for h, d in zip(heights, delays, strict=True))
    return max(0, first_refund - max(heights) - 1)


def check_policy(node, tx, fee):
    result, = node.testmempoolaccept([tx.serialize().hex()])
    assert_equal(result["allowed"], True)
    assert_equal(result["vsize"], tx.get_vsize())
    assert_equal(result["fees"]["base"] * COIN, fee)


def proposal(node, transactions, expected=None):
    """BIP 23 validates the candidate on top of the tip without a PoW search."""
    tip = node.getbestblockhash()
    pending = set(node.getrawmempool())
    time = node.getblockheader(tip)["time"] + 1
    block = create_block(int(tip, 16), height=node.getblockcount() + 1, ntime=time,
                         txlist=transactions)
    add_witness_commitment(block)
    answer = node.getblocktemplate({"mode": "proposal", "data": block.serialize().hex()})
    assert_equal(answer, expected)
    assert_equal(node.getbestblockhash(), tip)
    assert_equal(set(node.getrawmempool()), pending)
    return block.get_weight()


def advance(node, blocks, height):
    """Only submit the original, already mined regtest blocks."""
    for raw in blocks[node.getblockcount():height]:
        assert_equal(node.submitblock(raw), None)
    assert_equal(node.getblockcount(), height)


def check_coins(node, index):
    """Compare the active tip and its whole small regtest UTXO set."""
    stats = node.gettxoutsetinfo("none")
    assert_equal(int(stats["bestblock"], 16), index.tip)
    assert_equal(stats["txouts"], len(index.live))
    assert_equal(stats["total_amount"] * COIN, sum(out.nValue for out in index.live.values()))
    for (txid, n), out in index.live.items():
        entry = node.gettxout(f"{txid:064x}", n, False)
        assert_equal(entry["bestblock"], stats["bestblock"])
        assert_equal(entry["value"] * COIN, out.nValue)
        assert_equal(entry["scriptPubKey"]["hex"], out.scriptPubKey.hex())


def check_detached(node, previous, active):
    """For these standard spends, follow which original inputs still exist."""
    coins = set(active.live)
    expected = {}
    for txid, (tx, _) in previous.records.items():
        if txid in active.records:
            continue
        inputs = {(i.prevout.hash, i.prevout.n) for i in tx.vin}
        if inputs <= coins:
            coins.difference_update(inputs)
            coins.update((txid, n) for n in range(len(tx.vout)))
            expected[tx.txid_hex] = tx
    assert_equal(set(node.getrawmempool()), set(expected))
    # Compare each confirmed output with and without the pending spends.
    points = [{"txid": f"{txid:064x}", "vout": n} for txid, n in active.live]
    rows = node.gettxspendingprevout(points, {"mempool_only": True, "return_spending_tx": True})
    for point, query, row in zip(active.live, points, rows, strict=True):
        if point in coins:
            assert_equal(row, query)
            available = node.gettxout(query["txid"], query["vout"], True)
            assert_equal(available["value"] * COIN, active.live[point].nValue)
        else:
            spend, _ = previous.spends[point]
            assert_equal(row, {**query, "spendingtxid": spend.txid_hex,
                               "spendingtx": spend.serialize().hex()})
            assert_equal(node.gettxout(query["txid"], query["vout"], True), None)
    return len(expected)


def rollback_collections(node, index, blocks, height, spends):
    """A detached collection can still spend the payout in the mempool."""
    first = node.getblockhash(height + 1)
    node.invalidateblock(first)
    assert_equal(node.getblockcount(), height)
    short = budget.Index(blocks[:height])
    check_coins(node, short)
    assert_equal(check_detached(node, index, short), len(spends))
    node.reconsiderblock(first)
    assert_equal(node.getrawmempool(), [])
    check_coins(node, index)


class BlockProposals(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--recording", required=True,
                            choices=("regtest", "receipts", "channel", "independent",
                                     "shared", "equal", "exchange", "split-flat", "split-anchored"))

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        # No bind directives when listening is disabled.
        self.bind_to_localhost_only = False
        self.extra_args = [["-networkactive=0", "-listen=0", "-acceptnonstdtxn=0",
                            "-dbcache=8", "-par=1"]]

    def run_test(self):
        node, = self.nodes
        info = node.getnetworkinfo()
        assert_equal((node.getblockchaininfo()["chain"], node.getblockcount(),
                      info["networkactive"], info["connections"]), ("regtest", 0, False, 0))
        data = budget.recording(f"fixtures/{self.options.recording}.json")
        if "blocks" in data:
            self.payments(node, data)
        else:
            self.alternatives(node, data)

    def payments(self, node, data):
        blocks = data["blocks"]
        index = budget.Index(blocks)
        index.check_scripts(data["unspent_scripts"])
        joint, _ = index.settlement()
        parents = [index.records[i.prevout.hash][0] for i in joint.vin]
        _, _, reveals = budget.recover(parents, index.spends)
        pieces = [tx for txid, (tx, _) in index.records.items() if txid in reveals]
        assert_equal(len(pieces), len(reveals))
        if not pieces:
            raise ValueError("expected a public payment history")

        # The deposits are confirmed. Keeping every signed input and output
        # fixed, move the reveals before or after the payout transaction.
        before = min(index.heights[t.txid_int] for t in parents) - 1
        advance(node, blocks, before)
        complete = proposal(node, [*parents, *pieces, joint])
        assert_equal(proposal(node, [*parents, joint, *pieces]), complete)
        # A payout can confirm before its history is available to the wallet.
        payout_only = proposal(node, [*parents, joint])
        if payout_only >= complete:
            raise ValueError("missing publication weight")
        self.log.info("Block weight with coinbase | complete %d | omitting %d reveals %d",
                      complete, len(pieces), payout_only)

        # Compare a common payout collection block with the original order.
        # All of these spends are independent, including the service charges.
        advance(node, blocks, index.heights[joint.txid_int])
        sweeps = [index.spends[joint.txid_int, n][0] for n in range(len(joint.vout) - 1)]
        service = [index.spends[t.txid_int, 1][0] for t in parents if budget.service_sats(t)]
        for tx in sweeps + service:
            assert_equal((len(tx.vin), len(tx.vout)), (1, 1))
            check_policy(node, tx, index.records[tx.txid_int][1])
        weight = proposal(node, sweeps)
        assert_equal(proposal(node, sweeps[::-1]), weight)
        if service:
            proposal(node, [*service, *sweeps])
        self.log.info("Collection proposal | %d separate payout spends | %d vB | %d miner sats",
                      len(sweeps), sum(t.get_vsize() for t in sweeps),
                      sum(index.records[t.txid_int][1] for t in sweeps))
        advance(node, blocks, len(blocks))
        check_coins(node, index)
        rollback_collections(node, index, blocks, index.heights[joint.txid_int], sweeps + service)
        self.log.info("Matched %d pending spends after rollback and restored the original coins",
                      len(sweeps) + len(service))

    def alternatives(self, node, data):
        prefix, paths, count, windows = budget.alternatives(data)
        first = paths["collected"][0][1]
        if count > 1 and len(first.vin) == count:
            self.funding(node, data["funding"], prefix, first, count, windows)

        exits = budget.split_paths(paths["collected"])
        if exits:
            advance(node, data["funding"], len(data["funding"]))
            self.splits(node, paths["collected"], exits)

        # Both histories start with the same funding. Some successful
        # claims can also appear on both branches before the first refund.
        paid = data["funding"] + data["collected"]
        expired = data["funding"] + data["expired"]
        common = next(i for i, (a, b) in enumerate(zip(paid, expired)) if a != b)
        advance(node, paid, len(paid))
        success = budget.Index(paid)
        check_coins(node, success)
        node.invalidateblock(node.getblockhash(common + 1))
        assert_equal(node.getblockcount(), common)
        timeout = budget.Index(expired)
        self.first_refund(node, expired, timeout, paths["collected"], windows)
        advance(node, expired, len(expired))
        check_coins(node, timeout)
        pending = check_detached(node, success, timeout)
        self.log.info("Checked both sets of coins | common prefix %d | %d of %d locks changed spend | %d pending",
                      common, len(windows), count, pending)

    def first_refund(self, node, expired, timeout, collected, windows):
        """Expiry enables a competing spend. It never cancels the signed payout."""
        deadline = min(w.first_refund for w in windows)
        advance(node, expired, deadline - 2)
        # The recordings return the first lock at its first eligible height.
        # Match the conflicting claim by outpoint, independently of its order.
        refunds = [tx for txid, (tx, _) in timeout.records.items() if timeout.heights[txid] == deadline]
        claims = {(i.prevout.hash, i.prevout.n): tx for _, tx, _ in collected for i in tx.vin}
        pairs = []
        for refund in refunds:
            entry, = refund.vin
            point = (entry.prevout.hash, entry.prevout.n)
            claim = claims[point]
            assert_equal(timeout.heights[point[0]] + budget.refund_delay(refund), deadline)
            proposal(node, [claim])
            proposal(node, [refund], "bad-txns-nonfinal")
            pairs.append((claim, refund))
        if not pairs:
            raise ValueError("no refund at first eligibility")
        advance(node, expired, deadline - 1)
        for claim, refund in pairs:
            proposal(node, [claim])
            proposal(node, [refund])
            proposal(node, [claim, refund], "bad-txns-inputs-missingorspent")
            proposal(node, [refund, claim], "bad-txns-inputs-missingorspent")
        self.log.info("Checked both competing spends at %d and premature refund at %d", deadline, deadline - 1)

    def splits(self, node, collected, exits):
        """Can each beneficiary get paid first without opening any sibling?"""
        _, root, fee = collected[0]
        check_policy(node, root, fee)
        # Recipients of the same transaction share a path. Check it once.
        distinct = {path[-1].txid_int: path for path in exits.values()}
        for path in distinct.values():
            assert_equal(path[0], root)
            proposal(node, path)
            if len(path) > 1:
                proposal(node, path[1:], "bad-txns-inputs-missingorspent")
        ids = {t.txid_int for path in distinct.values() for t in path}
        together = [t for _, t, _ in collected if t.txid_int in ids]
        if len(distinct) > 1:
            proposal(node, together)
        self.log.info("Checked both fee and validity of root | %d payouts | %d first paths | %d split steps",
                      len(exits), len(distinct), len(together))

    def funding(self, node, blocks, prefix, root, count, windows):
        heights = [h for h, _, _ in prefix]
        deposits = [tx for _, tx, _ in prefix]
        assert_equal([w.funded for w in windows], heights)
        assert_equal(count, len(heights), len(root.vin))
        assert_equal({i.prevout.hash for i in root.vin}, {tx.txid_int for tx in deposits})
        first, last = min(heights), max(heights)
        advance(node, blocks, first - 1)

        for _, tx, fee in prefix:
            check_policy(node, tx, fee)
        proposal(node, deposits)
        proposal(node, deposits[::-1])
        # One late contributor. The earlier deposits can confirm without
        # the last one but the complete signed root needs every input.
        proposal(node, deposits[:-1])
        proposal(node, [*deposits[:-1], root], "bad-txns-inputs-missingorspent")
        # Consensus alone permits the common spend in the funding block.
        # The wallet waits for the deposits to confirm before accepting.
        proposal(node, [*deposits, root])

        delays = [w.first_refund - w.funded for w in windows]
        recorded = available_blocks(heights, delays)
        together = available_blocks([first] * count, delays)
        late = available_blocks([first] * (count - 1) + [last], delays)
        assert_equal((recorded, together, late), (16, 23, 16))
        self.log.info("Uncontested blocks for the root | recorded %d | together %d | one late %d",
                      recorded, together, late)


if __name__ == "__main__":
    BlockProposals(__file__).main()
