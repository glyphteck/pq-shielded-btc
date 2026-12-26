# Copyright (c) 2026 Glyphteck Corp
# Distributed under the MIT software license, see the accompanying file COPYING.
"""Exercise the installed indexing profile with the public SDK and a temporary chain."""

import json
from pathlib import Path
import subprocess

from test_framework.address import (
    ADDRESS_BCRT1_P2WSH_OP_TRUE,
    ADDRESS_BCRT1_UNSPENDABLE,
)
from test_framework.messages import COIN
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, rpc_port


HERE = Path(__file__).resolve().parent


class L1Test(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.wallet_names = []
        self.extra_args = [["-listen=0", "-networkactive=0", "-par=1", "-dbcache=32"]]
        self.extra_init = [{"extra_conf": (HERE / "l1.conf").read_text(encoding="utf-8").splitlines()}]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        assert_equal(node.getblockchaininfo()["chain"], "regtest")
        assert_equal(node.getnetworkinfo()["networkactive"], False)
        assert_equal(node.getconnectioncount(), 0)
        node.createwallet(wallet_name="recipient", load_on_startup=True)
        assert_equal(node.getwalletinfo()["descriptors"], True)
        destination = node.getnewaddress("", "bech32m")
        # Only the public BIP86 receive point crosses from the SDK to Core.
        receive = json.loads(subprocess.check_output(
            ["node", HERE / "l1.mjs", "receive"], timeout=self.rpc_timeout,
        ))
        address = receive["address"]
        descriptor = node.getdescriptorinfo(f"tr({receive['publicKey'][2:]})")
        assert_equal(descriptor["hasprivatekeys"], False)
        assert_equal(node.deriveaddresses(descriptor["descriptor"]), [address])
        anchor = self.generatetoaddress(node, 1, address)[0]
        reward = node.getblock(anchor, 2)["tx"][0]
        output = reward["vout"][0]
        assert_equal(output["scriptPubKey"]["address"], address)

        def observe(height, **state):
            assert_equal(node.getblockcount(), height)
            indexes = ["txindex", "basic block filter index"]

            def ready():
                info = node.getindexinfo()
                return all(info[name]["synced"] and info[name]["best_block_height"] == height for name in indexes)

            self.wait_until(ready)
            expected = {
                "url": f"http://127.0.0.1:{rpc_port(node.index)}",
                "cookieFile": str(node.chain_path / ".cookie"),
                "genesis": node.getblockhash(0),
                "anchor": anchor,
                "height": height,
                "tip": node.getbestblockhash(),
                "address": address,
                "script": output["scriptPubKey"]["hex"],
                "txid": reward["txid"],
                "transaction": node.getrawtransaction(reward["txid"]),
                "valueSats": int(output["value"] * COIN),
                **state,
            }
            result = subprocess.check_output(
                ["node", HERE / "l1.mjs"], input=json.dumps(expected), text=True, timeout=self.rpc_timeout,
            )
            if result:
                return json.loads(result)

        self.log.info("Check BIP86 discovery and coinbase maturity on both sides of a reorg")
        self.generatetoaddress(node, 98, ADDRESS_BCRT1_UNSPENDABLE)
        observe(99, mature=False)
        self.generatetoaddress(node, 1, ADDRESS_BCRT1_UNSPENDABLE)
        observe(100, mature=True)
        # The indexes rewind on the first connection along a replacement branch.
        node.invalidateblock(node.getblockhash(99))
        self.generatetoaddress(node, 1, ADDRESS_BCRT1_P2WSH_OP_TRUE)
        observe(99, mature=False)

        self.log.info("Sign once in the SDK and check Core policy, relay, change and receipt")
        self.generatetoaddress(node, 1, ADDRESS_BCRT1_P2WSH_OP_TRUE)
        payment = observe(100, mature=True, destination=destination)
        txid = payment["txid"]
        assert_equal(node.getrawmempool(), [txid])
        assert_equal(int(node.getmempoolentry(txid)["fees"]["base"] * COIN), payment["feeSats"])
        assert_equal(node.gettxout(reward["txid"], 0), None)
        assert_equal(int(node.getreceivedbyaddress(destination, 0) * COIN), payment["amountSats"])
        confirmed = self.generatetoaddress(node, 1, ADDRESS_BCRT1_UNSPENDABLE)[0]
        observe(101, payment=payment, block={"height": 101, "blockHash": confirmed})

        self.log.info("Disconnect the payment, re-mine the same bytes and reopen both wallets")
        node.invalidateblock(confirmed)
        self.generateblock(node, ADDRESS_BCRT1_P2WSH_OP_TRUE, [])
        assert_equal(node.getrawmempool(), [txid])
        assert_equal(node.getreceivedbyaddress(destination), 0)
        observe(101, payment=payment)
        replacement = self.generatetoaddress(node, 1, ADDRESS_BCRT1_P2WSH_OP_TRUE)[0]
        self.restart_node(0)
        assert_equal(node.getnetworkinfo()["networkactive"], False)
        assert_equal(node.getconnectioncount(), 0)
        assert_equal(node.gettransaction(txid)["blockhash"], replacement)
        received = node.getreceivedbyaddress(destination)
        assert_equal(int(received * COIN), payment["amountSats"])
        observe(102, payment=payment, block={"height": 102, "blockHash": replacement})

        self.log.info("Verify that the Core descriptor wallet can spend its receipt via PSBT")
        psbt = node.walletcreatefundedpsbt([], {address: received / 2}, 0, {"fee_rate": 2})
        signed = node.walletprocesspsbt(psbt["psbt"])
        assert_equal(signed["complete"], True)
        result = node.finalizepsbt(signed["psbt"])
        assert_equal(result["complete"], True)
        assert_equal(node.testmempoolaccept([result["hex"]])[0]["allowed"], True)
        assert_equal(node.getrawmempool(), [])


if __name__ == "__main__":
    L1Test(__file__).main()
