//! Drive the native command with the same effects a vault and chain would observe.
use glyphteck_bitcoin::bitcoin_machine::Machine;
use serde_json::{json, Value};

fn identity(network: &str) -> Value {
    json!({"network":network,"genesisHash":"a".repeat(64),"anchor":{"height":1,"blockHash":"b".repeat(64)}})
}
fn manifest() -> Value {
    json!({"version":1,"uid":"user","environment":"prod","revision":4,"operations":{},
        "wallets":{"w":{"id":"w","kind":"bip86","createdAt":1,"name":"saved","entropy":"0".repeat(32),
        "chains":{},"issued":{"MAINNET":{"receive":0,"change":0},"REGTEST":{"receive":0,"change":0}}}}})
}
fn expect_effect(machine: &mut Machine, response: Option<Value>, method: &str) -> Value {
    let req = machine.next(response).unwrap();
    assert_eq!(req["method"], method);
    req
}

#[test]
fn savings_is_explicit_and_reuses_the_first_committed_wallet_across_races() {
    let mut state = manifest();
    state["wallets"]["w"]["name"] = "savings".into();
    let mut lookup = Machine::new("savingsWallet".into(), json!({"create":false}));
    expect_effect(&mut lookup, None, "read");
    assert_eq!(
        expect_effect(&mut lookup, Some(state.clone()), "done")["value"],
        Value::Null
    );

    let candidate = |seed: &str| {
        let mut cmd = Machine::new("savingsWallet".into(), json!({"create":true}));
        expect_effect(&mut cmd, None, "randomHex");
        expect_effect(&mut cmd, Some(json!(seed.repeat(32))), "randomHex");
        expect_effect(&mut cmd, Some(json!("1".repeat(32))), "now");
        expect_effect(&mut cmd, Some(json!(2123)), "update");
        cmd
    };
    let mut winner = candidate("a");
    let mut other = candidate("b");
    let saved = winner.mutate(state.clone()).unwrap();
    let losing = other.mutate(state).unwrap();
    assert_ne!(losing, saved);
    assert_eq!(other.mutate(saved.clone()).unwrap(), saved);
    let first = expect_effect(&mut winner, Some(saved.clone()), "done")["value"].clone();
    assert_eq!(first["id"], format!("bitcoin-{}", "a".repeat(32)));
    assert_eq!(first["purpose"], "savings");
    assert!(first.get("entropy").is_none());
    assert_eq!(
        expect_effect(&mut other, Some(saved.clone()), "done")["value"],
        first
    );
    let mut reopened = Machine::new("savingsWallet".into(), json!({}));
    expect_effect(&mut reopened, None, "read");
    assert_eq!(
        expect_effect(&mut reopened, Some(saved.clone()), "done")["value"],
        first
    );
    let mut ambiguous = saved;
    ambiguous["wallets"]["w"]["purpose"] = "savings".into();
    let mut denied = Machine::new("savingsWallet".into(), json!({}));
    expect_effect(&mut denied, None, "read");
    assert_eq!(
        denied.next(Some(ambiguous)).unwrap_err().code(),
        Some("bitcoin/wallet")
    );
}

#[test]
fn scoped_journal_rejects_other_wallets_kinds_and_networks_before_chain_or_signature() {
    let id = "3".repeat(32);
    let chain = identity("REGTEST");
    let mut state = manifest();
    state["wallets"]["w"]["chains"]["REGTEST"] = chain.clone();
    state["operations"][&id] = json!({"id":id,"walletId":"w","network":"REGTEST","state":"prepared","kind":"payment",
        "review":{"uid":"user","operationId":id,"walletId":"w","network":"REGTEST","chain":chain,"inputs":[]}});
    for (wallet, network, kind, error) in [
        ("elsewhere", "REGTEST", "payment", "bitcoin/wallet"),
        ("w", "MAINNET", "payment", "bitcoin/network"),
        ("w", "REGTEST", "publication", "bitcoin/wallet"),
    ] {
        state["operations"][&id]["kind"] = kind.into();
        let input = json!({"uid":"user","network":network,"walletId":wallet,"operationId":id,
            "review":state["operations"][&id]["review"]});
        for action in ["sendPayment", "operation", "resume"] {
            let mut command = Machine::new(action.into(), input.clone());
            expect_effect(&mut command, None, "read");
            assert_eq!(
                command.next(Some(state.clone())).unwrap_err().code(),
                Some(error)
            );
        }
        let mut cancel = Machine::new("cancelOperation".into(), input);
        expect_effect(&mut cancel, None, "update");
        assert_eq!(
            cancel.mutate(state.clone()).unwrap_err().code(),
            Some(error)
        );
    }
}

#[test]
fn address_retries_use_the_winning_index_and_preserve_other_networks() {
    let mut command = Machine::new(
        "address".into(),
        json!({"walletId":"w","network":"REGTEST"}),
    );
    let state = manifest();
    expect_effect(&mut command, None, "read");
    assert_eq!(
        expect_effect(&mut command, Some(state.clone()), "useChain")["args"],
        json!(["REGTEST"])
    );
    expect_effect(&mut command, Some(Value::Null), "identity");
    expect_effect(&mut command, Some(identity("REGTEST")), "update");
    let mut concurrent = command.mutate(state).unwrap();
    assert_eq!(
        concurrent["wallets"]["w"]["issued"]["REGTEST"]["receive"],
        1
    );
    concurrent["wallets"]["w"]["name"] = "concurrent".into();
    concurrent["wallets"]["w"]["chains"]["MAINNET"] = identity("MAINNET");
    concurrent["wallets"]["w"]["issued"]["MAINNET"]["receive"] = 12.into();
    let committed = command.mutate(concurrent).unwrap();
    assert_eq!(committed["wallets"]["w"]["issued"]["REGTEST"]["receive"], 2);
    assert_eq!(
        committed["wallets"]["w"]["issued"]["MAINNET"]["receive"],
        12
    );
    assert_eq!(committed["wallets"]["w"]["name"], "concurrent");
    expect_effect(&mut command, Some(committed), "openKeys");
    assert_eq!(
        expect_effect(&mut command, Some(json!("pk")), "address")["args"],
        json!([{"change":0,"index":1}])
    );
    let response = json!({"address":"derived","keyRef":{"change":0,"index":1}});
    assert_eq!(
        expect_effect(&mut command, Some(response), "done")["value"],
        json!({"walletId":"w","network":"REGTEST","address":"derived","keyRef":{"change":0,"index":1}})
    );
}
#[test]
fn cancel_requires_the_exact_preparing_revision_even_inside_the_storage_callback() {
    let mut s = manifest();
    s["status"] = "retiring".into();
    s["retirement"] = json!({"token":"1".repeat(32),"attemptId":"2".repeat(32),"sourceRevision":3,"phase":"preparing"});
    let mut cmd = Machine::new("cancelRetirement".into(), json!({}));
    expect_effect(&mut cmd, None, "read");
    let effect = expect_effect(&mut cmd, Some(s.clone()), "update");
    assert_eq!(effect["args"], json!([{"expectedRevision":4}]));
    let mut dispatched = s.clone();
    dispatched["retirement"]["phase"] = "dispatched".into();
    assert_eq!(
        cmd.mutate(dispatched).unwrap_err().code(),
        Some("bitcoin/retiring")
    );
    let mut stale = s.clone();
    stale["revision"] = 5.into();
    assert_eq!(
        cmd.mutate(stale).unwrap_err().code(),
        Some("bitcoin/retiring")
    );
    let restored = cmd.mutate(s).unwrap();
    assert_eq!(restored, manifest());
    assert_eq!(
        expect_effect(&mut cmd, Some(restored), "done")["value"],
        json!({"cancelled":true})
    );
}
#[test]
fn wallet_names_use_javascript_whitespace_and_utf16_length_before_requesting_entropy() {
    let mut invalid = Machine::new("createWallet".into(), json!({"name":"🪙".repeat(33)}));
    assert_eq!(invalid.next(None).unwrap_err().code(), Some("bitcoin/name"));
    let label = "🪙".repeat(32);
    let mut cmd = Machine::new(
        "renameWallet".into(),
        json!({"walletId":"w","name":format!("\u{feff}{label}\u{a0}")}),
    );
    expect_effect(&mut cmd, None, "update");
    let updated = cmd.mutate(manifest()).unwrap();
    let result = expect_effect(&mut cmd, Some(updated), "done");
    assert_eq!(
        result["value"],
        json!({"id":"w","kind":"bip86","name":label,"createdAt":1})
    );
}

#[test]
fn relay_dust_belongs_to_the_destination_and_preserves_the_whole_inscribed_source() {
    use glyphteck_bitcoin::bitcoin_inventory_rule as rule;
    for (script, floor) in [
        ("pkh", 546),
        ("sh", 540),
        ("wpkh", 294),
        ("wsh", 330),
        ("tr", 330),
    ] {
        let args = json!({"scriptType":script,"amountSats":floor-1,"inscribed":false});
        assert_eq!(
            rule("destinationAmount", args.clone())
                .unwrap_err()
                .message(),
            "bitcoin payment destination amount is dust"
        );
        let mut inscribed = args;
        inscribed["inscribed"] = true.into();
        assert_eq!(rule("destinationAmount", inscribed.clone()).unwrap(), floor);
        inscribed["amountSats"] = (floor + 1).into();
        assert_eq!(rule("destinationAmount", inscribed).unwrap(), floor + 1);
    }
}

#[test]
fn cancellation_rechecks_the_authoritative_operation_on_each_cas_attempt() {
    let id = "3".repeat(32);
    let mut s = manifest();
    let chain = identity("REGTEST");
    s["wallets"]["w"]["chains"]["REGTEST"] = chain.clone();
    s["operations"][&id] = json!({"id":id,"walletId":"w","network":"REGTEST","state":"prepared","kind":"payment",
        "review":{"uid":"user","operationId":id,"walletId":"w","network":"REGTEST","chain":chain,"inputs":[]}});
    let mut machine = Machine::new(
        "cancelOperation".into(),
        json!({"operationId":id,"uid":"user"}),
    );
    expect_effect(&mut machine, None, "update");
    assert_eq!(
        machine.mutate(s.clone()).unwrap()["operations"][&id]["state"],
        "cancelled"
    );
    for state in ["signed", "pending", "confirmed", "cancelled"] {
        s["operations"][&id]["state"] = state.into();
        assert_eq!(
            machine.mutate(s.clone()).unwrap_err().code(),
            Some("bitcoin/pending")
        );
    }
}

#[test]
fn provider_maturity_matches_confirmed_depth_on_both_transports() {
    use glyphteck_bitcoin::bitcoin_inventory_rule as rule;
    for depth in [1, 99, 100, 101] {
        let core = rule("maturity", json!({"coinbase":true,"confirmations":depth})).unwrap();
        let indexed=rule("maturity",json!({"coinbase":true,"status":{"confirmed":true,"block_height":17},"tip":{"height":16+depth}})).unwrap();
        assert_eq!(core, depth >= 100);
        assert_eq!(core, indexed);
    }
}

#[test]
fn key_refs_accept_only_named_integer_fields() {
    use glyphteck_bitcoin::bitcoin_inventory_rule as rule;
    // The signer consumes the validated reference returned by this rule.
    for change in [0, 1] {
        for index in [0, 2_147_483_647] {
            let key = json!({"change":change,"index":index});
            assert_eq!(rule("keyRef", key.clone()).unwrap(), key);
        }
    }
    for invalid in [
        Value::Null,
        json!([0, 0]),
        json!({"change":2,"index":0}),
        json!({"change":0,"index":-1}),
        json!({"change":1,"index":2147483648_u32}),
        json!({"index":0}),
        json!({"change":0,"index":1,"extra":null}),
        json!({"change":0,"index":1.5}),
    ] {
        let error = rule("keyRef", invalid).unwrap_err();
        assert_eq!(error.message(), "invalid bitcoin address key reference");
        assert_eq!(error.code(), None);
    }
}
