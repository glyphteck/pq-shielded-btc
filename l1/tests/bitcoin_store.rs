use glyphteck_bitcoin::bitcoin_store::{Command, Effect, Operation, Output, Reply, Store};
use glyphteck_bitcoin::effects::Step;

fn effect(op: &mut Operation, reply: Option<Reply>) -> Effect {
    match op.step(reply) {
        Ok(Step::Request(effect)) => effect,
        _ => panic!("expected a storage request"),
    }
}

#[test]
fn lost_manifest_reply_requires_an_authenticated_read_of_the_same_commit() {
    let store = Store::new(
        &[13; 32],
        "account",
        1 << 20,
        glyphteck_bitcoin::DEFAULT_APPLICATION,
    )
    .unwrap();
    let mut update = store.operation(Command::Update(Some(0)));
    assert!(matches!(effect(&mut update, None), Effect::Read { .. }));
    let Effect::Mutate { bytes } = effect(&mut update, Some(Reply::Read(None))) else {
        panic!("first revision needs an empty inventory");
    };
    let changed = String::from_utf8(bytes).unwrap().replace(
        r#""operations":{}"#,
        r#""operations":{"test":{"status":"prepared"}}"#,
    );
    let Effect::Write { bytes, version, .. } =
        effect(&mut update, Some(Reply::Mutated(changed.into_bytes())))
    else {
        panic!("expected one conditional write");
    };
    assert!(version.is_none());
    assert!(matches!(
        effect(&mut update, Some(Reply::Unknown)),
        Effect::Read { .. }
    ));
    let stored =
        serde_json::from_value(serde_json::json!({"version":"first","bytes":bytes})).unwrap();
    let Ok(Step::Done(Ok(Output::Bytes(confirmed)))) = update.step(Some(Reply::Read(Some(stored))))
    else {
        panic!("lost reply must resolve through readback");
    };
    assert_eq!(
        String::from_utf8(confirmed).unwrap(),
        r#"{"environment":"prod","operations":{"test":{"status":"prepared"}},"revision":1,"uid":"account","version":1,"wallets":{}}"#
    );
    let mut next = store.operation(Command::Read);
    assert!(matches!(effect(&mut next, None), Effect::Read { .. }));
    let Ok(Step::Done(Err(error))) = next.step(Some(Reply::Read(None))) else {
        panic!("observed revision cannot go missing");
    };
    assert_eq!(error.code(), Some("BITCOIN_STORE_MISSING"));
}

#[test]
fn only_unpinned_conflicts_reenter_the_mutation() {
    for expected in [Some(0), None] {
        let store = Store::new(
            &[9; 32],
            "account",
            1 << 20,
            glyphteck_bitcoin::DEFAULT_APPLICATION,
        )
        .unwrap();
        let mut update = store.operation(Command::Update(expected));
        assert!(matches!(effect(&mut update, None), Effect::Read { .. }));
        let Effect::Mutate { bytes } = effect(&mut update, Some(Reply::Read(None))) else {
            panic!("expected mutation");
        };
        let changed = String::from_utf8(bytes)
            .unwrap()
            .replace(r#""wallets":{}"#, r#""wallets":{"one":{}}"#);
        assert!(matches!(
            effect(&mut update, Some(Reply::Mutated(changed.into_bytes()))),
            Effect::Write { .. }
        ));
        match update.step(Some(Reply::Conflict)) {
            Ok(Step::Done(Err(error))) if expected.is_some() => {
                assert_eq!(error.code(), Some("BITCOIN_STORE_STALE"))
            }
            Ok(Step::Request(Effect::Read { .. })) if expected.is_none() => (),
            _ => panic!("unexpected replay of a reviewed mutation"),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn wallet_and_read_only_manifest_share_stable_application_locators() {
    use glyphteck_bitcoin::bitcoin_store::manifest_read;

    let key = &[13; 32];
    for (application, expected) in [
        (
            glyphteck_bitcoin::DEFAULT_APPLICATION,
            "0c2e4a67fe25d03165aab4a5154d59421ca7c8c354743c413ddcd7268c83ef7a",
        ),
        (
            "example",
            "25e2d176762aeb4d2d5de145a7aa702df9d42cbf768a8a863701220395507e5e",
        ),
    ] {
        let store = Store::new(key, "account", 1 << 20, application).unwrap();
        let mut read = store.operation(Command::Read);
        let Effect::Read { reference } = effect(&mut read, None) else {
            panic!("expected manifest read");
        };
        assert_eq!(reference.id(), expected);
        assert_eq!(
            manifest_read(key, "account", application).unwrap().0,
            expected
        );
    }
    for invalid in ["", " example", "example\n", "app\0id"] {
        assert!(Store::new(key, "account", 1 << 20, invalid).is_err());
        assert!(manifest_read(key, "account", invalid).is_none());
    }
}
