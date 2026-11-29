//! The town's trust bundle (Briolette's extended epoch data): each epoch
//! commits to it by hash, and it travels with the epoch. It names the keys
//! trusted to mint each gated schema. A ramp's budget key is stolen; the
//! town drops it, and from the next epoch every wallet with the bundle
//! refuses what it mints, while what it minted before stays good.

use pave_board::node::{Node, PendingJoin};
use pave_board::ramp::{Deposit, RampInfo};
use pave_protocol::{Refusal, TrustBundle};
use std::collections::BTreeSet;

fn join(town: &mut Node, name: &str, dir: &std::path::Path) -> Node {
    let (pending, req) = PendingJoin::generate();
    let e = town.enroll(&req, "hardware", &[]).unwrap();
    let mut n = Node::finish_enrollment(pending, &e, name, &dir.join(name)).unwrap();
    refill(town, &mut n);
    n
}

fn refill(town: &mut Node, n: &mut Node) {
    let t = town.answer_refill(&n.refill_request(&town.refill_terms().unwrap(), 8).unwrap()).unwrap();
    n.take_tickets(t);
}

fn meet(a: &mut Node, b: &mut Node) {
    let (ba, bb) = (a.bundle_for(&b.have()), b.bundle_for(&a.have()));
    b.absorb_bundle(&ba);
    a.absorb_bundle(&bb);
    a.outbox.clear();
    b.outbox.clear();
}

#[test]
fn a_dropped_mint_key_mints_nothing_new() {
    let dir = std::env::temp_dir().join(format!("pave-trust-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut town = Node::init_town(&dir.join("town"), "test").unwrap();
    let mut ramp = join(&mut town, "ramp", &dir);
    let mut alice = join(&mut town, "alice", &dir);
    let mut bob = join(&mut town, "bob", &dir);
    let treasury = alice.receive().unwrap();
    let key = ramp.receive().unwrap();
    let schema = town.issue_ramp_budget("R", 1_000_000, key.clone()).unwrap();
    meet(&mut ramp, &mut town);
    let info = RampInfo { label: "R".into(), schema, key: key.clone(), fee_bps: 0, treasury, chain: "x".into(), pool: "x".into(), min_conf: 1, float: 1_000 };
    let credit = |ramp: &mut Node, alice: &mut Node, id: &str, amount: u64| {
        let (claim, c) = alice.deposit_claim(&schema).unwrap();
        ramp.credit_deposit(&info, &Deposit { id: id.into(), amount, commitment: c, confirmations: 1 }, &claim).unwrap().output(0)
    };

    // The town's epoch publishes its trust bundle; wallets carry it.
    let before = credit(&mut ramp, &mut alice, "d1", 1_000);
    town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
    for n in [&mut ramp, &mut alice, &mut bob] {
        meet(n, &mut town);
    }
    let bundle = bob.know.trust().cloned().expect("the bundle travels with the epoch");
    assert!(bundle.gates(&schema) && bundle.gates(&town.town.cash), "the ramp's credit and the town's cash are gated");
    // A bundle no epoch commits to isn't kept.
    assert!(!bob.know.add_bundle(TrustBundle::default()));
    meet(&mut alice, &mut ramp);
    meet(&mut bob, &mut alice);
    assert_eq!(bob.check(&before), Ok(()));

    // The ramp's budget key is stolen. The town drops it; the next epoch's
    // bundle says so.
    town.untrust_mint(&schema, &key).unwrap();
    assert!(town.untrust_mint(&schema, &bob.receive().unwrap()).is_err(), "only a key it trusts");
    town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
    // The thief, holding the key, mints on: a fresh refill, its float
    // ticketed this epoch.
    refill(&mut town, &mut ramp);
    meet(&mut ramp, &mut town);
    let after = credit(&mut ramp, &mut alice, "d2", 900);
    for n in [&mut alice, &mut bob] {
        meet(n, &mut town);
    }
    meet(&mut alice, &mut ramp);
    meet(&mut bob, &mut alice);
    assert!(matches!(bob.check(&after), Err(Refusal::UntrustedMint { holder, .. }) if holder == key), "{:?}", bob.check(&after));
    // What it minted before it was dropped stays good.
    assert_eq!(bob.check(&before), Ok(()));
    // And a wallet that restarts still has the bundle.
    bob.save().unwrap();
    let bob2 = Node::load(&dir.join("bob")).unwrap();
    assert_eq!(bob2.know.trust(), bob.know.trust());
    assert!(matches!(bob2.check(&after), Err(Refusal::UntrustedMint { .. })));
    // The town's own cash is untouched.
    let mut carol = {
        let (pending, req) = PendingJoin::generate();
        let e = town.enroll(&req, "hardware", &[500]).unwrap();
        Node::finish_enrollment(pending, &e, "carol", &dir.join("carol")).unwrap()
    };
    meet(&mut carol, &mut town);
    let cash = carol.my_coins()[0].state;
    assert_eq!(carol.check(&cash), Ok(()));
    let _ = std::fs::remove_dir_all(&dir);
}
