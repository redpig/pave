//! Floats: a mint issues only to its issuer's float, and everyone is paid
//! from a float, never from a mint. The float stays at the mint's depth as
//! it pays out, is topped up in bounded refills, and retires what's left
//! once it's old. What's in a float isn't outstanding.

use pave_board::float::{CASH_FLOAT, FLOAT_LIFE};
use pave_board::node::{Node, PendingJoin};
use pave_board::ramp::{Deposit, RampInfo};
use pave_kernel::hash::Hash;
use pave_kernel::Op;
use std::collections::BTreeSet;

fn join(town: &mut Node, name: &str, dir: &std::path::Path, credits: &[u64]) -> Node {
    let (pending, req) = PendingJoin::generate();
    let e = town.enroll(&req, "hardware", credits).unwrap();
    let mut n = Node::finish_enrollment(pending, &e, name, &dir.join(name)).unwrap();
    let t = town.answer_refill(&n.refill_request(&town.refill_terms().unwrap(), 8).unwrap()).unwrap();
    n.take_tickets(t);
    n
}

fn meet(a: &mut Node, b: &mut Node) {
    let (ba, bb) = (a.bundle_for(&b.have()), b.bundle_for(&a.have()));
    b.absorb_bundle(&ba);
    a.absorb_bundle(&bb);
    a.outbox.clear();
    b.outbox.clear();
}

#[test]
fn mints_go_only_to_floats() {
    let dir = std::env::temp_dir().join(format!("pave-float-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut town = Node::init_town(&dir.join("town"), "test").unwrap();
    let cash = town.town.cash;
    let mut ana = join(&mut town, "ana", &dir, &[300, 200]);
    let mut bob = join(&mut town, "bob", &dir, &[100]);

    // Every mint of cash went to the town's float, and the members were
    // paid from it: no mint names a member.
    let floats = town.float_states(&cash);
    let mints: Vec<_> = town.view.records().iter().filter(|r| matches!(r.op, Op::Mint { .. }) && floats.contains_key(&r.output(0))).collect();
    assert_eq!(mints.len(), 1, "one refill covers all three");
    assert!(matches!(mints[0].op, Op::Mint { amount: CASH_FLOAT, .. }));
    for n in [&ana, &bob] {
        for c in n.my_coins() {
            let paid = n.view.creator(&c.state).unwrap();
            assert!(!matches!(paid.op, Op::Mint { .. }), "paid, not minted");
            assert!(floats.contains_key(&paid.op.consumes()[0]), "from the float");
            // One hop: the float's payment. The float's change stayed at the
            // mint's depth through all three.
            assert_eq!(c.hops, 1);
        }
    }
    let left: Vec<_> = town.view.unspent().filter(|c| floats.contains_key(&c.state)).cloned().collect();
    assert_eq!((left.len(), left[0].amount, left[0].hops), (1, CASH_FLOAT - 600, 0));
    assert_eq!(town.float_held(&cash), CASH_FLOAT - 600);
    // The coins spend as before.
    let c = ana.my_coins()[0].state;
    let to = bob.receive().unwrap();
    let paid = ana.spend(c, to).unwrap();
    meet(&mut ana, &mut bob);
    assert_eq!(bob.check(&paid), Ok(()));

    // A member's own split with change to its own credential is no float:
    // only a mint starts one.
    let c = bob.my_coins().into_iter().find(|c| c.amount == 100).unwrap();
    let other = bob.receive().unwrap();
    let rec = pave_kernel::sign(bob.view.scheme(), &bob.key, &c.holder, Op::Split { state: c.state, parts: vec![(40, other), (60, c.holder.clone())], receipt: Hash([1; 32]) });
    bob.view.apply(&rec).unwrap();
    assert!(!bob.float_states(&cash).contains_key(&rec.output(1)));
    // It keeps its depth, though: it hasn't changed hands. A transfer to
    // the same credential still counts, as an epoch's roll does.
    assert_eq!(bob.view.coin(&rec.output(1)).unwrap().hops, c.hops);
    let t = pave_kernel::sign(bob.view.scheme(), &bob.key, &c.holder, Op::Transfer { state: rec.output(1), to: c.holder.clone(), receipt: Hash([2; 32]) });
    bob.view.apply(&t).unwrap();
    assert_eq!(bob.view.coin(&t.output(0)).unwrap().hops, c.hops + 1);

    // More than the float holds: a refill of just that.
    let _cy = join(&mut town, "cy", &dir, &[CASH_FLOAT + 5]);
    let refills = |town: &Node| town.view.records().iter().filter(|r| matches!(r.op, Op::Mint { .. }) && town.float_states(&cash).contains_key(&r.output(0))).count();
    assert_eq!(refills(&town), 2);
    assert_eq!(town.float_held(&cash), CASH_FLOAT - 600, "spent whole, the old float untouched");

    // Once the float is old, what's left is retired and the next payment
    // refills: credit it pays out loses at most FLOAT_LIFE epochs of life.
    for _ in 0..FLOAT_LIFE {
        town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
    }
    let _dee = join(&mut town, "dee", &dir, &[50]);
    let floats = town.float_states(&cash);
    let retired: Vec<_> = town.view.records().iter().filter(|r| matches!(&r.op, Op::Retire { state } if floats.contains_key(state))).collect();
    assert_eq!(retired.len(), 1, "the old float retired");
    assert_eq!(refills(&town), 3);
    assert_eq!(town.float_held(&cash), CASH_FLOAT - 50);
    assert_eq!(town.float_unpaid(&cash).len(), 2, "the retired float and the new one's change");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_ramps_float_isnt_outstanding() {
    let dir = std::env::temp_dir().join(format!("pave-float-ramp-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut town = Node::init_town(&dir.join("town"), "test").unwrap();
    let mut ramp = join(&mut town, "ramp", &dir, &[]);
    let mut alice = join(&mut town, "alice", &dir, &[]);
    let treasury = alice.receive().unwrap();
    let key = ramp.receive().unwrap();
    let schema = town.issue_ramp_budget("R", 1_000_000, key.clone()).unwrap();
    meet(&mut ramp, &mut town);
    let info = RampInfo { label: "R".into(), schema, key, fee_bps: 100, treasury, chain: "x".into(), pool: "x".into(), min_conf: 1, float: 50_000 };
    let mut credit = |ramp: &mut Node, alice: &mut Node, id: &str, amount: u64| {
        let (claim, c) = alice.deposit_claim(&schema).unwrap();
        ramp.credit_deposit(&info, &Deposit { id: id.into(), amount, commitment: c, confirmations: 1 }, &claim).unwrap()
    };
    let first = credit(&mut ramp, &mut alice, "d1", 1_000);
    credit(&mut ramp, &mut alice, "d2", 2_000);
    // Minted 50,000 to the float; 3,000 credited (less the fee, to the
    // treasury: still outstanding).
    let l = ramp.ramp_ledger(&schema);
    assert_eq!((l.minted, l.float, l.outstanding()), (50_000, 47_000, 3_000));
    // The credit is the float's payment, which is what the ramp reads back.
    assert_eq!(ramp.ramp_credits(&schema).len(), 2);
    assert_eq!(ramp.ramp_credit(&schema, &match first.op { Op::Split { receipt, .. } => receipt, _ => panic!() }), Some(first.output(0)));
    assert_eq!(ramp.ramp_mints(&schema).len(), 1, "one refill");
    // A deposit that empties the float exactly leaves no change: its last
    // part is the town's fee, which is outstanding like the rest.
    credit(&mut ramp, &mut alice, "d3", 47_000);
    let l = ramp.ramp_ledger(&schema);
    assert_eq!((l.minted, l.float, l.outstanding()), (50_000, 0, 50_000));
    let _ = std::fs::remove_dir_all(&dir);
}
