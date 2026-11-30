//! Recovering a lost wallet's cash: a binding and holdings registered
//! before the loss, a claim by the chosen delegate after it, paid from the
//! town's float once the old coins are dead; and the old wallet, if it
//! turns up, can't swap them back or get new tickets.

use pave_board::node::{Node, PendingJoin};
use pave_board::recovery::COOLING_OFF;
use pave_protocol::cheat_list;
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
fn a_lost_wallet_is_recovered() {
    let dir = std::env::temp_dir().join(format!("pave-recovery-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut town = Node::init_town(&dir.join("town"), "test").unwrap();
    let cash = town.town.cash;
    let mut alice = join(&mut town, "alice", &dir, &[300, 200]);
    let mut bob = join(&mut town, "bob", &dir, &[50]);
    let delegate = bob.trade_key().unwrap();

    // Before any loss: Alice binds Bob as her delegate, and registers her coins.
    let req = alice.recovery_binding(&delegate).unwrap();
    let binding = req.id;
    town.register_binding(&req).unwrap();
    assert!(town.register_binding(&req).is_err(), "once");
    assert_eq!(town.register_holdings(&alice.recovery_holdings(&binding, &cash)).unwrap(), 2);
    // Bob can't slip his own coin in under her binding: it's not her key.
    assert_eq!(town.register_holdings(&bob.recovery_holdings(&binding, &cash)).unwrap(), 0);

    // Before she loses it, she pays the 200 coin on to Bob: that one's
    // his now, and the town sees it.
    let c200 = alice.my_coins().into_iter().find(|c| c.amount == 200).unwrap().state;
    let paid = alice.spend(c200, bob.receive().unwrap()).unwrap();
    meet(&mut alice, &mut bob);
    meet(&mut bob, &mut town);
    assert!(town.view.coin(&paid).is_some());
    // Alice loses her phone. She enrolls a new wallet; Bob claims for it.
    let mut alice2 = join(&mut town, "alice2", &dir, &[]);
    let to = alice2.receive().unwrap();
    let to = alice2.know.tickets[&to].clone();
    let claim = bob.recovery_claim(&binding, &delegate, &to);
    // The claim's ticket must be the town's, for the credential it names.
    let mut other = claim.clone();
    other.ticket = bob.know.tickets.values().find(|t| t.ticket.credential != claim.to).unwrap().clone();
    assert!(town.recover(&other).unwrap_err().contains("ticket"));
    let mut forged = claim.clone();
    let fake = bob.receive().unwrap();
    forged.ticket = pave_protocol::SignedTicket::issue(bob.view.scheme(), &bob.key, &fake, pave_protocol::Ticket { lifetime: None, ..claim.ticket.ticket.clone() });
    assert!(town.recover(&forged).unwrap_err().contains("ticket"), "signed by no clerk");
    assert!(town.recover(&claim).unwrap_err().contains("not yet"), "her coins could still be live");
    // Someone other than her delegate can't claim.
    let mut eve = join(&mut town, "eve", &dir, &[]);
    let eves = eve.trade_key().unwrap();
    assert!(town.recover(&eve.recovery_claim(&binding, &eves, &to)).unwrap_err().contains("delegate"));
    // Past hard expiry and the cooling-off, the coins are dead and recovered.
    let hard = town.view.schema(&cash).unwrap().hard_expiry.unwrap();
    for _ in 0..hard {
        town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
    }
    assert!(town.recover(&claim).unwrap_err().contains("not yet"), "dead, but in the cooling-off: time for an honest holder to swap");
    for _ in 0..COOLING_OFF {
        town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
    }
    let pay = town.recover(&claim).unwrap();
    meet(&mut alice2, &mut town);
    assert_eq!(alice2.view.coin(&pay.output(0)).map(|c| c.amount), Some(300), "not the 200 she paid on");
    assert!(town.recover(&claim).unwrap_err().contains("nothing to recover"), "once");

    // Her old phone turns up. It can't swap the dead coins back, nor get
    // new tickets: the binding's pseudonym is held.
    meet(&mut alice, &mut town);
    let old = alice.my_coins()[0].state;
    let q = town.quote(&alice.quote_request(old, &cheat_list(&town.view)).unwrap()).unwrap();
    assert!(matches!(&q.verdict, pave_board::swap::Verdict::Refuse(e) if e.contains("recovered")), "{:?}", q.verdict);
    let terms = town.refill_terms().unwrap();
    assert!(alice.refill_request(&terms, 2).is_err(), "held from new tickets");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_cancelled_binding_recovers_nothing() {
    // A claim Alice didn't want: she cancels her binding under its
    // pseudonym, and the claim is refused. Only she can cancel it.
    let dir = std::env::temp_dir().join(format!("pave-recovery-cancel-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut town = Node::init_town(&dir.join("town"), "test").unwrap();
    let cash = town.town.cash;
    let mut alice = join(&mut town, "alice", &dir, &[300]);
    let mut bob = join(&mut town, "bob", &dir, &[]);
    let delegate = bob.trade_key().unwrap();
    let req = alice.recovery_binding(&delegate).unwrap();
    town.register_binding(&req).unwrap();
    town.register_holdings(&alice.recovery_holdings(&req.id, &cash)).unwrap();
    let (cred, sig) = bob.recovery_cancel(&req.id).unwrap();
    assert!(town.cancel_binding(&req.id, &cred, &sig).unwrap_err().contains("not the binding's holder"));
    let (cred, sig) = alice.recovery_cancel(&req.id).unwrap();
    town.cancel_binding(&req.id, &cred, &sig).unwrap();
    let to = bob.receive().unwrap();
    let to = bob.know.tickets[&to].clone();
    assert!(town.recover(&bob.recovery_claim(&req.id, &delegate, &to)).unwrap_err().contains("cancelled"));
    let _ = std::fs::remove_dir_all(&dir);
}
