//! A rotated registrar's group: its members rejoin the new group, once,
//! before its last epoch; after it, the clerk tickets none of its
//! credentials, and wallets refuse a ticket dated past it that a clerk
//! issued anyway. What the old keys hold still spends.

use pave_board::node::{Node, PendingJoin};
use pave_board::pay::PayVerdict;
use pave_kernel::hash::Hash;
use pave_protocol::{SignedTicket, Ticket};
use std::collections::BTreeSet;

fn join(town: &mut Node, name: &str, dir: &std::path::Path, credits: &[u64]) -> Node {
    let (pending, req) = PendingJoin::generate();
    let e = town.enroll(&req, "hardware", credits).unwrap();
    let mut n = Node::finish_enrollment(pending, &e, name, &dir.join(name)).unwrap();
    refill(town, &mut n).unwrap();
    n
}

fn refill(town: &mut Node, n: &mut Node) -> Result<usize, String> {
    let t = town.answer_refill(&n.refill_request(&town.refill_terms().unwrap(), 8).unwrap())?;
    Ok(n.take_tickets(t))
}

fn meet(a: &mut Node, b: &mut Node) {
    let (ba, bb) = (a.bundle_for(&b.have()), b.bundle_for(&a.have()));
    b.absorb_bundle(&ba);
    a.absorb_bundle(&bb);
    a.outbox.clear();
    b.outbox.clear();
}

fn now(n: &Node) -> u32 {
    pave_protocol::head(&n.view, &n.town.sequence).unwrap().number
}

fn roll(town: &mut Node) {
    town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
}

/// `from` pays `to` `amount`, through every check.
fn pay(from: &mut Node, to: &mut Node, amount: u64, memo: u8) -> Result<(), String> {
    meet(from, to);
    let inv = to.invoice_for(amount, Hash([memo; 32]))?;
    from.check_invoice(&inv)?;
    let offer = from.offer(&inv)?;
    let lacks = to.lacks(&offer);
    let p = from.propose(&offer, &lacks, &pave_protocol::cheat_list(&from.view))?;
    match to.judge(&p) {
        PayVerdict::Accept => {}
        v => return Err(format!("{v:?}")),
    }
    let rec = from.pay_invoice(&inv, offer.state)?;
    let ack = to.take_payment(&rec)?;
    from.confirm(&rec, &ack)
}

#[test]
fn a_replaced_group_rejoins_before_its_last_epoch() {
    let dir = std::env::temp_dir().join(format!("pave-rejoin-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut town = Node::init_town(&dir.join("town"), "test").unwrap();
    let mut alice = join(&mut town, "alice", &dir, &[300]);
    let mut bob = join(&mut town, "bob", &dir, &[100]);
    let old = town.town.group_public_key.clone();
    const GRACE: u32 = 2;
    let new = town.rotate_registrar(GRACE).unwrap();
    roll(&mut town);
    let last = town.know.trust().unwrap().old_groups.iter().find(|g| g.group == old).unwrap().until;
    // The town's own fresh credentials are in the new group from now on.
    let own = pave_kernel::Scheme::credential(town.view.scheme(), &town.key);
    assert_eq!(town.view.scheme().group_of(&own.0), Some(&new));

    // Alice rejoins. Two requests carry the same pseudonym: once only.
    meet(&mut alice, &mut town);
    let terms = town.refill_terms().unwrap();
    let (pending, req) = alice.rejoin_request(&terms.cheats).unwrap();
    let (_, again) = alice.rejoin_request(&terms.cheats).unwrap();
    let reply = town.answer_rejoin(&req).unwrap();
    assert!(town.answer_rejoin(&again).unwrap_err().contains("already rejoined"));
    alice.finish_rejoin(pending, &req.group, &reply).unwrap();
    // What it prefetched for the old key is dropped: new holdings go under the new one.
    assert!(alice.receive().is_err(), "no old-group credential to receive on");
    assert!(alice.rejoin_request(&terms.cheats).err().unwrap().contains("already"));
    // Refused: a request not signed by the credential it names; one whose
    // standing is another credential's; one for a group other than the
    // town's current one.
    meet(&mut bob, &mut town);
    let (_, mut forged) = bob.rejoin_request(&terms.cheats).unwrap();
    forged.cred = bob.receive().unwrap();
    assert!(town.answer_rejoin(&forged).unwrap_err().contains("isn't signed"));
    let (_, mut mixed) = bob.rejoin_request(&terms.cheats).unwrap();
    mixed.standing = bob.rejoin_request(&terms.cheats).unwrap().1.standing;
    assert!(town.answer_rejoin(&mixed).unwrap_err().contains("standing"));
    let (_, mut elsewhere) = bob.rejoin_request(&terms.cheats).unwrap();
    elsewhere.group = old.clone();
    assert!(town.answer_rejoin(&elsewhere).unwrap_err().contains("current group"));

    // Her fresh credentials are in the new group; her old coin still spends.
    refill(&mut town, &mut alice).unwrap();
    let fresh = alice.receive().unwrap();
    assert_eq!(alice.view.scheme().group_of(&fresh.0), Some(&new));
    pay(&mut alice, &mut bob, 120, 1).unwrap();

    // Past the old group's last epoch: Bob, who didn't rejoin, gets no
    // tickets and can't rejoin now. Alice's new credentials still do.
    while now(&town) < last {
        roll(&mut town);
    }
    meet(&mut bob, &mut town);
    assert!(refill(&mut town, &mut bob).unwrap_err().contains("rejoin first"));
    let (_, late) = bob.rejoin_request(&town.refill_terms().unwrap().cheats).unwrap();
    assert!(town.answer_rejoin(&late).unwrap_err().contains("too late"));
    meet(&mut alice, &mut town);
    refill(&mut town, &mut alice).unwrap();
    // A member who joins now gets the new group, and pays and is paid.
    let mut dee = join(&mut town, "dee", &dir, &[200]);
    pay(&mut dee, &mut alice, 50, 2).unwrap();
    pay(&mut alice, &mut dee, 60, 3).unwrap();

    // A ticket a clerk issued past the last epoch for an old-group
    // credential, though the town's clerk refuses to: wallets refuse it
    // too, on an invoice and on a coin's hop.
    let late_cred = pave_kernel::Scheme::credential(bob.view.scheme(), &bob.key);
    let op = town.operator.as_ref().unwrap();
    let t = Ticket { credential: late_cred.clone(), sequence: town.town.sequence, epoch: now(&town), group: 1, max_spend: None, respend: None, tag: None, lifetime: None };
    let forged = SignedTicket::issue(town.view.scheme(), &op.clerk, &town.town.clerk, t);
    assert!(!town.ticketable(&late_cred, forged.ticket.epoch));
    assert_eq!(bob.take_tickets(vec![forged]), 1);
    meet(&mut dee, &mut bob);
    let inv = bob.invoice_for(140, Hash([4; 32])).unwrap();
    assert_eq!(inv.to, late_cred);
    assert!(dee.check_invoice(&inv).unwrap_err().contains("replaced"));
    // Dee pays it regardless, skipping the check. Alice won't take it on,
    // and the town's swapper won't take it.
    let offer = dee.offer(&inv).unwrap();
    let lacks = bob.lacks(&offer);
    let p = dee.propose(&offer, &lacks, &pave_protocol::cheat_list(&dee.view)).unwrap();
    let rec = dee.pay_invoice(&inv, p.state).unwrap();
    bob.take_payment(&rec).unwrap();
    let late_coin = rec.output(0);
    assert_eq!(bob.view.coin(&late_coin).map(|c| c.holder.clone()), Some(late_cred));
    let err = pay(&mut bob, &mut alice, 130, 5).unwrap_err();
    assert!(err.contains("replaced"), "{err}");
    meet(&mut bob, &mut town);
    let q = town.quote(&bob.quote_request(late_coin, &town.refill_terms().unwrap().cheats).unwrap()).unwrap();
    assert!(matches!(&q.verdict, pave_board::swap::Verdict::Refuse(e) if e.contains("replaced")), "{:?}", q.verdict);
    let _ = std::fs::remove_dir_all(&dir);
}
