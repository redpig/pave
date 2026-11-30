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

#[test]
fn the_clerk_is_rotated() {
    // The town replaces its clerk's key. The next epoch is rolled to the new
    // key, and the bundle names both: the old clerk's tickets count if dated
    // before the rotation, the new one's from then on. A ticket the old key
    // signs afterwards counts for no one.
    let dir = std::env::temp_dir().join(format!("pave-trust-clerk-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut town = Node::init_town(&dir.join("town"), "test").unwrap();
    let mut alice = {
        let (pending, req) = PendingJoin::generate();
        let e = town.enroll(&req, "hardware", &[300]).unwrap();
        let mut n = Node::finish_enrollment(pending, &e, "alice", &dir.join("alice")).unwrap();
        refill(&mut town, &mut n);
        n
    };
    let mut carol = join(&mut town, "carol", &dir);
    town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
    let old = town.town.clerk.clone();
    let old_key = town.operator.as_ref().unwrap().clerk.clone();
    let new = town.rotate_clerk().unwrap();
    assert_ne!(new, old);
    assert_eq!(town.town.clerk, new);
    let at = pave_protocol::head(&town.view, &town.town.sequence).unwrap().number;
    // Bob joins after: his tickets are the new clerk's.
    let mut bob = join(&mut town, "bob", &dir);
    for n in [&mut alice, &mut bob] {
        meet(n, &mut town);
    }
    let inv = bob.invoice_for(100, pave_kernel::hash::Hash([1; 32])).unwrap();
    assert_eq!(inv.ticket.clerk, new);
    // Alice, who has the new bundle, pays him from a coin held under the
    // old clerk's ticket, dated before the rotation.
    meet(&mut alice, &mut bob);
    alice.check_invoice(&inv).unwrap();
    let offer = alice.offer(&inv).unwrap();
    let lacks = bob.lacks(&offer);
    let p = alice.propose(&offer, &lacks).unwrap();
    assert_eq!(bob.judge(&p), pave_board::pay::PayVerdict::Accept);
    // Carol hasn't heard of the new clerk: she won't pay to its ticket.
    assert!(carol.check_invoice(&inv).unwrap_err().contains("doesn't trust"));
    // The old key, stolen, signs a ticket now: no one counts it.
    let mut forged = inv.clone();
    let mut t = inv.ticket.ticket.clone();
    t.epoch = at;
    forged.ticket = pave_protocol::SignedTicket::issue(alice.view.scheme(), &old_key, &old, t);
    assert!(alice.check_invoice(&forged).unwrap_err().contains("replaced"));
    // Nor a coin moved to a credential with such a ticket: Alice puts her
    // coin under one and offers it to Bob, who refuses it.
    let x = alice.receive().unwrap();
    let mut xt = alice.know.tickets[&x].ticket.clone();
    xt.epoch = at;
    let s = alice.view.scheme().clone();
    assert!(alice.know.add_ticket(&s, pave_protocol::SignedTicket::issue(&s, &old_key, &old, xt)));
    let coin = alice.my_coins()[0].clone();
    let moved = pave_kernel::sign(&s, &alice.key, &coin.holder, pave_kernel::Op::Transfer { state: coin.state, to: x.clone(), receipt: pave_kernel::hash::Hash([3; 32]) });
    alice.view.apply(&moved).unwrap();
    let inv = bob.invoice_for(50, pave_kernel::hash::Hash([4; 32])).unwrap();
    meet(&mut alice, &mut bob);
    let offer = alice.offer(&inv).unwrap();
    let lacks = bob.lacks(&offer);
    let p = alice.propose(&offer, &lacks).unwrap();
    assert!(matches!(bob.judge(&p), pave_board::pay::PayVerdict::Refuse(e) if e.contains("UntrustedClerk")), "{:?}", bob.judge(&p));
    // The town restarts with its new clerk, and goes on rolling and issuing.
    drop(town);
    let mut town = Node::load(&dir.join("town")).unwrap();
    assert_eq!(town.town.clerk, new);
    town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
    let mut dee = join(&mut town, "dee", &dir);
    meet(&mut dee, &mut town);
    assert_eq!(dee.invoice_for(1, pave_kernel::hash::Hash([2; 32])).unwrap().ticket.clerk, new);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ticket_lifetimes_by_class_and_refresh() {
    // The town gives its low-assurance class two-epoch tickets, published in
    // the bundle and carried by each ticket, shorter than the cash schema's
    // four. A software wallet's coin can't be passed on once its ticket is
    // two epochs old, until it refreshes the ticket: the same credential,
    // newly dated.
    let dir = std::env::temp_dir().join(format!("pave-trust-life-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut town = Node::init_town(&dir.join("town"), "test").unwrap();
    assert!(town.set_ticket_life("nonesuch", Some(2)).is_err());
    town.set_ticket_life("software", Some(2)).unwrap();
    town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
    let mut sam = {
        let (pending, req) = PendingJoin::generate();
        let e = town.enroll(&req, "software", &[20]).unwrap();
        Node::finish_enrollment(pending, &e, "sam", &dir.join("sam")).unwrap()
    };
    let mut hal = join(&mut town, "hal", &dir);
    let coin = sam.my_coins()[0].clone();
    assert_eq!(sam.know.tickets[&coin.holder].ticket.lifetime, Some(2));
    assert!(hal.know.tickets.values().all(|t| t.ticket.lifetime.is_none()), "the hardware class isn't limited");
    assert!(town.know.trust().unwrap().classes.iter().any(|p| p.class == "software" && p.ticket_life == Some(2)), "published");
    for _ in 0..2 {
        town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
    }
    refill(&mut town, &mut hal);
    for n in [&mut sam, &mut hal] {
        meet(n, &mut town);
    }
    let verdict = |sam: &mut Node, hal: &mut Node, memo: u8| {
        meet(sam, hal);
        let inv = hal.invoice_for(10, pave_kernel::hash::Hash([memo; 32])).unwrap();
        sam.check_invoice(&inv).unwrap();
        let offer = sam.offer(&inv).unwrap();
        let lacks = hal.lacks(&offer);
        let p = sam.propose(&offer, &lacks).unwrap();
        hal.judge(&p)
    };
    assert!(matches!(verdict(&mut sam, &mut hal, 1), pave_board::pay::PayVerdict::Refuse(e) if e.contains("Expired")), "two epochs, not four");
    // Sam refreshes the ticket his coin sits under: the same credential, so
    // the same address, in the same group, dated now.
    assert!(sam.refresh_request(&town.refill_terms().unwrap(), &[hal.receive().unwrap()]).unwrap_err().contains("not a credential"));
    let t = town.answer_refill(&sam.refresh_request(&town.refill_terms().unwrap(), &[coin.holder.clone()]).unwrap()).unwrap();
    assert_eq!(t.len(), 1);
    let before = sam.know.tickets[&coin.holder].ticket.clone();
    assert_eq!((t[0].ticket.credential.clone(), t[0].ticket.group), (coin.holder.clone(), before.group));
    assert!(t[0].ticket.epoch > before.epoch);
    sam.take_tickets(t);
    assert_eq!(verdict(&mut sam, &mut hal, 2), pave_board::pay::PayVerdict::Accept);
    // A ticket in a revoked group isn't refreshed.
    town.roll_epoch([before.group].into_iter().collect(), BTreeSet::new()).unwrap();
    meet(&mut sam, &mut town);
    assert!(town.answer_refill(&sam.refresh_request(&town.refill_terms().unwrap(), &[coin.holder.clone()]).unwrap()).unwrap_err().contains("revoked"));

    // A lifetime no committed bundle sets would mark whoever holds it, as
    // Briolette's committed tier table guards against: an invoice on one
    // is refused, and so is a coin received on one.
    // Sam's coin is in the revoked group: Dot pays instead.
    let mut dot = {
        let (pending, req) = PendingJoin::generate();
        let e = town.enroll(&req, "hardware", &[20]).unwrap();
        let mut n = Node::finish_enrollment(pending, &e, "dot", &dir.join("dot")).unwrap();
        refill(&mut town, &mut n);
        n
    };
    let sam = &mut dot;
    refill(&mut town, &mut hal);
    meet(sam, &mut town);
    meet(&mut hal, &mut town);
    let (ck, cc, sch) = (town.operator.as_ref().unwrap().clerk.clone(), town.town.clerk.clone(), town.view.scheme().clone());
    let odd = |t: &pave_protocol::Ticket| pave_protocol::SignedTicket::issue(&sch, &ck, &cc, pave_protocol::Ticket { lifetime: Some(3), ..t.clone() });
    let mut inv = hal.invoice_for(5, pave_kernel::hash::Hash([3; 32])).unwrap();
    inv.ticket = odd(&inv.ticket.ticket);
    meet(sam, &mut hal);
    assert!(sam.check_invoice(&inv).unwrap_err().contains("never committed"));
    let offer = sam.offer(&inv).unwrap();
    let p = sam.propose(&offer, &hal.lacks(&offer)).unwrap();
    let rec = sam.pay_invoice(&inv, p.state).unwrap();
    hal.take_payment(&rec).unwrap();
    let s2 = hal.view.scheme().clone();
    hal.know.add_ticket(&s2, inv.ticket.clone());
    let mut cy = join(&mut town, "cy", &dir);
    meet(&mut cy, &mut hal);
    assert!(matches!(cy.check(&rec.output(0)), Err(Refusal::BadTicket(_))), "{:?}", cy.check(&rec.output(0)));
    // A wallet's own tickets carry its class's lifetime: Hal's class sets
    // none, so a ticket for him with the software class's is refused.
    let base = hal.know.tickets.values().next().unwrap().ticket.clone();
    let mine = |n: &Node, life: Option<u32>| pave_protocol::SignedTicket::issue(&sch, &ck, &cc, pave_protocol::Ticket { credential: pave_kernel::Scheme::credential(n.view.scheme(), &n.key), lifetime: life, ..base.clone() });
    assert_eq!(hal.take_tickets(vec![mine(&hal, Some(2))]), 0);
    assert_eq!(hal.take_tickets(vec![mine(&hal, None)]), 1);
    // A new lifetime takes effect when the next epoch publishes it: until
    // then the clerk stamps the published one, which a wallet takes.
    assert!(town.set_ticket_life("software", Some(5)).is_ok());
    let mut sue = {
        let (pending, req) = PendingJoin::generate();
        let e = town.enroll(&req, "software", &[]).unwrap();
        Node::finish_enrollment(pending, &e, "sue", &dir.join("sue")).unwrap()
    };
    let t = town.answer_refill(&sue.refill_request(&town.refill_terms().unwrap(), 4).unwrap()).unwrap();
    assert!(t.iter().all(|t| t.ticket.lifetime == Some(2)), "the published lifetime, not the one to come");
    assert_eq!(sue.take_tickets(t), 4);
    // Once the next epoch publishes it, a lifetime is checked against the
    // bundle in force when the ticket was made (#63): the old tier on a
    // ticket made now is refused; on one made before, it isn't.
    let before = pave_protocol::head(&hal.view, &town.town.sequence).unwrap().number;
    town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
    meet(&mut hal, &mut town);
    let now = pave_protocol::head(&hal.view, &town.town.sequence).unwrap().number;
    assert!(hal.know.lifetime_committed(Some(5), now) && !hal.know.lifetime_committed(Some(2), now));
    assert!(hal.know.lifetime_committed(Some(2), before), "the tier in force when it was made");
    // A bundle travels only when it changes (#64): asking for epochs names
    // the one held, and a peer that has it gets none.
    town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
    let hints = pave_protocol::gossip::hints(&town.view, &town.know, &town.carries());
    pave_protocol::gossip::absorb_hints(&mut hal.know, &hints);
    let wants = pave_protocol::gossip::wants(&hal.view, &hal.know, &hal.carries(), &hal.watch());
    let proofs = pave_protocol::gossip::serve(&town.view, &town.know, &town.carries(), &wants);
    assert!(!proofs.is_empty() && !proofs.iter().any(|p| matches!(p, pave_protocol::Proof::Bundle(_))), "the same bundle: not sent");
    assert!(town.bundle_for(&hal.have()).bundles.is_empty());
    town.set_service("clerk", "town.example:4000").unwrap();
    town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
    let hints = pave_protocol::gossip::hints(&town.view, &town.know, &town.carries());
    pave_protocol::gossip::absorb_hints(&mut hal.know, &hints);
    let wants = pave_protocol::gossip::wants(&hal.view, &hal.know, &hal.carries(), &hal.watch());
    let proofs = pave_protocol::gossip::serve(&town.view, &town.know, &town.carries(), &wants);
    assert!(proofs.iter().any(|p| matches!(p, pave_protocol::Proof::Bundle(_))), "a changed bundle: sent");
    pave_protocol::gossip::absorb(&mut hal.view, &mut hal.know, proofs);
    // And a wallet keeps only its last few, however many there have been.
    for i in 0..10 {
        town.set_service("clerk", &format!("town.example:{i}")).unwrap();
        town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
        meet(&mut hal, &mut town);
    }
    assert_eq!(hal.know.bundles.len(), pave_protocol::accept::KEPT_BUNDLES);
    // And a bundle with more tiers than a few isn't kept.
    let op = town.operator.as_mut().unwrap();
    for i in 0..pave_protocol::MAX_TIERS as u32 {
        op.trust.classes.push(pave_protocol::ClassPolicy { class: format!("x{i}"), ticket_life: Some(10 + i) });
    }
    let before = hal.know.trust().cloned();
    town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
    meet(&mut hal, &mut town);
    assert_eq!(hal.know.trust().cloned(), before, "too many tiers: not kept");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_bundle_travels_by_gossip() {
    // A wallet that hears a new epoch only through gossip proofs, the
    // extended tier, gets the bundle it commits to with it.
    let dir = std::env::temp_dir().join(format!("pave-trust-gossip-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut town = Node::init_town(&dir.join("town"), "test").unwrap();
    let mut bob = join(&mut town, "bob", &dir);
    town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
    assert!(bob.know.trust().is_none());
    let hints = pave_protocol::gossip::hints(&town.view, &town.know, &town.carries());
    pave_protocol::gossip::absorb_hints(&mut bob.know, &hints);
    let wants = pave_protocol::gossip::wants(&bob.view, &bob.know, &bob.carries(), &bob.watch());
    let proofs = pave_protocol::gossip::serve(&town.view, &town.know, &town.carries(), &wants);
    assert!(proofs.iter().any(|p| matches!(p, pave_protocol::Proof::Bundle(_))));
    pave_protocol::gossip::absorb(&mut bob.view, &mut bob.know, proofs);
    assert_eq!(bob.know.trust(), town.know.trust());
    // A bundle served with no epoch committing to it isn't kept.
    let mut carol = join(&mut town, "carol", &dir);
    pave_protocol::gossip::absorb(&mut carol.view, &mut carol.know, vec![pave_protocol::Proof::Bundle(Box::new(TrustBundle::default()))]);
    assert!(!carol.know.bundles.contains_key(&TrustBundle::default().hash()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn services_and_access_keys_rotate() {
    // The bundle says where the town's services are, and a class's access
    // issuer is replaced: members on the old group keep requesting tickets
    // for a grace period, new ones join on the new, and after the grace the
    // old group is refused.
    let dir = std::env::temp_dir().join(format!("pave-trust-access-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut town = Node::init_town(&dir.join("town"), "test").unwrap();
    let mut alice = join(&mut town, "alice", &dir);
    town.set_service("swap", "https://swap.example").unwrap();
    assert!(town.rotate_access("nonesuch", 2).is_err());
    let old = town.town.classes["hardware"].group_public_key.clone();
    town.rotate_access("hardware", 2).unwrap();
    assert_ne!(town.town.classes["hardware"].group_public_key, old);
    town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
    meet(&mut alice, &mut town);
    assert_eq!(alice.service("swap").as_deref(), Some("https://swap.example"));
    // Alice, on the old group, still refills in the grace period.
    refill(&mut town, &mut alice);
    // Dee joins on the new group.
    let mut dee = join(&mut town, "dee", &dir);
    assert_eq!(dee.town.classes["hardware"].group_public_key, town.town.classes["hardware"].group_public_key);
    // After the grace, the old group is refused: Alice enrolls again.
    town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
    let terms = town.refill_terms().unwrap();
    assert!(town.answer_refill(&alice.refill_request(&terms, 2).unwrap()).is_err(), "past the grace");
    refill(&mut town, &mut dee);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_registrar_is_rotated() {
    // The town replaces its registrar's transfer-credential issuer. New
    // members join the new group; old ones keep theirs. Both groups are in
    // the bundle and in the town record a new member gets, so each checks
    // the other's signatures. A wallet that hasn't heard of the new group
    // can't check a new member's.
    let dir = std::env::temp_dir().join(format!("pave-trust-registrar-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut town = Node::init_town(&dir.join("town"), "test").unwrap();
    let enroll = |town: &mut Node, name: &str, credits: &[u64]| {
        let (pending, req) = PendingJoin::generate();
        let e = town.enroll(&req, "hardware", credits).unwrap();
        let mut n = Node::finish_enrollment(pending, &e, name, &dir.join(name)).unwrap();
        refill(town, &mut n);
        n
    };
    let mut alice = enroll(&mut town, "alice", &[300]);
    let mut carol = enroll(&mut town, "carol", &[]);
    town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
    let old = town.town.group_public_key.clone();
    let new = town.rotate_registrar(4).unwrap();
    assert_ne!(new, old);
    town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
    let mut dee = enroll(&mut town, "dee", &[200]);
    assert_eq!(dee.town.group_public_key, new);
    assert!(dee.view.scheme().also.contains(&old), "a new member trusts the old group from the start");
    meet(&mut alice, &mut town);
    assert!(alice.view.scheme().also.contains(&new), "an old member learns the new one from the bundle");
    let pay = |from: &mut Node, to: &mut Node, amount: u64, memo: u8| {
        meet(from, to);
        let inv = to.invoice_for(amount, pave_kernel::hash::Hash([memo; 32])).unwrap();
        from.check_invoice(&inv)?;
        let offer = from.offer(&inv)?;
        let lacks = to.lacks(&offer);
        let p = from.propose(&offer, &lacks)?;
        match to.judge(&p) {
            pave_board::pay::PayVerdict::Accept => {}
            v => return Err(format!("{v:?}")),
        }
        let rec = from.pay_invoice(&inv, offer.state)?;
        let ack = to.take_payment(&rec)?;
        from.confirm(&rec, &ack)
    };
    // Old pays new, and new pays old.
    pay(&mut alice, &mut dee, 100, 1).unwrap();
    pay(&mut dee, &mut alice, 150, 2).unwrap();
    // Carol hasn't heard of the new group: she can't check a signature
    // under it. Meeting Dee brings her the bundle, and then she can.
    assert!(!carol.view.scheme().also.contains(&new));
    let cred = dee.receive().unwrap();
    let sig2 = pave_kernel::Scheme::sign(dee.view.scheme(), &dee.key, &cred, b"hello", None);
    assert!(!pave_kernel::Scheme::verify(carol.view.scheme(), &cred, b"hello", None, &sig2));
    pay(&mut dee, &mut carol, 10, 3).unwrap();
    assert!(carol.view.scheme().also.contains(&new));
    assert!(pave_kernel::Scheme::verify(carol.view.scheme(), &cred, b"hello", None, &sig2));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_coin_carries_its_mint_and_nothing_older() {
    // Once the town's bundle names its mint key, as Briolette's names a
    // token's mint key, a coin's provenance starts at its mint into the
    // float: however many refills came before, a new member checks two
    // records, and none of them the root's.
    let dir = std::env::temp_dir().join(format!("pave-trust-provenance-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut town = Node::init_town(&dir.join("town"), "test").unwrap();
    let cash = town.town.cash;
    town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
    let enroll = |town: &mut Node, name: &str| {
        let (pending, req) = PendingJoin::generate();
        // More than a float holds: each enrollment refills it.
        let e = town.enroll(&req, "hardware", &[20_000]).unwrap();
        let mut n = Node::finish_enrollment(pending, &e, name, &dir.join(name)).unwrap();
        refill(town, &mut n);
        n
    };
    let mut members: Vec<Node> = ["a", "b", "c", "d"].iter().map(|n| enroll(&mut town, n)).collect();
    let mut dee = members.pop().unwrap();
    let mut cy = members.pop().unwrap();
    let coin = dee.my_coins_in(&cash)[0].state;
    let recs = dee.provenance(&coin);
    assert_eq!(recs.len(), 2, "the mint into the float and its payout");
    assert!(matches!(recs[0].op, pave_kernel::Op::Mint { .. }));
    assert!(recs.iter().all(|r| r.signer != town.town.genesis.rooting));
    assert!(!dee.view.records().iter().any(|r| matches!(r.op, pave_kernel::Op::IssueBudget { .. }) && r.output(0) == town.operator.as_ref().unwrap().cash_budget), "nor the budget");
    assert_eq!(dee.check(&coin), Ok(()));
    // Dee pays Cy on it, through every check.
    meet(&mut dee, &mut cy);
    let inv = cy.invoice_for(500, pave_kernel::hash::Hash([1; 32])).unwrap();
    dee.check_invoice(&inv).unwrap();
    let offer = dee.offer(&inv).unwrap();
    let p = dee.propose(&offer, &cy.lacks(&offer)).unwrap();
    assert!(matches!(cy.judge(&p), pave_board::pay::PayVerdict::Accept));

    // A mint the bundle doesn't vouch for: Cy's own key, minting cash from a
    // budget no one has seen. Refused, not taken on trust.
    let me = cy.receive().unwrap();
    let forged = pave_kernel::sign(cy.view.scheme(), &cy.key, &me, pave_kernel::Op::Mint { budget: pave_kernel::hash::Hash([7; 32]), schema: cash, amount: 1_000, to: me.clone(), change_to: me.clone() });
    assert!(dee.view.apply(&forged).is_err());
    // Nor a key the bundle trusts for something else: a ramp's, minting cash.
    let rk = cy.receive().unwrap();
    let ramp_credit = town.issue_ramp_budget("R", 1_000, rk.clone()).unwrap();
    town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
    meet(&mut dee, &mut town);
    let b = dee.know.trust().unwrap();
    assert!(b.gates(&ramp_credit) && b.schemas.iter().any(|s| s.id() == ramp_credit), "its key, and what the credit is");
    let crossed = pave_kernel::sign(cy.view.scheme(), &cy.key, &rk, pave_kernel::Op::Mint { budget: pave_kernel::hash::Hash([8; 32]), schema: cash, amount: 1_000, to: rk.clone(), change_to: rk.clone() });
    assert!(dee.view.apply(&crossed).is_err(), "trusted for the ramp's credit, not cash");
    // By gossip alone: a wallet hearing the epochs, the newest bundle and
    // the coin in one exchange takes the mint once it has the bundle.
    let h = pave_protocol::head(&town.view, &town.town.sequence).unwrap();
    let mut heard = town.provenance(&h.state);
    heard.extend(dee.provenance(&coin));
    let data = town.know.epoch_data.values().max_by_key(|d| d.number).cloned().unwrap();
    let bundle = town.know.trust().cloned().unwrap();
    let mut view = pave_kernel::View::new(dee.view.scheme().clone(), town.town.genesis.clone());
    let mut know = pave_protocol::Knowledge::default();
    pave_protocol::gossip::absorb(&mut view, &mut know, vec![pave_protocol::Proof::Records(heard), pave_protocol::Proof::EpochData(data), pave_protocol::Proof::Bundle(Box::new(bundle))]);
    assert!(know.trust().is_some());
    assert!(view.coin(&coin).is_some(), "the mint, taken on the bundle's key");
    // The town's minter minting twice from one budget state is evidence,
    // even to a wallet that never saw the budget.
    let first = dee.view.creator(&recs[1].op.consumes()[0]).unwrap().clone();
    let pave_kernel::Op::Mint { budget, .. } = first.op else { panic!() };
    let op = town.operator.as_ref().unwrap();
    let twice = pave_kernel::sign(town.view.scheme(), &op.minter, &op.minter_cred, pave_kernel::Op::Mint { budget, schema: cash, amount: 1, to: me.clone(), change_to: op.minter_cred.clone() });
    assert!(matches!(dee.view.apply(&twice), Ok(pave_kernel::Applied::Conflict(b)) if b == budget));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_new_member_starts_at_the_current_epoch() {
    // As Briolette's wallet takes the epoch its state key signed, a new
    // member takes the town's current epoch on its clerk's signature, not
    // the sequence from the first epoch; and a wallet behind takes a later
    // epoch from any peer, on the same signature.
    let dir = std::env::temp_dir().join(format!("pave-trust-epoch-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut town = Node::init_town(&dir.join("town"), "test").unwrap();
    let enroll = |town: &mut Node, name: &str| {
        let (pending, req) = PendingJoin::generate();
        let e = town.enroll(&req, "hardware", &[500]).unwrap();
        let mut n = Node::finish_enrollment(pending, &e, name, &dir.join(name)).unwrap();
        refill(town, &mut n);
        (n, e.epoch.is_some())
    };
    // Before the first bundle, the scopes come with the root's delegation.
    let (ann, _) = enroll(&mut town, "ann");
    assert!(ann.view.scope(&ann.town.jobs.scope).is_some() && ann.view.scope(&ann.town.reports.scope).is_some());
    for _ in 0..30 {
        town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
    }
    let (mut dee, handed) = enroll(&mut town, "dee");
    assert!(handed);
    // After it, nothing the root signed: the scopes on the scope key the bundle names.
    assert!(dee.view.records().iter().all(|r| r.signer != town.town.genesis.rooting), "the root can stay offline");
    assert!(dee.view.scope(&dee.town.jobs.scope).is_some() && dee.view.scope(&dee.town.reports.scope).is_some());
    let stranger = dee.receive().unwrap();
    let rogue = pave_kernel::sign(dee.view.scheme(), &dee.key, &stranger, pave_kernel::Op::CreateScope { parent: town.town.genesis.root_scope(), rules: Default::default(), authority: pave_kernel::hash::Hash([6; 32]) });
    assert!(dee.view.apply(&rogue).is_err(), "a scope by a key the bundle doesn't name");
    // A budget the town issues after founding is the issuer key's, under the
    // right the root delegated: a member takes it on that key, as it does
    // an election's handing on of it. Before the first bundle, enrollment
    // brought the delegation.
    let shipper = dee.receive().unwrap();
    let parcels = town.issue_parcel_budget(shipper, 5).unwrap();
    let budget = town.view.creator(&parcels).unwrap().clone();
    assert!(budget.signer != town.town.genesis.rooting);
    assert_eq!(dee.view.apply(&budget), Ok(pave_kernel::Applied::Accepted));
    let mut ann = ann;
    assert_eq!(ann.view.apply(&budget), Ok(pave_kernel::Applied::Accepted));
    let e = town.open_election("mayor", &["north"], &["yes", "no"], 0, u64::MAX, false).unwrap();
    // Its public records start with the root's delegation from founding, so
    // anyone can tally; everything since is the issuer's and the clerk's.
    assert_eq!(e.records[0].output(0), town.operator.as_ref().unwrap().issuing);
    for r in &e.records[1..] {
        assert!(r.signer != town.town.genesis.rooting);
        assert!(!matches!(dee.view.apply(r), Err(_)), "{:?}", dee.view.apply(r));
    }
    let seq = town.town.sequence;
    let rolls = |n: &Node| n.view.records().iter().filter(|r| matches!(&r.op, pave_kernel::Op::Transfer { receipt, .. } if n.know.epoch_data.contains_key(receipt))).count();
    assert_eq!(rolls(&dee), 1, "the current epoch's roll, not thirty");
    assert_eq!(pave_protocol::head(&dee.view, &seq).unwrap().number, 30);
    assert_eq!(dee.check(&dee.my_coins()[0].state), Ok(()));

    // The town moves on; Alice hears it, Dee doesn't. Meeting Alice, Dee
    // takes the newer epoch on the clerk's signature, though Alice can't
    // give her the rolls between.
    let (mut alice, _) = enroll(&mut town, "alice");
    for _ in 0..3 {
        town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
    }
    meet(&mut alice, &mut town);
    meet(&mut dee, &mut alice);
    assert_eq!(pave_protocol::head(&dee.view, &seq).unwrap().number, 33);
    assert_eq!(dee.check(&dee.my_coins()[0].state), Ok(()));
    // And by gossip: the newest roll and its data, nothing between.
    town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
    let h = pave_protocol::head(&town.view, &seq).unwrap();
    let roll = town.view.creator(&h.state).unwrap().clone();
    let data = town.know.epoch_data[&h.data.unwrap()].clone();
    pave_protocol::gossip::absorb(&mut dee.view, &mut dee.know, vec![pave_protocol::Proof::Records(vec![roll]), pave_protocol::Proof::EpochData(data)]);
    assert_eq!(pave_protocol::head(&dee.view, &seq).unwrap().number, 34);
    // Hearing only every other epoch, each time on the clerk's signature
    // alone: the head is the deepest, though the ones skipped stay unspent.
    for k in 1..=5u32 {
        town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
        town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
        let h = pave_protocol::head(&town.view, &seq).unwrap();
        let roll = town.view.creator(&h.state).unwrap().clone();
        let data = town.know.epoch_data[&h.data.unwrap()].clone();
        pave_protocol::gossip::absorb(&mut dee.view, &mut dee.know, vec![pave_protocol::Proof::Records(vec![roll]), pave_protocol::Proof::EpochData(data)]);
        assert_eq!(pave_protocol::head(&dee.view, &seq).unwrap().number, 34 + 2 * k);
    }
    assert_eq!(dee.view.unspent().filter(|c| c.origin == seq).count(), 6);

    // A roll signed by anyone but a clerk the wallet trusts isn't taken.
    let fake = |n: u32| pave_protocol::EpochData { sequence: seq, number: n, revoked: Default::default(), bundle: None };
    let me = alice.receive().unwrap();
    let d = fake(40);
    let forged = pave_kernel::sign(alice.view.scheme(), &alice.key, &me, pave_kernel::Op::Transfer { state: pave_kernel::hash::Hash([3; 32]), to: me.clone(), receipt: d.hash() });
    let mut b = dee.bundle_for(&dee.have());
    b.records = vec![forged];
    b.epoch_data = vec![d];
    dee.absorb_bundle(&b);
    assert_eq!(pave_protocol::head(&dee.view, &seq).unwrap().number, 44);

    // The clerk rotates. Just after, the head was rolled by the old clerk,
    // and a new member gets the whole sequence; after the next roll, the
    // current epoch again.
    let op = town.operator.as_ref().unwrap();
    let (old_key, old_clerk) = (op.clerk.clone(), town.town.clerk.clone());
    town.rotate_clerk().unwrap();
    let until = pave_protocol::head(&town.view, &seq).unwrap().number;
    let (erin, handed) = enroll(&mut town, "erin");
    assert!(!handed, "rolled by the old clerk");
    assert_eq!(pave_protocol::head(&erin.view, &seq).unwrap().number, until);
    town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
    let (mut fay, handed) = enroll(&mut town, "fay");
    assert!(handed);
    // An enrollment whose epoch isn't the town record's clerk's is refused.
    let (pending, req) = PendingJoin::generate();
    let mut e = town.enroll(&req, "hardware", &[]).unwrap();
    let (_, d) = e.epoch.clone().unwrap();
    let me = alice.receive().unwrap();
    let other = pave_kernel::sign(alice.view.scheme(), &alice.key, &me, pave_kernel::Op::Transfer { state: pave_kernel::hash::Hash([5; 32]), to: me.clone(), receipt: d.hash() });
    e.epoch = Some((other, d));
    assert!(Node::finish_enrollment(pending, &e, "gil", &dir.join("gil")).is_err());
    // Nor one whose epoch data isn't what the roll commits to: a later number, say.
    let (pending, req) = PendingJoin::generate();
    let mut e = town.enroll(&req, "hardware", &[]).unwrap();
    let (roll, mut d) = e.epoch.clone().unwrap();
    d.number += 10;
    e.epoch = Some((roll, d));
    assert!(Node::finish_enrollment(pending, &e, "hal", &dir.join("hal")).is_err());
    // The old clerk's key, stolen, rolls an epoch past its replacement: no one takes it.
    let d = fake(until + 5);
    let late = pave_kernel::sign(town.view.scheme(), &old_key, &old_clerk, pave_kernel::Op::Transfer { state: pave_kernel::hash::Hash([4; 32]), to: old_clerk.clone(), receipt: d.hash() });
    let mut b = fay.bundle_for(&fay.have());
    b.records = vec![late];
    b.epoch_data = vec![d];
    fay.absorb_bundle(&b);
    assert_eq!(pave_protocol::head(&fay.view, &seq).unwrap().number, until + 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ticket_groups_are_the_wallets() {
    // As in Briolette, a wallet chooses each ticket's group, uniformly from
    // those not revoked, so the clerk can't partition wallets unseen. The
    // clerk refuses only a group out of range or revoked. A double
    // spender's revocation reaches the groups of every ticket it asked for
    // under the same request pseudonym that epoch.
    let dir = std::env::temp_dir().join(format!("pave-trust-groups-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut town = Node::init_town(&dir.join("town"), "test").unwrap();
    town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
    let mut alice = join(&mut town, "alice", &dir);
    let mut bob = join(&mut town, "bob", &dir);
    let terms = town.refill_terms().unwrap();
    let t = town.answer_refill(&alice.refill_request_in(&terms, vec![7, 9, 7]).unwrap()).unwrap();
    assert_eq!(t.iter().map(|t| t.ticket.group).collect::<Vec<_>>(), vec![7, 9, 7], "the groups the wallet chose");
    let batch: Vec<_> = t.iter().map(|t| t.ticket.credential.clone()).collect();
    alice.take_tickets(t);
    // Chosen at random, a batch spreads over groups.
    let t = town.answer_refill(&bob.refill_request(&terms, 8).unwrap()).unwrap();
    assert!(t.iter().map(|t| t.ticket.group).collect::<BTreeSet<_>>().len() > 1);
    bob.take_tickets(t);
    for bad in [0, pave_board::node::GROUPS] {
        assert!(town.answer_refill(&bob.refill_request_in(&terms, vec![bad]).unwrap()).unwrap_err().contains("out of range"));
    }
    // A double spender's batch: its groups all, and nothing from another
    // epoch's request.
    assert_eq!(town.cheat_groups(&batch[1]), [7, 9].into_iter().collect());
    town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
    meet(&mut alice, &mut town);
    let t = town.answer_refill(&alice.refill_request_in(&town.refill_terms().unwrap(), vec![11]).unwrap()).unwrap();
    alice.take_tickets(t);
    assert_eq!(town.cheat_groups(&batch[0]), [7, 9].into_iter().collect(), "another epoch's tickets aren't linked");
    let revoke = town.cheat_groups(&batch[0]);
    town.roll_epoch(revoke, BTreeSet::new()).unwrap();
    meet(&mut alice, &mut town);
    // An invoice on a ticket in a revoked group is refused: the payee is
    // stopped too, before the payer gives anything up (#67).
    meet(&mut bob, &mut town);
    let mut inv = alice.invoice_for(1, pave_kernel::hash::Hash([5; 32])).unwrap();
    inv.to = batch[0].clone();
    inv.ticket = alice.know.tickets[&batch[0]].clone();
    assert!(bob.check_invoice(&inv).unwrap_err().contains("revoked"));
    // A revoked group isn't given out again, and isn't chosen.
    assert!(town.answer_refill(&alice.refill_request_in(&town.refill_terms().unwrap(), vec![9]).unwrap()).unwrap_err().contains("revoked"));
    let t = town.answer_refill(&alice.refill_request(&town.refill_terms().unwrap(), 4).unwrap()).unwrap();
    assert!(t.iter().all(|t| ![7, 9].contains(&t.ticket.group)));
    // A revocation lapses once every ticket issued in the group before it
    // has expired, so the list stays bounded by a ticket lifetime.
    let life = town.view.schema(&town.town.cash).unwrap().soft_expiry.unwrap();
    for _ in 0..life {
        town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
    }
    assert!(!town.operator.as_ref().unwrap().revoked.contains_key(&7), "lapsed");
    // With all but three groups revoked, a wallet chooses among those three;
    // with none left, it doesn't ask.
    let left: BTreeSet<u32> = [20, 21, 22].into_iter().collect();
    town.roll_epoch((1..pave_board::node::GROUPS).filter(|g| !left.contains(g)).collect(), BTreeSet::new()).unwrap();
    meet(&mut alice, &mut town);
    let t = town.answer_refill(&alice.refill_request(&town.refill_terms().unwrap(), 8).unwrap()).unwrap();
    assert!(t.iter().all(|t| left.contains(&t.ticket.group)));
    town.roll_epoch(left, BTreeSet::new()).unwrap();
    meet(&mut alice, &mut town);
    assert!(alice.refill_request(&town.refill_terms().unwrap(), 1).unwrap_err().contains("every ticket group"));
    let _ = std::fs::remove_dir_all(&dir);
}
