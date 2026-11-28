//! Certified merchants: a licence bound to a stable pseudonym, merchant
//! tickets rationed per epoch and tagged with the licence, and a respend
//! limit every recipient checks across a coin's provenance, offline, with
//! no epochs needed. Small takings pass on; large ones go to a ramp, which
//! retires them; splitting them first doesn't get round the limit.

use pave_board::node::{Node, PendingJoin};
use pave_board::pay::{Invoice, PayVerdict};
use pave_kernel::hash::Hash;
use pave_kernel::Op;

fn join(town: &mut Node, name: &str, dir: &std::path::Path, credits: &[u64]) -> Node {
    let (pending, req) = PendingJoin::generate();
    let e = town.enroll(&req, "hardware", credits).unwrap();
    let mut n = Node::finish_enrollment(pending, &e, name, &dir.join(name)).unwrap();
    for _ in 0..2 {
        let t = town.answer_refill(&n.refill_request(&town.refill_terms().unwrap(), 16).unwrap()).unwrap();
        n.take_tickets(t);
    }
    n
}

fn meet(a: &mut Node, b: &mut Node) {
    let (ba, bb) = (a.bundle_for(&b.have()), b.bundle_for(&a.have()));
    b.absorb_bundle(&ba);
    a.absorb_bundle(&bb);
    a.outbox.clear();
    b.outbox.clear();
    let (sa, sb) = (a.standings(), b.standings());
    b.absorb_standings(sa);
    a.absorb_standings(sb);
}

/// The payee's verdict on paying `inv` from the payer's first coin that covers it.
fn verdict(payer: &mut Node, payee: &mut Node, inv: &Invoice) -> PayVerdict {
    payer.check_invoice(inv).unwrap();
    let offer = payer.offer(inv).unwrap();
    let lacks = payee.lacks(&offer);
    let mut p = payer.propose(&offer, &lacks, &pave_protocol::cheat_list(&payer.view)).unwrap();
    let mut v = payee.judge(&p);
    if let PayVerdict::NeedStanding(list) = v {
        p = payer.propose(&offer, &[], &list).unwrap();
        v = payee.judge(&p);
    }
    v
}

fn pay(payer: &mut Node, payee: &mut Node, inv: &Invoice) {
    assert_eq!(verdict(payer, payee, inv), PayVerdict::Accept);
    let offer = payer.offer(inv).unwrap();
    let rec = payer.pay_invoice(inv, offer.state).unwrap();
    let ack = payee.take_payment(&rec).unwrap();
    payer.confirm(&rec, &ack).unwrap();
}

fn refused(v: PayVerdict, why: &str) {
    match v {
        PayVerdict::Refuse(e) => assert!(e.contains(why), "{e}"),
        v => panic!("accepted: {v:?}"),
    }
}

#[test]
fn certified_merchants() {
    let dir = std::env::temp_dir().join(format!("pave-merchant-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut town = Node::init_town(&dir.join("town"), "test").unwrap();
    let mut cafe = join(&mut town, "cafe", &dir, &[]);
    let mut ana = join(&mut town, "ana", &dir, &[300]);
    let mut bob = join(&mut town, "bob", &dir, &[1_000]);
    let mut cy = join(&mut town, "cy", &dir, &[600, 400]);
    let mut baker = join(&mut town, "baker", &dir, &[]);
    let mut ramp = join(&mut town, "ramp", &dir, &[]);
    ramp.set_retires(true).unwrap();
    let memo = Hash([5; 32]);

    // Not yet certified: no merchant tickets. The registrar checks the
    // licence outside pave and certifies the pseudonym the request shows:
    // a respend limit of 500, and four tickets an epoch.
    let req = cafe.merchant_request("LIC-123", 3).unwrap();
    assert!(town.answer_merchant(&req).unwrap_err().contains("not a certified merchant"));
    town.certify_merchant(&req, 500, 4).unwrap();
    let t = town.answer_merchant(&req).unwrap();
    assert_eq!(t.len(), 3);
    assert!(t.iter().all(|t| t.ticket.respend == Some(500)), "they carry the limit");
    assert_eq!(cafe.take_merchant_tickets(t), 3);
    // Rationed per epoch by the stable pseudonym: two more is too many,
    // one is fine. Another licence under the same pseudonym is refused.
    assert!(town.answer_merchant(&cafe.merchant_request("LIC-123", 2).unwrap()).unwrap_err().contains("5 merchant tickets this epoch, and 4 allowed"));
    let one = town.answer_merchant(&cafe.merchant_request("LIC-123", 1).unwrap()).unwrap();
    cafe.take_merchant_tickets(one);
    assert!(town.answer_merchant(&cafe.merchant_request("LIC-999", 1).unwrap()).unwrap_err().contains("another licence"));
    // A request from an earlier epoch is stale.
    let old = cafe.merchant_request("LIC-123", 1).unwrap();
    town.roll_epoch(Default::default(), Default::default()).unwrap();
    assert!(town.answer_merchant(&old).unwrap_err().contains("stale"));

    // A payer's wallet sees whose invoice it is; an ordinary invoice
    // names no merchant.
    meet(&mut cafe, &mut town);
    meet(&mut ana, &mut cafe);
    let small = cafe.merchant_invoice(None, 300, memo).unwrap();
    assert_eq!(ana.merchant_of(&small).as_deref(), Some("LIC-123"));
    assert_eq!(ana.merchant_of(&baker.invoice_for(10, memo).unwrap()), None);
    // A merchant tag on a ticket anyone but the town's clerk signed names no merchant.
    let mut forged = baker.invoice_for(10, memo).unwrap();
    let rogue = baker.receive().unwrap();
    let mut t = forged.ticket.ticket.clone();
    t.tag = small.ticket.ticket.tag.clone();
    forged.ticket = pave_protocol::tickets::SignedTicket::issue(baker.view.scheme(), &baker.key, &rogue, t);
    assert_eq!(ana.merchant_of(&forged), None);
    pay(&mut ana, &mut cafe, &small);

    // Small takings pass on: the café pays its baker 300, offline as
    // anywhere (no epoch has rolled since).
    meet(&mut cafe, &mut baker);
    let inv = baker.invoice_for(300, memo).unwrap();
    pay(&mut cafe, &mut baker, &inv);

    // Large takings don't: 800 under a ticket that may pass on 500 (paid
    // from Bob's 1,000, so split off it).
    let big = cafe.merchant_invoice(None, 800, memo).unwrap();
    meet(&mut bob, &mut cafe);
    pay(&mut bob, &mut cafe, &big);
    meet(&mut cafe, &mut baker);
    let inv = baker.invoice_for(800, memo).unwrap();
    refused(verdict(&mut cafe, &mut baker, &inv), "OverRespend");
    // Nor can the town's swapper reissue it fresh: that would wash the limit off.
    let big_coin = cafe.my_coins().into_iter().find(|c| c.amount == 800).unwrap().state;
    let q = town.quote(&cafe.quote_request(big_coin, &[]).unwrap()).unwrap();
    assert!(matches!(&q.verdict, pave_board::swap::Verdict::Refuse(e) if e.contains("cash-out")), "{:?}", q.verdict);
    // Ordinary cash swaps as before.
    let plain = bob.my_coins()[0].state;
    let q = town.quote(&bob.quote_request(plain, &[]).unwrap()).unwrap();
    assert_eq!(q.verdict, pave_board::swap::Verdict::Pay);

    // Nor do they in pieces: split to two of the café's own credentials,
    // each piece carries the split in its history.
    let coin = cafe.my_coins().into_iter().find(|c| c.amount == 800).unwrap();
    let (p, q) = (cafe.receive().unwrap(), cafe.receive().unwrap());
    let split = pave_kernel::sign(cafe.view.scheme(), &cafe.key, &coin.holder, Op::Split { state: coin.state, parts: vec![(400, p), (400, q)], receipt: Hash([6; 32]) });
    cafe.view.apply(&split).unwrap();
    let inv = baker.invoice_for(400, memo).unwrap();
    refused(verdict(&mut cafe, &mut baker, &inv), "OverRespend");
    let piece = cafe.my_coins().into_iter().find(|c| c.amount == 400).unwrap().state;
    let q = town.quote(&cafe.quote_request(piece, &[]).unwrap()).unwrap();
    assert!(matches!(&q.verdict, pave_board::swap::Verdict::Refuse(e) if e.contains("cash-out")), "a piece too: {:?}", q.verdict);

    // What a spent state was worth is reckoned from the records that made
    // it: a split's part, a merge's inputs.
    assert_eq!(pave_protocol::accept::worth(&cafe.view, &coin.state), Some(800));
    let (a, b) = { let c = cy.my_coins(); (c[0].clone(), c[1].clone()) };
    let one = cy.receive().unwrap();
    let seal = |n: &mut Node, signer: &pave_kernel::Credential, op: Op| {
        let r = pave_kernel::sign(n.view.scheme(), &n.key, signer, op);
        n.view.apply(&r).unwrap();
        r
    };
    let ta = seal(&mut cy, &a.holder, Op::Transfer { state: a.state, to: one.clone(), receipt: Hash([1; 32]) });
    let tb = seal(&mut cy, &b.holder, Op::Transfer { state: b.state, to: one.clone(), receipt: Hash([2; 32]) });
    let merged = seal(&mut cy, &one, Op::Merge { states: vec![ta.output(0), tb.output(0)], to: one.clone(), receipt: Hash([3; 32]) }).output(0);
    let two = cy.receive().unwrap();
    seal(&mut cy, &one, Op::Transfer { state: merged, to: two, receipt: Hash([4; 32]) });
    assert_eq!(pave_protocol::accept::worth(&cy.view, &merged), Some(1_000));

    // A ramp retires what it takes: large takings, and the pieces, go to it.
    meet(&mut cafe, &mut ramp);
    let inv = ramp.invoice_for(400, memo).unwrap();
    pay(&mut cafe, &mut ramp, &inv);
    let _ = std::fs::remove_dir_all(&dir);
}
