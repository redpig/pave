//! A card ramp for an evening's visitors: top-ups by card become town
//! credit, businesses cash out to their bank accounts within allowances
//! that grow with their record or their bond, and lost chargebacks follow
//! the money, deterministically. Each business's share is paid by its
//! earned coverage, then its bond, then from what it's due or owes. A
//! business can contest with evidence and dispute its share; a visitor can
//! dispute a payment as a scam, which its business pays whatever its
//! coverage.

mod common;

use common::{join, meet, pay_record};
use pave_board::dispute::{Answer, Filing};
use pave_board::node::Node;
use pave_kernel::hash::Hash;
use pave_protocol::gossip;
use pave_ramp::card::{
    bond_reference, cashout_bytes, chargeback_subject, contest_bytes, register_bytes, resolution_bytes, share_subject, spend_claim, spend_claim_bytes, trade, cap_bytes, rekey_bytes, rekey_reference, reserve_reference, audit, unbond_bytes, Board, CardEvent, CardRamp, CardTerms, Decision, Resolution, SimPsp, QUESTION, SHARE_QUESTION,
};
use std::collections::{BTreeMap, BTreeSet};

/// The next epoch, heard by everyone.
fn next_epoch(town: &mut Node, all: &mut [&mut Node]) {
    town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
    for p in all.iter_mut() {
        let hints = gossip::hints(&town.view, &town.know, &town.carries());
        gossip::absorb_hints(&mut p.know, &hints);
        let wants = gossip::wants(&p.view, &p.know, &p.carries(), &p.watch());
        let proofs = gossip::serve(&town.view, &town.know, &town.carries(), &wants);
        gossip::absorb(&mut p.view, &mut p.know, proofs);
    }
}

/// Fresh tickets, as a wallet fetches each epoch.
fn refill(town: &mut Node, n: &mut Node) {
    let t = town.answer_refill(&n.refill_request(&town.refill_terms().unwrap(), 16).unwrap()).unwrap();
    n.take_tickets(t);
}

/// Everyone sends queued posts and fetches the boards.
fn sync(town: &mut Node, all: &mut [&mut Node]) {
    for _ in 0..2 {
        for n in all.iter_mut() {
            n.sync_with(town);
        }
    }
}

/// A business cashes out one of its coins: asked for under its trade key,
/// paid like any invoice.
fn cash_out(ramp: &mut CardRamp, rampn: &mut Node, psp: &SimPsp, biz: &mut Node, amount: u64) -> Vec<CardEvent> {
    let epoch = rampn.epoch();
    let t = trade(biz, &cashout_bytes(&ramp.info.schema, amount, epoch)).unwrap();
    let inv = ramp.request_cashout(rampn, &t, amount, epoch).unwrap();
    let rec = pay_record(biz, rampn, &inv);
    let (ack, ev) = ramp.take_cashout(rampn, psp, &rec, epoch).unwrap();
    biz.confirm(&rec, &ack).unwrap();
    ev
}

fn round(ramp: &mut CardRamp, rampn: &mut Node, psp: &mut SimPsp, town: &mut Node) -> Vec<CardEvent> {
    rampn.sync_with(town);
    let (disputes, _) = rampn.disputes();
    let epoch = rampn.epoch();
    ramp.tick(rampn, psp, &disputes, epoch).unwrap()
}

/// How much of a chargeback these events charged `who`: (covered, from
/// its bond, withheld, owed).
fn charged(ev: &[CardEvent], who: Hash) -> (u64, u64, u64, u64) {
    let mut out = (0, 0, 0, 0);
    for e in ev {
        match e {
            CardEvent::Covered { business, amount } if *business == who => out.0 += amount,
            CardEvent::FromBond { business, amount } if *business == who => out.1 += amount,
            CardEvent::Withheld { business, amount } if *business == who => out.2 += amount,
            CardEvent::Owed { business, amount } if *business == who => out.3 += amount,
            _ => {}
        }
    }
    out
}

/// A dispute ruled by a panel of one and past its appeal window, with
/// everyone hearing the epochs and fetching tickets.
#[allow(clippy::too_many_arguments)]
fn ruled(town: &mut Node, filer: &mut Node, subject: Hash, question: &str, against: Option<Hash>, answer: Answer, arbs: &mut [Node], others: &mut [&mut Node]) {
    ruled_with(town, filer, subject, question, against, None, answer, arbs, others)
}

/// As [`ruled`], with a second filing by another wallet, ruled the same way.
#[allow(clippy::too_many_arguments)]
fn ruled_with(town: &mut Node, filer: &mut Node, subject: Hash, question: &str, against: Option<Hash>, second: Option<(&mut Node, Hash)>, answer: Answer, arbs: &mut [Node], others: &mut [&mut Node]) {
    let filing = |subject: Hash| {
        let mut f = Filing::new(subject, question, true, 1, 0);
        if let Some(a) = against {
            f = f.against(a);
        }
        f
    };
    let mut ds = vec![filer.open_dispute(filing(subject)).unwrap()];
    filer.sync_with(town);
    let mut second = second;
    if let Some((n, sub)) = second.as_mut() {
        ds.push(n.open_dispute(filing(*sub)).unwrap());
        n.sync_with(town);
    }
    for a in arbs.iter_mut() {
        a.sync_with(town);
        for d in &ds {
            a.offer_to_arbitrate(*d).unwrap();
        }
        a.sync_with(town);
    }
    let epochs = |town: &mut Node, filer: &mut Node, second: &mut Option<(&mut Node, Hash)>, arbs: &mut [Node], others: &mut [&mut Node], n: usize| {
        let mut all: Vec<&mut Node> = vec![&mut *filer];
        if let Some((s, _)) = second.as_mut() {
            all.push(&mut **s);
        }
        all.extend(arbs.iter_mut());
        all.extend(others.iter_mut().map(|n| &mut **n));
        for _ in 0..n {
            next_epoch(town, &mut all);
            for n in all.iter_mut() {
                refill(town, n);
            }
        }
        sync(town, &mut all);
    };
    epochs(town, filer, &mut second, arbs, others, 2);
    for d in &ds {
        let drawn = filer.disputes().0[d].panel.clone().unwrap()[0].1;
        let i = (0..arbs.len()).find(|i| arbs[*i].contractor() == Some(drawn)).unwrap();
        arbs[i].arbitrate(*d, answer.clone()).unwrap();
        arbs[i].sync_with(town);
    }
    epochs(town, filer, &mut second, arbs, others, 3);
}

/// The depositor's coin a top-up credited, which a chargeback is traced from.
fn minted(ramp: &CardRamp, rampn: &Node, psp: &SimPsp, capture: &str) -> Hash {
    ramp.credited(rampn, psp, capture).unwrap().unwrap()
}

#[test]
fn card_visitors() {
    let dir = std::env::temp_dir().join(format!("pave-ramp-card-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut town = Node::init_town(&dir.join("town"), "test").unwrap();
    let mut rampn = join(&mut town, "ramp", &dir, &[]);
    let mut treasurer = join(&mut town, "treasurer", &dir, &[]);
    let treasury = treasurer.receive().unwrap();
    let mut cafe = join(&mut town, "cafe", &dir, &[]);
    let mut shop = join(&mut town, "shop", &dir, &[]);
    let mut arbs: Vec<Node> = (0..2).map(|i| join(&mut town, &format!("arb{i}"), &dir, &[])).collect();
    let mut vic = join(&mut town, "vic", &dir, &[]);
    let mut fay = join(&mut town, "fay", &dir, &[]);
    let mut gus = join(&mut town, "gus", &dir, &[]);
    let state = dir.join("card.state");
    // A 10% reserve, 1,000 an epoch for a new business, and coverage of
    // 10% of what a business cashes out.
    let mut terms = CardTerms::new("Pine dollars, by card", 10_000_000);
    terms.reserve_bps = 1_000;
    terms.allowance = 1_000;
    terms.coverage_bps = 1_000;
    terms.topup_bps = 100;
    let mut ramp = CardRamp::open(&mut town, &mut rampn, terms, treasury, &state).unwrap();
    meet(&mut rampn, &mut town);
    let schema = ramp.info.schema;
    let mut psp = SimPsp::new();

    // Two businesses register payout accounts under their trade keys. A
    // registration signed by anyone else doesn't take.
    let e0 = rampn.epoch();
    for (b, acct) in [(&mut cafe, "cafe-acct"), (&mut shop, "shop-acct")] {
        let t = trade(b, &register_bytes(&schema, acct)).unwrap();
        ramp.register(&rampn, &t, acct, e0).unwrap();
    }
    let forged = trade(&mut gus, &register_bytes(&schema, "gus-acct")).unwrap();
    assert!(ramp.register(&rampn, &forged, "other-acct", e0).unwrap_err().contains("not signed"));
    let (cafe_id, shop_id) = (cafe.contractor().unwrap(), shop.contractor().unwrap());

    // Evening: three visitors top up by card, credited once captured, less
    // the 10% reserve and the 1% fee.
    let mut caps = vec![];
    for (v, amount) in [(&mut vic, 10_000), (&mut fay, 3_000), (&mut gus, 1_000)] {
        let (claim, c) = v.deposit_claim(&schema).unwrap();
        caps.push(psp.top_up(amount, c.0));
        ramp.claim(c, claim).unwrap();
    }
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    assert_eq!(ev.iter().filter(|e| matches!(e, CardEvent::Credited(_))).count(), 3);
    assert!(round(&mut ramp, &mut rampn, &mut psp, &mut town).is_empty(), "credited once");
    for v in [&mut vic, &mut fay, &mut gus] {
        meet(v, &mut rampn);
    }
    let held = |n: &Node| common::held(n, &schema);
    assert_eq!((held(&vic), held(&fay), held(&gus)), (8_910, 2_673, 891));

    // Dinner. Vic pays the shop 5,000 for goods it never hands over, then
    // the café 3,000. Fay pays the café 2,500 and Gus 800.
    let payment = |from: &mut Node, to: &mut Node, amount: u64| {
        meet(from, to);
        let inv = to.invoice_in(schema, amount, Hash([7; 32])).unwrap();
        let rec = pay_record(from, to, &inv);
        let ack = to.take_payment(&rec).unwrap();
        from.confirm(&rec, &ack).unwrap();
        rec.output(0)
    };
    let scam = payment(&mut vic, &mut shop, 5_000);
    payment(&mut vic, &mut cafe, 3_000);
    let fay_cafe = payment(&mut fay, &mut cafe, 2_500);
    payment(&mut gus, &mut cafe, 800);

    // That night the café cashes out everything, and the shop 3,000 of the
    // 5,000. (A wallet pays from the first coin that covers the amount.)
    // A request signed for another amount, or by a business with no
    // account, is refused.
    meet(&mut cafe, &mut rampn);
    meet(&mut shop, &mut rampn);
    let t = trade(&mut shop, &cashout_bytes(&schema, 3_000, e0)).unwrap();
    assert!(ramp.request_cashout(&mut rampn, &t, 9_000, e0).unwrap_err().contains("not signed"));
    let t = trade(&mut gus, &cashout_bytes(&schema, 100, e0)).unwrap();
    assert!(ramp.request_cashout(&mut rampn, &t, 100, e0).unwrap_err().contains("no payout account"));
    for amount in [3_000, 2_500, 800] {
        cash_out(&mut ramp, &mut rampn, &psp, &mut cafe, amount);
    }
    cash_out(&mut ramp, &mut rampn, &psp, &mut shop, 3_000);
    // Coverage is 10% of what each cashed out, after the fee.
    assert_eq!((ramp.coverage(&cafe_id, e0), ramp.coverage(&shop_id, e0)), ((2_970 + 2_475 + 792) / 10, 2_970 / 10));
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    assert!(!ev.iter().any(|e| matches!(e, CardEvent::PaidOut { .. })), "a new account waits: {ev:?}");

    // The ramp stops and starts again from what it sealed.
    drop(ramp);
    let mut ramp = CardRamp::load(&state).unwrap();
    assert!(round(&mut ramp, &mut rampn, &mut psp, &mut town).iter().all(|e| !matches!(e, CardEvent::Credited(_))), "credited once, across a restart");

    // Next epoch: each business is paid its allowance.
    let mut everyone: Vec<&mut Node> = vec![&mut rampn, &mut cafe, &mut shop, &mut vic, &mut fay, &mut gus];
    next_epoch(&mut town, &mut everyone);
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    assert!(ev.contains(&CardEvent::PaidOut { business: cafe_id, amount: 1_000 }) && ev.contains(&CardEvent::PaidOut { business: shop_id, amount: 1_000 }), "{ev:?}");

    // Gus disputes 100 of his top-up and the ramp wins it: nothing moves.
    let cb_won = psp.charge_back(&caps[2], 100);
    let mut after = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    assert!(after.contains(&CardEvent::Answered(cb_won.clone())) && psp.responses.iter().any(|(c, _)| *c == cb_won), "answered with the ramp's records");
    psp.decide(&cb_won, Decision::Won);
    // Then 150 he wins, though he had his dinner. No one files anything:
    // it's traced to the café, which Gus paid 800 of his 891, and the
    // café's coverage pays it.
    let cb_gus = psp.charge_back(&caps[2], 150);
    after.extend(round(&mut ramp, &mut rampn, &mut psp, &mut town));
    psp.decide(&cb_gus, Decision::Lost);
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    after.extend(ev.clone());
    assert!(!after.iter().any(|e| matches!(e, CardEvent::Reversed { chargeback, .. } | CardEvent::FromReserve { chargeback, .. } if *chargeback == cb_won)), "a chargeback the ramp won costs nothing: {after:?}");
    let gus_mint = minted(&ramp, &rampn, &psp, &caps[2]);
    assert!(ev.contains(&CardEvent::Reversed { chargeback: cb_gus.clone(), source: gus_mint, amount: 150, scam: false }), "{ev:?}");
    // 150 of Gus's 891 of credit (the 9 of the fee was the town's, never
    // his): 135 of it went with the 800 to the café (the rest of a split's
    // share goes to its first part).
    assert_eq!(charged(&ev, cafe_id), (135, 0, 0, 0), "{ev:?}");
    assert_eq!(ramp.coverage(&cafe_id, rampn.epoch()), (2_970 + 2_475 + 792) / 10 - 135, "coverage spent is gone");
    let lost = |ramp: &CardRamp| ramp.losses.iter().map(|(_, a)| a).sum::<u64>();
    assert_eq!(lost(&ramp), 135, "what the reserve paid, for the hold");

    // Vic charges back 5,500: the 5,000 the shop took, and 500 more. Vic
    // names the shop's payment and disputes it; a panel rules it was for
    // nothing.
    let cb_vic = psp.charge_back(&caps[0], 5_500);
    round(&mut ramp, &mut rampn, &mut psp, &mut town);
    let e = rampn.epoch();
    assert!(ramp.name_payment(&rampn, &psp, &cb_vic, &fay_cafe, e).unwrap_err().contains("wasn't made from"), "only a payment from that top-up");
    ramp.name_payment(&rampn, &psp, &cb_vic, &scam, e).unwrap();
    psp.decide(&cb_vic, Decision::Lost);
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    assert!(!ev.iter().any(|e| matches!(e, CardEvent::Reversed { .. })), "not before the panel rules: {ev:?}");
    {
        let mut others: Vec<&mut Node> = vec![&mut rampn, &mut cafe, &mut shop, &mut fay, &mut gus];
        ruled(&mut town, &mut vic, chargeback_subject(&cb_vic, &scam), QUESTION, Some(shop_id), Answer::Yes, &mut arbs, &mut others);
    }
    let paid_shop = psp.paid("shop-acct");
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    assert!(ev.contains(&CardEvent::Reversed { chargeback: cb_vic.clone(), source: scam, amount: 5_000, scam: true }), "the payment, not the chargeback: {ev:?}");
    // The shop pays the whole 2,970 it cashed out of it, coverage or not:
    // what's still due is withheld, what it was paid it owes.
    let at = ev.iter().position(|e| matches!(e, CardEvent::Reversed { scam: false, .. })).unwrap();
    let (c, b, w, o) = charged(&ev[..at], shop_id);
    assert_eq!((c, b, w + o, o), (0, 0, 2_970, paid_shop), "{ev:?}");
    assert_eq!(charged(&ev[..at], cafe_id), (0, 0, 0, 0), "the café Vic paid honestly isn't touched by the scam");
    // The other 500 is traced from Vic's 8,910 of credit: 281 of it with
    // the 5,000 to the shop (already all claimed) and 169
    // with the 3,000 to the café.
    let vic_mint = minted(&ramp, &rampn, &psp, &caps[0]);
    assert!(ev.contains(&CardEvent::Reversed { chargeback: cb_vic.clone(), source: vic_mint, amount: 500, scam: false }), "{ev:?}");
    let (c, b, w, o) = charged(&ev[at..], cafe_id);
    assert_eq!(c + b + w + o, 169, "{ev:?}");
    assert!(c <= (2_970 + 2_475 + 792) / 10 - 135, "within the café's coverage left");

    // Fay disputes her whole 3,000 top-up. The café contests it while it's
    // open, with her receipt, which goes to the provider; the network
    // finds for Fay anyway.
    let cb_fay = psp.charge_back(&caps[1], 3_000);
    round(&mut ramp, &mut rampn, &mut psp, &mut town);
    let receipt = b"Fay's dinner, table 4, paid 2,500".to_vec();
    let t = trade(&mut cafe, &contest_bytes(&schema, &cb_fay, &receipt)).unwrap();
    assert!(ramp.contest(&rampn, &mut psp, &t, &cb_fay, b"something else").unwrap_err().contains("not signed"));
    let stranger = trade(&mut gus, &contest_bytes(&schema, &cb_fay, &receipt)).unwrap();
    assert!(ramp.contest(&rampn, &mut psp, &stranger, &cb_fay, &receipt).unwrap_err().contains("not a registered business"));
    ramp.contest(&rampn, &mut psp, &t, &cb_fay, &receipt).unwrap();
    assert!(psp.responses.contains(&(cb_fay.clone(), receipt.clone())));
    psp.decide(&cb_fay, Decision::Lost);
    assert!(ramp.contest(&rampn, &mut psp, &t, &cb_fay, &receipt).unwrap_err().contains("already decided"), "evidence is for while it's open");
    // Fay names her café payment as a scam, and a panel finds the café did
    // serve her: her chargeback goes the ordinary way.
    let e = rampn.epoch();
    ramp.name_payment(&rampn, &psp, &cb_fay, &fay_cafe, e).unwrap();
    {
        let mut others: Vec<&mut Node> = vec![&mut rampn, &mut cafe, &mut shop, &mut vic, &mut gus];
        ruled(&mut town, &mut fay, chargeback_subject(&cb_fay, &fay_cafe), QUESTION, Some(cafe_id), Answer::No, &mut arbs, &mut others);
    }
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    assert!(!ev.iter().any(|e| matches!(e, CardEvent::Reversed { scam: true, .. })), "ruled no: not a scam: {ev:?}");
    // 2,673 was credited: the 300 kept back as reserve and the 27 fee were
    // never hers to spend.
    let fay_mint = minted(&ramp, &rampn, &psp, &caps[1]);
    let lost_before = lost(&ramp) - charged(&ev, cafe_id).0;
    assert!(ev.contains(&CardEvent::Reversed { chargeback: cb_fay.clone(), source: fay_mint, amount: 2_673, scam: false }) && ev.contains(&CardEvent::FromReserve { chargeback: cb_fay.clone(), amount: 327 }), "{ev:?}");
    assert!(lost_before >= 135 + 327, "the never-credit part is the reserve's loss too");
    // The café's 2,500 from Fay, 2,475 after the fee, is all from it.
    let (c, b, w, o) = charged(&ev, cafe_id);
    assert_eq!(c + b + w + o, 2_475, "{ev:?}");
    let paid_by_cafe = b + w + o;
    assert!(paid_by_cafe > 0, "beyond its coverage: {ev:?}");
    // The café disputes its share, and the panel rules the reserve pays.
    // The shop disputes its share of Vic's chargeback too, without having
    // contested it: that ruling moves nothing.
    {
        let mut others: Vec<&mut Node> = vec![&mut rampn, &mut vic, &mut fay, &mut gus];
        ruled_with(&mut town, &mut cafe, share_subject(&cb_fay, &cafe_id), SHARE_QUESTION, None, Some((&mut shop, share_subject(&cb_vic, &shop_id))), Answer::Yes, &mut arbs, &mut others);
    }
    let owed_before = ramp.businesses[&cafe_id].owed;
    let free = ramp.free_reserve(&rampn, &psp, rampn.epoch()).unwrap().max(0) as u64;
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    let given = o.min(owed_before) + (paid_by_cafe - o.min(owed_before)).min(free);
    assert!(ev.contains(&CardEvent::Refunded { business: cafe_id, amount: given }), "as far as the reserve is free: {ev:?}");
    assert_eq!(ramp.businesses[&cafe_id].owed, owed_before - o.min(owed_before), "what it owed for its share is forgiven");
    assert!(!ev.iter().any(|e| matches!(e, CardEvent::Refunded { business, .. } if *business == shop_id)), "the shop didn't contest");

    // The shop, ruled a scam, takes one more payment and cashes it out: it
    // nets against what it owes.
    for n in [&mut rampn, &mut shop] {
        refill(&mut town, n);
    }
    let mut late = join(&mut town, "late", &dir, &[]);
    let (claim, c) = late.deposit_claim(&schema).unwrap();
    psp.top_up(3_000, c.0);
    ramp.claim(c, claim).unwrap();
    round(&mut ramp, &mut rampn, &mut psp, &mut town);
    meet(&mut late, &mut rampn);
    // (More than the expired 2,000 it still holds: a wallet pays from the
    // first coin that covers the amount, expired or not.)
    payment(&mut late, &mut shop, 2_500);
    meet(&mut shop, &mut rampn);
    let owed = ramp.businesses[&shop_id].owed;
    assert!(owed > 0);
    cash_out(&mut ramp, &mut rampn, &psp, &mut shop, 2_500);
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    assert!(ev.contains(&CardEvent::Withheld { business: shop_id, amount: owed.min(2_475) }), "{ev:?}");
    assert_eq!(ramp.businesses[&shop_id].owed, owed - owed.min(2_475));

    // In time everyone is paid what they're due.
    for _ in 0..8 {
        let mut all: Vec<&mut Node> = vec![&mut rampn];
        next_epoch(&mut town, &mut all);
        round(&mut ramp, &mut rampn, &mut psp, &mut town);
    }
    assert_eq!(ramp.cashouts.iter().map(|c| c.due).sum::<u64>(), 0);
    assert_eq!(ramp.businesses.values().map(|b| b.refund).sum::<u64>(), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_share_ruled_for_the_business_comes_back() {
    share_dispute(Answer::Yes);
}

#[test]
fn a_share_ruled_against_the_business_stays() {
    share_dispute(Answer::No);
}

fn share_dispute(answer: Answer) {
    // A healthy reserve: half of each top-up. The café's share of a
    // chargeback is withheld before it's paid out; the café contests,
    // loses at the network, disputes its share and wins: the reserve
    // takes it on and the café is paid.
    let dir = std::env::temp_dir().join(format!("pave-ramp-refund-{answer:?}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut town = Node::init_town(&dir.join("town"), "test").unwrap();
    let mut rampn = join(&mut town, "ramp", &dir, &[]);
    let mut cafe = join(&mut town, "cafe", &dir, &[]);
    let mut vic = join(&mut town, "vic", &dir, &[]);
    let mut arbs: Vec<Node> = (0..2).map(|i| join(&mut town, &format!("arb{i}"), &dir, &[])).collect();
    let treasury = rampn.receive().unwrap();
    let mut terms = CardTerms::new("Pine dollars", 1_000_000);
    terms.reserve_bps = 5_000;
    let mut ramp = CardRamp::open(&mut town, &mut rampn, terms, treasury, &dir.join("card.state")).unwrap();
    meet(&mut rampn, &mut town);
    let schema = ramp.info.schema;
    let mut psp = SimPsp::new();
    let t = trade(&mut cafe, &register_bytes(&schema, "cafe-acct")).unwrap();
    let cafe_id = ramp.register(&rampn, &t, "cafe-acct", rampn.epoch()).unwrap();
    let (claim, c) = vic.deposit_claim(&schema).unwrap();
    let cap = psp.top_up(2_000, c.0);
    ramp.claim(c, claim).unwrap();
    round(&mut ramp, &mut rampn, &mut psp, &mut town);
    meet(&mut vic, &mut rampn);
    meet(&mut vic, &mut cafe);
    let inv = cafe.invoice_in(schema, 900, Hash([7; 32])).unwrap();
    common::pay(&mut vic, &mut cafe, &inv);
    meet(&mut cafe, &mut rampn);
    cash_out(&mut ramp, &mut rampn, &psp, &mut cafe, 900);
    // Vic disputes 900 of it: less than was credit, so the reserve is
    // still free to take the café's share on.
    let cb = psp.charge_back(&cap, 900);
    round(&mut ramp, &mut rampn, &mut psp, &mut town);
    let receipt = b"Vic's dinner".to_vec();
    let t = trade(&mut cafe, &contest_bytes(&schema, &cb, &receipt)).unwrap();
    ramp.contest(&rampn, &mut psp, &t, &cb, &receipt).unwrap();
    psp.decide(&cb, Decision::Lost);
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    // Its coverage pays a little; the rest is withheld, before it was paid.
    let (c, b, w, o) = charged(&ev, cafe_id);
    assert_eq!((c, b, o), (8, 0, 0), "{ev:?}");
    assert!(w > 0, "{ev:?}");
    {
        let mut others: Vec<&mut Node> = vec![&mut rampn, &mut vic];
        ruled(&mut town, &mut cafe, share_subject(&cb, &cafe_id), SHARE_QUESTION, None, answer.clone(), &mut arbs, &mut others);
    }
    let before = psp.paid("cafe-acct");
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    if answer == Answer::Yes {
        assert!(ev.contains(&CardEvent::Refunded { business: cafe_id, amount: w }), "{ev:?}");
        assert!(psp.paid("cafe-acct") - before >= w, "the refund reaches its account");
    } else {
        assert!(!ev.iter().any(|e| matches!(e, CardEvent::Refunded { .. })), "ruled against it, nothing comes back: {ev:?}");
        assert_eq!(ramp.cashouts.last().unwrap().withheld, w);
    }
    assert_eq!(ramp.businesses[&cafe_id].refund, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_owed_share_is_forgiven() {
    // As above, but the café has been paid before the chargeback lands, so
    // its share is owed rather than withheld. Ruled for it, that's forgiven.
    let dir = std::env::temp_dir().join(format!("pave-ramp-forgive-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut town = Node::init_town(&dir.join("town"), "test").unwrap();
    let mut rampn = join(&mut town, "ramp", &dir, &[]);
    let mut cafe = join(&mut town, "cafe", &dir, &[]);
    let mut vic = join(&mut town, "vic", &dir, &[]);
    let mut arbs: Vec<Node> = (0..2).map(|i| join(&mut town, &format!("arb{i}"), &dir, &[])).collect();
    let treasury = rampn.receive().unwrap();
    let mut terms = CardTerms::new("Pine dollars", 1_000_000);
    terms.reserve_bps = 5_000;
    let mut ramp = CardRamp::open(&mut town, &mut rampn, terms, treasury, &dir.join("card.state")).unwrap();
    meet(&mut rampn, &mut town);
    let schema = ramp.info.schema;
    let mut psp = SimPsp::new();
    let t = trade(&mut cafe, &register_bytes(&schema, "cafe-acct")).unwrap();
    let cafe_id = ramp.register(&rampn, &t, "cafe-acct", rampn.epoch()).unwrap();
    let (claim, c) = vic.deposit_claim(&schema).unwrap();
    let cap = psp.top_up(2_000, c.0);
    ramp.claim(c, claim).unwrap();
    round(&mut ramp, &mut rampn, &mut psp, &mut town);
    meet(&mut vic, &mut rampn);
    meet(&mut vic, &mut cafe);
    let inv = cafe.invoice_in(schema, 900, Hash([7; 32])).unwrap();
    common::pay(&mut vic, &mut cafe, &inv);
    meet(&mut cafe, &mut rampn);
    cash_out(&mut ramp, &mut rampn, &psp, &mut cafe, 900);
    let mut all: Vec<&mut Node> = vec![&mut rampn, &mut cafe, &mut vic];
    next_epoch(&mut town, &mut all);
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    assert!(ev.contains(&CardEvent::PaidOut { business: cafe_id, amount: 891 }), "{ev:?}");
    let cb = psp.charge_back(&cap, 900);
    round(&mut ramp, &mut rampn, &mut psp, &mut town);
    let receipt = b"Vic's dinner".to_vec();
    let t = trade(&mut cafe, &contest_bytes(&schema, &cb, &receipt)).unwrap();
    ramp.contest(&rampn, &mut psp, &t, &cb, &receipt).unwrap();
    psp.decide(&cb, Decision::Lost);
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    let (c, b, w, o) = charged(&ev, cafe_id);
    assert_eq!((c, b, w), (8, 0, 0), "{ev:?}");
    assert!(o > 0 && ramp.businesses[&cafe_id].owed == o, "{ev:?}");
    {
        let mut others: Vec<&mut Node> = vec![&mut rampn, &mut vic];
        ruled(&mut town, &mut cafe, share_subject(&cb, &cafe_id), SHARE_QUESTION, None, Answer::Yes, &mut arbs, &mut others);
    }
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    assert!(ev.contains(&CardEvent::Refunded { business: cafe_id, amount: o }), "{ev:?}");
    assert_eq!(ramp.businesses[&cafe_id].owed, 0, "forgiven");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bonds_come_from_the_payout_account() {
    let dir = std::env::temp_dir().join(format!("pave-ramp-bond-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut town = Node::init_town(&dir.join("town"), "test").unwrap();
    let mut rampn = join(&mut town, "ramp", &dir, &[]);
    let mut bakery = join(&mut town, "bakery", &dir, &[]);
    let mut gus = join(&mut town, "gus", &dir, &[]);
    let treasury = rampn.receive().unwrap();
    let mut terms = CardTerms::new("Pine dollars", 1_000_000);
    terms.trailing = 3;
    terms.topup_bps = 100;
    // Coverage of half what a business cashes out: more than the reserve
    // has free here.
    terms.coverage_bps = 5_000;
    let mut ramp = CardRamp::open(&mut town, &mut rampn, terms, treasury, &dir.join("card.state")).unwrap();
    meet(&mut rampn, &mut town);
    let schema = ramp.info.schema;
    let mut psp = SimPsp::new();
    let t = trade(&mut bakery, &register_bytes(&schema, "bakery-acct")).unwrap();
    let id = ramp.register(&rampn, &t, "bakery-acct", 0).unwrap();
    // A bond from the bakery's own account counts. One naming the bakery
    // from any other account, or naming no business, goes back where it
    // came from: a stolen or kited account can't buy a business higher
    // limits.
    psp.bank_transfer("bakery-acct", 5_000, bond_reference(&schema, &id));
    psp.bank_transfer("someone-else", 9_000, bond_reference(&schema, &id));
    psp.bank_transfer("bakery-acct", 50, [0; 32]);
    let ev = ramp.bonds(&mut psp, 0).unwrap();
    assert_eq!(ev, vec![CardEvent::Bonded { business: id, amount: 5_000 }, CardEvent::Returned { account: "someone-else".into(), amount: 9_000 }, CardEvent::Returned { account: "bakery-acct".into(), amount: 50 }]);
    assert!(ramp.bonds(&mut psp, 0).unwrap().is_empty(), "each transfer once");
    assert_eq!((psp.paid("someone-else"), ramp.businesses[&id].bond), (9_000, 5_000));
    // The bond raises its allowance at once, as a record would.
    assert_eq!(ramp.allowance(&id, 1), 5_000);
    // A chargeback beyond its coverage comes out of its bond.
    let (claim, c) = gus.deposit_claim(&schema).unwrap();
    let cap = psp.top_up(1_000, c.0);
    ramp.claim(c, claim).unwrap();
    let (ds, _) = rampn.disputes();
    ramp.tick(&mut rampn, &mut psp, &ds, 1).unwrap();
    meet(&mut gus, &mut rampn);
    meet(&mut gus, &mut bakery);
    let inv = bakery.invoice_in(schema, 900, Hash([7; 32])).unwrap();
    common::pay(&mut gus, &mut bakery, &inv);
    meet(&mut bakery, &mut rampn);
    // The chargeback lands before the bakery is paid out: what's due to it
    // is something the ramp owes, so the reserve isn't free for it.
    cash_out(&mut ramp, &mut rampn, &psp, &mut bakery, 900);
    let cb = psp.charge_back(&cap, 980);
    psp.decide(&cb, Decision::Lost);
    let ev = ramp.tick(&mut rampn, &mut psp, &ds, 1).unwrap();
    // 980 credited (1,000 less the 2% reserve), 971 to Gus and 9 fee; of
    // Gus's, 900 to the bakery: 891 after its fee, all charged. Its
    // coverage (half of 891) is more than the reserve has free, which is
    // the 20 kept back from Gus's top-up less the town's 9 fee, still
    // owed: the reserve pays 11, the bond the rest.
    let (c, b, w, o) = charged(&ev, id);
    assert_eq!((c, c + b + w + o), (11, 891), "{ev:?}");
    assert_eq!((b, w, o), (880, 0, 0), "{ev:?}");
    assert_eq!(ramp.businesses[&id].bond, 5_000 - 880);
    // The bond stays while chargebacks could still reach it, then comes
    // back to the account.
    let t = trade(&mut bakery, &unbond_bytes(&schema, 2)).unwrap();
    assert!(ramp.unbond(&rampn, &mut psp, &t, 2).unwrap_err().contains("stays"));
    let before = psp.paid("bakery-acct");
    let t = trade(&mut bakery, &unbond_bytes(&schema, 4)).unwrap();
    assert_eq!(ramp.unbond(&rampn, &mut psp, &t, 4).unwrap(), 5_000 - 880);
    assert_eq!(psp.paid("bakery-acct") - before, 5_000 - 880);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reversed_money_is_withheld_when_cashed_out() {
    // No reserve and no record to cover it: a lost chargeback is all
    // reversed, before the café has cashed out what the visitor paid it.
    // When it does, it's withheld.
    let dir = std::env::temp_dir().join(format!("pave-ramp-withheld-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut town = Node::init_town(&dir.join("town"), "test").unwrap();
    let mut rampn = join(&mut town, "ramp", &dir, &[]);
    let mut cafe = join(&mut town, "cafe", &dir, &[]);
    let mut vic = join(&mut town, "vic", &dir, &[]);
    let treasury = rampn.receive().unwrap();
    let mut terms = CardTerms::new("Pine dollars", 1_000_000);
    terms.reserve_bps = 0;
    terms.coverage_bps = 0;
    let mut ramp = CardRamp::open(&mut town, &mut rampn, terms, treasury, &dir.join("card.state")).unwrap();
    meet(&mut rampn, &mut town);
    let schema = ramp.info.schema;
    let mut psp = SimPsp::new();
    let t = trade(&mut cafe, &register_bytes(&schema, "cafe-acct")).unwrap();
    let cafe_id = ramp.register(&rampn, &t, "cafe-acct", rampn.epoch()).unwrap();
    let (claim, c) = vic.deposit_claim(&schema).unwrap();
    let cap = psp.top_up(1_000, c.0);
    ramp.claim(c, claim).unwrap();
    round(&mut ramp, &mut rampn, &mut psp, &mut town);
    meet(&mut vic, &mut rampn);
    meet(&mut vic, &mut cafe);
    let inv = cafe.invoice_in(schema, 990, Hash([7; 32])).unwrap();
    common::pay(&mut vic, &mut cafe, &inv);
    let cb = psp.charge_back(&cap, 1_000);
    round(&mut ramp, &mut rampn, &mut psp, &mut town);
    psp.decide(&cb, Decision::Lost);
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    let source = minted(&ramp, &rampn, &psp, &cap);
    assert!(ev.contains(&CardEvent::Reversed { chargeback: cb, source, amount: 1_000, scam: false }), "{ev:?}");
    meet(&mut cafe, &mut rampn);
    let ev = cash_out(&mut ramp, &mut rampn, &psp, &mut cafe, 990);
    // 990 less the 1% fee (9, rounded down): all from the reversed top-up.
    assert_eq!(charged(&ev, cafe_id), (0, 0, 981, 0), "{ev:?}");
    let c = ramp.cashouts.last().unwrap();
    assert_eq!((c.net, c.withheld, c.due), (981, 981, 0));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn allowances_grow_with_a_record() {
    let dir = std::env::temp_dir().join(format!("pave-ramp-allowance-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut town = Node::init_town(&dir.join("town"), "test").unwrap();
    let mut rampn = join(&mut town, "ramp", &dir, &[]);
    let mut biz = join(&mut town, "biz", &dir, &[]);
    let treasury = rampn.receive().unwrap();
    let mut terms = CardTerms::new("Pine dollars", 1_000_000);
    terms.trailing = 2;
    let mut ramp = CardRamp::open(&mut town, &mut rampn, terms, treasury, &dir.join("card.state")).unwrap();
    let t = trade(&mut biz, &register_bytes(&ramp.info.schema, "acct")).unwrap();
    let id = ramp.register(&rampn, &t, "acct", 10).unwrap();
    assert_eq!(ramp.allowance(&id, 10), 0, "a new account waits an epoch");
    assert_eq!(ramp.allowance(&id, 11), 2_000);
    // Paid its full allowance two epochs running: twice its average now.
    ramp.businesses.get_mut(&id).unwrap().paid = vec![(11, 2_000), (12, 2_000)];
    assert_eq!(ramp.allowance(&id, 13), 4_000);
    assert_eq!(ramp.allowance(&id, 15), 2_000, "the record is the trailing epochs'");
    ramp.businesses.get_mut(&id).unwrap().paid.push((13, 1_500));
    assert_eq!(ramp.allowance(&id, 13), 2_500, "less what it was paid this epoch");
    // Coverage is earned the same way, and spent.
    let b = ramp.businesses.get_mut(&id).unwrap();
    b.volume = vec![(11, 30_000), (12, 20_000)];
    b.covered = vec![(12, 100)];
    assert_eq!(ramp.coverage(&id, 12), 500 - 100, "1% of the trailing volume, less what it covered");
    assert_eq!(ramp.coverage(&id, 14), 0, "the record is the trailing epochs'");
    // A new payout account starts the wait again: a stolen key can't
    // redirect the business's takings at once.
    let t = trade(&mut biz, &register_bytes(&ramp.info.schema, "thief-acct")).unwrap();
    ramp.register(&rampn, &t, "thief-acct", 13).unwrap();
    assert_eq!(ramp.allowance(&id, 13), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tracing_follows_value_through_merges_and_splits() {
    let dir = std::env::temp_dir().join(format!("pave-ramp-trace-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut town = Node::init_town(&dir.join("town"), "test").unwrap();
    let mut n = join(&mut town, "biz", &dir, &[600, 400]);
    let coins = n.my_coins();
    let (a, b) = (coins.iter().find(|c| c.amount == 600).unwrap().clone(), coins.iter().find(|c| c.amount == 400).unwrap().clone());
    // Both to one credential, merged, then split 250 / 750.
    let one = n.receive().unwrap();
    let apply = |n: &mut Node, signer: &pave_kernel::Credential, op: pave_kernel::Op| {
        let r = pave_kernel::sign(n.view.scheme(), &n.key, signer, op);
        n.view.apply(&r).unwrap();
        r
    };
    let ta = apply(&mut n, &a.holder, pave_kernel::Op::Transfer { state: a.state, to: one.clone(), receipt: Hash([1; 32]) });
    let tb = apply(&mut n, &b.holder, pave_kernel::Op::Transfer { state: b.state, to: one.clone(), receipt: Hash([2; 32]) });
    let merged = apply(&mut n, &one, pave_kernel::Op::Merge { states: vec![ta.output(0), tb.output(0)], to: one.clone(), receipt: Hash([3; 32]) }).output(0);
    let (p, q) = (n.receive().unwrap(), n.receive().unwrap());
    let split = apply(&mut n, &one, pave_kernel::Op::Split { state: merged, parts: vec![(250, p), (750, q)], receipt: Hash([4; 32]) });
    let src = |claims: &[(Hash, u64)]| claims.iter().copied().collect::<BTreeMap<_, _>>();
    // All 600 of the first coin: 60% of the merge, then of each part.
    assert_eq!(n.traced(&merged, &src(&[(a.state, 600)])), (600, 1_000));
    assert_eq!(n.traced(&split.output(0), &src(&[(a.state, 600)])), (150, 250));
    assert_eq!(n.traced(&split.output(1), &src(&[(a.state, 600)])), (450, 750));
    // A claim of part of it is shared the same way; two claims add up.
    assert_eq!(n.traced(&split.output(1), &src(&[(a.state, 300)])), (225, 750));
    assert_eq!(n.traced(&merged, &src(&[(a.state, 600), (b.state, 400)])), (1_000, 1_000));
    // A claim never exceeds what a coin holds, and the remainder of a split goes to its first part.
    assert_eq!(n.traced(&merged, &src(&[(a.state, 5_000)])), (600, 1_000));
    assert_eq!(n.traced(&split.output(0), &src(&[(a.state, 7)])).0 + n.traced(&split.output(1), &src(&[(a.state, 7)])).0, 7);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A town with a card ramp, a café, and visitors, for the fee tests.
fn small_town(name: &str, terms: CardTerms) -> (std::path::PathBuf, Node, Node, Node, CardRamp, SimPsp, Hash) {
    let dir = std::env::temp_dir().join(format!("pave-ramp-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut town = Node::init_town(&dir.join("town"), "test").unwrap();
    let mut rampn = join(&mut town, "ramp", &dir, &[]);
    let mut cafe = join(&mut town, "cafe", &dir, &[]);
    let treasury = rampn.receive().unwrap();
    let mut ramp = CardRamp::open(&mut town, &mut rampn, terms, treasury, &dir.join("card.state")).unwrap();
    meet(&mut rampn, &mut town);
    let t = trade(&mut cafe, &register_bytes(&ramp.info.schema, "cafe-acct")).unwrap();
    let cafe_id = ramp.register(&rampn, &t, "cafe-acct", rampn.epoch()).unwrap();
    (dir, town, rampn, cafe, ramp, SimPsp::new(), cafe_id)
}

#[test]
fn enrollment_once_and_top_ups_free() {
    // A 500 enrollment fee once per card; top-ups otherwise free, however
    // much and however often.
    let mut terms = CardTerms::new("Pine dollars", 1_000_000);
    terms.enrollment_fee = 500;
    let (dir, mut town, mut rampn, _cafe, mut ramp, mut psp, _) = small_town("fees", terms);
    let schema = ramp.info.schema;
    let mut vic = join(&mut town, "vic", &dir, &[]);
    let top_up = |ramp: &mut CardRamp, rampn: &mut Node, psp: &mut SimPsp, town: &mut Node, vic: &mut Node, card: &str, amount: u64| {
        let before = common::held(vic, &schema);
        let (claim, c) = vic.deposit_claim(&schema).unwrap();
        psp.top_up_with(card, amount, c.0);
        ramp.claim(c, claim).unwrap();
        round(ramp, rampn, psp, town);
        meet(vic, rampn);
        common::held(vic, &schema) - before
    };
    // 1,500 less the 2% reserve is 1,470 of credit, less 500 to join.
    assert_eq!(top_up(&mut ramp, &mut rampn, &mut psp, &mut town, &mut vic, "vic's card", 1_500), 970);
    for amount in [1_500, 20_000] {
        assert_eq!(top_up(&mut ramp, &mut rampn, &mut psp, &mut town, &mut vic, "vic's card", amount), amount - amount / 50, "free after joining");
    }
    // Another card joins once too.
    assert_eq!(top_up(&mut ramp, &mut rampn, &mut psp, &mut town, &mut vic, "vic's other card", 1_000), 980 - 500);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_board_sets_budget_policy() {
    // A board of three, two to a quorum, adopts a budget policy: a 2%
    // cash-out fee and a 1% top-up fee from the next epoch.
    let (dir, mut town, mut rampn, mut cafe, mut ramp, mut psp, _) = small_town("board", CardTerms::new("Pine dollars", 1_000_000));
    let schema = ramp.info.schema;
    let mut members: Vec<Node> = (0..3).map(|i| join(&mut town, &format!("member{i}"), &dir, &[])).collect();
    let mut gus = join(&mut town, "gus", &dir, &[]);
    let ids: Vec<Hash> = members.iter_mut().map(|m| pave_board::board::contractor(&m.trade_key().unwrap())).collect();
    for q in [0, 4] {
        assert!(ramp.seat_board(Board { members: ids.clone(), quorum: q }).unwrap_err().contains("quorum"));
    }
    ramp.seat_board(Board { members: ids.clone(), quorum: 2 }).unwrap();
    assert!(ramp.seat_board(Board { members: ids, quorum: 1 }).unwrap_err().contains("already seated"));
    let e = rampn.epoch();
    let mut terms = ramp.terms.clone();
    terms.fee_bps = 200;
    terms.topup_bps = 100;
    let r = Resolution { number: 1, from: e + 1, terms };
    let bytes = resolution_bytes(&schema, &r);
    let sig = |n: &mut Node| trade(n, &bytes).unwrap();
    let (s0, s1, sg) = (sig(&mut members[0]), sig(&mut members[1]), sig(&mut gus));
    assert!(ramp.adopt(&rampn, &r, std::slice::from_ref(&s0)).unwrap_err().contains("1 of the board signed; 2 needed"));
    assert!(ramp.adopt(&rampn, &r, &[s0.clone(), s0.clone()]).unwrap_err().contains("1 of the board"), "a member counts once");
    assert!(ramp.adopt(&rampn, &r, &[s0.clone(), sg]).unwrap_err().contains("1 of the board"), "only members count");
    let mut other = r.clone();
    other.from = e + 5;
    let forged = trade(&mut members[1], &resolution_bytes(&schema, &other)).unwrap();
    assert!(ramp.adopt(&rampn, &r, &[s0.clone(), forged]).unwrap_err().contains("1 of the board"), "signed for other terms");
    ramp.adopt(&rampn, &r, &[s0.clone(), s1.clone()]).unwrap();
    assert!(ramp.adopt(&rampn, &r, &[s0.clone(), s1.clone()]).unwrap_err().contains("no newer"));
    for bad in [|t: &mut CardTerms| t.label = "Other dollars".into(), |t: &mut CardTerms| t.budget += 1, |t: &mut CardTerms| t.reserve_bps = 10_001] {
        let mut t = r.terms.clone();
        bad(&mut t);
        let r2 = Resolution { number: 2, from: e + 1, terms: t };
        let b = resolution_bytes(&schema, &r2);
        let sigs = [trade(&mut members[0], &b).unwrap(), trade(&mut members[2], &b).unwrap()];
        assert!(ramp.adopt(&rampn, &r2, &sigs).is_err());
    }
    // Not before its epoch: a cash-out now pays the old 1%.
    assert!(!round(&mut ramp, &mut rampn, &mut psp, &mut town).iter().any(|e| matches!(e, CardEvent::Adopted { .. })));
    assert_eq!(ramp.info.fee_bps, 100);
    // Across a restart, and then in force.
    drop(ramp);
    let mut ramp = CardRamp::load(&dir.join("card.state")).unwrap();
    let mut all: Vec<&mut Node> = vec![&mut rampn, &mut cafe];
    next_epoch(&mut town, &mut all);
    assert!(round(&mut ramp, &mut rampn, &mut psp, &mut town).contains(&CardEvent::Adopted { number: 1 }));
    assert_eq!((ramp.terms.fee_bps, ramp.info.fee_bps, ramp.terms.topup_bps, ramp.adopted), (200, 200, 100, 1));
    // A top-up now pays 1%: 1,000 less the 2% reserve is 980, less 9.
    let mut vic = join(&mut town, "vic", &dir, &[]);
    let (claim, c) = vic.deposit_claim(&schema).unwrap();
    psp.top_up(1_000, c.0);
    ramp.claim(c, claim).unwrap();
    round(&mut ramp, &mut rampn, &mut psp, &mut town);
    meet(&mut vic, &mut rampn);
    assert_eq!(common::held(&vic, &schema), 971);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn expired_credit_frees_the_reserve() {
    // Vic tops up 1,000 and spends 600 at the café, which cashes it out.
    // Once the credit is past its hard expiry, the rest can never be spent:
    // it's no longer owed, and its backing is the reserve's.
    let mut terms = CardTerms::new("Pine dollars", 1_000_000);
    terms.refund_period = 0;
    let (dir, mut town, mut rampn, mut cafe, mut ramp, mut psp, _) = small_town("expiry", terms);
    let schema = ramp.info.schema;
    let mut vic = join(&mut town, "vic", &dir, &[]);
    let (claim, c) = vic.deposit_claim(&schema).unwrap();
    psp.top_up(1_000, c.0);
    ramp.claim(c, claim).unwrap();
    round(&mut ramp, &mut rampn, &mut psp, &mut town);
    meet(&mut vic, &mut rampn);
    meet(&mut vic, &mut cafe);
    let inv = cafe.invoice_in(schema, 600, Hash([7; 32])).unwrap();
    common::pay(&mut vic, &mut cafe, &inv);
    meet(&mut cafe, &mut rampn);
    cash_out(&mut ramp, &mut rampn, &psp, &mut cafe, 600);
    let e = rampn.epoch();
    let free = ramp.free_reserve(&rampn, &psp, e).unwrap();
    assert!(ramp.expired(&rampn, e).is_empty());
    // The ramp credit's hard expiry is 8 epochs from the ticket it was minted under.
    let hard = rampn.view.schema(&schema).unwrap().hard_expiry.unwrap();
    for _ in 0..hard {
        let mut all: Vec<&mut Node> = vec![&mut rampn];
        next_epoch(&mut town, &mut all);
    }
    let later = rampn.epoch();
    assert_eq!(ramp.expired(&rampn, later).len(), 1);
    // 980 minted (1,000 less 20 kept back): 600 of it cashed out, and the
    // other 380 is dead: Vic's leftover and the treasury's fee on the
    // cash-out.
    assert_eq!(ramp.free_reserve(&rampn, &psp, later).unwrap() - free, 980 - 600);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn overages_go_back_to_businesses() {
    // A 10% reserve: more surplus than the 80 they paid, so each gets back
    // its fees, no more; what's beyond stays in the reserve, above its target.
    assert_eq!(overages(1_000), (60, 20));
}

#[test]
fn overages_are_shared_by_fees() {
    // A 1.7% reserve: 170 kept back of the 10,000, of which the target (5%
    // of the 1,910 outstanding) holds 95, leaving 75: less than their
    // fees, shared 3 to 1 as they paid.
    assert_eq!(overages(170), (75 * 60 / 80, 75 * 20 / 80));
}

/// A reserve of `reserve_bps`, refunded every two epochs above 5% of the
/// credit outstanding, or the last two epochs' losses. Two businesses cash
/// out, fees of 60 and 20. Returns what each was refunded.
fn overages(reserve_bps: u16) -> (u64, u64) {
    let mut terms = CardTerms::new("Pine dollars", 1_000_000);
    terms.reserve_bps = reserve_bps;
    terms.refund_period = 2;
    terms.hold_epochs = 2;
    let (dir, mut town, mut rampn, mut cafe, mut ramp, mut psp, cafe_id) = small_town(&format!("patronage-{reserve_bps}"), terms);
    let schema = ramp.info.schema;
    let mut bar = join(&mut town, "bar", &dir, &[]);
    let t = trade(&mut bar, &register_bytes(&schema, "bar-acct")).unwrap();
    let bar_id = ramp.register(&rampn, &t, "bar-acct", rampn.epoch()).unwrap();
    let mut vic = join(&mut town, "vic", &dir, &[]);
    let (claim, c) = vic.deposit_claim(&schema).unwrap();
    psp.top_up(10_000, c.0);
    ramp.claim(c, claim).unwrap();
    round(&mut ramp, &mut rampn, &mut psp, &mut town);
    meet(&mut vic, &mut rampn);
    for (b, amount) in [(&mut cafe, 6_000), (&mut bar, 2_000)] {
        meet(&mut vic, b);
        let inv = b.invoice_in(schema, amount, Hash([7; 32])).unwrap();
        common::pay(&mut vic, b, &inv);
        meet(b, &mut rampn);
        cash_out(&mut ramp, &mut rampn, &psp, b, amount);
    }
    // Fees of 60 and 20.
    assert_eq!((ramp.businesses[&cafe_id].fees[0].1, ramp.businesses[&bar_id].fees[0].1), (60, 20));
    let mut ev = vec![];
    for _ in 0..2 {
        let mut all: Vec<&mut Node> = vec![&mut rampn];
        next_epoch(&mut town, &mut all);
        ev.extend(round(&mut ramp, &mut rampn, &mut psp, &mut town));
    }
    let e = rampn.epoch();
    let refunds: Vec<(Hash, u64)> = ev.iter().filter_map(|x| match x { CardEvent::Patronage { business, amount } => Some((*business, *amount)), _ => None }).collect();
    assert_eq!(refunds.len(), 2, "{ev:?}");
    let (cafe_r, bar_r) = (refunds.iter().find(|r| r.0 == cafe_id).unwrap().1, refunds.iter().find(|r| r.0 == bar_id).unwrap().1);
    // What's left free is at least the target.
    let left = ramp.free_reserve(&rampn, &psp, e).unwrap() as u64;
    assert!(left >= ramp.reserve_target(&rampn, e), "{left}");
    // Besides, their cash-outs: paid within their allowances, or still due.
    let due = |id: Hash| ramp.cashouts.iter().filter(|c| c.business == id).map(|c| c.due).sum::<u64>();
    assert_eq!((psp.paid("cafe-acct") - cafe_r + due(cafe_id), psp.paid("bar-acct") - bar_r + due(bar_id)), (5_940, 1_980));
    // A loss raises the target: the hold keeps what the reserve just paid
    // out, so the next refund is smaller or none.
    ramp.losses.push((e, 5_000));
    assert!(ramp.reserve_target(&rampn, e) >= 5_000);
    let _ = std::fs::remove_dir_all(&dir);
    (cafe_r, bar_r)
}

/// The payee's verdict on paying `inv` from the payer's first coin that covers it.
fn verdict(payer: &mut Node, payee: &mut Node, inv: &pave_board::pay::Invoice) -> pave_board::pay::PayVerdict {
    meet(payer, payee);
    payer.check_invoice(inv).unwrap();
    let offer = payer.offer(inv).unwrap();
    let lacks = payee.lacks(&offer);
    let p = payer.propose(&offer, &lacks).unwrap();
    payee.judge(&p)
}

#[test]
fn a_deep_coin_is_swapped() {
    // Vic's change gets a hop deeper with each payment, and after three the
    // café can't take it. His wallet swaps it with the ramp for a fresh coin,
    // and a chargeback's claim on it moves to the new coin.
    let mut terms = CardTerms::new("Pine dollars", 1_000_000);
    terms.reserve_bps = 0;
    terms.coverage_bps = 0;
    terms.refund_period = 0;
    let (dir, mut town, mut rampn, mut cafe, mut ramp, mut psp, cafe_id) = small_town("swap", terms);
    let schema = ramp.info.schema;
    let mut vic = join(&mut town, "vic", &dir, &[]);
    let (claim, c) = vic.deposit_claim(&schema).unwrap();
    let cap = psp.top_up(1_000, c.0);
    ramp.claim(c, claim).unwrap();
    round(&mut ramp, &mut rampn, &mut psp, &mut town);
    meet(&mut vic, &mut rampn);
    for _ in 0..3 {
        let inv = cafe.invoice_in(schema, 100, Hash([7; 32])).unwrap();
        meet(&mut vic, &mut cafe);
        common::pay(&mut vic, &mut cafe, &inv);
    }
    let inv = cafe.invoice_in(schema, 100, Hash([8; 32])).unwrap();
    assert_eq!(verdict(&mut vic, &mut cafe, &inv), pave_board::pay::PayVerdict::Refuse("OverTransferLimit".into()), "too many hops from its mint");
    // Vic disputes the top-up and wins, before he swaps: the claim is on
    // what's left of it, in his wallet and the café's.
    let cb = psp.charge_back(&cap, 1_000);
    round(&mut ramp, &mut rampn, &mut psp, &mut town);
    psp.decide(&cb, Decision::Lost);
    round(&mut ramp, &mut rampn, &mut psp, &mut town);
    // His wallet swaps the 700 left: the ramp takes any coin, however deep.
    let e = rampn.epoch();
    let outstanding = rampn.ramp_ledger(&schema).outstanding();
    let swap = ramp.swap_invoice(&mut rampn, 700).unwrap();
    // A payment to any other invoice of the ramp's isn't a swap.
    let other = rampn.invoice_in(schema, 100, Hash([5; 32])).unwrap();
    meet(&mut cafe, &mut rampn);
    let not_swap = pay_record(&mut cafe, &mut rampn, &other);
    let stranger = cafe.receive().unwrap();
    assert!(ramp.swap(&mut rampn, &not_swap, stranger).unwrap_err().contains("no swap waiting"));
    let rec = pay_record(&mut vic, &mut rampn, &swap);
    let to = vic.receive().unwrap();
    let (ack, new) = ramp.swap(&mut rampn, &rec, to).unwrap();
    vic.confirm(&rec, &ack).unwrap();
    let _ = e;
    assert!(ramp.reversals.iter().any(|r| r.source == new.output(0) && r.left == 700), "the claim moves to the new coin");
    assert_eq!(ramp.reversals.iter().map(|r| r.left).sum::<u64>(), 1_000, "moved, not doubled");
    assert_eq!(rampn.ramp_ledger(&schema).outstanding(), outstanding, "the old coin retired as the new one is issued");
    meet(&mut vic, &mut rampn);
    assert_eq!(common::held(&vic, &schema), 700);
    // The new coin passes on.
    let inv = cafe.invoice_in(schema, 100, Hash([9; 32])).unwrap();
    meet(&mut vic, &mut cafe);
    common::pay(&mut vic, &mut cafe, &inv);
    // And the café's cash-out of it is withheld: the chargeback followed it.
    meet(&mut cafe, &mut rampn);
    let ev = cash_out(&mut ramp, &mut rampn, &psp, &mut cafe, 100);
    assert_eq!(charged(&ev, cafe_id).2, 99, "{ev:?}");
    // Once expired, the ramp won't take it to swap: the credit is dead.
    let hard = rampn.view.schema(&schema).unwrap().hard_expiry.unwrap();
    for _ in 0..hard {
        let mut all: Vec<&mut Node> = vec![&mut rampn, &mut vic];
        next_epoch(&mut town, &mut all);
    }
    for n in [&mut rampn, &mut vic] {
        refill(&mut town, n);
    }
    // What left the mints, swapped or cashed out, isn't counted twice now
    // they're dead: what the ramp owes doesn't go below nothing.
    assert!(ramp.obligations(&rampn, rampn.epoch()) >= 0, "{}", ramp.obligations(&rampn, rampn.epoch()));
    let left = common::held(&vic, &schema);
    let swap = ramp.swap_invoice(&mut rampn, left).unwrap();
    assert!(matches!(verdict(&mut vic, &mut rampn, &swap), pave_board::pay::PayVerdict::Refuse(e) if e.contains("CoinExpired")));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_merchants_takings_arent_swapped() {
    // A café certified with a respend limit of 500 takes 800 from Vic. The
    // ramp won't swap that coin fresh: it would wash the limit off. It goes
    // out by cash-out.
    let (dir, mut town, mut rampn, mut cafe, mut ramp, mut psp, _) = small_town("merchant-swap", CardTerms::new("Pine dollars", 1_000_000));
    let schema = ramp.info.schema;
    let req = cafe.merchant_request("BIZ-1", 2).unwrap();
    town.certify_merchant(&req, 500, 2).unwrap();
    let t = town.answer_merchant(&req).unwrap();
    cafe.take_merchant_tickets(t);
    let mut vic = join(&mut town, "vic", &dir, &[]);
    let (claim, c) = vic.deposit_claim(&schema).unwrap();
    psp.top_up(1_000, c.0);
    ramp.claim(c, claim).unwrap();
    round(&mut ramp, &mut rampn, &mut psp, &mut town);
    meet(&mut vic, &mut rampn);
    let inv = cafe.merchant_invoice(Some(schema), 800, Hash([7; 32])).unwrap();
    meet(&mut vic, &mut cafe);
    common::pay(&mut vic, &mut cafe, &inv);
    meet(&mut cafe, &mut rampn);
    // The café's wallet asks before it signs the coin over, and is told no;
    // Vic's change swaps.
    let coin = cafe.my_coins_in(&schema).into_iter().find(|c| c.amount == 800).unwrap();
    assert!(ramp.swap_check(&rampn, &coin.state, &coin.holder).unwrap_err().contains("cash-out"));
    let change = vic.my_coins_in(&schema)[0].clone();
    meet(&mut vic, &mut rampn);
    ramp.swap_check(&rampn, &change.state, &change.holder).unwrap();
    // A wallet that pays without asking is refused when the ramp takes it.
    let swap = ramp.swap_invoice(&mut rampn, 800).unwrap();
    let rec = pay_record(&mut cafe, &mut rampn, &swap);
    let to = cafe.receive().unwrap();
    assert!(ramp.swap(&mut rampn, &rec, to).unwrap_err().contains("cash-out"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_double_spend_is_the_cards_to_pay() {
    double_spend(false);
}

#[test]
fn a_declined_card_pays_from_its_next_top_up() {
    double_spend(true);
}

fn double_spend(declines: bool) {
    // Vic's phone is copied, and both copies spend his credit offline: at
    // the café and at the diner. The café's reaches the ramp first. The
    // diner claims for the coin no one will take, and Vic's card pays it.
    let (dir, mut town, mut rampn, mut cafe, mut ramp, mut psp, _) = small_town(&format!("double-{declines}"), CardTerms::new("Pine dollars", 1_000_000));
    let schema = ramp.info.schema;
    let mut diner = join(&mut town, "diner", &dir, &[]);
    let t = trade(&mut diner, &register_bytes(&schema, "diner-acct")).unwrap();
    let diner_id = ramp.register(&rampn, &t, "diner-acct", rampn.epoch()).unwrap();
    let mut vic = join(&mut town, "vic", &dir, &[]);
    let top_up = |ramp: &mut CardRamp, rampn: &mut Node, psp: &mut SimPsp, town: &mut Node, vic: &mut Node, amount: u64| {
        let (claim, c) = vic.deposit_claim(&schema).unwrap();
        let cap = psp.top_up_with("vic's card", amount, c.0);
        ramp.claim(c, claim).unwrap();
        (cap, round(ramp, rampn, psp, town))
    };
    top_up(&mut ramp, &mut rampn, &mut psp, &mut town, &mut vic, 2_000);
    meet(&mut vic, &mut rampn);
    if declines {
        psp.declines.insert("vic's card".into());
    }
    vic.save().unwrap();
    let mut copy = Node::load(&dir.join("vic")).unwrap();
    let a = cafe.invoice_in(schema, 1_500, Hash([1; 32])).unwrap();
    meet(&mut vic, &mut cafe);
    common::pay(&mut vic, &mut cafe, &a);
    let b = diner.invoice_in(schema, 1_500, Hash([2; 32])).unwrap();
    meet(&mut copy, &mut diner);
    common::pay(&mut copy, &mut diner, &b);
    meet(&mut cafe, &mut rampn);
    cash_out(&mut ramp, &mut rampn, &psp, &mut cafe, 1_500);
    meet(&mut diner, &mut rampn);
    let coin = diner.my_coins_in(&schema)[0].state;

    // A claim the coin's holder didn't sign is refused; so is one for a coin
    // no double spend left, and a second claim for the same coin.
    let mut forged = spend_claim(&mut diner, &schema, &coin).unwrap();
    forged.holder.sig = trade(&mut cafe, &spend_claim_bytes(&schema, &coin)).unwrap().sig;
    assert!(ramp.claim_double_spend(&mut rampn, &mut psp, &forged).unwrap_err().contains("holder"));
    let mut gus = join(&mut town, "gus", &dir, &[]);
    top_up_other(&mut ramp, &mut rampn, &mut psp, &mut town, &mut gus);
    let c = cafe.invoice_in(schema, 100, Hash([3; 32])).unwrap();
    meet(&mut gus, &mut cafe);
    common::pay(&mut gus, &mut cafe, &c);
    meet(&mut cafe, &mut rampn);
    let honest = cafe.my_coins_in(&schema)[0].state;
    let not_twice = spend_claim(&mut cafe, &schema, &honest).unwrap();
    assert!(ramp.claim_double_spend(&mut rampn, &mut psp, &not_twice).unwrap_err().contains("doesn't come from a double spend"));
    // Nor is a record the café forges, spending Gus's change to itself: the
    // ramp can't apply it, and it's no double spend, so Gus's card isn't
    // charged.
    let victim = gus.my_coins_in(&schema)[0].clone();
    let mine = cafe.receive().unwrap();
    let fake = pave_kernel::sign(cafe.view.scheme(), &cafe.key, &victim.holder, pave_kernel::Op::Transfer { state: victim.state, to: mine.clone(), receipt: Hash([4; 32]) });
    let bytes = spend_claim_bytes(&schema, &fake.output(0));
    let forged_spend = pave_ramp::card::SpendClaim { coin: fake.output(0), records: vec![fake.clone()], trade: trade(&mut cafe, &bytes).unwrap(), holder: pave_board::board::Trade { key: mine.clone(), sig: pave_kernel::Scheme::sign(cafe.view.scheme(), &cafe.key, &mine, &bytes, None) } };
    assert!(ramp.claim_double_spend(&mut rampn, &mut psp, &forged_spend).unwrap_err().contains("doesn't come from a double spend"));
    assert!(psp.charges.is_empty());
    // Only a registered business claims.
    let gus_coin = gus.my_coins_in(&schema)[0].state;
    let from_gus = spend_claim(&mut gus, &schema, &gus_coin).unwrap();
    assert!(ramp.claim_double_spend(&mut rampn, &mut psp, &from_gus).unwrap_err().contains("not a registered business"));
    let claim = spend_claim(&mut diner, &schema, &coin).unwrap();
    let ev = ramp.claim_double_spend(&mut rampn, &mut psp, &claim).unwrap();
    assert!(ramp.claim_double_spend(&mut rampn, &mut psp, &claim).unwrap_err().contains("already"));

    if declines {
        // His card declines: it owes the diner until it tops up again. That
        // top-up isn't credited; it pays the diner, and the rest goes back.
        assert_eq!(ev, vec![CardEvent::CardOwes { card: "vic's card".into(), business: diner_id, amount: 1_500 }]);
        let (cap, ev) = top_up(&mut ramp, &mut rampn, &mut psp, &mut town, &mut vic, 2_000);
        assert!(ev.contains(&CardEvent::Refused { capture: cap.clone(), paid: 1_500, returned: 500 }), "{ev:?}");
        assert!(!ev.iter().any(|e| matches!(e, CardEvent::Credited(_))), "{ev:?}");
        assert_eq!(psp.refunds, vec![(cap, 500)]);
    } else {
        assert_eq!(ev, vec![CardEvent::CardCharged { card: "vic's card".into(), business: diner_id, amount: 1_500 }]);
        // Barred: his next top-up goes back whole.
        let (cap, ev) = top_up(&mut ramp, &mut rampn, &mut psp, &mut town, &mut vic, 2_000);
        assert!(ev.contains(&CardEvent::Refused { capture: cap.clone(), paid: 0, returned: 2_000 }), "{ev:?}");
        // If he charges back the ramp's charge, it was never credit: the
        // reserve pays it.
        let ch = psp.charges[0].2.clone();
        let cb = psp.charge_back(&ch, 1_500);
        round(&mut ramp, &mut rampn, &mut psp, &mut town);
        psp.decide(&cb, Decision::Lost);
        let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
        assert!(ev.contains(&CardEvent::FromReserve { chargeback: cb, amount: 1_500 }), "{ev:?}");
    }
    // Either way the diner is paid, as a refund: what it took in good faith.
    let mut all: Vec<&mut Node> = vec![&mut rampn];
    next_epoch(&mut town, &mut all);
    round(&mut ramp, &mut rampn, &mut psp, &mut town);
    assert_eq!(psp.paid("diner-acct"), 1_500);
    assert_eq!(common::held(&vic, &schema), 460, "nothing more credited to him");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Another visitor's top-up, from a card of its own.
fn top_up_other(ramp: &mut CardRamp, rampn: &mut Node, psp: &mut SimPsp, town: &mut Node, who: &mut Node) {
    let (claim, c) = who.deposit_claim(&ramp.info.schema).unwrap();
    psp.top_up(1_000, c.0);
    ramp.claim(c, claim).unwrap();
    round(ramp, rampn, psp, town);
    meet(who, rampn);
}

#[test]
fn paid_on_by_an_uncertified_shop() {
    // A pop-up takes Vic's money for nothing and pays it on at once: to a
    // baker that set a cap, and to a grocer that didn't. The baker's
    // wallet sees the exposure and takes what's within its cap; the
    // reserve covers its share of Vic's chargeback in good faith. The
    // grocer took it uncapped, and pays its own. The pop-up, in the
    // middle, is held from new tickets until it's cleared.
    let mut terms = CardTerms::new("Pine dollars", 1_000_000);
    terms.reserve_bps = 5_000;
    let (dir, mut town, mut rampn, _cafe, mut ramp, mut psp, _) = small_town("passed-on", terms);
    let schema = ramp.info.schema;
    let biz = |name: &str, town: &mut Node, ramp: &mut CardRamp, rampn: &Node| {
        let mut b = join(town, name, &dir, &[]);
        let acct = format!("{name}-acct");
        let t = trade(&mut b, &register_bytes(&schema, &acct)).unwrap();
        let id = ramp.register(rampn, &t, &acct, rampn.epoch()).unwrap();
        (b, id)
    };
    let (mut baker, baker_id) = biz("baker", &mut town, &mut ramp, &rampn);
    let (mut grocer, grocer_id) = biz("grocer", &mut town, &mut ramp, &rampn);
    // A stall with a cap of its own, which Vic pays directly: its share is
    // ordinary friendly fraud, never good faith, cap or not.
    let (mut stall, stall_id) = biz("stall", &mut town, &mut ramp, &rampn);
    let t = trade(&mut stall, &cap_bytes(&schema, 3_000)).unwrap();
    ramp.set_cap(&rampn, &t, 3_000).unwrap();
    // The baker takes up to 3,000 of credit its payer was itself paid, and
    // registers that with the ramp; no more than the terms allow.
    let t = trade(&mut baker, &cap_bytes(&schema, 9_000)).unwrap();
    assert!(ramp.set_cap(&rampn, &t, 9_000).unwrap_err().contains("at most"));
    let t = trade(&mut baker, &cap_bytes(&schema, 3_000)).unwrap();
    assert!(ramp.set_cap(&rampn, &t, 4_000).unwrap_err().contains("not signed"), "signed for another cap");
    ramp.set_cap(&rampn, &t, 3_000).unwrap();
    baker.set_exposure_cap(&schema, Some(3_000)).unwrap();
    // Gus's top-up, which no one disputes, keeps the reserve healthy.
    let mut gus = join(&mut town, "gus", &dir, &[]);
    top_up_with(&mut ramp, &mut rampn, &mut psp, &mut town, &mut gus, "gus's card", 20_000);
    let mut vic = join(&mut town, "vic", &dir, &[]);
    let cap = top_up_with(&mut ramp, &mut rampn, &mut psp, &mut town, &mut vic, "vic's card", 10_000);
    let mut popup = join(&mut town, "popup", &dir, &[]);
    let pay = |from: &mut Node, to: &mut Node, amount: u64, memo: u8| -> pave_board::pay::PayVerdict {
        meet(from, to);
        let inv = to.invoice_in(schema, amount, Hash([memo; 32])).unwrap();
        let v = verdict(from, to, &inv);
        if v == pave_board::pay::PayVerdict::Accept {
            common::pay(from, to, &inv);
        }
        v
    };
    // Vic's own credit carries no exposure: he topped it up.
    let v = vic.my_coins_in(&schema)[0].state;
    assert_eq!(vic.exposure(&schema, &v), 0);
    assert_eq!(pay(&mut vic, &mut popup, 4_000, 1), pave_board::pay::PayVerdict::Accept);
    assert_eq!(pay(&mut vic, &mut stall, 500, 9), pave_board::pay::PayVerdict::Accept);
    // Nor does his change: he kept it.
    let change = vic.my_coins_in(&schema)[0].state;
    assert_eq!((vic.view.coin(&change).unwrap().amount, vic.exposure(&schema, &change)), (500, 0));
    let p = popup.my_coins_in(&schema)[0].state;
    assert_eq!(popup.exposure(&schema, &p), 4_000, "the pop-up was paid it");
    // The baker refuses 3,500 of it, and takes 2,500.
    assert!(matches!(pay(&mut popup, &mut baker, 3_500, 2), pave_board::pay::PayVerdict::Refuse(e) if e.contains("CardExposure")));
    assert_eq!(pay(&mut popup, &mut baker, 2_500, 3), pave_board::pay::PayVerdict::Accept);
    assert_eq!(pay(&mut popup, &mut grocer, 1_000, 4), pave_board::pay::PayVerdict::Accept);
    meet(&mut baker, &mut rampn);
    meet(&mut grocer, &mut rampn);
    cash_out(&mut ramp, &mut rampn, &psp, &mut baker, 2_500);
    cash_out(&mut ramp, &mut rampn, &psp, &mut grocer, 1_000);
    meet(&mut stall, &mut rampn);
    cash_out(&mut ramp, &mut rampn, &psp, &mut stall, 500);
    let cb = psp.charge_back(&cap, 10_000);
    round(&mut ramp, &mut rampn, &mut psp, &mut town);
    psp.decide(&cb, Decision::Lost);
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    let share = |who: Hash| ramp.shares.iter().find(|s| s.chargeback == cb && s.business == who).cloned().unwrap();
    // The baker's 2,475 (after the fee): its coverage, then good faith.
    let b = share(baker_id);
    assert_eq!(b.covered + b.fair + b.paid(), 2_475);
    assert!(b.fair > 0 && b.paid() == 0, "{b:?} {ev:?}");
    assert!(ev.contains(&CardEvent::GoodFaith { business: baker_id, amount: b.fair }));
    // The grocer set no cap: beyond its coverage, its own.
    let g = share(grocer_id);
    assert_eq!((g.fair, g.covered + g.paid()), (0, 990));
    assert!(g.paid() > 0);
    let st = share(stall_id);
    assert_eq!((st.fair, st.covered + st.paid()), (0, 495), "paid directly: {st:?}");
    // The pop-up's two payments are reported, and the town holds it: at the
    // next roll the groups of the tickets it asked for with those are
    // revoked, so a coin it pays from them is refused. No pseudonym is
    // held: a wallet answers only proven double-spend challenges. Vic, the
    // victim, isn't held.
    let holds: Vec<_> = ev.iter().filter_map(|e| match e { CardEvent::Hold { record } => Some(record.clone()), _ => None }).collect();
    assert_eq!(holds.len(), 2, "{ev:?}");
    // A record whose signature isn't its signer's can't get anyone held.
    let mut forged = holds[0].clone();
    forged.signer = vic.receive().unwrap();
    assert!(town.hold(&forged).unwrap_err().contains("isn't signed"));
    let held: BTreeSet<u32> = holds.iter().flat_map(|r| town.hold(r).unwrap().groups).collect();
    let vics: BTreeSet<u32> = vic.know.tickets.values().filter(|t| vic.mine.contains(&t.ticket.credential)).map(|t| t.ticket.group).collect();
    assert!(!held.is_empty() && held.is_disjoint(&vics));
    let mut all: Vec<&mut Node> = vec![&mut vic, &mut popup];
    next_epoch(&mut town, &mut all);
    assert!(held.iter().all(|g| town.operator.as_ref().unwrap().revoked.contains_key(g)));
    let t = town.answer_refill(&vic.refill_request(&town.refill_terms().unwrap(), 4).unwrap()).unwrap();
    vic.take_tickets(t);
    // Once it comes forward and the town clears it, the groups come back.
    for r in &holds {
        town.clear_hold(&r.id()).unwrap();
    }
    assert!(held.iter().all(|g| !town.operator.as_ref().unwrap().revoked.contains_key(g)));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A top-up from `card`, credited: its capture.
fn top_up_with(ramp: &mut CardRamp, rampn: &mut Node, psp: &mut SimPsp, town: &mut Node, who: &mut Node, card: &str, amount: u64) -> String {
    let (claim, c) = who.deposit_claim(&ramp.info.schema).unwrap();
    let cap = psp.top_up_with(card, amount, c.0);
    ramp.claim(c, claim).unwrap();
    round(ramp, rampn, psp, town);
    meet(who, rampn);
    cap
}

#[test]
fn a_copied_wallet_loses_its_trade_key() {
    // A thief copies the café's wallet and points its payouts at its own
    // accounts, twice. The café, on a new phone, replaces its trade key with
    // a transfer from the account it had before: the thief's key speaks for
    // no one, and the payout goes home.
    let (dir, mut town, mut rampn, mut cafe, mut ramp, mut psp, cafe_id) = small_town("rekey", CardTerms::new("Pine dollars", 1_000_000));
    let schema = ramp.info.schema;
    let mut vic = join(&mut town, "vic", &dir, &[]);
    top_up_with(&mut ramp, &mut rampn, &mut psp, &mut town, &mut vic, "vic's card", 3_000);
    let inv = cafe.invoice_in(schema, 2_000, Hash([1; 32])).unwrap();
    meet(&mut vic, &mut cafe);
    common::pay(&mut vic, &mut cafe, &inv);
    let mut all: Vec<&mut Node> = vec![&mut rampn, &mut cafe];
    next_epoch(&mut town, &mut all);
    meet(&mut cafe, &mut rampn);
    cash_out(&mut ramp, &mut rampn, &psp, &mut cafe, 2_000);
    cafe.save().unwrap();
    let mut thief = Node::load(&dir.join("cafe")).unwrap();
    let e = rampn.epoch();
    for acct in ["thief-acct", "thief2-acct"] {
        let t = trade(&mut thief, &register_bytes(&schema, acct)).unwrap();
        assert_eq!(ramp.register(&rampn, &t, acct, e).unwrap(), cafe_id);
    }
    assert!(round(&mut ramp, &mut rampn, &mut psp, &mut town).iter().any(|e| matches!(e, CardEvent::Waiting { .. })), "a changed account waits");
    // The thief can't replace the key from its own account: while the
    // account has just changed, only the one before can.
    let mut lair = join(&mut town, "lair", &dir, &[]);
    let t = trade(&mut lair, &rekey_bytes(&schema, &cafe_id)).unwrap();
    ramp.request_rekey(&rampn, &cafe_id, &t).unwrap();
    let lair_id = pave_board::board::contractor(&lair.trade_key().unwrap());
    psp.bank_transfer("thief2-acct", 1, rekey_reference(&schema, &cafe_id, &lair_id));
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    assert!(!ev.iter().any(|e| matches!(e, CardEvent::Rekeyed { .. })) && ev.contains(&CardEvent::Returned { account: "thief2-acct".into(), amount: 1 }), "{ev:?}");
    // The café, on a new phone: its new wallet's trade key asks to stand
    // for the café, and the café's bank sends a cent from its own account.
    let mut cafe2 = join(&mut town, "cafe2", &dir, &[]);
    let other = trade(&mut cafe2, &rekey_bytes(&schema, &Hash([9; 32]))).unwrap();
    assert!(ramp.request_rekey(&rampn, &cafe_id, &other).unwrap_err().contains("not signed"), "signed for another business");
    let t = trade(&mut cafe2, &rekey_bytes(&schema, &cafe_id)).unwrap();
    ramp.request_rekey(&rampn, &cafe_id, &t).unwrap();
    assert!(ramp.request_rekey(&rampn, &cafe_id, &trade(&mut cafe, &rekey_bytes(&schema, &cafe_id)).unwrap()).unwrap_err().contains("already speaks"));
    let new_id = pave_board::board::contractor(&cafe2.trade_key().unwrap());
    psp.bank_transfer("cafe-acct", 1, rekey_reference(&schema, &cafe_id, &new_id));
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    assert!(ev.contains(&CardEvent::Rekeyed { business: cafe_id, account: "cafe-acct".into() }), "{ev:?}");
    assert_eq!(ramp.businesses[&cafe_id].account, "cafe-acct", "the account it had before");
    // The copied key speaks for no one; the new one speaks for the café.
    let t = trade(&mut thief, &register_bytes(&schema, "thief3-acct")).unwrap();
    assert!(ramp.register(&rampn, &t, "thief3-acct", e).unwrap_err().contains("replaced"));
    let t = trade(&mut thief, &cashout_bytes(&schema, 10, e)).unwrap();
    assert!(ramp.request_cashout(&mut rampn, &t, 10, e).unwrap_err().contains("replaced"));
    let t = trade(&mut cafe2, &cap_bytes(&schema, 1_000)).unwrap();
    assert_eq!(ramp.set_cap(&rampn, &t, 1_000).unwrap(), cafe_id);
    // And its payout goes home, with no new hold: the account is its own.
    round(&mut ramp, &mut rampn, &mut psp, &mut town);
    assert_eq!((psp.paid("cafe-acct"), psp.paid("thief-acct"), psp.paid("thief2-acct")), (1_980, 0, 1), "the thief got back only its own cent");
    assert_eq!(ramp.businesses[&cafe_id].bond, 1, "the café's cent is held as its bond");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_funded_reserve_covers_a_young_town() {
    // A new town's reserve has little free: what a top-up keeps back goes
    // to its own chargeback first. The town's treasury funds it, as an
    // insurer could, and the baker downstream of a pop-up is covered in
    // full. What the treasury put in is never refunded to businesses.
    let mut terms = CardTerms::new("Pine dollars", 1_000_000);
    terms.funders = vec!["town-treasury".into()];
    terms.refund_period = 2;
    let (dir, mut town, mut rampn, _cafe, mut ramp, mut psp, _) = small_town("funded", terms);
    let schema = ramp.info.schema;
    psp.bank_transfer("town-treasury", 50_000, reserve_reference(&schema));
    psp.bank_transfer("someone-else", 1_000, reserve_reference(&schema));
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    assert!(ev.contains(&CardEvent::ReserveFunded { account: "town-treasury".into(), amount: 50_000 }), "{ev:?}");
    assert!(ev.contains(&CardEvent::Returned { account: "someone-else".into(), amount: 1_000 }), "only from an account the town lists: {ev:?}");
    let mut baker = join(&mut town, "baker", &dir, &[]);
    let t = trade(&mut baker, &register_bytes(&schema, "baker-acct")).unwrap();
    let baker_id = ramp.register(&rampn, &t, "baker-acct", rampn.epoch()).unwrap();
    let t = trade(&mut baker, &cap_bytes(&schema, 5_000)).unwrap();
    ramp.set_cap(&rampn, &t, 5_000).unwrap();
    baker.set_exposure_cap(&schema, Some(5_000)).unwrap();
    let mut vic = join(&mut town, "vic", &dir, &[]);
    let cap = top_up_with(&mut ramp, &mut rampn, &mut psp, &mut town, &mut vic, "vic's card", 3_000);
    let mut popup = join(&mut town, "popup", &dir, &[]);
    let pass = |from: &mut Node, to: &mut Node, memo: u8| {
        meet(from, to);
        let inv = to.invoice_in(schema, 2_900, Hash([memo; 32])).unwrap();
        common::pay(from, to, &inv);
    };
    pass(&mut vic, &mut popup, 1);
    pass(&mut popup, &mut baker, 2);
    meet(&mut baker, &mut rampn);
    cash_out(&mut ramp, &mut rampn, &psp, &mut baker, 2_900);
    let cb = psp.charge_back(&cap, 3_000);
    round(&mut ramp, &mut rampn, &mut psp, &mut town);
    psp.decide(&cb, Decision::Lost);
    round(&mut ramp, &mut rampn, &mut psp, &mut town);
    let b = ramp.shares.iter().find(|s| s.chargeback == cb && s.business == baker_id).cloned().unwrap();
    assert_eq!((b.covered + b.fair, b.paid()), (2_871, 0), "covered in full: {b:?}");
    // Refund periods pass with no more losses: what's free is the
    // treasury's money, not an overage, so nothing goes out as patronage.
    let mut ev = vec![];
    for _ in 0..4 {
        let mut all: Vec<&mut Node> = vec![&mut rampn];
        next_epoch(&mut town, &mut all);
        ev.extend(round(&mut ramp, &mut rampn, &mut psp, &mut town));
    }
    assert!(!ev.iter().any(|e| matches!(e, CardEvent::Patronage { .. })), "{ev:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_purchase_tops_up_at_checkout() {
    // Vic has no balance and pays the café's 450 by card at checkout. The
    // card is charged the purchase plus the reserve and a service fee for
    // the card payment; the ramp pays the café's invoice straight from its
    // float. Nothing is credited to Vic, and a chargeback names the
    // purchase by itself.
    let (dir, mut town, mut rampn, mut cafe, mut ramp, mut psp, _) = small_town("checkout", CardTerms::new("Pine dollars", 1_000_000));
    let schema = ramp.info.schema;
    let mut vic = join(&mut town, "vic", &dir, &[]);
    meet(&mut vic, &mut rampn);
    meet(&mut vic, &mut cafe);
    let inv = cafe.invoice_in(schema, 450, Hash([1; 32])).unwrap();
    let (claim, c) = vic.purchase_claim(&schema, &inv).unwrap();
    assert!(vic.purchase_claim(&town.town.cash, &inv).is_err(), "only for an invoice in the ramp's credit");
    // 2% kept back and 2.5% + 30 for the card payment: 502 leaves 450.
    let quote = ramp.purchase_quote("vic's card", 450);
    assert_eq!(quote, 502);
    assert_eq!((ramp.purchase_credit("vic's card", 502), ramp.purchase_credit("vic's card", 501)), (450, 449));
    // And it's the least that pays, for any purchase.
    for amount in [1, 99, 450, 1_234, 10_000, 99_999] {
        let q = ramp.purchase_quote("vic's card", amount);
        assert!(ramp.purchase_credit("vic's card", q) >= amount && ramp.purchase_credit("vic's card", q - 1) < amount, "{amount}");
    }
    let cap = psp.top_up_with("vic's card", quote, c.0);
    ramp.claim_purchase(c, claim).unwrap();
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    let payment = ev.iter().find_map(|e| match e { CardEvent::Purchased { capture, payment } if *capture == cap => Some(*payment), _ => None }).expect("paid");
    meet(&mut cafe, &mut rampn);
    let rec = rampn.view.creator(&payment).cloned().unwrap();
    cafe.take_payment(&rec).unwrap();
    assert_eq!((common::held(&cafe, &schema), common::held(&vic, &schema)), (450, 0));
    assert_eq!(ramp.credited(&rampn, &psp, &cap).unwrap(), Some(payment), "the top-up's credit is the purchase");
    // A second card payment for the same invoice goes back: one pays it.
    let (claim, c) = vic.purchase_claim(&schema, &inv).unwrap();
    let twice = psp.top_up_with("vic's card", quote, c.0);
    ramp.claim_purchase(c, claim).unwrap();
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    assert!(ev.contains(&CardEvent::PurchaseRefunded { capture: twice.clone(), amount: quote }), "{ev:?}");
    assert_eq!(ramp.credited(&rampn, &psp, &twice).unwrap(), None);
    // Once, across a restart: it's read from the ramp's records.
    drop(ramp);
    let mut ramp = CardRamp::load(&dir.join("card.state")).unwrap();
    assert!(!round(&mut ramp, &mut rampn, &mut psp, &mut town).iter().any(|e| matches!(e, CardEvent::Purchased { .. })));
    // A card payment too small to pay its invoice goes back.
    let inv2 = cafe.invoice_in(schema, 300, Hash([2; 32])).unwrap();
    meet(&mut vic, &mut cafe);
    let (claim, c) = vic.purchase_claim(&schema, &inv2).unwrap();
    let short = psp.top_up_with("vic's card", 300, c.0);
    ramp.claim_purchase(c, claim).unwrap();
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    assert!(ev.contains(&CardEvent::PurchaseRefunded { capture: short.clone(), amount: 300 }), "{ev:?}");
    assert!(psp.refunds.contains(&(short, 300)));
    // Vic charges the purchase back. It's named at once: the dispute is
    // about this purchase, and he has the dispute window to file one.
    let cb = psp.charge_back(&cap, 502);
    round(&mut ramp, &mut rampn, &mut psp, &mut town);
    assert_eq!(ramp.cases.iter().find(|c| c.chargeback == cb).unwrap().named.map(|n| n.0), Some(payment));
    psp.decide(&cb, Decision::Lost);
    assert!(!round(&mut ramp, &mut rampn, &mut psp, &mut town).iter().any(|e| matches!(e, CardEvent::Reversed { .. })), "not before the window");
    let mut ev = vec![];
    for _ in 0..ramp.terms.dispute_window {
        let mut all: Vec<&mut Node> = vec![&mut rampn];
        next_epoch(&mut town, &mut all);
        ev.extend(round(&mut ramp, &mut rampn, &mut psp, &mut town));
    }
    // None filed: the purchase is reversed the ordinary way, from the
    // café's coin; the reserve and the fees were never credit.
    assert!(ev.contains(&CardEvent::Reversed { chargeback: cb.clone(), source: payment, amount: 450, scam: false }), "{ev:?}");
    assert!(ev.contains(&CardEvent::FromReserve { chargeback: cb, amount: 52 }), "{ev:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_float_is_audited_against_attestations() {
    // Every payment from the ramp's float is backed: top-ups and a checkout
    // purchase by captures the provider signed, a swap by the retire of the
    // coin it replaced. A payment the ramp's key makes to itself, with no
    // backing, shows up, as does an attestation the provider didn't sign.
    let (dir, mut town, mut rampn, mut cafe, mut ramp, mut psp, _) = small_town("audit", CardTerms::new("Pine dollars", 1_000_000));
    let schema = ramp.info.schema;
    let mut vic = join(&mut town, "vic", &dir, &[]);
    top_up_with(&mut ramp, &mut rampn, &mut psp, &mut town, &mut vic, "vic's card", 3_000);
    meet(&mut vic, &mut rampn);
    meet(&mut vic, &mut cafe);
    let inv = cafe.invoice_in(schema, 450, Hash([1; 32])).unwrap();
    let (claim, c) = vic.purchase_claim(&schema, &inv).unwrap();
    psp.top_up_with("vic's card", ramp.purchase_quote("vic's card", 450), c.0);
    ramp.claim_purchase(c, claim).unwrap();
    round(&mut ramp, &mut rampn, &mut psp, &mut town);
    // A swap of Vic's credit.
    let held = common::held(&vic, &schema);
    let swap = ramp.swap_invoice(&mut rampn, held).unwrap();
    let rec = pay_record(&mut vic, &mut rampn, &swap);
    let to = vic.receive().unwrap();
    ramp.swap(&mut rampn, &rec, to).unwrap();
    let key = psp.attest_key();
    let atts = ramp.attestations(&rampn, &psp).unwrap();
    assert_eq!(atts.len(), 2, "the top-up and the purchase");
    assert_eq!(audit(&rampn, &ramp.info, &key, &atts, &[]), Default::default());
    // The ramp's key, stolen, pays itself from the float.
    let me = rampn.receive().unwrap();
    let theft = rampn.pay_from_float(&schema, vec![(500, me)], Hash([9; 32]), ramp.info.float).unwrap();
    let a = audit(&rampn, &ramp.info, &key, &atts, &[]);
    assert_eq!(a.unbacked, vec![theft.id()]);
    // Nor can it reuse a real top-up's receipt to pay out more than the
    // top-up backed.
    let root = ramp.credited(&rampn, &psp, &atts[0].capture.id).unwrap().unwrap();
    let receipt = match &rampn.view.creator(&root).unwrap().op {
        pave_kernel::Op::Split { receipt, .. } => *receipt,
        op => panic!("{op:?}"),
    };
    let me = rampn.receive().unwrap();
    let inflated = rampn.pay_from_float(&schema, vec![(5_000, me)], receipt, ramp.info.float).unwrap();
    assert!(audit(&rampn, &ramp.info, &key, &atts, &[]).unbacked.contains(&inflated.id()));
    // Or to pay it out a second time, for less.
    let me = rampn.receive().unwrap();
    let again = rampn.pay_from_float(&schema, vec![(1, me)], receipt, ramp.info.float).unwrap();
    assert!(audit(&rampn, &ramp.info, &key, &atts, &[]).unbacked.contains(&again.id()));
    // An attestation the provider didn't sign is bad, and backs nothing.
    let mut forged = atts[0].clone();
    forged.capture.amount += 1;
    let a = audit(&rampn, &ramp.info, &key, &[forged, atts[1].clone()], &[]);
    assert_eq!(a.bad, vec![atts[0].capture.id.clone()]);
    assert!(a.unbacked.len() >= 2, "the top-up's credit is unbacked without it: {a:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_lost_wallets_credit_is_recovered() {
    // Vic tops up, binds Kim as delegate and registers the credit with the
    // ramp. Vic's phone is lost. Once the credit is dead, Kim claims it for
    // Vic's new wallet, and the ramp pays it afresh from its float: owed
    // again, out of the reserve its expiry had freed. The float's audit
    // checks the payment against the dead coins it names.
    let mut terms = CardTerms::new("Pine dollars", 1_000_000);
    terms.refund_period = 0;
    let (dir, mut town, mut rampn, _cafe, mut ramp, mut psp, _) = small_town("recovery", terms);
    let schema = ramp.info.schema;
    let mut vic = join(&mut town, "vic", &dir, &[]);
    let mut kim = join(&mut town, "kim", &dir, &[]);
    top_up_with(&mut ramp, &mut rampn, &mut psp, &mut town, &mut vic, "vic's card", 1_000);
    assert_eq!(common::held(&vic, &schema), 980);
    let delegate = kim.trade_key().unwrap();
    let req = vic.recovery_binding(&delegate).unwrap();
    rampn.register_binding(&req).unwrap();
    assert_eq!(rampn.register_holdings(&vic.recovery_holdings(&req.id, &schema)).unwrap(), 1);

    // The phone is lost. Vic's new wallet; Kim claims for it.
    let mut vic2 = join(&mut town, "vic2", &dir, &[]);
    let to = vic2.receive().unwrap();
    let claim = kim.recovery_claim(&req.id, &delegate, &vic2.know.tickets[&to].clone());
    assert!(ramp.recover(&mut rampn, &claim).unwrap_err().contains("not yet"));
    let hard = rampn.view.schema(&schema).unwrap().hard_expiry.unwrap();
    for _ in 0..hard + pave_board::recovery::COOLING_OFF {
        let mut all: Vec<&mut Node> = vec![&mut rampn];
        next_epoch(&mut town, &mut all);
    }
    let e = rampn.epoch();
    let freed = ramp.free_reserve(&rampn, &psp, e).unwrap();
    // The ramp's prefetched tickets are old now: a float on one would pay
    // out credit born dying, so it refills first, as it would each epoch.
    let stale = ramp.recover(&mut rampn, &claim).unwrap_err();
    assert!(stale.contains("fresh enough"), "{stale}");
    refill(&mut town, &mut rampn);
    let pay = ramp.recover(&mut rampn, &claim).unwrap();
    assert!(ramp.recover(&mut rampn, &claim).unwrap_err().contains("nothing to recover"), "once");
    meet(&mut vic2, &mut rampn);
    assert_eq!(vic2.view.coin(&pay.output(0)).map(|c| c.amount), Some(980));
    assert_eq!(freed - ramp.free_reserve(&rampn, &psp, e).unwrap(), 980, "owed again, from what the reserve had freed");

    // The audit: backed by the dead coin it names, and only so.
    let key = psp.attest_key();
    let atts = ramp.attestations(&rampn, &psp).unwrap();
    let paid = rampn.recovery.paid.clone();
    assert_eq!(paid.len(), 1);
    assert_eq!(audit(&rampn, &ramp.info, &key, &atts, &paid), Default::default());
    assert_eq!(audit(&rampn, &ramp.info, &key, &atts, &[]).unbacked, vec![pay.id()], "without the statement");
    // A statement naming a live coin backs nothing: Vic2's new credit, say.
    let mut live = paid[0].clone();
    live.states = vec![pay.output(0)];
    let me = rampn.receive().unwrap();
    let forged = rampn.pay_from_float(&schema, vec![(980, me)], pave_board::recovery::recovery_receipt(&live.binding, &live.states), ramp.info.float).unwrap();
    assert!(audit(&rampn, &ramp.info, &key, &atts, &[paid[0].clone(), live]).unbacked.contains(&forged.id()));
    // Nor a second statement naming the same dead coin.
    let mut twice = paid[0].clone();
    twice.binding = Hash([2; 32]);
    let me = rampn.receive().unwrap();
    let again = rampn.pay_from_float(&schema, vec![(980, me)], pave_board::recovery::recovery_receipt(&twice.binding, &twice.states), ramp.info.float).unwrap();
    assert!(audit(&rampn, &ramp.info, &key, &atts, &[paid[0].clone(), twice]).unbacked.contains(&again.id()));
    // The old phone turns up and passes its dead coin to someone who
    // doesn't honor expiry: the recovery is then unbacked, and the audit says so.
    let dead = paid[0].states[0];
    let holder = rampn.view.coin(&dead).unwrap().holder.clone();
    let mule = kim.receive().unwrap();
    let spent = pave_kernel::sign(vic.view.scheme(), vic.key_for(&holder), &holder, pave_kernel::Op::Transfer { state: dead, to: mule, receipt: Hash([3; 32]) });
    assert_eq!(rampn.view.apply(&spent), Ok(pave_kernel::Applied::Accepted));
    assert!(audit(&rampn, &ramp.info, &key, &atts, &paid).unbacked.contains(&pay.id()), "a recovered coin spent after all");
    let _ = std::fs::remove_dir_all(&dir);
}
