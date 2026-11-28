//! A card ramp for an evening's visitors: top-ups by card become town
//! credit, businesses cash out to their bank accounts within allowances
//! that grow with their record, and chargebacks follow the money. A scam on
//! a visitor, once a panel rules it, is taken back from the shop that took
//! it, before and after it was paid out; the café the same visitor paid
//! honestly keeps its money. Friendly fraud comes out of the reserve first,
//! and only what the reserve can't cover is shared pro rata by whoever the
//! top-up reached.

mod common;

use common::{join, meet, pay_record};
use pave_board::dispute::{Answer, Filing};
use pave_board::node::Node;
use pave_kernel::hash::Hash;
use pave_protocol::gossip;
use pave_ramp::card::{cashout_bytes, chargeback_subject, register_bytes, trade, CardEvent, CardRamp, CardTerms, Decision, Rails, SimPsp, QUESTION};
use std::collections::BTreeSet;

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
fn cash_out(ramp: &mut CardRamp, rampn: &mut Node, biz: &mut Node, amount: u64) {
    let epoch = rampn.epoch();
    let t = trade(biz, &cashout_bytes(&ramp.info.schema, amount, epoch)).unwrap();
    let inv = ramp.request_cashout(rampn, &t, amount, epoch).unwrap();
    let rec = pay_record(biz, rampn, &inv);
    let ack = ramp.take_cashout(rampn, &rec).unwrap();
    biz.confirm(&rec, &ack).unwrap();
}

fn round(ramp: &mut CardRamp, rampn: &mut Node, psp: &mut SimPsp, town: &mut Node) -> Vec<CardEvent> {
    rampn.sync_with(town);
    let (disputes, _) = rampn.disputes();
    let epoch = rampn.epoch();
    ramp.tick(rampn, psp, &disputes, epoch).unwrap()
}

/// Withheld and owed for `who` in these events.
fn taken(ev: &[CardEvent], who: Hash) -> (u64, u64) {
    (ramp_events_sum(ev, who, true), ramp_events_sum(ev, who, false))
}

/// What the reserve can't cover, restated from the spec: credit
/// outstanding that no reversal claims, plus cash-outs due, less what the
/// account holds.
fn short(ramp: &CardRamp, rampn: &Node, psp: &SimPsp) -> u64 {
    let outstanding = rampn.ramp_ledger(&ramp.info.schema).outstanding() as i64;
    let claimed: u64 = ramp.reversals.iter().map(|r| r.left).sum();
    let due: u64 = ramp.cashouts.iter().map(|c| c.due).sum();
    (outstanding - claimed as i64 + due as i64 - psp.balance().unwrap()).max(0) as u64
}

/// A dispute about a named payment, ruled by a panel of one and past its
/// appeal window, with everyone hearing the epochs.
fn ruled(town: &mut Node, filer: &mut Node, against: Hash, subject: Hash, answer: Answer, arbs: &mut [Node], others: &mut [&mut Node]) {
    let d = filer.open_dispute(Filing::new(subject, QUESTION, true, 1, 0).against(against)).unwrap();
    filer.sync_with(town);
    for a in arbs.iter_mut() {
        a.sync_with(town);
        a.offer_to_arbitrate(d).unwrap();
        a.sync_with(town);
    }
    let epochs = |town: &mut Node, filer: &mut Node, arbs: &mut [Node], others: &mut [&mut Node], n: usize| {
        for _ in 0..n {
            let mut all: Vec<&mut Node> = vec![&mut *filer];
            all.extend(arbs.iter_mut());
            all.extend(others.iter_mut().map(|n| &mut **n));
            next_epoch(town, &mut all);
            for n in all.iter_mut() {
                refill(town, n);
            }
        }
        let mut all: Vec<&mut Node> = vec![&mut *filer];
        all.extend(arbs.iter_mut());
        all.extend(others.iter_mut().map(|n| &mut **n));
        sync(town, &mut all);
    };
    epochs(town, filer, arbs, others, 2);
    let drawn = filer.disputes().0[&d].panel.clone().unwrap()[0].1;
    let i = (0..arbs.len()).find(|i| arbs[*i].contractor() == Some(drawn)).unwrap();
    arbs[i].arbitrate(d, answer).unwrap();
    arbs[i].sync_with(town);
    epochs(town, filer, arbs, others, 3);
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
    // A 10% reserve, and 1,000 an epoch for a new business.
    let mut terms = CardTerms::new("Pine dollars, by card", 10_000_000);
    terms.reserve_bps = 1_000;
    terms.allowance = 1_000;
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

    // Evening: three visitors top up by card. Each top-up is credited once
    // captured, less the 10% reserve and the 1% fee.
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

    // Dinner. Vic pays the shop 5,000, for goods it never hands over, and
    // the café 3,000. Fay pays the café 2,500, and Gus 800.
    let payment = |from: &mut Node, to: &mut Node, amount: u64| {
        meet(from, to);
        let inv = to.invoice_in(schema, amount, Hash([7; 32])).unwrap();
        let rec = pay_record(from, to, &inv);
        let ack = to.take_payment(&rec).unwrap();
        from.confirm(&rec, &ack).unwrap();
        rec.output(0)
    };
    // (The shop first: a coin has five hops before it must be swapped.)
    let scam = payment(&mut vic, &mut shop, 5_000);
    payment(&mut vic, &mut cafe, 3_000);
    let fay_cafe = payment(&mut fay, &mut cafe, 2_500);
    payment(&mut gus, &mut cafe, 800);

    // That night the café cashes out everything, and the shop 3,000 of the
    // 5,000. (The 2,000 it keeps can't outlast the dispute: five hops, or
    // four epochs, and a coin must be swapped.) A request signed for another amount, or by a business with no
    // account, is refused. (A wallet pays from the first coin that covers
    // the amount.)
    meet(&mut cafe, &mut rampn);
    meet(&mut shop, &mut rampn);
    let t = trade(&mut shop, &cashout_bytes(&schema, 3_000, e0)).unwrap();
    assert!(ramp.request_cashout(&mut rampn, &t, 9_000, e0).unwrap_err().contains("not signed"));
    let t = trade(&mut gus, &cashout_bytes(&schema, 100, e0)).unwrap();
    assert!(ramp.request_cashout(&mut rampn, &t, 100, e0).unwrap_err().contains("no payout account"));
    for amount in [3_000, 2_500, 800] {
        cash_out(&mut ramp, &mut rampn, &mut cafe, amount);
    }
    cash_out(&mut ramp, &mut rampn, &mut shop, 3_000);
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
    // Then 150 he loses on, though he had his dinner: friendly fraud, and
    // the reserve covers it.
    let cb_won = psp.charge_back(&caps[2], 100);
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    assert!(ev.contains(&CardEvent::Answered(cb_won.clone())) && psp.responses.iter().any(|(c, _)| *c == cb_won), "answered with the ramp's records");
    psp.decide(&cb_won, Decision::Won);
    let cb_gus = psp.charge_back(&caps[2], 150);
    let mut after_won = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    psp.decide(&cb_gus, Decision::Lost);
    assert_eq!(short(&ramp, &rampn, &psp), 0);
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    assert!(ev.contains(&CardEvent::FromReserve { chargeback: cb_gus.clone(), amount: 150 }), "{ev:?}");
    after_won.extend(ev.clone());
    assert!(!after_won.iter().any(|e| matches!(e, CardEvent::FromReserve { chargeback, .. } | CardEvent::Reversed { chargeback, .. } if *chargeback == cb_won)), "a chargeback the ramp won costs nothing: {after_won:?}");
    assert!(!ev.iter().any(|e| matches!(e, CardEvent::Reversed { .. } | CardEvent::Withheld { .. } | CardEvent::Owed { .. })));

    // Vic charges back 5,500: the 5,000 the shop took, and 500 more. Vic
    // names the shop's payment and a panel rules it was for nothing.
    let cb_vic = psp.charge_back(&caps[0], 5_500);
    round(&mut ramp, &mut rampn, &mut psp, &mut town);
    assert!(ramp.name_payment(&rampn, &psp, &cb_vic, &fay_cafe).unwrap_err().contains("wasn't made from"), "only a payment from that top-up");
    ramp.name_payment(&rampn, &psp, &cb_vic, &scam).unwrap();
    psp.decide(&cb_vic, Decision::Lost);
    let subject = chargeback_subject(&cb_vic, &scam);
    {
        let mut others: Vec<&mut Node> = vec![&mut rampn, &mut cafe, &mut shop, &mut fay, &mut gus];
        let d = vic.open_dispute(Filing::new(subject, QUESTION, true, 1, 0).against(shop_id)).unwrap();
        let _ = d;
        vic.sync_with(&mut town);
        // While it's open, the ramp waits, even though the network found for Vic.
        others[0].sync_with(&mut town);
        let (ds, _) = others[0].disputes();
        let epoch = others[0].epoch();
        let ev = ramp.tick(others[0], &mut psp, &ds, epoch).unwrap();
        assert!(!ev.iter().any(|e| matches!(e, CardEvent::Reversed { .. })), "not before the panel rules: {ev:?}");
        // (The same filing again: the panel takes the first.)
        ruled(&mut town, &mut vic, shop_id, subject, Answer::Yes, &mut arbs, &mut others);
    }
    let paid_shop = psp.paid("shop-acct");
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    assert!(ev.contains(&CardEvent::Reversed { chargeback: cb_vic.clone(), source: scam, amount: 5_000, scam: true }), "the payment, not the chargeback: {ev:?}");
    // The shop's cash-out of 3,000 of it (2,970 after the fee) is taken
    // back: what's still due is withheld, what was paid is owed.
    let at = ev.iter().position(|e| matches!(e, CardEvent::Reversed { scam: true, .. })).unwrap();
    let (w, o) = taken(&ev[..at], shop_id);
    assert_eq!(w + o, 2_970, "{ev:?}");
    assert!(o > 0 && o <= paid_shop, "{ev:?}");
    assert_eq!(taken(&ev[..at], cafe_id), (0, 0), "the café Vic paid honestly isn't touched");
    // The 500 more is friendly fraud: the reserve, then pro rata.
    let spread: u64 = ev.iter().filter_map(|e| match e { CardEvent::Reversed { chargeback, scam: false, amount, .. } if *chargeback == cb_vic => Some(*amount), _ => None }).sum();
    let reserve: u64 = ev.iter().filter_map(|e| match e { CardEvent::FromReserve { chargeback, amount } if *chargeback == cb_vic => Some(*amount), _ => None }).sum();
    assert_eq!(spread + reserve, 500, "{ev:?}");

    // Fay disputes her whole top-up, naming her café payment; the panel
    // finds the café did serve her. All of it is friendly fraud.
    let cb_fay = psp.charge_back(&caps[1], 3_000);
    round(&mut ramp, &mut rampn, &mut psp, &mut town);
    ramp.name_payment(&rampn, &psp, &cb_fay, &fay_cafe).unwrap();
    psp.decide(&cb_fay, Decision::Lost);
    {
        let mut others: Vec<&mut Node> = vec![&mut rampn, &mut cafe, &mut shop, &mut vic, &mut gus];
        ruled(&mut town, &mut fay, cafe_id, chargeback_subject(&cb_fay, &fay_cafe), Answer::No, &mut arbs, &mut others);
    }
    let gap = short(&ramp, &rampn, &psp).min(3_000);
    let cafe_left = ramp.cashouts.iter().filter(|c| c.business == cafe_id && c.amount == 2_500).map(|c| c.net - c.claimed).sum::<u64>();
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    let from_reserve: u64 = ev.iter().filter_map(|e| match e { CardEvent::FromReserve { chargeback, amount } if *chargeback == cb_fay => Some(*amount), _ => None }).sum();
    assert_eq!(from_reserve, 3_000 - gap, "{ev:?}");
    if gap > 0 {
        assert!(ev.contains(&CardEvent::Reversed { chargeback: cb_fay.clone(), source: ramp.credited(&rampn, &psp, &caps[1]).unwrap().unwrap(), amount: gap, scam: false }), "{ev:?}");
        // Fay spent 2,500 of her 2,673 at the café, and kept 173: the café's
        // share is the rest of the gap after Fay's own.
        let (w, o) = taken(&ev, cafe_id);
        assert_eq!(w + o, (gap - gap * 173 / 2_673).min(cafe_left), "{ev:?}");
    }

    // The shop, ruled a scam, takes one more payment and cashes it out:
    // it nets against what it owes.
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
    cash_out(&mut ramp, &mut rampn, &mut shop, 2_500);
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    assert!(ev.contains(&CardEvent::Withheld { business: shop_id, amount: owed.min(2_475) }), "{ev:?}");
    assert_eq!(ramp.businesses[&shop_id].owed, owed - owed.min(2_475));

    // In time everyone is paid what they're due, and the ramp's account
    // covers what it owes.
    for _ in 0..8 {
        let mut all: Vec<&mut Node> = vec![&mut rampn];
        next_epoch(&mut town, &mut all);
        round(&mut ramp, &mut rampn, &mut psp, &mut town);
    }
    assert_eq!(ramp.cashouts.iter().map(|c| c.due).sum::<u64>(), 0);
    assert_eq!(short(&ramp, &rampn, &psp), 0, "the ramp's account covers its credit");
    let _ = std::fs::remove_dir_all(&dir);
}

/// What a business was withheld (or owes) in these events.
fn ramp_events_sum(ev: &[CardEvent], who: Hash, withheld: bool) -> u64 {
    ev.iter()
        .filter_map(|e| match e {
            CardEvent::Withheld { business, amount } if *business == who && withheld => Some(*amount),
            CardEvent::Owed { business, amount } if *business == who && !withheld => Some(*amount),
            _ => None,
        })
        .sum()
}

#[test]
fn reversed_money_is_withheld_when_cashed_out() {
    // No reserve: a lost chargeback is all reversed, before the café has
    // cashed out what the visitor paid it. When it does, it's withheld.
    let dir = std::env::temp_dir().join(format!("pave-ramp-withheld-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut town = Node::init_town(&dir.join("town"), "test").unwrap();
    let mut rampn = join(&mut town, "ramp", &dir, &[]);
    let mut cafe = join(&mut town, "cafe", &dir, &[]);
    let mut vic = join(&mut town, "vic", &dir, &[]);
    let treasury = rampn.receive().unwrap();
    let mut terms = CardTerms::new("Pine dollars", 1_000_000);
    terms.reserve_bps = 0;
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
    let root = ramp.credited(&rampn, &psp, &cap).unwrap().unwrap();
    assert!(ev.contains(&CardEvent::Reversed { chargeback: cb, source: root, amount: 1_000, scam: false }), "{ev:?}");
    meet(&mut cafe, &mut rampn);
    cash_out(&mut ramp, &mut rampn, &mut cafe, 990);
    let c = ramp.cashouts.last().unwrap();
    // 990 less the 1% fee (9, rounded down): all of it from the reversed top-up.
    assert_eq!((c.business, c.net, c.withheld, c.due), (cafe_id, 981, 981, 0));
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
    let src = |claims: &[(Hash, u64)]| claims.iter().copied().collect::<std::collections::BTreeMap<_, _>>();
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
