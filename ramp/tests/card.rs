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
    let mut ramp = CardRamp::open(&mut town, &mut rampn, CardTerms::new("Pine dollars, by card", 10_000_000), treasury, &state).unwrap();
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
    // captured, less the 2% reserve and the 1% fee.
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
    // 10,000 less 200 reserve is 9,800 minted, less 98 to the treasury;
    // fees round down (980 less 9).
    assert_eq!((held(&vic), held(&fay), held(&gus)), (9_702, 2_911, 971));

    // Dinner. Vic pays the café 3,000 and the shop 5,000, for goods the shop
    // never hands over. Fay pays the café 2,500. Gus pays the shop 900.
    let payment = |from: &mut Node, to: &mut Node, amount: u64| {
        meet(from, to);
        let inv = to.invoice_in(schema, amount, Hash([7; 32])).unwrap();
        let rec = pay_record(from, to, &inv);
        let ack = to.take_payment(&rec).unwrap();
        from.confirm(&rec, &ack).unwrap();
        rec.output(0)
    };
    let to_cafe = payment(&mut vic, &mut cafe, 3_000);
    let scam = payment(&mut vic, &mut shop, 5_000);
    let fay_cafe = payment(&mut fay, &mut cafe, 2_500);
    payment(&mut gus, &mut shop, 900);
    let _ = (to_cafe, fay_cafe);

    // Both cash out everything that night. Each coin's fee goes to the
    // treasury, and nothing is paid to a new account until the next epoch.
    meet(&mut cafe, &mut rampn);
    meet(&mut shop, &mut rampn);
    for amount in [3_000, 2_500] {
        cash_out(&mut ramp, &mut rampn, &mut cafe, amount);
    }
    for amount in [5_000, 900] {
        cash_out(&mut ramp, &mut rampn, &mut shop, amount);
    }
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    assert!(!ev.iter().any(|e| matches!(e, CardEvent::PaidOut { .. })), "a new account waits: {ev:?}");

    // The ramp stops and starts again from what it sealed.
    drop(ramp);
    let mut ramp = CardRamp::load(&state).unwrap();
    assert!(round(&mut ramp, &mut rampn, &mut psp, &mut town).iter().all(|e| !matches!(e, CardEvent::Credited(_))), "credited once, across a restart");

    // Next epoch: each business is paid its new-business allowance, 2,000.
    let mut everyone: Vec<&mut Node> = vec![&mut rampn, &mut cafe, &mut shop, &mut vic, &mut fay, &mut gus];
    next_epoch(&mut town, &mut everyone);
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    assert!(ev.contains(&CardEvent::PaidOut { business: cafe_id, amount: 2_000 }) && ev.contains(&CardEvent::PaidOut { business: shop_id, amount: 2_000 }), "{ev:?}");
    assert_eq!((psp.paid("cafe-acct"), psp.paid("shop-acct")), (2_000, 2_000));

    // Gus disputes 150 of his top-up, though he had his dinner: friendly
    // fraud. The reserve (2% of every top-up) covers it, and nobody else
    // is touched.
    let cb_gus = psp.charge_back(&caps[2], 150);
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    assert!(ev.contains(&CardEvent::Answered(cb_gus.clone())) && psp.responses.iter().any(|(c, _)| *c == cb_gus), "answered with the ramp's records");
    psp.decide(&cb_gus, Decision::Lost);
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    assert!(ev.contains(&CardEvent::FromReserve { chargeback: cb_gus.clone(), amount: 150 }), "{ev:?}");
    assert!(!ev.iter().any(|e| matches!(e, CardEvent::Reversed { .. } | CardEvent::Withheld { .. } | CardEvent::Owed { .. })));

    // Vic charges back the 5,000 the shop took, names that payment, and
    // files a dispute about it against the shop.
    let cb_vic = psp.charge_back(&caps[0], 5_000);
    round(&mut ramp, &mut rampn, &mut psp, &mut town);
    assert!(ramp.name_payment(&rampn, &psp, &cb_vic, &fay_cafe).unwrap_err().contains("wasn't made from"), "only a payment from that top-up");
    ramp.name_payment(&rampn, &psp, &cb_vic, &scam).unwrap();
    let subject = chargeback_subject(&cb_vic, &scam);
    let d = vic.open_dispute(Filing::new(subject, QUESTION, true, 1, 0).against(shop_id)).unwrap();
    {
        let mut all: Vec<&mut Node> = vec![&mut vic, &mut shop, &mut rampn];
        all.extend(arbs.iter_mut());
        sync(&mut town, &mut all);
    }
    for a in arbs.iter_mut() {
        a.sync_with(&mut town);
        a.offer_to_arbitrate(d).unwrap();
        a.sync_with(&mut town);
    }
    // The network finds for Vic, but the ramp waits for the panel.
    psp.decide(&cb_vic, Decision::Lost);
    {
        let mut all: Vec<&mut Node> = vec![&mut rampn, &mut cafe, &mut shop, &mut vic, &mut fay, &mut gus];
        all.extend(arbs.iter_mut());
        next_epoch(&mut town, &mut all);
        next_epoch(&mut town, &mut all);
        sync(&mut town, &mut all);
    }
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    assert!(!ev.iter().any(|e| matches!(e, CardEvent::Reversed { .. })), "not before the panel rules: {ev:?}");
    let (ds, _) = vic.disputes();
    let drawn = ds[&d].panel.clone().unwrap()[0].1;
    let i = (0..arbs.len()).find(|i| arbs[*i].contractor() == Some(drawn)).unwrap();
    arbs[i].arbitrate(d, Answer::Yes).unwrap();
    arbs[i].sync_with(&mut town);
    // Ruled a scam; once past its appeal window, it's reversed.
    {
        let mut all: Vec<&mut Node> = vec![&mut rampn, &mut cafe, &mut shop, &mut vic, &mut fay, &mut gus];
        all.extend(arbs.iter_mut());
        for _ in 0..3 {
            next_epoch(&mut town, &mut all);
        }
        sync(&mut town, &mut all);
    }
    // Meanwhile the café and shop have been paid what their allowances let them.
    let paid_before = (psp.paid("cafe-acct"), psp.paid("shop-acct"));
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    assert!(ev.contains(&CardEvent::Reversed { chargeback: cb_vic.clone(), source: scam, amount: 5_000, scam: true }), "{ev:?}");
    // The shop's cash-out of that 5,000 (4,950 after the fee) is taken
    // back: what's still due is withheld, and what was paid out is owed.
    let at = ev.iter().position(|e| matches!(e, CardEvent::Reversed { .. })).unwrap();
    let (withheld, owed) = (ramp_events_sum(&ev[..at], shop_id, true), ramp_events_sum(&ev[..at], shop_id, false));
    assert_eq!((withheld, owed), (4_950 - 4_000, 4_000), "the shop was paid 4,000 of it in two epochs: {ev:?}");
    // What it owes is netted from what else it's due: Gus's honest 900.
    assert!(ev[at..].contains(&CardEvent::Withheld { business: shop_id, amount: 891 }), "{ev:?}");
    assert!(!ev.iter().any(|e| matches!(e, CardEvent::Withheld { business, .. } | CardEvent::Owed { business, .. } if *business == cafe_id)), "the café Vic paid honestly isn't touched");
    let _ = paid_before;

    // Fay disputes her whole top-up after eating: friendly fraud, more than
    // the reserve has left. The reserve covers what it can, and the rest is
    // shared pro rata by whoever her top-up reached: the café, and Fay's
    // own change.
    let cb_fay = psp.charge_back(&caps[1], 3_000);
    round(&mut ramp, &mut rampn, &mut psp, &mut town);
    psp.decide(&cb_fay, Decision::Lost);
    let short = ramp.obligations(&rampn) - psp.balance().unwrap();
    assert!(short > 0 && short < 3_000, "the reserve can't cover it all: {short}");
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    assert!(ev.contains(&CardEvent::FromReserve { chargeback: cb_fay.clone(), amount: 3_000 - short as u64 }), "{ev:?}");
    assert!(ev.iter().any(|e| matches!(e, CardEvent::Reversed { chargeback, scam: false, amount, .. } if *chargeback == cb_fay && *amount == short as u64)), "{ev:?}");
    let cafe_share: u64 = ev.iter().filter_map(|e| match e { CardEvent::Withheld { business, amount } | CardEvent::Owed { business, amount } if *business == cafe_id => Some(*amount), _ => None }).sum();
    // Fay spent 2,500 of her 2,911 at the café: its share is that part.
    assert_eq!(cafe_share, (short as u64 * 2_500).div_ceil(2_911).min(2_475), "{ev:?}");

    // The shop, ruled a scam, gets one more payment and cashes it out: it
    // nets against what it owes.
    for n in [&mut rampn, &mut shop] {
        refill(&mut town, n);
    }
    let mut late = join(&mut town, "late", &dir, &[]);
    let (claim, c) = late.deposit_claim(&schema).unwrap();
    psp.top_up(2_000, c.0);
    ramp.claim(c, claim).unwrap();
    round(&mut ramp, &mut rampn, &mut psp, &mut town);
    meet(&mut late, &mut rampn);
    payment(&mut late, &mut shop, 1_000);
    meet(&mut shop, &mut rampn);
    assert_eq!(ramp.businesses[&shop_id].owed, 4_000 - 891);
    cash_out(&mut ramp, &mut rampn, &mut shop, 1_000);
    let ev = round(&mut ramp, &mut rampn, &mut psp, &mut town);
    assert!(ev.contains(&CardEvent::Withheld { business: shop_id, amount: 990 }), "{ev:?}");
    assert_eq!(ramp.businesses[&shop_id].owed, 4_000 - 891 - 990, "still owed, if it ever takes more");

    // Everyone is paid what they're due in time, and the ramp's account
    // covers everything it owes.
    for _ in 0..4 {
        let mut all: Vec<&mut Node> = vec![&mut rampn];
        next_epoch(&mut town, &mut all);
        round(&mut ramp, &mut rampn, &mut psp, &mut town);
    }
    assert_eq!(ramp.cashouts.iter().map(|c| c.due).sum::<u64>(), 0);
    // The café was paid all it cashed out, less the fees, before Fay's
    // chargeback: its share of it is owed, from its next payouts. The
    // shop: the 4,000 paid before the ruling.
    assert_eq!(psp.paid("cafe-acct"), 2_970 + 2_475);
    assert_eq!(ramp.businesses[&cafe_id].owed, cafe_share);
    assert_eq!(psp.paid("shop-acct"), 4_000);
    assert!(ramp.obligations(&rampn) <= psp.balance().unwrap(), "{} owed, {} held", ramp.obligations(&rampn), psp.balance().unwrap());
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
