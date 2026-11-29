//! A visitor's three days in a town on pave (docs/walkthroughs.md, "A
//! visitor with a three-day transit pass"), told as it runs: one card
//! payment for a pass and spending money, rides on buses that check the
//! pass offline, a café and a dinner from certified merchants, and what's
//! left when he goes home. Then the businesses' side: cashing out, and a
//! patronage refund.
//!
//!     cargo run -p pave-ramp --example three_days
//!
//! Amounts are cents of test credit.

use pave_board::node::{Node, PendingJoin};
use pave_board::pay::Invoice;
use pave_board::transit::{Agency, PassTerms};
use pave_kernel::hash::Hash;
use pave_ramp::card::{cashout_bytes, register_bytes, trade, CardEvent, CardRamp, CardTerms, SimPsp};

fn say(s: &str) {
    println!("\n\x1b[1m{s}\x1b[0m");
}

fn see(who: &str, s: &str) {
    println!("  {who:>12}: {s}");
}

fn join(town: &mut Node, name: &str, dir: &std::path::Path) -> Node {
    let (pending, req) = PendingJoin::generate();
    let e = town.enroll(&req, "hardware", &[]).unwrap();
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

/// The payer's side of a payment the payee has judged, up to the signed record.
fn pay_record(payer: &mut Node, payee: &mut Node, inv: &Invoice) -> pave_kernel::Record {
    meet(payer, payee);
    payer.check_invoice(inv).unwrap();
    let offer = payer.offer(inv).unwrap();
    let lacks = payee.lacks(&offer);
    let p = payer.propose(&offer, &lacks, &pave_protocol::cheat_list(&payer.view)).unwrap();
    assert_eq!(payee.judge(&p), pave_board::pay::PayVerdict::Accept);
    payer.pay_invoice(inv, offer.state).unwrap()
}

fn pay(payer: &mut Node, payee: &mut Node, inv: &Invoice) {
    let rec = pay_record(payer, payee, inv);
    let ack = payee.take_payment(&rec).unwrap();
    payer.confirm(&rec, &ack).unwrap();
}

fn dollars(c: u64) -> String {
    format!("${}.{:02}", c / 100, c % 100)
}

fn main() {
    let dir = std::env::temp_dir().join(format!("pave-three-days-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut town = Node::init_town(&dir.join("town"), "Pine").unwrap();

    say("The town: a card ramp, a transit agency, a café and a restaurant");
    let mut rampn = join(&mut town, "ramp", &dir);
    let treasury = rampn.receive().unwrap();
    let mut terms = CardTerms::new("Pine dollars", 100_000_000);
    terms.enrollment_fee = 200;
    terms.refund_period = 3;
    let mut ramp = CardRamp::open(&mut town, &mut rampn, terms, treasury, &dir.join("card.state")).unwrap();
    meet(&mut rampn, &mut town);
    let schema = ramp.info.schema;
    let mut psp = SimPsp::new();
    let mut agency = join(&mut town, "agency", &dir);
    let pass_key = agency.receive().unwrap();
    let passes = town.issue_pass_budget("Pine transit passes", 10_000, pass_key).unwrap();
    meet(&mut agency, &mut town);
    let mut books = Agency::default();
    let mut cafe = join(&mut town, "cafe", &dir);
    let mut diner = join(&mut town, "diner", &dir);
    for (b, licence, acct) in [(&mut agency, "TA-0001", "agency-acct"), (&mut cafe, "BIZ-2209", "cafe-acct"), (&mut diner, "BIZ-4471", "diner-acct")] {
        let req = b.merchant_request(licence, 8).unwrap();
        town.certify_merchant(&req, 1_000, 8).unwrap();
        b.take_merchant_tickets(town.answer_merchant(&req).unwrap());
        let t = trade(b, &register_bytes(&schema, acct)).unwrap();
        ramp.register(&rampn, &t, acct, rampn.epoch()).unwrap();
        see("registrar", &format!("certified {licence}, payouts to {acct}"));
    }
    let mut buses: Vec<Node> = (0..2).map(|i| join(&mut town, &format!("bus{i}"), &dir)).collect();
    see("agency", "two buses with readers, synced at the depot");

    say("Friday: Ben lands, gets the wallet, and buys a three-day pass with $50 to spend");
    let mut ben = join(&mut town, "ben", &dir);
    let (claim, c) = ben.deposit_claim(&schema).unwrap();
    psp.top_up_with("ben's visa", 7_700, c.0);
    ramp.claim(c, claim).unwrap();
    let (ds, e) = (rampn.disputes().0, rampn.epoch());
    let ev = ramp.tick(&mut rampn, &mut psp, &ds, e).unwrap();
    assert!(ev.iter().any(|e| matches!(e, CardEvent::Credited(_))));
    meet(&mut ben, &mut rampn);
    let held = |n: &Node| n.my_coins_in(&schema).iter().map(|c| c.amount).sum::<u64>();
    see("ben", &format!("paid {} on his card; balance {} (a {} joining fee, once)", dollars(7_700), dollars(held(&ben)), dollars(200)));
    let t0 = 1_900_000_000_000u64;
    let hour = 3_600_000u64;
    let pass_terms = PassTerms { kind: "3-day".into(), from_ms: t0, until_ms: t0 + 72 * hour, nonce: [7; 16] };
    let inv = agency.merchant_invoice(Some(schema), 2_500, Hash([1; 32])).unwrap();
    see("ben", &format!("\"Pay {} to {}\"", dollars(inv.amount), ben.merchant_of(&inv).unwrap()));
    pay(&mut ben, &mut agency, &inv);
    let to = ben.receive().unwrap();
    let serial = agency.issue_pass(&passes, &mut books, to, pass_terms.clone()).unwrap().output(0);
    meet(&mut ben, &mut agency);
    see("ben", &format!("pass valid for 72 hours; balance {}", dollars(held(&ben))));

    say("Rides: he taps on two buses, with no signal on either");
    for (i, bus) in buses.iter_mut().enumerate() {
        let reader = bus.receive().unwrap();
        let at = t0 + (i as u64 + 1) * 2 * hour;
        let name = format!("bus {}", i + 7);
        let ride = ben.ride(&ben.pass_now(&passes, &serial).unwrap(), &pass_terms, &reader, &name, at).unwrap();
        bus.check_ride(&passes, &ride, &books.revoked, &name, at).unwrap();
        see(&name, "green: a pass of the agency's, valid now, not seen ridden");
    }

    say("Coffee and dinner, from the same balance");
    let inv = cafe.merchant_invoice(Some(schema), 450, Hash([2; 32])).unwrap();
    see("ben", &format!("\"Pay {} to {}\"", dollars(450), ben.merchant_of(&inv).unwrap()));
    pay(&mut ben, &mut cafe, &inv);
    let inv = diner.merchant_invoice(Some(schema), 3_800, Hash([3; 32])).unwrap();
    see("ben", &format!("\"Pay {} to {}\"", dollars(3_800), ben.merchant_of(&inv).unwrap()));
    pay(&mut ben, &mut diner, &inv);

    say("A pie to take home, paid by card at checkout: one card payment, one purchase");
    let inv = diner.merchant_invoice(Some(schema), 1_200, Hash([5; 32])).unwrap();
    meet(&mut ben, &mut rampn);
    let (claim, c) = ben.purchase_claim(&schema, &inv).unwrap();
    let charged = ramp.purchase_quote("ben's visa", inv.amount);
    psp.top_up_with("ben's visa", charged, c.0);
    ramp.claim_purchase(c, claim).unwrap();
    let before = held(&ben);
    let (ds, e) = (rampn.disputes().0, rampn.epoch());
    let payment = ramp.tick(&mut rampn, &mut psp, &ds, e).unwrap().into_iter().find_map(|e| match e { CardEvent::Purchased { payment, .. } => Some(payment), _ => None }).unwrap();
    meet(&mut diner, &mut rampn);
    diner.take_payment(&rampn.view.creator(&payment).cloned().unwrap()).unwrap();
    see("ben", &format!("\"Pay {} to {}\": his card is charged {}, with the reserve and the card's fee", dollars(1_200), ben.merchant_of(&inv).unwrap(), dollars(charged)));
    see("diner", &format!("paid {} by the ramp at once; Ben's balance stays {}", dollars(1_200), dollars(before)));
    assert_eq!(held(&ben), before);

    say("Sunday brunch: his change is too deep to pass on, so his wallet swaps it first");
    let inv = cafe.merchant_invoice(Some(schema), 300, Hash([4; 32])).unwrap();
    meet(&mut ben, &mut cafe);
    ben.check_invoice(&inv).unwrap();
    let offer = ben.offer(&inv).unwrap();
    let lacks = cafe.lacks(&offer);
    let p = ben.propose(&offer, &lacks, &pave_protocol::cheat_list(&ben.view)).unwrap();
    if let pave_board::pay::PayVerdict::Refuse(why) = cafe.judge(&p) {
        see("café", &format!("can't take that coin yet ({why}): it's been through too many hands"));
        let amount = held(&ben);
        meet(&mut ben, &mut rampn);
        let coin = ben.my_coins_in(&schema)[0].clone();
        ramp.swap_check(&rampn, &coin.state, &coin.holder).unwrap();
        let swap = ramp.swap_invoice(&mut rampn, amount).unwrap();
        let rec = pay_record(&mut ben, &mut rampn, &swap);
        let to = ben.receive().unwrap();
        let (ack, _) = ramp.swap(&mut rampn, &rec, to).unwrap();
        ben.confirm(&rec, &ack).unwrap();
        meet(&mut ben, &mut rampn);
        see("ben", &format!("wallet swapped {} for a fresh coin, online, in a moment", dollars(amount)));
    }
    pay(&mut ben, &mut cafe, &inv);
    see("ben", &format!("\"Pay {} to {}\"", dollars(300), ben.merchant_of(&inv).unwrap()));

    say("Monday: Ben goes home");
    see("ben", &format!("{} left: it stays town credit, and expires unspent if he never comes back", dollars(held(&ben))));

    say("The businesses cash out that night");
    let epoch = rampn.epoch();
    for (b, amounts) in [(&mut agency, vec![2_500]), (&mut cafe, vec![450, 300]), (&mut diner, vec![3_800, 1_200])] {
        meet(b, &mut rampn);
        for amount in amounts {
            let t = trade(b, &cashout_bytes(&schema, amount, epoch)).unwrap();
            let inv = ramp.request_cashout(&mut rampn, &t, amount, epoch).unwrap();
            let rec = pay_record(b, &mut rampn, &inv);
            let (ack, _) = ramp.take_cashout(&mut rampn, &psp, &rec, epoch).unwrap();
            b.confirm(&rec, &ack).unwrap();
        }
    }
    for _ in 0..3 {
        town.roll_epoch(Default::default(), Default::default()).unwrap();
        let hints = pave_protocol::gossip::hints(&town.view, &town.know, &town.carries());
        pave_protocol::gossip::absorb_hints(&mut rampn.know, &hints);
        let wants = pave_protocol::gossip::wants(&rampn.view, &rampn.know, &rampn.carries(), &rampn.watch());
        let proofs = pave_protocol::gossip::serve(&town.view, &town.know, &town.carries(), &wants);
        pave_protocol::gossip::absorb(&mut rampn.view, &mut rampn.know, proofs);
        let (ds, ep) = (rampn.disputes().0, rampn.epoch());
        for e in ramp.tick(&mut rampn, &mut psp, &ds, ep).unwrap() {
            match e {
                CardEvent::PaidOut { amount, .. } => see("provider", &format!("paid out {}", dollars(amount))),
                CardEvent::Patronage { amount, .. } => see("provider", &format!("patronage refund {}", dollars(amount))),
                _ => {}
            }
        }
    }
    for acct in ["agency-acct", "cafe-acct", "diner-acct"] {
        see(acct, &format!("received {}", dollars(psp.paid(acct))));
    }
    let _ = std::fs::remove_dir_all(&dir);
}
