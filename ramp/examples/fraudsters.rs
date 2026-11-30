//! Fraudsters in a town on pave (docs/walkthroughs.md, "Fraudster
//! paths"): each path runs end to end against the card ramp, the
//! certified merchants and the transit passes, and says where it was
//! caught, by what, and who paid. Each runs in a town of its own, with the
//! default terms, so the amounts are its own.
//!
//!     cargo run -p pave-ramp --example fraudsters
//!
//! Amounts are cents of test credit. `ramp/tests/fraud.rs` runs the same
//! paths, quietly, so a check broken anywhere along one fails a test.

use pave_board::node::{Node, PendingJoin};
use pave_board::pay::{Invoice, PayVerdict};
use pave_board::transit::{Agency, PassTerms};
use pave_kernel::hash::Hash;
use pave_protocol::gossip;
use pave_ramp::card::{bond_reference, cap_bytes, cashout_bytes, contest_bytes, register_bytes, rekey_bytes, rekey_reference, resolution_bytes, spend_claim, trade, Board, CardEvent, CardRamp, CardTerms, Decision, Resolution, SimPsp};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};

static LOUD: AtomicBool = AtomicBool::new(true);

fn say(s: &str) {
    if LOUD.load(Ordering::Relaxed) {
        println!("\n\x1b[1m{s}\x1b[0m");
    }
}

fn see(who: &str, s: &str) {
    if LOUD.load(Ordering::Relaxed) {
        println!("  {who:>12}: {s}");
    }
}

fn dollars(c: u64) -> String {
    format!("${}.{:02}", c / 100, c % 100)
}

/// What a path came to: where it was caught, by what, and who paid.
pub struct Outcome {
    pub attack: &'static str,
    pub caught: String,
    pub cost: String,
    pub rows: &'static str,
}

fn outcome(attack: &'static str, caught: String, cost: String, rows: &'static str) -> Outcome {
    see("caught", &caught);
    see("cost", &cost);
    Outcome { attack, caught, cost, rows }
}

fn meet(a: &mut Node, b: &mut Node) {
    let (ba, bb) = (a.bundle_for(&b.have()), b.bundle_for(&a.have()));
    b.absorb_bundle(&ba);
    a.absorb_bundle(&bb);
    a.outbox.clear();
    b.outbox.clear();
}

/// The payee's verdict on paying `inv` from the payer's first coin that
/// covers it.
fn verdict(payer: &mut Node, payee: &mut Node, inv: &Invoice) -> PayVerdict {
    payer.check_invoice(inv).unwrap();
    let offer = payer.offer(inv).unwrap();
    let lacks = payee.lacks(&offer);
    let Ok(p) = payer.propose(&offer, &lacks) else { return PayVerdict::Refuse("nothing to offer".into()) };
    payee.judge(&p)
}

/// The payer's side of an accepted payment, up to the signed record.
fn pay_record(payer: &mut Node, payee: &mut Node, inv: &Invoice) -> pave_kernel::Record {
    assert_eq!(verdict(payer, payee, inv), PayVerdict::Accept);
    let offer = payer.offer(inv).unwrap();
    payer.pay_invoice(inv, offer.state).unwrap()
}

fn pay(payer: &mut Node, payee: &mut Node, inv: &Invoice) -> Hash {
    let rec = pay_record(payer, payee, inv);
    let ack = payee.take_payment(&rec).unwrap();
    payer.confirm(&rec, &ack).unwrap();
    rec.output(0)
}

fn refused(v: PayVerdict) -> String {
    match v {
        PayVerdict::Refuse(e) => e,
        v => panic!("accepted: {v:?}"),
    }
}

/// How a business's share of a chargeback was paid, as the ramp booked
/// it: (covered by the reserve, from its bond, withheld, owed).
fn share(ramp: &CardRamp, chargeback: &str, who: Hash) -> (u64, u64, u64, u64) {
    ramp.shares.iter().filter(|s| s.chargeback == chargeback && s.business == who).fold((0, 0, 0, 0), |a, s| (a.0 + s.covered, a.1 + s.bonded, a.2 + s.withheld, a.3 + s.owed))
}

/// A town with a card ramp on the default terms.
struct Town {
    dir: std::path::PathBuf,
    town: Node,
    rampn: Node,
    ramp: CardRamp,
    psp: SimPsp,
    schema: Hash,
}

impl Town {
    fn new(name: &str) -> Town {
        let dir = std::env::temp_dir().join(format!("pave-fraud-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut town = Node::init_town(&dir.join("town"), "Pine").unwrap();
        let mut rampn = join(&mut town, "ramp", &dir, &[]);
        let treasury = rampn.receive().unwrap();
        let ramp = CardRamp::open(&mut town, &mut rampn, CardTerms::new("Pine dollars", 100_000_000), treasury, &dir.join("card.state")).unwrap();
        meet(&mut rampn, &mut town);
        let schema = ramp.info.schema;
        Town { dir, town, rampn, ramp, psp: SimPsp::new(), schema }
    }

    fn join(&mut self, name: &str) -> Node {
        join(&mut self.town, name, &self.dir, &[])
    }

    /// A business, its payout account registered under its trade key.
    fn business(&mut self, name: &str, account: &str) -> (Node, Hash) {
        let mut b = self.join(name);
        let t = trade(&mut b, &register_bytes(&self.schema, account)).unwrap();
        let id = self.ramp.register(&self.rampn, &t, account, self.rampn.epoch()).unwrap();
        (b, id)
    }

    /// A card top-up, credited: the capture's id.
    fn top_up(&mut self, who: &mut Node, card: &str, amount: u64) -> String {
        let (claim, c) = who.deposit_claim(&self.schema).unwrap();
        let cap = self.psp.top_up_with(card, amount, c.0);
        self.ramp.claim(c, claim).unwrap();
        self.round();
        meet(who, &mut self.rampn);
        cap
    }

    fn held(&self, n: &Node) -> u64 {
        n.my_coins_in(&self.schema).iter().map(|c| c.amount).sum()
    }

    fn round(&mut self) -> Vec<CardEvent> {
        self.rampn.sync_with(&mut self.town);
        let (ds, e) = (self.rampn.disputes().0, self.rampn.epoch());
        self.ramp.tick(&mut self.rampn, &mut self.psp, &ds, e).unwrap()
    }

    /// The next epoch, heard by the ramp and `others`, who fetch tickets.
    fn epoch(&mut self, others: &mut [&mut Node]) {
        self.town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
        let town = &mut self.town;
        let mut all: Vec<&mut Node> = vec![&mut self.rampn];
        all.extend(others.iter_mut().map(|n| &mut **n));
        for p in all {
            let hints = gossip::hints(&town.view, &town.know, &town.carries());
            gossip::absorb_hints(&mut p.know, &hints);
            let wants = gossip::wants(&p.view, &p.know, &p.carries(), &p.watch());
            let proofs = gossip::serve(&town.view, &town.know, &town.carries(), &wants);
            gossip::absorb(&mut p.view, &mut p.know, proofs);
            // A double spend closed its class's access group: honest
            // members rejoin, answering the challenge, as in Briolette.
            if p.must_rejoin() {
                let groups = vec![p.town.classes[&p.class].group_public_key.clone()];
                let (pending, r) = p.access_rejoin(&town.challenges_for(&groups)).unwrap();
                let (reply, group) = town.answer_access_rejoin(&r).unwrap();
                p.finish_access_rejoin(pending, &reply, &group).unwrap();
            }
            let t = town.answer_refill(&p.refill_request(&town.refill_terms().unwrap(), 16).unwrap()).unwrap();
            p.take_tickets(t);
        }
    }

    /// A payment of `amount` in the ramp's credit, met in person.
    fn payment(&mut self, from: &mut Node, to: &mut Node, amount: u64, memo: u8) -> Hash {
        meet(from, to);
        let inv = to.invoice_in(self.schema, amount, Hash([memo; 32])).unwrap();
        pay(from, to, &inv)
    }

    /// A business cashes out one of its coins.
    fn cash_out(&mut self, biz: &mut Node, amount: u64) -> Vec<CardEvent> {
        meet(biz, &mut self.rampn);
        let epoch = self.rampn.epoch();
        let t = trade(biz, &cashout_bytes(&self.schema, amount, epoch)).unwrap();
        let inv = self.ramp.request_cashout(&mut self.rampn, &t, amount, epoch).unwrap();
        let rec = pay_record(biz, &mut self.rampn, &inv);
        let (ack, ev) = self.ramp.take_cashout(&mut self.rampn, &self.psp, &rec, epoch).unwrap();
        biz.confirm(&rec, &ack).unwrap();
        ev
    }

    /// A chargeback the cardholder wins, answered and then decided: its
    /// id, and what the ramp did about it.
    fn lost_chargeback(&mut self, capture: &str, amount: u64) -> (String, Vec<CardEvent>) {
        let cb = self.psp.charge_back(capture, amount);
        let mut ev = self.round();
        self.psp.decide(&cb, Decision::Lost);
        ev.extend(self.round());
        (cb, ev)
    }
}

impl Drop for Town {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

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

/// A thief tops up with a stolen card and cashes the credit out through a
/// business of its own. The cardholder's chargeback follows the credit to
/// the shell's cash-out; what the shell was paid before it landed is lost.
fn stolen_card() -> Outcome {
    say("1. A stolen card, cashed out through a shell business");
    let mut t = Town::new("stolen");
    let mut thief = t.join("thief");
    let (mut shell, shell_id) = t.business("shell", "shell-acct");
    let cap = t.top_up(&mut thief, "a stolen visa", 10_000);
    let credit = t.held(&thief);
    see("thief", &format!("tops up {} on a stolen card: {} of credit", dollars(10_000), dollars(credit)));
    t.payment(&mut thief, &mut shell, credit, 1);
    t.cash_out(&mut shell, credit);
    see("shell", &format!("\"sells\" the thief {} of nothing, and cashes it all out at once", dollars(credit)));
    assert!(!t.round().iter().any(|e| matches!(e, CardEvent::PaidOut { .. })), "a new account waits");
    see("ramp", "a new payout account waits an epoch; then the shell is paid its allowance each epoch");
    for _ in 0..2 {
        t.epoch(&mut [&mut shell, &mut thief]);
        t.round();
    }
    let paid = t.psp.paid("shell-acct");
    assert_eq!(paid, 2 * t.ramp.terms.allowance, "two epochs of a new business's allowance");
    // The card's owner sees the charge and disputes it.
    let (cb, _) = t.lost_chargeback(&cap, 10_000);
    let (c, b, w, o) = share(&t.ramp, &cb, shell_id);
    assert_eq!(b, 0, "no bond");
    assert!(w > 0 && c + o == paid, "what's due is withheld; what was paid out the shell owes, less coverage: {:?}", (c, b, w, o));
    assert_eq!(t.ramp.cashouts.iter().map(|c| c.due).sum::<u64>(), 0, "nothing more goes to the shell");
    see("cardholder", "disputes the charge two epochs later, and wins");
    see("ramp", &format!("traces it to the shell's cash-out: withholds the {} still due", dollars(w)));
    outcome(
        "A stolen card cashed out through a shell business",
        format!("when the cardholder's chargeback lands: traced to the shell's cash-out, and the {} still due withheld (allowance, new-account hold)", dollars(w)),
        format!("the reserve, {}: what the shell was paid before then, two epochs of a new business's allowance. The shell owes it, and its payout account is a bank account in someone's name", dollars(paid)),
        "RP19, RP21",
    )
}

/// A visitor has dinner and disputes the top-up: once with a business that
/// contests with a receipt, once with one that doesn't.
fn friendly_fraud() -> Outcome {
    say("2. Friendly fraud: a visitor has dinner, then disputes the card charge");
    let mut t = Town::new("friendly");
    let (mut diner, diner_id) = t.business("diner", "diner-acct");
    let (mut vic, mut fay) = (t.join("vic"), t.join("fay"));
    let cap_vic = t.top_up(&mut vic, "vic's card", 5_000);
    let cap_fay = t.top_up(&mut fay, "fay's card", 5_000);
    t.payment(&mut vic, &mut diner, 4_000, 1);
    t.payment(&mut fay, &mut diner, 4_000, 2);
    for _ in 0..2 {
        t.cash_out(&mut diner, 4_000);
    }
    t.epoch(&mut [&mut diner, &mut vic, &mut fay]);
    t.round();
    // Vic disputes; the diner contests with his receipt, and the network
    // finds for the diner.
    let cb = t.psp.charge_back(&cap_vic, 5_000);
    t.round();
    let receipt = b"table 4, two dinners, signed slip".to_vec();
    let sig = trade(&mut diner, &contest_bytes(&t.schema, &cb, &receipt)).unwrap();
    t.ramp.contest(&t.rampn, &mut t.psp, &sig, &cb, &receipt).unwrap();
    t.psp.decide(&cb, Decision::Won);
    t.round();
    assert_eq!(share(&t.ramp, &cb, diner_id), (0, 0, 0, 0));
    see("vic", "disputes his top-up; the diner sends its receipt through the ramp, and the network finds for it");
    // Fay disputes and wins at the network anyway.
    let (cb, _) = t.lost_chargeback(&cap_fay, 5_000);
    let (c, b, w, o) = share(&t.ramp, &cb, diner_id);
    assert!(c > 0 && c + b + w + o == 3_960, "her 4,000 at the diner, after the fee: {:?}", (c, b, w, o));
    assert_eq!(c, t.ramp.terms.coverage_bps as u64 * 7_920 / 10_000, "the diner's coverage: 1% of what it cashed out");
    see("fay", "disputes hers; the network finds for her");
    see("ramp", &format!("traces it to the diner: its coverage, {}, from the reserve; {} from what it's due", dollars(c), dollars(b + w + o)));
    outcome(
        "Friendly fraud: a visitor eats, then charges back",
        "at the network, when the business's receipt goes with the ramp's records; if the network finds for the visitor anyway, deterministically, by tracing to the businesses the top-up reached".into(),
        format!("won: nothing. Lost: the reserve {} (the diner's earned coverage, 1% of what it cashed out), the diner {}, which it can dispute so the reserve takes it on", dollars(c), dollars(b + w + o)),
        "RP19",
    )
}

/// A certified tour shop takes a visitor's money for a tour that never
/// runs, and tries to pass it on before the chargeback: whole, in pieces,
/// and by swapping it fresh.
fn certified_scam() -> Outcome {
    say("3. A certified shop takes a visitor's money and tries to spend it on in town");
    let mut t = Town::new("certified");
    let (mut shop, shop_id) = t.business("tours", "tours-acct");
    let req = shop.merchant_request("TOUR-0099", 4).unwrap();
    t.town.certify_merchant(&req, 500, 4).unwrap();
    let tickets = t.town.answer_merchant(&req).unwrap();
    shop.take_merchant_tickets(tickets);
    see("registrar", "certified TOUR-0099: takings of over $5.00 go out by cash-out, not on");
    let mut vic = t.join("vic");
    let cap = t.top_up(&mut vic, "vic's card", 3_000);
    let inv = shop.merchant_invoice(Some(t.schema), 2_500, Hash([1; 32])).unwrap();
    meet(&mut vic, &mut shop);
    pay(&mut vic, &mut shop, &inv);
    see("vic", &format!("pays {} to {} for a boat tour that never sails", dollars(2_500), vic.merchant_of(&inv).unwrap()));
    let mut fence = t.join("fence");
    meet(&mut shop, &mut fence);
    let whole = fence.invoice_in(t.schema, 2_500, Hash([2; 32])).unwrap();
    let why = refused(verdict(&mut shop, &mut fence, &whole));
    assert!(why.contains("OverRespend"), "{why}");
    let piece = fence.invoice_in(t.schema, 400, Hash([3; 32])).unwrap();
    let why_piece = refused(verdict(&mut shop, &mut fence, &piece));
    assert!(why_piece.contains("OverRespend"), "{why_piece}");
    see("fence", "refuses it, and a $4.00 piece of it: over the shop's respend limit, offline");
    meet(&mut shop, &mut t.rampn);
    let coin = shop.my_coins_in(&t.schema)[0].clone();
    let no_swap = t.ramp.swap_check(&t.rampn, &coin.state, &coin.holder).unwrap_err();
    assert!(no_swap.contains("cash-out"));
    see("ramp", "won't swap it for a fresh coin either: it goes out by cash-out");
    t.cash_out(&mut shop, 2_500);
    let (cb, _) = t.lost_chargeback(&cap, 3_000);
    let (c, b, w, o) = share(&t.ramp, &cb, shop_id);
    assert_eq!((b, o, c + w), (0, 0, 2_475), "all of it caught before it was paid");
    assert_eq!(t.psp.paid("tours-acct"), 0);
    see("ramp", &format!("vic's chargeback lands before the new account is paid: {} withheld", dollars(w)));
    outcome(
        "A certified scam shop respends its takings in town",
        "offline, by the first wallet it tries to pay: the respend limit on its merchant tickets, across the coin's provenance, whole or split; and by the ramp's swap check".into(),
        format!("nothing paid out: {} withheld from what the shop was due (and {} from the reserve, under its coverage). The licence is bound to the shop's stable pseudonym, so it can't certify again", dollars(w), dollars(c)),
        "RP21, RP27, RP29",
    )
}

/// An uncertified shop does the same and pays an honest baker with the
/// money at once. The chargeback follows it to the baker's cash-out.
fn uncertified_scam() -> Outcome {
    say("4. An uncertified shop passes a visitor's money to an honest baker");
    let mut t = Town::new("uncertified");
    let mut shop = t.join("pop-up");
    let (mut baker, baker_id) = t.business("baker", "baker-acct");
    let sig = trade(&mut baker, &cap_bytes(&t.schema, 5_000)).unwrap();
    t.ramp.set_cap(&t.rampn, &sig, 5_000).unwrap();
    baker.set_exposure_cap(&t.schema, Some(5_000)).unwrap();
    see("baker", "takes up to $50.00 in one payment of card credit its payer was itself paid, and registers that cap");
    let mut gus = t.join("gus");
    t.top_up(&mut gus, "gus's card", 20_000);
    let mut vic = t.join("vic");
    let cap = t.top_up(&mut vic, "vic's card", 3_000);
    t.payment(&mut vic, &mut shop, 2_900, 1);
    see("vic", &format!("pays a pop-up stall {} for a tour that never runs", dollars(2_900)));
    let coin = shop.my_coins_in(&t.schema)[0].state;
    assert_eq!(shop.exposure(&t.schema, &coin), 2_900);
    t.payment(&mut shop, &mut baker, 2_900, 2);
    see("pop-up", &format!("orders {} of bread for its \"tour lunches\", pays at once, and is gone", dollars(2_900)));
    see("baker", &format!("its wallet shows all {} came to the pop-up as a payment: within its cap, so it takes it", dollars(2_900)));
    t.cash_out(&mut baker, 2_900);
    let (cb, ev) = t.lost_chargeback(&cap, 3_000);
    let s = t.ramp.shares.iter().find(|s| s.chargeback == cb && s.business == baker_id).cloned().unwrap();
    assert_eq!(s.covered + s.fair + s.paid(), 2_871, "the baker's cash-out, after the fee");
    assert!(s.fair > 0, "{s:?}");
    assert!(s.paid() > 0, "a young town's reserve covers only as far as it's free: {s:?}");
    see("ramp", &format!("vic's chargeback follows the money to the baker: {} from its coverage, {} in good faith, {} its own", dollars(s.covered), dollars(s.fair), dollars(s.paid())));
    // The pop-up, in the middle, is reported and held: the groups of the
    // tickets it asked for with that payment's are revoked from the next roll.
    let holds: Vec<_> = ev.iter().filter_map(|e| match e { CardEvent::Hold { record } => Some(record.clone()), _ => None }).collect();
    assert_eq!(holds.len(), 1, "{ev:?}");
    let held = t.town.hold(&holds[0]).unwrap().groups;
    assert!(!held.is_empty());
    let _ = &shop;
    see("town", "holds the pop-up: from the next epoch, the groups of the tickets it asked for with that payment's are revoked, until it comes forward and is cleared");
    outcome(
        "An uncertified scam shop passes visitors' money on to an honest business",
        "at the baker's door, which shows how much came to the payer as a payment and refuses more than its cap; at its cash-out, by the reversal; and the people in the middle are held: their linked ticket groups are revoked until they come forward".into(),
        format!("the reserve, in good faith, {} (and {} of the baker's coverage), as far as it was free; the baker {}. A town this young has little free in its reserve unless its treasury or an insurer funds it, which would have covered the baker in full", dollars(s.fair), dollars(s.covered), dollars(s.paid())),
        "RP20, RP27, RP33",
    )
}

/// A shell business tries to buy a higher allowance with a bond paid from
/// someone else's account.
fn kited_bond() -> Outcome {
    say("5. A bond paid from a stolen account, to raise a shell's allowance");
    let mut t = Town::new("kited");
    let (_shell, shell_id) = t.business("shell", "shell-acct");
    t.psp.bank_transfer("a stolen account", 50_000, bond_reference(&t.schema, &shell_id));
    let ev = t.round();
    assert!(ev.contains(&CardEvent::Returned { account: "a stolen account".into(), amount: 50_000 }), "{ev:?}");
    assert_eq!((t.ramp.businesses[&shell_id].bond, t.psp.paid("a stolen account")), (0, 50_000));
    let e = t.rampn.epoch() + t.ramp.terms.new_account_hold;
    assert_eq!(t.ramp.allowance(&shell_id, e), t.ramp.terms.allowance);
    see("ramp", &format!("a bond counts only from the business's own payout account: {} sent back", dollars(50_000)));
    outcome(
        "A bond paid from a stolen or kited account, to raise a shell's limits",
        "at once: a bond counts only from the business's own registered payout account".into(),
        format!("nothing: the transfer goes back where it came from, and the shell's allowance stays {} an epoch", dollars(t.ramp.terms.allowance)),
        "RP25",
    )
}

/// A thief copies a café's wallet and points its payouts at its own
/// account. The café notices and points them back.
fn stolen_key() -> Outcome {
    say("6. A café's wallet is copied, and its payouts redirected");
    let mut t = Town::new("stolen-key");
    let (mut cafe, cafe_id) = t.business("cafe", "cafe-acct");
    let mut vic = t.join("vic");
    t.top_up(&mut vic, "vic's card", 3_000);
    t.payment(&mut vic, &mut cafe, 2_000, 1);
    t.epoch(&mut [&mut cafe, &mut vic]);
    t.cash_out(&mut cafe, 2_000);
    let mut copy = Node::load(&t.dir.join("cafe")).unwrap();
    let sig = trade(&mut copy, &register_bytes(&t.schema, "thief-acct")).unwrap();
    let e = t.rampn.epoch();
    assert_eq!(t.ramp.register(&t.rampn, &sig, "thief-acct", e).unwrap(), cafe_id, "the copy signs as the café");
    see("thief", "copies the café's wallet and registers a new payout account for it");
    let ev = t.round();
    assert!(ev.contains(&CardEvent::Waiting { business: cafe_id, amount: 1_980 }), "a changed account waits: {ev:?}");
    see("ramp", "a changed payout account waits an epoch: the café's payout waits");
    // The café, on a new phone, replaces its trade key: its new wallet's
    // key asks to stand for it, and its bank sends a cent from the account
    // it had before the change.
    let mut phone = t.join("cafe-phone");
    let sig = trade(&mut phone, &rekey_bytes(&t.schema, &cafe_id)).unwrap();
    t.ramp.request_rekey(&t.rampn, &cafe_id, &sig).unwrap();
    let new = pave_board::board::contractor(&phone.trade_key().unwrap());
    t.psp.bank_transfer("cafe-acct", 1, rekey_reference(&t.schema, &cafe_id, &new));
    let ev = t.round();
    assert!(ev.contains(&CardEvent::Rekeyed { business: cafe_id, account: "cafe-acct".into() }), "{ev:?}");
    see("cafe", "on a new phone, replaces its trade key, confirmed by a cent from its own bank account");
    let sig = trade(&mut copy, &register_bytes(&t.schema, "thief2-acct")).unwrap();
    assert!(t.ramp.register(&t.rampn, &sig, "thief2-acct", e).unwrap_err().contains("replaced"));
    see("thief", "the copied key speaks for no one now");
    t.round();
    assert_eq!((t.psp.paid("thief-acct"), t.psp.paid("cafe-acct")), (0, 1_980));
    outcome(
        "A business's wallet is copied and its payouts redirected",
        "by the business: a changed payout account waits an epoch, and for `trailing` epochs after a change only the account before can confirm a replacement trade key, so the café takes its identity back and the copied key goes dead".into(),
        format!("nothing: the café is paid its {} to its own account. If it doesn't act within the window, the thief's account could replace the key instead", dollars(1_980)),
        "RP22",
    )
}

/// A visitor's wallet is copied before dinner and both copies spend the
/// same credit, offline, at two businesses that haven't heard of each
/// other's payment.
fn double_spend() -> Outcome {
    say("7. Two copies of a wallet spend the same credit offline");
    let mut t = Town::new("double");
    let (mut cafe, _) = t.business("cafe", "cafe-acct");
    let (mut diner, diner_id) = t.business("diner", "diner-acct");
    let mut vic = t.join("vic");
    t.top_up(&mut vic, "vic's card", 2_000);
    // A copy of the phone's storage as it is now.
    vic.save().unwrap();
    let mut copy = Node::load(&t.dir.join("vic")).unwrap();
    t.payment(&mut vic, &mut cafe, 1_500, 1);
    t.payment(&mut copy, &mut diner, 1_500, 2);
    see("vic", &format!("pays the café {}, and a copy of his phone pays the diner {} from the same coin", dollars(1_500), dollars(1_500)));
    see("both", "accept: neither has heard of the other's payment");
    t.cash_out(&mut cafe, 1_500);
    meet(&mut diner, &mut t.rampn);
    let epoch = t.rampn.epoch();
    let sig = trade(&mut diner, &cashout_bytes(&t.schema, 1_500, epoch)).unwrap();
    let inv = t.ramp.request_cashout(&mut t.rampn, &sig, 1_500, epoch).unwrap();
    let why = refused(verdict(&mut diner, &mut t.rampn, &inv));
    assert!(t.rampn.view.evidence().next().is_some(), "the two payments make evidence where they meet");
    see("ramp", &format!("the café cashed out first; the diner's coin is refused ({why}), and the two records are evidence"));
    // The evidence travels. Offline it stops the credential Vic double
    // spent under; his change sits under another, which still passes. At
    // the town's next roll the groups of the tickets he asked for with it
    // are revoked and his class is challenged: the café, hearing the epoch,
    // refuses his next payment, and Vic is evicted when he rejoins.
    meet(&mut cafe, &mut t.rampn);
    meet(&mut t.town, &mut t.rampn);
    t.epoch(&mut [&mut cafe]);
    let inv = cafe.invoice_in(t.schema, 100, Hash([3; 32])).unwrap();
    meet(&mut vic, &mut cafe);
    let again = refused(verdict(&mut vic, &mut cafe, &inv));
    see("cafe", &format!("refuses Vic's next payment, once the town's epoch revokes his linked groups ({again})"));
    let groups = vec![vic.town.classes[&vic.class].group_public_key.clone()];
    let (_, r) = vic.access_rejoin(&t.town.challenges_for(&groups)).unwrap();
    assert!(t.town.answer_access_rejoin(&r).unwrap_err().contains("evicted"));
    see("town", "evicts Vic's device when it rejoins: its answer to the challenge is the double spender's pseudonym");
    // The diner claims for the coin no one will take, and Vic's card pays.
    let coin = diner.my_coins_in(&t.schema)[0].state;
    let claim = spend_claim(&mut diner, &t.schema, &coin).unwrap();
    let ev = t.ramp.claim_double_spend(&mut t.rampn, &mut t.psp, &claim).unwrap();
    assert_eq!(ev, vec![CardEvent::CardCharged { card: "vic's card".into(), business: diner_id, amount: 1_500 }]);
    see("diner", "claims for the coin, signed as its holder; the ramp follows it back to the state spent twice");
    see("ramp", &format!("charges {} to the card that state was credit from, for the diner, and bars the card from topping up again", dollars(1_500)));
    t.epoch(&mut [&mut diner]);
    t.round();
    assert_eq!(t.psp.paid("diner-acct"), 1_500);
    outcome(
        "Two copies of a wallet spend the same credit offline",
        "where the two payments' records first meet (here, at the ramp): evidence naming the credential, which every wallet that hears it refuses; at the town's next roll, the cheat's linked ticket groups revoked, and its device evicted when it rejoins".into(),
        format!("the cheat's card, {}: the diner claims for the coin no one takes, and the ramp charges the card whose credit was spent twice, and bars it. A card that declines pays from its next top-up, which isn't credited", dollars(1_500)),
        "K3, RP32",
    )
}

/// A visitor's phone is copied and the copy rides on the same pass.
fn shared_pass() -> Outcome {
    say("8. A transit pass shared between two phones");
    let dir = std::env::temp_dir().join(format!("pave-fraud-pass-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut town = Node::init_town(&dir.join("town"), "Pine").unwrap();
    let mut agency = join(&mut town, "agency", &dir, &[]);
    let mut ben = join(&mut town, "ben", &dir, &[2_500]);
    let (mut bus7, mut bus9) = (join(&mut town, "bus7", &dir, &[]), join(&mut town, "bus9", &dir, &[]));
    let key = agency.receive().unwrap();
    let info = town.issue_pass_budget("Pine transit passes", 100, key).unwrap();
    meet(&mut agency, &mut town);
    let mut books = Agency::default();
    let t0 = 1_900_000_000_000u64;
    let hour = 3_600_000u64;
    let terms = PassTerms { kind: "3-day".into(), from_ms: t0, until_ms: t0 + 72 * hour, nonce: [3; 16] };
    meet(&mut ben, &mut agency);
    let inv = agency.invoice_for(2_500, Hash([1; 32])).unwrap();
    pay(&mut ben, &mut agency, &inv);
    let to = ben.receive().unwrap();
    let serial = agency.issue_pass(&info, &mut books, to, terms.clone()).unwrap().output(0);
    meet(&mut ben, &mut agency);
    ben.save().unwrap();
    let mut copy = Node::load(&dir.join("ben")).unwrap();
    let now = |n: &Node| n.pass_now(&info, &serial).unwrap();
    let r9 = bus9.receive().unwrap();
    let ride = ben.ride(&now(&ben), &terms, &r9, "bus 9", t0 + hour).unwrap();
    bus9.check_ride(&info, &ride, &books.revoked, "bus 9", t0 + hour).unwrap();
    let r7 = bus7.receive().unwrap();
    let ride = copy.ride(&now(&copy), &terms, &r7, "bus 7", t0 + hour).unwrap();
    bus7.check_ride(&info, &ride, &books.revoked, "bus 7", t0 + hour).unwrap();
    see("ben", "rides bus 9; his friend's copy rides bus 7 at the same time, and both readers, offline, say green");
    meet(&mut agency, &mut bus7);
    meet(&mut agency, &mut bus9);
    assert_eq!(agency.shared_passes(&info), BTreeSet::from([serial]));
    let fresh = ben.receive().unwrap();
    agency.reissue_pass(&info, &mut books, &serial, fresh).unwrap();
    see("agency", "at the depot the readers' records meet: one pass ridden twice. It revokes it and issues Ben another");
    let r7 = bus7.receive().unwrap();
    let ride = copy.ride(&now(&copy), &terms, &r7, "bus 7", t0 + 3 * hour).unwrap();
    let why = bus7.check_ride(&info, &ride, &books.revoked, "bus 7", t0 + 3 * hour).unwrap_err();
    assert!(why.contains("ridden already") || why.contains("revoked"), "{why}");
    see("bus 7", &format!("refuses the copy next time ({why})"));
    let _ = std::fs::remove_dir_all(&dir);
    outcome(
        "A transit pass shared between two phones",
        "on a bus that has seen the pass ridden, at once; otherwise at the depot, where the readers' records meet as evidence and the agency revokes the serial".into(),
        "the agency: the copy's rides until the buses' next sync".into(),
        "TR1, TR7",
    )
}

/// One board member, or the ramp's operator, tries to raise the fees.
fn lone_member() -> Outcome {
    say("9. One board member raises the cash-out fee to 50%");
    let mut t = Town::new("board");
    let mut members: Vec<Node> = (0..3).map(|i| t.join(&format!("member{i}"))).collect();
    let ids = members.iter_mut().map(|m| pave_board::board::contractor(&m.trade_key().unwrap())).collect();
    t.ramp.seat_board(Board { members: ids, quorum: 2 }).unwrap();
    let mut terms = t.ramp.terms.clone();
    terms.fee_bps = 5_000;
    let r = Resolution { number: 1, from: t.rampn.epoch() + 1, terms };
    let sig = trade(&mut members[0], &resolution_bytes(&t.schema, &r)).unwrap();
    let why = t.ramp.adopt(&t.rampn, &r, &[sig]).unwrap_err();
    assert!(why.contains("1 of the board signed; 2 needed"), "{why}");
    see("ramp", &format!("refuses the resolution: {why}"));
    outcome(
        "One board member, or the ramp's operator, changes the fees",
        "at once: terms change only by a numbered resolution a quorum of the board signed".into(),
        "nothing".into(),
        "RP28",
    )
}

/// Run every path; print as they go if `loud`.
pub fn run(loud: bool) -> Vec<Outcome> {
    LOUD.store(loud, Ordering::Relaxed);
    vec![stolen_card(), friendly_fraud(), certified_scam(), uncertified_scam(), kited_bond(), stolen_key(), double_spend(), shared_pass(), lone_member()]
}

#[allow(dead_code)]
fn main() {
    let all = run(true);
    println!("\n\x1b[1mWhere each was caught, and who paid\x1b[0m");
    for (i, o) in all.iter().enumerate() {
        println!("\n{}. {} ({})\n   caught: {}\n   cost:   {}", i + 1, o.attack, o.rows, o.caught, o.cost);
    }
}
