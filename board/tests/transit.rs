//! A three-day transit pass: bought, ridden offline on buses whose readers
//! check it by their own clocks, and caught when a copied phone rides it
//! too: at once on a bus that already saw it ridden, and at the depot for
//! the bus that didn't, after which every reader refuses it and the agency
//! issues the visitor another.

use pave_board::node::{Node, PendingJoin};
use pave_board::pay::PayVerdict;
use pave_board::transit::{PassTerms, Ride};
use pave_kernel::hash::Hash;
use pave_kernel::Op;
use std::collections::BTreeSet;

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

const HOUR: u64 = 3_600_000;

#[test]
fn a_three_day_pass() {
    let dir = std::env::temp_dir().join(format!("pave-transit-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut town = Node::init_town(&dir.join("town"), "test").unwrap();
    let mut agency = join(&mut town, "agency", &dir, &[]);
    let mut ben = join(&mut town, "ben", &dir, &[2_500, 1, 1]);
    let mut bus7 = join(&mut town, "bus7", &dir, &[]);
    let mut bus9 = join(&mut town, "bus9", &dir, &[]);
    let mut books = pave_board::transit::Agency::default();

    // The town issues the agency a budget of passes.
    let to = agency.receive().unwrap();
    let info = town.issue_pass_budget("Pine transit passes", 1_000, to).unwrap();
    meet(&mut agency, &mut town);

    // Ben buys a three-day pass: pays the agency, which issues it to his key.
    let t0 = 1_900_000_000_000;
    let terms = PassTerms { kind: "3-day".into(), from_ms: t0, until_ms: t0 + 72 * HOUR, nonce: [1; 16] };
    meet(&mut ben, &mut agency);
    let inv = agency.invoice_for(2_500, Hash([2; 32])).unwrap();
    ben.check_invoice(&inv).unwrap();
    let offer = ben.offer(&inv).unwrap();
    let lacks = agency.lacks(&offer);
    let p = ben.propose(&offer, &lacks, &pave_protocol::cheat_list(&ben.view)).unwrap();
    assert_eq!(agency.judge(&p), PayVerdict::Accept);
    let rec = ben.pay_invoice(&inv, offer.state).unwrap();
    let ack = agency.take_payment(&rec).unwrap();
    ben.confirm(&rec, &ack).unwrap();
    let key = ben.receive().unwrap();
    let issued = agency.issue_pass(&info, &mut books, key, terms.clone()).unwrap();
    let serial = issued.output(0);
    meet(&mut ben, &mut agency);
    let now = |n: &Node, s: &Hash| n.pass_now(&info, s).expect("holds the pass");
    assert!(ben.pass_now(&info, &serial).is_some());

    // He rides bus 7 an hour in. No epoch has rolled, and none need to: the
    // reader checks the pass by its own clock.
    let r7 = bus7.receive().unwrap();
    let ride = ben.ride(&now(&ben, &serial), &terms, &r7, "bus 7", t0 + HOUR).unwrap();
    assert_eq!(bus7.check_ride(&info, &ride, &books.revoked, "bus 7", t0 + HOUR).unwrap(), serial);
    assert_eq!(bus7.check_ride(&info, &ride, &books.revoked, "bus 7", t0 + HOUR).unwrap_err(), "this ride was already taken");
    // A ride made for bus 7 isn't one for bus 9, nor for bus 7 later.
    let r9 = bus9.receive().unwrap();
    assert!(bus9.check_ride(&info, &ride, &books.revoked, "bus 9", t0 + HOUR).unwrap_err().contains("not a ride to this reader"));
    let later = ben.ride(&now(&ben, &serial), &terms, &r7, "bus 7", t0 + 2 * HOUR).unwrap();
    assert!(bus7.check_ride(&info, &later, &books.revoked, "bus 7", t0 + 3 * HOUR).unwrap_err().contains("not a ride on this bus, now"));

    // Stretched terms, or a ride outside the window, are refused.
    let mut longer = terms.clone();
    longer.until_ms += 24 * HOUR;
    let stretched = ben.ride(&now(&ben, &serial), &longer, &r9, "bus 9", t0 + 80 * HOUR).unwrap();
    assert!(bus9.check_ride(&info, &stretched, &books.revoked, "bus 9", t0 + 80 * HOUR).unwrap_err().contains("not the terms"));
    let late = ben.ride(&now(&ben, &serial), &terms, &r9, "bus 9", t0 + 73 * HOUR).unwrap();
    assert!(bus9.check_ride(&info, &late, &books.revoked, "bus 9", t0 + 73 * HOUR).unwrap_err().contains("isn't valid now"));
    let early = ben.ride(&now(&ben, &serial), &terms, &r9, "bus 9", t0 - HOUR).unwrap();
    assert!(bus9.check_ride(&info, &early, &books.revoked, "bus 9", t0 - HOUR).unwrap_err().contains("isn't valid now"));

    // A split that hands the pass to the reader isn't a ride.
    let pass = now(&ben, &serial);
    let coin = ben.view.coin(&pass).unwrap().clone();
    let me = ben.receive().unwrap();
    let handover = pave_kernel::sign(ben.view.scheme(), &ben.key, &coin.holder, Op::Split { state: pass, parts: vec![(0, me), (1, r9.clone())], receipt: pave_board::transit::ride_receipt("bus 9", t0 + 4 * HOUR) });
    let giving = Ride { record: handover, history: ben.view.records().to_vec(), terms: terms.clone() };
    assert!(bus9.check_ride(&info, &giving, &books.revoked, "bus 9", t0 + 4 * HOUR).unwrap_err().contains("not a ride to this reader"));

    // A coin of town cash dressed up as a pass isn't one.
    let cash = ben.my_coins().into_iter().find(|c| c.amount == 1).unwrap();
    let me = ben.receive().unwrap();
    let fake = pave_kernel::sign(ben.view.scheme(), &ben.key, &cash.holder, Op::Split { state: cash.state, parts: vec![(1, me), (0, r9.clone())], receipt: pave_board::transit::ride_receipt("bus 9", t0 + 4 * HOUR) });
    ben.view.apply(&fake).unwrap();
    let forged = Ride { record: fake, history: ben.view.records().to_vec(), terms: terms.clone() };
    assert!(bus9.check_ride(&info, &forged, &books.revoked, "bus 9", t0 + 4 * HOUR).unwrap_err().contains("not one of the agency's passes"));
    // Nor is one moved with a pass's receipt: it wasn't minted from the
    // agency's budget. (Another cent, straight from the town's mint.)
    let cash = ben.my_coins().into_iter().find(|c| c.amount == 1 && ben.view.creator(&c.state).is_some_and(|r| matches!(r.op, Op::Mint { .. }))).unwrap();
    let as_pass = ben.receive().unwrap();
    let dressed = pave_kernel::sign(ben.view.scheme(), &ben.key, &cash.holder, Op::Transfer { state: cash.state, to: as_pass.clone(), receipt: pave_board::transit::pass_receipt(&terms) });
    ben.view.apply(&dressed).unwrap();
    let me = ben.receive().unwrap();
    let fake = pave_kernel::sign(ben.view.scheme(), &ben.key, &as_pass, Op::Split { state: dressed.output(0), parts: vec![(1, me), (0, r9.clone())], receipt: pave_board::transit::ride_receipt("bus 9", t0 + 4 * HOUR) });
    ben.view.apply(&fake).unwrap();
    let forged = Ride { record: fake, history: ben.view.records().to_vec(), terms: terms.clone() };
    assert!(bus9.check_ride(&info, &forged, &books.revoked, "bus 9", t0 + 4 * HOUR).unwrap_err().contains("not one of the agency's passes"));

    // His phone is copied. He rides bus 9; the copy rides bus 7, which
    // hasn't heard of that ride, so offline it takes it.
    let mut copy = Node::load(&dir.join("ben")).unwrap();
    let mut copy2 = Node::load(&dir.join("ben")).unwrap();
    let r9b = bus9.receive().unwrap();
    let mine = ben.ride(&now(&ben, &serial), &terms, &r9b, "bus 9", t0 + 5 * HOUR).unwrap();
    bus9.check_ride(&info, &mine, &books.revoked, "bus 9", t0 + 5 * HOUR).unwrap();
    let r7b = bus7.receive().unwrap();
    let theirs = copy.ride(&now(&copy, &serial), &terms, &r7b, "bus 7", t0 + 5 * HOUR).unwrap();
    bus7.check_ride(&info, &theirs, &books.revoked, "bus 7", t0 + 5 * HOUR).unwrap();
    // On bus 9, which saw his ride, the copy is caught at once: its history
    // conflicts with what bus 9 has seen.
    let r9c = bus9.receive().unwrap();
    let again = copy.ride(&now(&copy, &serial), &terms, &r9c, "bus 9", t0 + 6 * HOUR).unwrap();
    assert_eq!(bus9.check_ride(&info, &again, &books.revoked, "bus 9", t0 + 6 * HOUR).unwrap_err(), "this pass was ridden already: a copy of it");
    // A second copy rides bus 9 from the state Ben rode it from: its history
    // is clean, but the ride itself spends that state again.
    let r9e = bus9.receive().unwrap();
    let twin = copy2.ride(&now(&copy2, &serial), &terms, &r9e, "bus 9", t0 + 6 * HOUR).unwrap();
    assert_eq!(bus9.check_ride(&info, &twin, &books.revoked, "bus 9", t0 + 6 * HOUR).unwrap_err(), "this pass was ridden already: a copy of it");

    // At the depot the readers' records meet: the pass was ridden twice.
    meet(&mut agency, &mut bus7);
    meet(&mut agency, &mut bus9);
    assert_eq!(agency.shared_passes(&info), BTreeSet::from([serial]));
    // The agency revokes it and issues Ben another; readers carry the list.
    let fresh = ben.receive().unwrap();
    let new = agency.reissue_pass(&info, &mut books, &serial, fresh).unwrap();
    assert!(books.revoked.contains(&serial));
    let r7c = bus7.receive().unwrap();
    let old = ben.ride(&now(&ben, &serial), &terms, &r7c, "bus 7", t0 + 7 * HOUR).unwrap();
    assert!(bus7.check_ride(&info, &old, &books.revoked, "bus 7", t0 + 7 * HOUR).unwrap_err().contains("revoked"));
    // The new pass rides.
    meet(&mut ben, &mut agency);
    let r9d = bus9.receive().unwrap();
    let fresh_ride = ben.ride(&now(&ben, &new.output(0)), &terms, &r9d, "bus 9", t0 + 8 * HOUR).unwrap();
    assert_eq!(bus9.check_ride(&info, &fresh_ride, &books.revoked, "bus 9", t0 + 8 * HOUR).unwrap(), new.output(0));
    let _ = std::fs::remove_dir_all(&dir);
}
