//! Registrars in layers, as Briolette proposes (#66): a town that requires
//! an identity registrar's signature on each enrollment binds each device
//! to a person by its pseudonym here, caps the devices a person registers,
//! and refuses a person whose device was evicted. Another town sees the
//! same person under an unrelated pseudonym.

use pave_board::node::{Node, PendingJoin};
use pave_board::upstream::Upstream;
use pave_scheme_briolette::Issuer;
use std::collections::BTreeSet;

fn meet(a: &mut Node, b: &mut Node) {
    let (ba, bb) = (a.bundle_for(&b.have()), b.bundle_for(&a.have()));
    b.absorb_bundle(&ba);
    a.absorb_bundle(&bb);
    a.outbox.clear();
    b.outbox.clear();
}

#[test]
fn a_registrar_above_binds_devices_to_people() {
    let dir = std::env::temp_dir().join(format!("pave-upstream-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut town = Node::init_town(&dir.join("town"), "test").unwrap();
    let mut other = Node::init_town(&dir.join("other"), "other").unwrap();
    // The identity registrar vets people; it never sees their devices.
    let id = Issuer::new();
    let ann = id.join_locally();
    let elsewhere = Issuer::new();
    town.require_upstream(vec![id.group_public_key.clone()], 1).unwrap();
    other.require_upstream(vec![id.group_public_key.clone()], 1).unwrap();
    let signed = |town: &Node, key: &pave_scheme_briolette::HolderKey, group: &[u8]| {
        let (pending, mut req) = PendingJoin::generate();
        req.upstream = Some(Upstream::sign(key, group, &town.town.genesis, &req));
        (pending, req)
    };

    // Without the identity registrar's signature, no enrollment; nor with a
    // registrar the town doesn't take, nor a signature over another request.
    let (_, bare) = PendingJoin::generate();
    assert!(town.enroll(&bare, "hardware", &[]).err().unwrap().contains("registrar above"));
    let (_, stranger) = signed(&town, &elsewhere.join_locally(), &elsewhere.group_public_key);
    assert!(town.enroll(&stranger, "hardware", &[]).err().unwrap().contains("not a registrar"));
    let (_, mut moved) = signed(&town, &ann, &id.group_public_key);
    moved.upstream = signed(&town, &ann, &id.group_public_key).1.upstream;
    assert!(town.enroll(&moved, "hardware", &[]).err().unwrap().contains("doesn't verify"));

    // Ann enrolls one device: bound to her pseudonym here. A second is over
    // the town's limit.
    let (pending, req) = signed(&town, &ann, &id.group_public_key);
    let e = town.enroll(&req, "hardware", &[100]).unwrap();
    let mut phone = Node::finish_enrollment(pending, &e, "ann", &dir.join("ann")).unwrap();
    let users = town.users();
    assert_eq!(users.len(), 1);
    let (nym, user) = users.into_iter().next().unwrap();
    assert_eq!(user.devices.len(), 1);
    let (_, again) = signed(&town, &ann, &id.group_public_key);
    assert!(town.enroll(&again, "hardware", &[]).err().unwrap().contains("as many devices"));

    // Another town sees her under an unrelated pseudonym.
    let (_, there) = signed(&other, &ann, &id.group_public_key);
    other.enroll(&there, "hardware", &[]).unwrap();
    let theirs = other.users().into_keys().next().unwrap();
    assert_ne!(theirs, nym, "a pseudonym per registrar: towns can't link her");

    // Her phone double spends; the town's roll challenges her class; at
    // rejoin her answer evicts the device, and her person with it: she
    // registers no other device here, under any limit.
    town.require_upstream(vec![id.group_public_key.clone()], 3).unwrap();
    let mut bo = {
        let (pending, req) = signed(&town, &id.join_locally(), &id.group_public_key);
        let e = town.enroll(&req, "hardware", &[]).unwrap();
        Node::finish_enrollment(pending, &e, "bo", &dir.join("bo")).unwrap()
    };
    let t = town.answer_refill(&bo.refill_request(&town.refill_terms().unwrap(), 4).unwrap()).unwrap();
    bo.take_tickets(t);
    let coin = phone.my_coins()[0].state;
    phone.cheat(coin, bo.receive().unwrap()).unwrap();
    phone.cheat(coin, bo.receive().unwrap()).unwrap();
    meet(&mut phone, &mut town);
    town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
    let groups = vec![phone.town.classes[&phone.class].group_public_key.clone()];
    let (_, r) = phone.access_rejoin(&town.challenges_for(&groups)).unwrap();
    assert!(town.answer_access_rejoin(&r).unwrap_err().contains("evicted"));
    assert!(town.users()[&nym].evicted);
    let (_, after) = signed(&town, &ann, &id.group_public_key);
    assert!(town.enroll(&after, "hardware", &[]).err().unwrap().contains("evicted"));
    let _ = std::fs::remove_dir_all(&dir);
}
