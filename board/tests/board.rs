//! The work-board story in process, on Briolette v1 credentials: wallets
//! meeting by swapping bundles, as phones would, and posting to the job
//! board through the town, its host.

use pave_board::board::Status;
use pave_board::node::{Node, PendingJoin};
use pave_protocol::gossip;
use pave_protocol::{check, Refusal};
use std::collections::BTreeSet;

fn meet(a: &mut Node, b: &mut Node) {
    let (ba, bb) = (a.bundle(), b.bundle());
    b.absorb_bundle(&ba);
    a.absorb_bundle(&bb);
    a.outbox.clear();
    b.outbox.clear();
}

/// Two-tier gossip from `from` to `to`, in process.
fn gossip_to(from: &Node, to: &mut Node) {
    let hints = gossip::hints(&from.view, &from.know, &from.carries());
    gossip::absorb_hints(&mut to.know, &hints);
    let wants = gossip::wants(&to.view, &to.know, &to.carries(), &to.watch());
    let proofs = gossip::serve(&from.view, &from.know, &from.carries(), &wants);
    gossip::absorb(&mut to.view, &mut to.know, proofs);
}

#[test]
fn the_whole_story_on_ecdaa() {
    let dir = std::env::temp_dir().join(format!("pave-board-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut town = Node::init_town(&dir.join("town"), "test").unwrap();
    let mut alice = join(&mut town, "alice", "hardware", &dir, &[100]);
    let mut bob = join(&mut town, "bob", "hardware", &dir, &[20]);
    let mut carol = join(&mut town, "carol", "software", &dir, &[20, 20]);
    let mut sam = join(&mut town, "sam", "software", &dir, &[]);
    // Enrollment tickets carry only the credit; the rest come anonymously.
    for p in [&mut alice, &mut bob, &mut carol] {
        assert!(p.pool.is_empty());
        let t = town.answer_refill(&p.refill_request(&town.refill_terms().unwrap(), 8).unwrap()).unwrap();
        // Each ticket's group the wallet's own random choice: a batch spreads.
        let groups: BTreeSet<u32> = t.iter().map(|t| t.ticket.group).collect();
        assert!(groups.len() > 1, "a group per ticket, chosen by the wallet");
        assert_eq!(p.take_tickets(t), 8);
    }
    // The class shows only as terms: software wallets' tickets cap one coin at 50.
    assert_eq!(carol.know.tickets.values().find(|t| carol.mine.contains(&t.ticket.credential)).unwrap().ticket.max_spend, Some(50));
    meet(&mut alice, &mut bob);
    meet(&mut alice, &mut carol);

    // The job. Posts go to the town, which hosts the board; wallets meeting
    // don't carry them.
    let job = alice.post("Fix the fence", 30).unwrap();
    meet(&mut alice, &mut bob);
    assert!(bob.jobs().is_empty(), "posts don't travel between wallets");
    alice.sync_with(&mut town);
    bob.sync_with(&mut town);
    assert_eq!(bob.jobs()[&job].title, "Fix the fence");
    bob.reply(job, "Saturday").unwrap();
    bob.sync_with(&mut town);
    alice.sync_with(&mut town);
    let worker = alice.jobs()[&job].replies[0].0.clone();
    // Only the poster's key can accept: Bob accepting himself is ignored.
    let msg = pave_board::board::BoardMsg::Accept { job, worker: worker.clone(), assignment: None, badge: None };
    let bobs = bob.receive().unwrap();
    bob.compose(&bob.town.jobs.scope.clone(), &bobs, msg.kind(), msg.job(), msg.encode(), None).unwrap();
    bob.sync_with(&mut town);
    assert_eq!(bob.jobs()[&job].status, Status::Open);
    // An accept must carry the poster's transfer of the job's state.
    let bare = pave_board::board::BoardMsg::Accept { job, worker: worker.clone(), assignment: None, badge: None };
    let poster = alice.jobs()[&job].poster.clone();
    alice.compose(&alice.town.jobs.scope.clone(), &poster, bare.kind(), bare.job(), bare.encode(), None).unwrap();
    alice.sync_with(&mut town);
    assert_eq!(alice.jobs()[&job].status, Status::Open);
    let s = alice.view.scheme().clone();
    let wrong = pave_kernel::sign(&s, &alice.key, &poster, pave_kernel::Op::Transfer { state: pave_kernel::hash::Hash([1; 32]), to: worker.clone(), receipt: pave_board::board::accept_receipt(&job, &worker) });
    let forged = pave_board::board::BoardMsg::Accept { job, worker: worker.clone(), assignment: Some(wrong), badge: None };
    alice.compose(&alice.town.jobs.scope.clone(), &poster, forged.kind(), forged.job(), forged.encode(), None).unwrap();
    alice.sync_with(&mut town);
    assert_eq!(alice.jobs()[&job].status, Status::Open, "an assignment of another state");
    alice.accept(job, worker.clone()).unwrap();
    assert!(alice.pay(job).is_err(), "can't pay before the work is done");
    alice.sync_with(&mut town);
    bob.sync_with(&mut town);
    assert!(alice.done(job).is_err(), "only the accepted worker marks done");
    bob.done(job).unwrap();
    bob.sync_with(&mut town);
    alice.sync_with(&mut town);
    assert!(bob.jobs()[&job].assignment.is_some(), "Bob holds the assignment record");
    // A poster can't give one job twice: a second assignment is a second
    // transfer of the job's state, and readers mark the job contested.
    let job2 = alice.post("Paint the shed", 10).unwrap();
    alice.sync_with(&mut town);
    let (w1, w2) = (bob.receive().unwrap(), bob.receive().unwrap());
    alice.accept(job2, w1).unwrap();
    assert!(alice.accept(job2, w2.clone()).is_err(), "the wallet won't sign it twice");
    let j2 = alice.jobs()[&job2].clone();
    let s = alice.view.scheme().clone();
    let state = pave_board::board::job_state(&j2.means);
    let twice = pave_kernel::sign(&s, &alice.key, &j2.poster, pave_kernel::Op::Transfer { state, to: w2.clone(), receipt: pave_board::board::accept_receipt(&job2, &w2) });
    let msg = pave_board::board::BoardMsg::Accept { job: job2, worker: w2, assignment: Some(twice), badge: None };
    alice.compose(&alice.town.jobs.scope.clone(), &j2.poster, msg.kind(), msg.job(), msg.encode(), None).unwrap();
    alice.sync_with(&mut town);
    bob.sync_with(&mut town);
    assert_eq!(bob.jobs()[&job2].status, Status::Contested);

    // Payment is a coin: it moves wallet to wallet, offline if need be.
    let payment = alice.pay(job).unwrap();
    meet(&mut alice, &mut bob);
    alice.sync_with(&mut town);
    bob.sync_with(&mut town);
    assert_eq!(bob.jobs()[&job].status, Status::Paid);
    assert_eq!(bob.check(&payment), Ok(()));
    assert_eq!(bob.my_coins().iter().map(|c| c.amount).sum::<u64>(), 50);
    assert_eq!(alice.my_coins().iter().map(|c| c.amount).sum::<u64>(), 70);

    // Unlinkable: every credential alice used is distinct.
    let alice_signers: BTreeSet<_> = alice.view.records().iter().filter(|r| alice.mine.contains(&r.signer)).map(|r| &r.signer).collect();
    assert!(alice_signers.len() >= 2);

    // The double spend.
    let coins = carol.my_coins();
    let (coin, other) = (coins[0].state, coins[1].state);
    let to_bob = carol.cheat(coin, bob.receive().unwrap()).unwrap();
    meet(&mut carol, &mut bob);
    carol.cheat(coin, alice.receive().unwrap()).unwrap();
    meet(&mut carol, &mut alice);
    assert!(alice.view.flagged().is_empty() && bob.view.flagged().is_empty(), "nobody can tell yet");
    meet(&mut alice, &mut bob);
    for n in [&alice, &bob] {
        let flagged = n.view.flagged();
        assert_eq!(flagged.len(), 1);
        assert_eq!(n.group_of(flagged.iter().next().unwrap()), Some(carol.group), "evidence leads to carol's group only");
    }
    assert_eq!(bob.check(&to_bob), Err(Refusal::KnownCheat));

    // Carol's other coin is held under an unlinkable credential. Offline,
    // as in Briolette, enforcement stops at the credential the double
    // spend was signed under, the bitfield and expiry: it gets through.
    let paid_alice = carol.spend(other, alice.receive().unwrap()).unwrap();
    meet(&mut carol, &mut alice);
    assert_eq!(alice.check(&paid_alice), Ok(()));

    // An honest payer proves nothing.
    let bobs = bob.my_coins();
    let from_bob = bob.spend(bobs[0].state, alice.receive().unwrap()).unwrap();
    meet(&mut bob, &mut alice);
    assert_eq!(alice.check(&from_bob), Ok(()));

    // With the evidence, the town's next roll revokes carol's linked ticket
    // groups, her enrollment's; the epoch reaches alice by gossip, and a
    // coin carol pays is refused.
    meet(&mut bob, &mut town);
    town.roll_epoch(BTreeSet::new(), BTreeSet::new()).unwrap();
    gossip_to(&town, &mut alice);
    let h = alice.view.coin(&paid_alice).unwrap().history.clone();
    let carol_cred = h[h.len() - 2].clone();
    assert!(matches!(check(&alice.view, &alice.know, &paid_alice, &carol_cred, &alice.policy()), Err(Refusal::Revoked { group, .. }) if group == carol.group));

    // And it challenges carol's device, as Briolette does (#60): her
    // class's access group is replaced at once, so her ticket requests
    // fail. Rejoining, each member answers the challenge once; carol's
    // answer is the double spender's pseudonym, and she's evicted. sam,
    // honest, in the same class, rejoins.
    let replaced = vec![carol.town.classes["software"].group_public_key.clone()];
    let challenges = town.challenges_for(&replaced);
    assert_eq!(challenges.len(), 1);
    meet(&mut carol, &mut town);
    meet(&mut sam, &mut town);
    assert!(carol.must_rejoin() && sam.must_rejoin());
    assert!(town.answer_refill(&carol.refill_request(&town.refill_terms().unwrap(), 2).unwrap()).is_err());
    // Nor can she answer with someone else's signature: Sam's answer
    // doesn't verify under her credential.
    let (_, borrowed) = sam.access_rejoin(&challenges).unwrap();
    let (_, mut cr) = carol.access_rejoin(&challenges).unwrap();
    cr.answers.answers[0].1 = borrowed.answers.answers[0].1.clone();
    assert!(town.answer_access_rejoin(&cr).unwrap_err().contains("doesn't verify"));
    let (_, cr) = carol.access_rejoin(&challenges).unwrap();
    assert!(town.answer_access_rejoin(&cr).unwrap_err().contains("evicted"));
    let (_, cr) = carol.access_rejoin(&challenges).unwrap();
    assert!(town.answer_access_rejoin(&cr).unwrap_err().contains("evicted"), "for good");
    let (_, cr) = carol.access_rejoin(&[]).unwrap();
    assert!(town.answer_access_rejoin(&cr).unwrap_err().starts_with("evicted"), "evicted, whatever it answers");
    // A rejoin must answer every challenge; a wallet answers only proven
    // ones; and nobody rejoins as another device without its key.
    let (_, none) = sam.access_rejoin(&[]).unwrap();
    assert!(town.answer_access_rejoin(&none).unwrap_err().contains("unanswered"));
    let mut unproven = challenges[0].clone();
    unproven.evidence.second = unproven.evidence.first.clone();
    assert!(sam.access_rejoin(&[unproven]).err().unwrap().contains("not answered"));
    let (_, mut posing) = sam.access_rejoin(&challenges).unwrap();
    posing.answers.transfer = alice.transfer_credential();
    assert!(town.answer_access_rejoin(&posing).is_err());
    let (pending, sr) = sam.access_rejoin(&challenges).unwrap();
    let (reply, group) = town.answer_access_rejoin(&sr).unwrap();
    sam.finish_access_rejoin(pending, &reply, &group).unwrap();
    let t = town.answer_refill(&sam.refill_request(&town.refill_terms().unwrap(), 2).unwrap()).unwrap();
    assert_eq!(sam.take_tickets(t), 2);

    // Refills are anonymous, each batch in a fresh random group. A wallet's
    // first REFILL_SLOTS requests an epoch can't be linked to each other;
    // later ones are served and linked to an earlier one, never refused for
    // a count.
    let terms = town.refill_terms().unwrap();
    let linked = |t: &Node| t.operator.as_ref().unwrap().refills.linked();
    let before = linked(&town);
    let req = bob.refill_request(&terms, 4).unwrap();
    let t = town.answer_refill(&req).unwrap();
    assert_eq!(bob.take_tickets(t), 4);
    for _ in 1..pave_board::node::REFILL_SLOTS {
        assert!(town.answer_refill(&bob.refill_request(&terms, 4).unwrap()).is_ok());
    }
    assert_eq!(linked(&town), before, "within the slots: unlinked");
    assert!(town.answer_refill(&bob.refill_request(&terms, 4).unwrap()).is_ok());
    assert_eq!(linked(&town), before + 1, "past them: served, and linked");
    let mut bad = bob.refill_request(&terms, 1).unwrap();
    bad.slot = pave_board::node::REFILL_SLOTS;
    assert!(town.answer_refill(&bad).unwrap_err().contains("slots"));
    assert!(town.answer_refill(&alice.refill_request(&terms, 4).unwrap()).is_ok(), "others aren't affected");

    // A tampered request fails.
    meet(&mut alice, &mut town);
    let terms = town.refill_terms().unwrap();
    let mut forged = alice.refill_request(&terms, 2).unwrap();
    forged.body.creds.push(carol.receive().unwrap());
    assert!(town.answer_refill(&forged).is_err());

    // A class break: the town closes the software class. Its wallets get no
    // tickets until they re-enroll, and no one joins it; hardware wallets
    // carry on. Ticket groups are every class's, as in Briolette, so none
    // is revoked with it.
    let mut sid = join(&mut town, "sid", "software", &dir, &[]);
    let before = town.operator.as_ref().unwrap().revoked.clone();
    town.roll_epoch(BTreeSet::new(), ["software".to_string()].into_iter().collect()).unwrap();
    assert_eq!(town.operator.as_ref().unwrap().revoked, before);
    let terms = town.refill_terms().unwrap();
    assert!(town.answer_refill(&sid.refill_request(&terms, 2).unwrap()).unwrap_err().contains("closed"));
    let mut dave = join(&mut town, "dave", "hardware", &dir, &[]);
    assert!(dave.pool.is_empty());
    let t = town.answer_refill(&dave.refill_request(&terms, 2).unwrap()).unwrap();
    assert_eq!(dave.take_tickets(t), 2);
    let (pending, req) = PendingJoin::generate();
    assert!(town.enroll(&req, "software", &[]).is_err(), "closed to new members too");
    // A device registers once.
    let (_, req) = PendingJoin::generate();
    town.enroll(&req, "hardware", &[]).unwrap();
    assert!(town.enroll(&req, "hardware", &[]).err().unwrap().contains("registered already"));
    drop(pending);

    // Saved state replays to the same wallet.
    alice.save().unwrap();
    let again = Node::load(&alice.path).unwrap();
    assert_eq!(again.my_coins(), alice.my_coins());
    assert_eq!(again.view.flagged(), alice.view.flagged());
    assert_eq!(again.jobs()[&job].status, Status::Paid, "board copies are saved too");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Enroll the way a wallet does: its keys stay on its side.
fn join(town: &mut Node, name: &str, class: &str, dir: &std::path::Path, credits: &[u64]) -> Node {
    let (pending, req) = PendingJoin::generate();
    let e = town.enroll(&req, class, credits).unwrap();
    Node::finish_enrollment(pending, &e, name, &dir.join(name)).unwrap()
}
