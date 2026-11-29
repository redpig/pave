//! The ramp end to end, on any chain: sats deposited into a Taproot pool
//! become a town's backed credit, move like any credit, and come back out
//! as a payout the town's auditors co-sign after the challenge period. The
//! ledger and the pool balance agree; a deposit credited twice, a
//! withdrawal paid in the wrong credit, a double-spent withdrawal, a payout
//! altered after co-signing and one with too few co-signers are all caught.
//! Then the ramp is gone, and the co-signers alone sweep the pool through
//! its recovery leaf: not before the timelock, and not with too few.
//! `tests/ramp.rs` runs it in memory, `tests/bitcoind.rs` on a bitcoind.

#![allow(dead_code)]

use bitcoin::key::{Keypair, Secp256k1};
use bitcoin::{Address, KnownHrp};
use pave_board::node::{Node, PendingJoin};
use pave_board::pay::{Invoice, PayVerdict, Prefix};
use pave_kernel::hash::Hash;
use pave_kernel::Op;
use pave_ramp::chain::{Faucet, L1};
use pave_ramp::pool::{deposit_data, Pool, RECOVERY};
use pave_ramp::auto::{AutoCosigner, Event, Signer};
use pave_ramp::{anchor_hash, Cosigner, Item, Ramp, Review, Sweep, Terms};

pub fn join(town: &mut Node, name: &str, dir: &std::path::Path, credits: &[u64]) -> Node {
    let (pending, req) = PendingJoin::generate();
    let e = town.enroll(&req, "hardware", credits).unwrap();
    let mut n = Node::finish_enrollment(pending, &e, name, &dir.join(name)).unwrap();
    for _ in 0..2 {
        let t = town
            .answer_refill(&n.refill_request(&town.refill_terms().unwrap(), 16).unwrap())
            .unwrap();
        n.take_tickets(t);
    }
    n
}

pub fn meet(a: &mut Node, b: &mut Node) {
    let (ba, bb) = (a.bundle_for(&b.have()), b.bundle_for(&a.have()));
    b.absorb_bundle(&ba);
    a.absorb_bundle(&bb);
    a.outbox.clear();
    b.outbox.clear();
    let (sa, sb) = (a.standings(), b.standings());
    b.absorb_standings(sa);
    a.absorb_standings(sb);
}

/// The payer's side of a payment, up to the signed record.
pub fn pay_record(payer: &mut Node, payee: &mut Node, inv: &Invoice) -> pave_kernel::Record {
    payer.check_invoice(inv).unwrap();
    let offer = payer.offer(inv).unwrap();
    let lacks: Vec<Prefix> = payee.lacks(&offer);
    let mut p = payer
        .propose(&offer, &lacks, &pave_protocol::cheat_list(&payer.view))
        .unwrap();
    let mut v = payee.judge(&p);
    if let PayVerdict::NeedStanding(list) = v {
        p = payer.propose(&offer, &[], &list).unwrap();
        v = payee.judge(&p);
    }
    assert_eq!(v, PayVerdict::Accept);
    payer.pay_invoice(inv, offer.state).unwrap()
}

pub fn pay(payer: &mut Node, payee: &mut Node, inv: &Invoice) {
    let rec = pay_record(payer, payee, inv);
    let ack = payee.take_payment(&rec).unwrap();
    payer.confirm(&rec, &ack).unwrap();
}

pub fn held(n: &Node, schema: &Hash) -> u64 {
    n.my_coins_in(schema).iter().map(|c| c.amount).sum()
}

pub fn address() -> (Address, bitcoin::ScriptBuf) {
    let secp = Secp256k1::new();
    let k = Keypair::new(&secp, &mut bitcoin::secp256k1::rand::thread_rng());
    let a = Address::p2tr(&secp, k.x_only_public_key().0, None, KnownHrp::Regtest);
    let spk = a.script_pubkey();
    (a, spk)
}

/// The whole ramp on `chain`, labelled `name` for its wallets' directory.
pub fn scenario<C: Faucet>(name: &str, chain: &mut C) {
    let dir = std::env::temp_dir().join(format!("pave-ramp-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut town = Node::init_town(&dir.join("town"), "test").unwrap();
    let mut rampn = join(&mut town, "ramp", &dir, &[]);
    let mut ana = join(&mut town, "ana", &dir, &[]);
    let mut bea = join(&mut town, "bea", &dir, &[]);
    let mut cy = join(&mut town, "cy", &dir, &[50_000]);
    let mut auditors: Vec<Node> = (0..3)
        .map(|i| join(&mut town, &format!("aud{i}"), &dir, &[]))
        .collect();
    let mut cosigners: Vec<Cosigner> = (0..3).map(|i| Cosigner::at(&dir.join(format!("cosigner{i}"))).unwrap()).collect();
    let mut treasurer = join(&mut town, "treasurer", &dir, &[]);
    let treasury = treasurer.receive().unwrap();

    // The town opens a ramp: its own credit, a pool the ramp and two of the
    // three auditors spend, a 1% fee to the treasury, three confirmations,
    // six blocks to challenge a withdrawal, and a recovery timelock of ten
    // blocks, short for the test.
    let state = dir.join("ramp.state");
    let terms = Terms::new("Pine sats, backed by ramp R", 10_000_000).with_recovery(10);
    let keys = || cosigners.iter().map(|c| c.public()).collect::<Vec<_>>();
    let e = Ramp::open(&mut town, &mut rampn, terms.clone(), keys()[..2].to_vec(), 1, treasury.clone(), &state).err().unwrap();
    assert!(e.contains("majority"), "one of two could sign one payout, the other another: {e}");
    let mut late = terms.clone();
    late.refresh_at = 10;
    assert!(Ramp::open(&mut town, &mut rampn, late, keys(), 2, treasury.clone(), &state).err().unwrap().contains("before the recovery timelock"));
    let mut ramp = Ramp::open(&mut town, &mut rampn, terms, keys(), 2, treasury.clone(), &state).unwrap();
    meet(&mut rampn, &mut town);
    let schema = ramp.info.schema;
    chain.watch(&ramp.pool).unwrap();
    assert!(
        ramp.info.pool.starts_with("bcrt1p"),
        "a regtest Taproot address: {}",
        ramp.info.pool
    );

    // Ana deposits 100,000 sats. Her wallet makes the commitment; her
    // Bitcoin wallet puts it in an OP_RETURN beside the payment.
    let (claim, c) = ana.deposit_claim(&schema).unwrap();
    chain.pay(
        ramp.pool.script_pubkey(),
        100_000,
        Some(&deposit_data(&c.0)),
    ).unwrap();
    // A deposit nobody claims, and one to another address, credit nothing.
    chain.pay(
        ramp.pool.script_pubkey(),
        50_000,
        Some(&deposit_data(&[9; 32])),
    ).unwrap();
    chain.pay(address().1, 7_000, Some(&deposit_data(&c.0))).unwrap();
    ramp.claim(c, claim).unwrap();
    chain.mine(1).unwrap();
    assert!(
        ramp.scan(&mut rampn, &*chain).unwrap().is_empty(),
        "one confirmation of three"
    );
    assert!(ramp.spendable(&*chain).unwrap().is_empty(), "the pool doesn't spend deposits that aren't final");
    chain.mine(2).unwrap();
    assert_eq!(ramp.spendable(&*chain).unwrap().len(), 2);
    // Fresh outputs, and few: no refresh. Many, and nothing to pay for it with: the ramp says so.
    assert!(ramp.refresh_due(&*chain).unwrap().is_none());
    ramp.terms.consolidate_at = 2;
    assert!(ramp.refresh_due(&*chain).unwrap_err().contains("fund the fee address"));
    ramp.terms.consolidate_at = 20;
    // Someone gossips a split of their own coin with this deposit's
    // receipt: it isn't a credit, since only the ramp mints its credit.
    let d = chain.deposits(&ramp.pool.script_pubkey()).unwrap().into_iter().find(|d| d.commitment == c.0).unwrap();
    let dep = pave_board::ramp::Deposit { id: format!("{}:{}", d.outpoint.txid, d.outpoint.vout), amount: d.sats, commitment: c, confirmations: d.confirmations };
    let mut mal = join(&mut town, "mal", &dir, &[1_000]);
    let coin = mal.my_coins()[0].clone();
    let parts = vec![(1_000, mal.receive().unwrap())];
    let forged = pave_kernel::sign(mal.view.scheme(), &mal.key, &coin.holder, Op::Split { state: coin.state, parts, receipt: pave_board::ramp::deposit_receipt(&dep) });
    meet(&mut mal, &mut rampn);
    rampn.view.apply(&forged).unwrap();
    assert_eq!(ramp.scan(&mut rampn, &*chain).unwrap().len(), 1);
    assert!(
        ramp.scan(&mut rampn, &*chain).unwrap().is_empty(),
        "credited once"
    );
    // The ramp stops and starts again, from its sealed state and wallet: it
    // still credits that deposit once, and its pool is the same.
    let pool_before = ramp.pool.script_pubkey();
    drop(ramp);
    let mut ramp = Ramp::load(&state).unwrap();
    let mut rampn = Node::load(&dir.join("ramp")).unwrap();
    assert_eq!(ramp.pool.script_pubkey(), pool_before);
    assert!(ramp.scan(&mut rampn, &*chain).unwrap().is_empty(), "credited once, across a restart");
    meet(&mut ana, &mut rampn);
    meet(&mut treasurer, &mut rampn);
    assert_eq!(held(&ana, &schema), 99_000, "less the 1% fee");
    assert_eq!(held(&treasurer, &schema), 1_000);

    // It's credit like any other: Ana pays Bea 40,000.
    meet(&mut ana, &mut bea);
    let inv = bea.invoice_in(schema, 40_000, Hash([1; 32])).unwrap();
    pay(&mut ana, &mut bea, &inv);
    meet(&mut ana, &mut bea);
    assert_eq!((held(&ana, &schema), held(&bea, &schema)), (59_000, 40_000));

    // Bea withdraws 30,000 to her Bitcoin address: a payment to the ramp
    // against an invoice that commits to the address and amount.
    let (bea_addr, bea_spk) = address();
    chain.watch_spk(&bea_spk).unwrap();
    meet(&mut bea, &mut rampn);
    let inv = ramp
        .request_withdrawal(&mut rampn, &*chain, &bea_addr.to_string(), 30_000)
        .unwrap();
    let rec = pay_record(&mut bea, &mut rampn, &inv);
    let ack = ramp.take_payment(&mut rampn, &rec, chain.height().unwrap()).unwrap();
    bea.confirm(&rec, &ack).unwrap();
    let review = ramp.payout_for(&*chain, &[0]).unwrap();
    let fee = review.miner_fee;
    assert!(fee > 0 && fee == ramp.fee_rate(&*chain).unwrap() * ramp.pool.max_vsize(&review.tx, &review.prevouts), "sized by the fee rate: {fee}");
    for a in auditors.iter_mut() {
        meet(a, &mut rampn);
    }
    // Too early: the challenge period is six blocks.
    let early = cosigners[0]
        .review(&auditors[0], &ramp.info, &ramp.terms, &ramp.pool, &review, &*chain)
        .unwrap_err();
    assert!(early.why.contains("challenge period") && early.item == Some(0) && !early.hold, "{early}");
    chain.mine(6).unwrap();
    let h = chain.height().unwrap();
    let sig0 = cosigners[0]
        .review(&auditors[0], &ramp.info, &ramp.terms, &ramp.pool, &review, &*chain)
        .unwrap();
    let sig1 = cosigners[1]
        .review(&auditors[1], &ramp.info, &ramp.terms, &ramp.pool, &review, &*chain)
        .unwrap();
    // The right memo on a payment of less: the treasurer pays 500 of its fee under Bea's memo.
    let tcoin = treasurer.my_coins_in(&schema)[0].clone();
    let Op::Split { receipt, .. } = review.items[0].payment.op.clone() else {
        panic!()
    };
    let parts = vec![
        (500, rampn.receive().unwrap()),
        (500, treasurer.receive().unwrap()),
    ];
    let short = pave_kernel::sign(
        treasurer.view.scheme(),
        &treasurer.key,
        &tcoin.holder,
        Op::Split {
            state: tcoin.state,
            parts,
            receipt,
        },
    );
    auditors[2].view.apply(&short).unwrap();
    // A review the ramp tampered with, each way, is refused.
    let mut refuse = |r: &Review| {
        cosigners[2]
            .review(&auditors[2], &ramp.info, &ramp.terms, &ramp.pool, r, &*chain)
            .unwrap_err()
            .why
    };
    let (evil, evil_spk) = address();
    let send = 30_000 - 300 - fee;
    let mut r = review.clone();
    r.items[0].address = evil.to_string();
    r.tx.output[0].script_pubkey = evil_spk.clone();
    assert!(
        refuse(&r).contains("doesn't commit"),
        "another address than the payment commits to"
    );
    let mut r = review.clone();
    r.items[0].amount = 40_000;
    r.tx.output[0].value = bitcoin::Amount::from_sat(40_000 - 400 - fee);
    assert!(refuse(&r).contains("doesn't commit"), "another amount");
    let mut r = review.clone();
    r.tx.output[0].script_pubkey = evil_spk.clone();
    assert!(refuse(&r).contains("recipient its share"));
    let mut r = review.clone();
    r.tx.output[0].value = bitcoin::Amount::from_sat(send + 1);
    assert!(refuse(&r).contains("recipient its share"));
    // More to the miners than the withdrawal pays them: less change to the pool.
    let mut r = review.clone();
    r.tx.output[1].value = bitcoin::Amount::from_sat(r.tx.output[1].value.to_sat() - 1);
    assert!(refuse(&r).contains("other than the withdrawals' shares"));
    let mut r = review.clone();
    r.miner_fee = 30_000 - 300 - 400;
    r.tx.output[0].value = bitcoin::Amount::from_sat(400);
    assert!(refuse(&r).contains("over this co-signer's rate"), "{}", refuse(&r));
    let mut r = review.clone();
    r.items.push(r.items[0].clone());
    r.tx.output.insert(1, r.tx.output[0].clone());
    assert!(refuse(&r).contains("twice"));
    let mut r = review.clone();
    r.tx.output[1].script_pubkey = evil_spk.clone();
    assert!(
        refuse(&r).contains("outside the pool"),
        "change to someone else"
    );
    let mut r = review.clone();
    r.prevouts[0].script_pubkey = evil_spk.clone();
    assert!(refuse(&r).contains("outside the pool"));
    let mut r = review.clone();
    r.items[0].paid_at = h;
    assert!(
        refuse(&r).contains("challenge period"),
        "the window runs from the payment"
    );
    let mut r = review.clone();
    r.items[0].payment = short;
    assert!(refuse(&r).contains("isn't this amount"), "{}", refuse(&r));
    let mut r = review.clone();
    r.items[0].payment.op = Op::Retire {
        state: Hash([0; 32]),
    };
    assert!(refuse(&r).contains("not a payment"));
    // One co-signer isn't enough; nor are two on a payout altered after.
    let e = ramp
        .complete(
            &mut rampn,
            &mut *chain,
            review.clone(),
            &[sig0.iter().copied().map(Some).collect()],
        )
        .unwrap_err();
    assert!(ramp.withdrawals[0].done.is_none() && ramp.sent.is_empty(), "a refused payout is struck off");
    // The chain's own words: ours, or bitcoind's script check.
    assert!(e.contains("2 needed") || e.contains("script-verify"), "{e}");
    let mut altered = review.clone();
    altered.tx.output[0].script_pubkey = address().1;
    let both = vec![
        sig0.iter().copied().map(Some).collect::<Vec<_>>(),
        sig1.iter().copied().map(Some).collect(),
    ];
    assert!(ramp
        .complete(&mut rampn, &mut *chain, altered, &both)
        .unwrap_err()
        .contains("verif"));
    let last_review = review.clone();
    let txid = ramp
        .complete(&mut rampn, &mut *chain, review, &both)
        .unwrap();
    assert_eq!(rampn.ramp_ledger(&schema).retired, 29_700, "retired as the sats leave");
    chain.mine(1).unwrap();
    assert_eq!(
        chain.received(&bea_spk).unwrap(),
        send,
        "less the 1% fee and the miners'"
    );
    assert_eq!(ramp.withdrawals[0].done, Some(txid));
    // The ramp asks again from the unclaimed 50,000: a second payout of
    // Bea's withdrawal that doesn't conflict with the first. The co-signers
    // who signed the first refuse, even after a restart, so it can't reach
    // two signatures.
    let fifty = chain.unspent(&ramp.pool.script_pubkey()).unwrap().into_iter().find(|(_, o)| o.value.to_sat() == 50_000).unwrap();
    let mut again = last_review.clone();
    again.tx.input[0].previous_output = fifty.0;
    again.prevouts = vec![fifty.1.clone()];
    again.tx.output[1].value = bitcoin::Amount::from_sat(50_000 - 29_700);
    let mut reloaded = Cosigner::at(&dir.join("cosigner0")).unwrap();
    for c in [&mut reloaded, &mut cosigners[1]] {
        let e = c.review(&auditors[0], &ramp.info, &ramp.terms, &ramp.pool, &again, &*chain).unwrap_err();
        assert!(e.why.contains("doesn't conflict"), "{e}");
    }
    // The third co-signer never saw the first, so it signs: one signature,
    // and a majority is needed. That's why the threshold must be one.
    cosigners[2].review(&auditors[0], &ramp.info, &ramp.terms, &ramp.pool, &again, &*chain).unwrap();
    // It won't then sign yet another that doesn't conflict with that one,
    // which is still live: its input is unspent.
    let other = ramp.payout_for(&*chain, &[0]).unwrap();
    assert_ne!(other.tx.input[0].previous_output, fifty.0);
    assert!(cosigners[2].review(&auditors[0], &ramp.info, &ramp.terms, &ramp.pool, &other, &*chain).unwrap_err().why.contains("doesn't conflict"));
    // A payout offered for signatures is spent from first next time, so
    // co-signers who signed it can sign the next.
    ramp.offer(&again).unwrap();
    assert_eq!(ramp.payout_for(&*chain, &[0]).unwrap().tx.input[0].previous_output, fifty.0);
    // Settling is once, even if the ramp stopped before it noted it had.
    for s in ramp.sent.iter_mut() {
        s.settled = false;
    }
    ramp.follow(&mut rampn, &mut *chain).unwrap();
    assert_eq!(rampn.ramp_ledger(&schema).retired, 29_700);
    // A refresh: the pool's 50,000, ten blocks deep, and the payout's
    // change fold into one pool output, the miners paid from the fee address.
    chain.watch_spk(&ramp.fee_spk()).unwrap();
    chain.pay(ramp.fee_spk(), 10_000, None).unwrap();
    chain.mine(1).unwrap();
    let rf = ramp.refresh_due(&*chain).unwrap().expect("the oldest output is past refresh_at");
    let pool_in: u64 = rf.prevouts.iter().filter(|o| o.script_pubkey == ramp.pool.script_pubkey()).map(|o| o.value.to_sat()).sum();
    assert_eq!((rf.tx.input.len(), rf.tx.output[0].value.to_sat()), (3, pool_in));
    for (out, value) in [(0, pool_in - 1), (1, rf.tx.output[1].value.to_sat() + 1)] {
        let mut bad = rf.clone();
        bad.tx.output[out].value = bitcoin::Amount::from_sat(value);
        bad.tx.output[out].script_pubkey = if out == 0 { ramp.pool.script_pubkey() } else { address().1 };
        if out == 1 {
            bad.tx.output[0].value = bitcoin::Amount::from_sat(pool_in - 1);
        }
        assert!(cosigners[0].review_refresh(&ramp.pool, &bad).unwrap_err().contains("put back in the pool"), "sats out of the pool");
    }
    // All three signing is refused too: the leaf takes exactly two.
    let all: Vec<_> = (0..3).map(|c| cosigners[c].review_refresh(&ramp.pool, &rf).unwrap()).collect();
    let e = ramp.complete_refresh(&mut *chain, rf.clone(), &all).unwrap_err();
    assert!(e.contains("takes exactly 2") || e.contains("false/empty top stack"), "{e}");
    assert!(ramp.sent.is_empty());
    let sigs: Vec<_> = (0..2).map(|c| cosigners[c].review_refresh(&ramp.pool, &rf).unwrap()).collect();
    ramp.complete_refresh(&mut *chain, rf, &sigs).unwrap();
    chain.mine(1).unwrap();
    ramp.follow(&mut rampn, &mut *chain).unwrap();
    assert_eq!(chain.unspent(&ramp.pool.script_pubkey()).unwrap().len(), 1);
    assert_eq!(ramp.spendable(&*chain).unwrap().len(), 1, "its own change, spendable at one confirmation");
    // The second payout the third co-signer signed is dead now: its input
    // went into the refresh. So it would sign another, but the two who
    // signed the first, which confirmed, won't.
    let third = ramp.payout_for(&*chain, &[0]).unwrap();
    cosigners[2].review(&auditors[0], &ramp.info, &ramp.terms, &ramp.pool, &third, &*chain).unwrap();
    assert!(cosigners[0].review(&auditors[0], &ramp.info, &ramp.terms, &ramp.pool, &third, &*chain).unwrap_err().why.contains("doesn't conflict"));

    // The audit: what's outstanding is what the pool holds.
    for a in auditors.iter_mut() {
        meet(a, &mut rampn);
    }
    let ledger = auditors[2].ramp_ledger(&schema);
    // Minted to the float, less what's still in it, is what was credited.
    assert_eq!((ledger.minted - ledger.float, ledger.retired), (100_000, 29_700));
    let pool_sats = chain.balance(&ramp.pool.script_pubkey()).unwrap() - 50_000; // less the unclaimed deposit
    assert_eq!(ledger.outstanding(), pool_sats);

    // Paid in the town's own credit, not the ramp's: no payout.
    let (cy_addr, _) = address();
    meet(&mut cy, &mut rampn);
    let inv = ramp
        .request_withdrawal(&mut rampn, &*chain, &cy_addr.to_string(), 20_000)
        .unwrap();
    assert_eq!(inv.credit, Some(schema));
    assert!(
        cy.offer(&inv).is_err(),
        "Cy holds none of the ramp's credit"
    );
    let cash = cy.my_coins()[0].state;
    let rec = cy.pay_invoice(&inv, cash).unwrap();
    let e = ramp
        .take_payment(&mut rampn, &rec, chain.height().unwrap())
        .unwrap_err();
    assert!(e.contains("another credit"), "{e}");
    // A ramp that pays out anyway: the auditors see it was cash.
    meet(&mut auditors[0], &mut rampn);
    meet(&mut auditors[0], &mut cy);
    let w = ramp.withdrawals[1].clone();
    let cash_review = Review {
        items: vec![Item {
            withdrawal: 1,
            address: w.address.clone(),
            amount: w.amount,
            nonce: w.nonce,
            payment: rec.clone(),
            paid_at: 0,
        }],
        miner_fee: last_review.miner_fee,
        tx: last_review.tx.clone(),
        prevouts: last_review.prevouts.clone(),
    };
    let e = cosigners[0]
        .review(&auditors[0], &ramp.info, &ramp.terms, &ramp.pool, &cash_review, &*chain)
        .unwrap_err();
    assert!(e.why.contains("ramp's credit") && e.hold, "{e}");
    // Small withdrawals: the smallest that leaves dust after the town's fee
    // and the miners' at today's rate, and one sat less.
    let alone = ramp.miner_fee_alone(&*chain, &address().1).unwrap();
    let least = (330 + alone..).find(|a| a - a / 100 - alone >= 330).unwrap();
    assert!(ramp
        .request_withdrawal(&mut rampn, &*chain, &cy_addr.to_string(), least - 1)
        .unwrap_err()
        .contains("too small"));
    assert_eq!(ramp.quote(&*chain, &cy_addr.to_string(), least).unwrap(), 330);
    let n = ramp.withdrawals.len();
    ramp.request_withdrawal(&mut rampn, &*chain, &cy_addr.to_string(), least)
        .unwrap();
    assert_eq!(ramp.withdrawals.len(), n + 1);
    assert!(ramp.payout_for(&*chain, &[n]).unwrap_err().contains("not paid"));
    assert!(ramp
        .request_withdrawal(&mut rampn, &*chain, "not an address", 6_000)
        .is_err());
    assert!(
        ramp.request_withdrawal(
            &mut rampn,
            &*chain,
            &bitcoin::Address::p2tr(
                &Secp256k1::new(),
                Keypair::new(
                    &Secp256k1::new(),
                    &mut bitcoin::secp256k1::rand::thread_rng()
                )
                .x_only_public_key()
                .0,
                None,
                KnownHrp::Mainnet
            )
            .to_string(),
            6_000
        )
        .is_err(),
        "a mainnet address on a regtest ramp"
    );

    // Ana withdraws 20,000 but spends the same coin to Bea too. The
    // auditors who hear of it refuse, so the payout can't be co-signed.
    let (ana_addr, _) = address();
    meet(&mut ana, &mut rampn);
    let ana_w = ramp.withdrawals.len();
    let inv = ramp
        .request_withdrawal(&mut rampn, &*chain, &ana_addr.to_string(), 20_000)
        .unwrap();
    let coin = ana.my_coins_in(&schema)[0].clone();
    let rec = pay_record(&mut ana, &mut rampn, &inv);
    let ack = ramp.take_payment(&mut rampn, &rec, chain.height().unwrap()).unwrap();
    ana.confirm(&rec, &ack).unwrap();
    let state = coin.state;
    let to_bea = bea.receive().unwrap();
    let twice = pave_kernel::sign(
        ana.view.scheme(),
        &ana.key,
        &coin.holder,
        Op::Transfer {
            state,
            to: to_bea,
            receipt: Hash([2; 32]),
        },
    );
    let _ = bea.view.apply(&twice);
    meet(&mut ana, &mut bea);
    chain.mine(6).unwrap();
    let review = ramp.payout_for(&*chain, &[ana_w]).unwrap();
    // Two auditors meet Bea; the third only hears the evidence by gossip.
    for a in auditors.iter_mut() {
        meet(a, &mut rampn);
    }
    for a in auditors.iter_mut().skip(1) {
        meet(a, &mut bea);
    }
    let ev: Vec<_> = bea.view.evidence().cloned().collect();
    assert!(!ev.is_empty());
    for e in &ev {
        assert!(auditors[0].view.import_evidence(e));
    }
    assert!(auditors[0].view.conflicts().is_empty());
    for (c, a) in cosigners.iter_mut().zip(&auditors) {
        let e = c
            .review(a, &ramp.info, &ramp.terms, &ramp.pool, &review, &*chain)
            .unwrap_err();
        assert!(e.why.contains("spent twice") && e.hold && e.item == Some(0), "{e}");
    }

    // An epoch anchor: the town's tick head and the ramp's ledger, which an
    // auditor recomputes from its own view.
    chain.watch_spk(&ramp.fee_spk()).unwrap();
    chain.pay(ramp.fee_spk(), 10_000, None).unwrap();
    chain.mine(1).unwrap();
    let head = pave_protocol::head(&rampn.view, &rampn.town.sequence)
        .map(|h| h.state)
        .unwrap_or(Hash([0; 32]));
    ramp.anchor(&rampn, &mut *chain, 1, &head).unwrap();
    chain.mine(1).unwrap();
    meet(&mut auditors[0], &mut rampn);
    assert_eq!(
        chain.anchors().unwrap(),
        vec![(1, anchor_hash(&head, &auditors[0].ramp_ledger(&schema), rampn.know.trust().map(|b| b.hash()).as_ref()))]
    );
    // It commits to what's in the float too: what's outstanding, against
    // the pool, is minted less retired less the float.
    let ledger = auditors[0].ramp_ledger(&schema);
    assert!(ledger.float > 0);
    let unfloated = pave_board::ramp::Ledger { float: 0, ..ledger.clone() };
    let bundle = rampn.know.trust().map(|b| b.hash());
    assert_ne!(anchor_hash(&head, &ledger, bundle.as_ref()), anchor_hash(&head, &unfloated, bundle.as_ref()));
    // And to the town's trust bundle: a different set of trusted keys is a
    // different anchor.
    assert_ne!(anchor_hash(&head, &ledger, Some(&Hash([7; 32]))), anchor_hash(&head, &ledger, None));

    // A ramp that credits one deposit twice: anyone's audit shows it, and
    // what's outstanding then exceeds the pool.
    let (claim, c) = bea.deposit_claim(&schema).unwrap();
    chain.pay(ramp.pool.script_pubkey(), 10_000, Some(&deposit_data(&c.0))).unwrap();
    chain.mine(3).unwrap();
    let d = chain
        .deposits(&ramp.pool.script_pubkey()).unwrap()
        .into_iter()
        .find(|d| d.commitment == c.0)
        .unwrap();
    let dep = pave_board::ramp::Deposit {
        id: format!("{}:{}", d.outpoint.txid, d.outpoint.vout),
        amount: d.sats,
        commitment: c,
        confirmations: d.confirmations,
    };
    rampn.credit_deposit(&ramp.info, &dep, &claim).unwrap();
    rampn.credit_deposit(&ramp.info, &dep, &claim).unwrap();
    meet(&mut auditors[1], &mut rampn);
    let ledger = auditors[1].ramp_ledger(&schema);
    assert_eq!(ledger.double_credits.len(), 1);
    assert_eq!(
        ledger.outstanding(),
        chain.balance(&ramp.pool.script_pubkey()).unwrap() - 50_000 + 10_000,
        "outstanding exceeds the pool by the second credit"
    );

    // The ramp is gone. Once the pool's outputs are ten blocks deep, two of
    // the three co-signers alone move them to a new ramp's pool, as the
    // town agreed: not sooner, not one of them alone, and nowhere else.
    let pool = ramp.pool.clone();
    let next = Pool::new(
        Keypair::new(&Secp256k1::new(), &mut bitcoin::secp256k1::rand::thread_rng()).x_only_public_key().0,
        cosigners.iter().map(|c| c.public()).collect(),
        2,
        RECOVERY,
    )
    .unwrap();
    chain.watch(&next).unwrap();
    let to = next.script_pubkey();
    let sign = |s: &Sweep, by: &[usize]| -> Vec<Vec<Option<bitcoin::secp256k1::schnorr::Signature>>> {
        (0..cosigners.len())
            .map(|c| if by.contains(&c) { cosigners[c].review_sweep(&pool, s, &to).unwrap().into_iter().map(Some).collect() } else { vec![] })
            .collect()
    };
    let all = chain.unspent(&pool.script_pubkey()).unwrap();
    let ready = Sweep::ready(&pool, &*chain, to.clone(), 1_000).unwrap();
    assert_eq!(ready.prevouts.len(), all.len() - 1, "Bea's last deposit is only three blocks deep");
    let early = Sweep::new(&pool, all.clone(), to.clone(), 1_000).unwrap();
    let e = early.clone().complete(&pool, &mut *chain, &sign(&early, &[0, 1])).unwrap_err();
    // Ours, or bitcoind's BIP 68 check.
    assert!(e.contains("younger than its relative lock") || e.contains("non-BIP68-final"), "{e}");
    chain.mine(7).unwrap();
    let sweep = Sweep::ready(&pool, &*chain, to.clone(), 1_000).unwrap();
    assert_eq!(sweep.prevouts.len(), all.len(), "all ten blocks deep now");
    let e = sweep.clone().complete(&pool, &mut *chain, &sign(&sweep, &[2])).unwrap_err();
    assert!(e.contains("2 needed") || e.contains("false/empty top stack"), "{e}");
    // A sequence under the timelock gets past BIP 68 on outputs this deep;
    // the leaf's CHECKSEQUENCEVERIFY refuses it.
    let mut short = sweep.clone();
    for i in short.tx.input.iter_mut() {
        i.sequence = bitcoin::Sequence::from_height(pool.recovery - 1);
    }
    let e = short.clone().complete(&pool, &mut *chain, &sign(&short, &[0, 1])).unwrap_err();
    assert!(e.contains("under the recovery timelock") || e.contains("Locktime requirement not satisfied"), "{e}");
    // The co-signers check where it goes and what it spends.
    let mut elsewhere = sweep.clone();
    elsewhere.tx.output[0].script_pubkey = address().1;
    assert!(cosigners[0].review_sweep(&pool, &elsewhere, &to).unwrap_err().contains("other than where the town agreed"));
    let mut outside = sweep.clone();
    outside.prevouts[0].script_pubkey = address().1;
    assert!(cosigners[0].review_sweep(&pool, &outside, &to).unwrap_err().contains("outside the pool"));
    let swept: u64 = sweep.prevouts.iter().map(|o| o.value.to_sat()).sum();
    let sigs = sign(&sweep, &[0, 2]);
    sweep.complete(&pool, &mut *chain, &sigs).unwrap();
    chain.mine(1).unwrap();
    assert_eq!(chain.balance(&pool.script_pubkey()).unwrap(), 0, "the old pool is empty");
    assert_eq!(chain.balance(&to).unwrap(), swept - 1_000, "the new pool holds it, less the miners' fee");
    let _ = std::fs::remove_dir_all(&dir);
}

/// One round of the ramp and its co-signers, after mining a block if `mine`.
fn round<C: Faucet>(ramp: &mut Ramp, rampn: &mut Node, chain: &mut C, auto: &mut [AutoCosigner], mine: bool) -> Vec<Event> {
    if mine {
        chain.mine(1).unwrap();
    }
    let mut signers: Vec<&mut dyn Signer> = auto.iter_mut().map(|a| a as &mut dyn Signer).collect();
    ramp.tick(rampn, chain, &mut signers).unwrap()
}

/// Visitors in for an evening and a night, with no one at the ramp's or the
/// co-signers' keyboards: each round is a block. They deposit, are
/// credited once the deposits are final, buy dinner, and cash out in the
/// morning, all of them in one payout. One who double-spent is held while
/// the others are paid. The ramp and a co-signer restart overnight; the
/// operator forgets to fund the fee address until the ramp says so; a
/// dropped payout is sent again; and no pool output ever gets as deep as
/// the recovery timelock, so the co-signers never could move it alone.
pub fn visitors<C: Faucet>(name: &str, chain: &mut C) {
    let dir = std::env::temp_dir().join(format!("pave-ramp-day-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut town = Node::init_town(&dir.join("town"), "test").unwrap();
    let mut rampn = join(&mut town, "ramp", &dir, &[]);
    let mut cafe = join(&mut town, "cafe", &dir, &[]);
    let mut treasurer = join(&mut town, "treasurer", &dir, &[]);
    let treasury = treasurer.receive().unwrap();
    let auditors: Vec<Node> = (0..3).map(|i| join(&mut town, &format!("aud{i}"), &dir, &[])).collect();
    let cosigners: Vec<Cosigner> = (0..3).map(|i| Cosigner::at(&dir.join(format!("cosigner{i}"))).unwrap()).collect();
    let state = dir.join("ramp.state");
    let terms = Terms::new("Pine sats, backed by ramp R", 10_000_000).with_recovery(12);
    let mut ramp = Ramp::open(&mut town, &mut rampn, terms, cosigners.iter().map(|c| c.public()).collect(), 2, treasury, &state).unwrap();
    meet(&mut rampn, &mut town);
    let schema = ramp.info.schema;
    chain.watch(&ramp.pool).unwrap();
    chain.watch_spk(&ramp.fee_spk()).unwrap();
    let mut auto: Vec<AutoCosigner> = cosigners
        .into_iter()
        .zip(auditors)
        .map(|(cosigner, node)| AutoCosigner { cosigner, node, info: ramp.info.clone(), terms: ramp.terms.clone(), pool: ramp.pool.clone() })
        .collect();
    let pool = ramp.pool.clone();
    let deep = |chain: &C| chain.unspent_deep(&pool.script_pubkey(), pool.recovery as u32).unwrap();

    // Evening: three visitors join and deposit from their own Bitcoin wallets.
    let mut vs: Vec<Node> = ["vic", "val", "vex"].iter().map(|n| join(&mut town, n, &dir, &[])).collect();
    for (v, sats) in vs.iter_mut().zip([60_000, 40_000, 30_000]) {
        let (claim, c) = v.deposit_claim(&schema).unwrap();
        chain.pay(pool.script_pubkey(), sats, Some(&deposit_data(&c.0))).unwrap();
        ramp.claim(c, claim).unwrap();
    }
    let mut credited = 0;
    for r in 1..=3 {
        let ev = round(&mut ramp, &mut rampn, chain, &mut auto, true);
        credited += ev.iter().filter(|e| matches!(e, Event::Credited(_))).count();
        assert_eq!(credited, if r < 3 { 0 } else { 3 }, "credited at three confirmations: {ev:?}");
    }
    for v in vs.iter_mut() {
        meet(v, &mut rampn);
    }
    assert_eq!(vs.iter().map(|v| held(v, &schema)).collect::<Vec<_>>(), vec![59_400, 39_600, 29_700]);

    // Dinner: each pays the cafe 10,000.
    for v in vs.iter_mut() {
        meet(v, &mut cafe);
        let inv = cafe.invoice_in(schema, 10_000, Hash([3; 32])).unwrap();
        pay(v, &mut cafe, &inv);
    }

    // Overnight the ramp and a co-signer restart, from what they sealed.
    drop(ramp);
    drop(rampn);
    let mut ramp = Ramp::load(&state).unwrap();
    let mut rampn = Node::load(&dir.join("ramp")).unwrap();
    let a0 = auto.remove(0);
    drop(a0);
    auto.insert(0, AutoCosigner { cosigner: Cosigner::at(&dir.join("cosigner0")).unwrap(), node: Node::load(&dir.join("aud0")).unwrap(), info: ramp.info.clone(), terms: ramp.terms.clone(), pool: pool.clone() });
    // The pool's oldest outputs near the timelock; nobody funded the fee
    // address, so the ramp says what it needs.
    let mut stalled = None;
    for _ in 0..8 {
        let ev = round(&mut ramp, &mut rampn, chain, &mut auto, true);
        assert!(!ev.iter().any(|e| matches!(e, Event::Credited(_))), "credited once, across a restart: {ev:?}");
        if let Some(Event::Stalled(s)) = ev.iter().find(|e| matches!(e, Event::Stalled(_))) {
            stalled = Some(s.clone());
            break;
        }
    }
    let stalled = stalled.expect("the ramp asks for the fee address to be funded");
    assert!(stalled.contains("fund the fee address"), "{stalled}");
    chain.pay(ramp.fee_spk(), 20_000, None).unwrap();
    let mut refreshed = 0;
    for _ in 0..2 {
        let ev = round(&mut ramp, &mut rampn, chain, &mut auto, true);
        refreshed += ev.iter().filter(|e| matches!(e, Event::Refreshed(_))).count();
        assert!(deep(chain).is_empty(), "no pool output reaches the timelock");
    }
    assert_eq!(refreshed, 1);
    round(&mut ramp, &mut rampn, chain, &mut auto, true);
    assert_eq!(chain.unspent(&pool.script_pubkey()).unwrap().len(), 1, "folded into one output");

    // Morning: each cashes out what's left, to its own address. Vex also
    // pays its coin to the cafe, which two of the auditors hear about.
    let mut addrs = vec![];
    let mut amounts = vec![];
    let vex_coin = vs[2].my_coins_in(&schema)[0].clone();
    for v in vs.iter_mut() {
        let (a, spk) = address();
        chain.watch_spk(&spk).unwrap();
        meet(v, &mut rampn);
        let amount = held(v, &schema);
        let inv = ramp.request_withdrawal(&mut rampn, &*chain, &a.to_string(), amount).unwrap();
        let rec = pay_record(v, &mut rampn, &inv);
        let ack = ramp.take_payment(&mut rampn, &rec, chain.height().unwrap()).unwrap();
        v.confirm(&rec, &ack).unwrap();
        addrs.push(spk);
        amounts.push(amount);
    }
    let to_cafe = cafe.receive().unwrap();
    let twice = pave_kernel::sign(vs[2].view.scheme(), &vs[2].key, &vex_coin.holder, Op::Transfer { state: vex_coin.state, to: to_cafe, receipt: Hash([4; 32]) });
    let _ = cafe.view.apply(&twice);
    meet(&mut vs[2], &mut cafe);
    for a in auto.iter_mut().skip(1) {
        meet(&mut a.node, &mut cafe);
    }
    // Nothing goes out during the challenge period; then one payout for
    // the two who didn't cheat, and Vex's is held.
    let mut paid = None;
    let mut share_each = 0;
    for _ in 0..ramp.terms.challenge {
        let ev = round(&mut ramp, &mut rampn, chain, &mut auto, true);
        assert!(deep(chain).is_empty());
        assert!(!ev.iter().any(|e| matches!(e, Event::Refused { .. } | Event::SentAgain(_) | Event::Lost(..))), "nothing offered before its time: {ev:?}");
        if let Some(s) = ramp.sent.iter().find(|s| !s.withdrawals.is_empty()) {
            let prev = vec![bitcoin::TxOut { value: bitcoin::Amount::ZERO, script_pubkey: pool.script_pubkey() }; s.tx.input.len()];
            share_each = (ramp.fee_rate(&*chain).unwrap() * pool.max_vsize(&s.tx, &prev)).div_ceil(2);
        }
        if let Some(Event::PaidOut { txid, withdrawals }) = ev.iter().find(|e| matches!(e, Event::PaidOut { .. })) {
            assert!(ev.contains(&Event::Held { withdrawal: 2, why: "the coin this withdrawal paid with was spent twice".into() }), "{ev:?}");
            paid = Some((*txid, withdrawals.clone()));
        }
    }
    let (txid, withdrawals) = paid.expect("paid out once the challenge period passed");
    assert_eq!(withdrawals, vec![0, 1], "both in one payout");
    assert_eq!(chain.height().unwrap(), ramp.withdrawals[0].paid.as_ref().unwrap().1 + ramp.terms.challenge, "as soon as it passed");
    // In the mempool: nothing to do but wait.
    assert_eq!(round(&mut ramp, &mut rampn, chain, &mut auto, false), vec![]);
    // A node that drops its mempool: the ramp sends the payout again.
    if chain.drop_mempool().unwrap() {
        assert_eq!(round(&mut ramp, &mut rampn, chain, &mut auto, false), vec![Event::SentAgain(txid)]);
    }
    let ev = round(&mut ramp, &mut rampn, chain, &mut auto, true);
    assert!(ev.contains(&Event::Confirmed(txid)), "{ev:?}");
    assert!(!ramp.sent.iter().any(|s| s.tx.compute_txid() == txid), "forgotten once confirmed");
    let got: Vec<u64> = addrs.iter().map(|spk| chain.received(spk).unwrap()).collect();
    let share: Vec<u64> = (0..2).map(|i| amounts[i] - amounts[i] / 100 - got[i]).collect();
    assert_eq!(share, vec![share_each; 2], "an equal share of the miners' fee, by the payout's size");
    assert_eq!(got[2], 0, "Vex is held");
    assert!(ramp.withdrawals[2].held.is_some() && ramp.withdrawals[2].done.is_none());

    // The ramp keeps the pool refreshed for as long as it runs, and the
    // audit agrees with the chain: what's outstanding, Vex's held payment
    // included, is what the pool holds.
    for _ in 0..2 * pool.recovery {
        let ev = round(&mut ramp, &mut rampn, chain, &mut auto, true);
        assert!(deep(chain).is_empty(), "no pool output reaches the timelock");
        assert!(!ev.iter().any(|e| matches!(e, Event::PaidOut { .. } | Event::Held { .. } | Event::SentAgain(_) | Event::Lost(..) | Event::Stalled(_))), "{ev:?}");
    }
    assert!(ramp.withdrawals[..2].iter().all(|w| w.held.is_none()));
    meet(&mut auto[2].node, &mut rampn);
    assert_eq!(auto[2].node.ramp_ledger(&schema).outstanding(), chain.balance(&pool.script_pubkey()).unwrap());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Fees: a withdrawal the miners' fee would leave under dust waits for a
/// lower one, and gets what the ramp quoted. (In memory, where the chain's
/// fee estimate can be set.)
pub fn fees(chain: &mut pave_ramp::chain::SimChain) {
    let dir = std::env::temp_dir().join(format!("pave-ramp-fees-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut town = Node::init_town(&dir.join("town"), "test").unwrap();
    let mut rampn = join(&mut town, "ramp", &dir, &[]);
    let mut vic = join(&mut town, "vic", &dir, &[]);
    let mut treasurer = join(&mut town, "treasurer", &dir, &[]);
    let treasury = treasurer.receive().unwrap();
    let cosigners: Vec<Cosigner> = (0..3).map(|_| Cosigner::new()).collect();
    let mut ramp = Ramp::open(&mut town, &mut rampn, Terms::new("Pine sats", 1_000_000), cosigners.iter().map(|c| c.public()).collect(), 2, treasury, &dir.join("ramp.state")).unwrap();
    meet(&mut rampn, &mut town);
    let schema = ramp.info.schema;
    Faucet::watch(chain, &ramp.pool).unwrap();
    let auditors: Vec<Node> = (0..3).map(|i| join(&mut town, &format!("aud{i}"), &dir, &[])).collect();
    let mut auto: Vec<AutoCosigner> = cosigners.into_iter().zip(auditors).map(|(cosigner, node)| AutoCosigner { cosigner, node, info: ramp.info.clone(), terms: ramp.terms.clone(), pool: ramp.pool.clone() }).collect();
    let (claim, c) = vic.deposit_claim(&schema).unwrap();
    chain.pay(ramp.pool.script_pubkey(), 10_000, Some(&deposit_data(&c.0)));
    ramp.claim(c, claim).unwrap();
    for _ in 0..3 {
        round(&mut ramp, &mut rampn, chain, &mut auto, true);
    }
    meet(&mut vic, &mut rampn);
    let (a, spk) = address();
    let alone = ramp.miner_fee_alone(&*chain, &spk).unwrap();
    chain.fee_rate = Some(4);
    assert_eq!(ramp.miner_fee_alone(&*chain, &spk).unwrap(), 2 * alone, "the chain's estimate when it has one, else the terms' 2 sats a vbyte");
    chain.fee_rate = None;
    let least = (330 + alone..).find(|n| n - n / 100 - alone >= 330).unwrap();
    let inv = ramp.request_withdrawal(&mut rampn, &*chain, &a.to_string(), least).unwrap();
    let rec = pay_record(&mut vic, &mut rampn, &inv);
    ramp.take_payment(&mut rampn, &rec, chain.height().unwrap()).unwrap();
    // Fees rise: at 3 sats a vbyte it would get something, but under dust,
    // so the ramp holds it back rather than offer it.
    chain.fee_rate = Some(3);
    assert!((1..330).contains(&ramp.quote(&*chain, &a.to_string(), least).unwrap()));
    for _ in 0..ramp.terms.challenge + 2 {
        let ev = round(&mut ramp, &mut rampn, chain, &mut auto, true);
        assert!(ev.is_empty(), "waits, not refused: {ev:?}");
    }
    assert!(ramp.withdrawals[0].done.is_none() && ramp.withdrawals[0].held.is_none());
    // They fall back: paid out, exactly what was quoted.
    chain.fee_rate = Some(2);
    let ev = round(&mut ramp, &mut rampn, chain, &mut auto, true);
    assert!(ev.iter().any(|e| matches!(e, Event::PaidOut { .. })), "{ev:?}");
    chain.mine(1);
    assert_eq!(chain.received(&spk), 330);
    let _ = std::fs::remove_dir_all(&dir);
}
