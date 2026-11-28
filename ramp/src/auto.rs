//! The ramp and its co-signers running on their own, a round per block,
//! with no one at the keyboard: deposits credited once final, every ready
//! withdrawal paid out in one payout once its challenge period has passed,
//! sent spends followed until they confirm and sent again if dropped, and
//! the pool refreshed before the recovery leaf opens on any of it. What it
//! can't do alone, such as a refresh with no sats in the fee address, it
//! reports.
//!
//! A co-signer is a [`Signer`]: [`AutoCosigner`] runs one in this process
//! over its own pave wallet; one over the network would sync the same way,
//! by the ramp's [`Bundle`] of what it lacks.

use crate::chain::L1;
use crate::pool::Pool;
use crate::{Cosigner, Ramp, Refresh, Refusal, Review, Terms};
use bitcoin::key::XOnlyPublicKey;
use bitcoin::secp256k1::schnorr::Signature;
use bitcoin::Txid;
use pave_board::node::{Bundle, Have, Node};
use pave_board::ramp::RampInfo;
use pave_kernel::hash::Hash;

/// A co-signer, as the ramp reaches it.
pub trait Signer {
    fn public(&self) -> XOnlyPublicKey;
    /// What its view holds, so the ramp sends only what it lacks.
    fn have(&self) -> Have;
    /// Take the ramp's records it lacks, then review a payout against its
    /// own view and its own chain.
    fn payout(&mut self, sync: &Bundle, r: &Review, chain: &dyn L1) -> Result<Vec<Signature>, Refusal>;
    fn refresh(&mut self, r: &Refresh) -> Result<Vec<Option<Signature>>, String>;
}

/// A co-signer running on its own: its key and log, its pave wallet, and
/// the ramp's terms as the town posted them.
pub struct AutoCosigner {
    pub cosigner: Cosigner,
    pub node: Node,
    pub info: RampInfo,
    pub terms: Terms,
    pub pool: Pool,
}

impl Signer for AutoCosigner {
    fn public(&self) -> XOnlyPublicKey {
        self.cosigner.public()
    }

    fn have(&self) -> Have {
        self.node.have()
    }

    fn payout(&mut self, sync: &Bundle, r: &Review, chain: &dyn L1) -> Result<Vec<Signature>, Refusal> {
        self.node.absorb_bundle(sync);
        self.cosigner.review(&self.node, &self.info, &self.terms, &self.pool, r, chain)
    }

    fn refresh(&mut self, r: &Refresh) -> Result<Vec<Option<Signature>>, String> {
        self.cosigner.review_refresh(&self.pool, r)
    }
}

/// What a round did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A deposit credited: the split's record.
    Credited(Hash),
    Confirmed(Txid),
    /// A spend the chain had dropped, sent again.
    SentAgain(Txid),
    /// A sent spend the chain now refuses: its inputs went elsewhere.
    Lost(Txid, String),
    Refreshed(Txid),
    PaidOut { txid: Txid, withdrawals: Vec<usize> },
    /// A withdrawal a co-signer won't sign until a ruling, set aside.
    Held { withdrawal: usize, why: String },
    Refused { cosigner: usize, why: String },
    /// Something the ramp can't do on its own, and why.
    Stalled(String),
}

impl Ramp {
    fn index(&self, key: XOnlyPublicKey) -> Option<usize> {
        self.pool.cosigners.iter().position(|k| *k == key)
    }

    /// One round. Credit final deposits and follow what's been sent; then
    /// refresh the pool if that's due, or else pay out every ready
    /// withdrawal in one payout. A withdrawal a co-signer holds is set
    /// aside, so the rest still go.
    pub fn tick<C: L1>(&mut self, node: &mut Node, chain: &mut C, signers: &mut [&mut dyn Signer]) -> Result<Vec<Event>, String> {
        let mut ev: Vec<Event> = self.scan(node, &*chain)?.iter().map(|r| Event::Credited(r.id())).collect();
        let f = self.follow(node, chain)?;
        ev.extend(f.confirmed.into_iter().map(Event::Confirmed));
        ev.extend(f.again.into_iter().map(Event::SentAgain));
        ev.extend(f.lost.into_iter().map(|(t, e)| Event::Lost(t, e)));
        let (n, k) = (self.pool.cosigners.len(), self.pool.threshold);
        match self.refresh_due(&*chain) {
            Ok(Some(r)) => {
                let (mut cosigned, mut got) = (vec![vec![]; n], 0);
                for s in signers.iter_mut() {
                    let Some(c) = self.index(s.public()) else { continue };
                    // Exactly k: the leaf refuses more.
                    if got == k {
                        break;
                    }
                    match s.refresh(&r) {
                        Ok(sig) => {
                            cosigned[c] = sig;
                            got += 1;
                        }
                        Err(why) => ev.push(Event::Refused { cosigner: c, why }),
                    }
                }
                if got < k {
                    ev.push(Event::Stalled("too few co-signers signed the refresh".into()));
                } else {
                    match self.complete_refresh(chain, r, &cosigned) {
                        Ok(t) => {
                            ev.push(Event::Refreshed(t));
                            return Ok(ev);
                        }
                        Err(e) => ev.push(Event::Stalled(format!("the refresh: {e}"))),
                    }
                }
            }
            Ok(None) => {}
            Err(e) => ev.push(Event::Stalled(e)),
        }
        let height = chain.height()?;
        // Each pass either pays out or holds one more withdrawal.
        'round: for _ in 0..=self.withdrawals.len() {
            let Some(r) = self.payout(&*chain, height)? else { break };
            self.offer(&r)?;
            let (mut cosigned, mut got): (Vec<Vec<Option<Signature>>>, usize) = (vec![vec![]; n], 0);
            for s in signers.iter_mut() {
                let Some(c) = self.index(s.public()) else { continue };
                if got == k {
                    break;
                }
                let sync = node.bundle_for(&s.have());
                match s.payout(&sync, &r, &*chain) {
                    Ok(sig) => {
                        cosigned[c] = sig.into_iter().map(Some).collect();
                        got += 1;
                    }
                    Err(Refusal { item: Some(i), hold: true, why }) => {
                        let w = r.items[i].withdrawal;
                        self.withdrawals[w].held = Some(why.clone());
                        self.save()?;
                        ev.push(Event::Held { withdrawal: w, why });
                        continue 'round;
                    }
                    Err(f) => ev.push(Event::Refused { cosigner: c, why: f.why }),
                }
            }
            if got < k {
                ev.push(Event::Stalled("too few co-signers signed the payout".into()));
                break;
            }
            let withdrawals = r.items.iter().map(|it| it.withdrawal).collect();
            match self.complete(node, chain, r, &cosigned) {
                Ok(txid) => ev.push(Event::PaidOut { txid, withdrawals }),
                Err(e) => ev.push(Event::Stalled(format!("the payout: {e}"))),
            }
            break;
        }
        Ok(ev)
    }
}
