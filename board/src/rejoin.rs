//! Rejoining after the town rotates its registrar (docs/briolette.md;
//! Briolette rotates transfer-credential groups). The old group stays
//! trusted for the signatures already made under it, since the town's own
//! role keys from genesis are in it, but its members' credentials get
//! tickets only before the epoch the trust bundle names
//! ([`pave_protocol::GroupKey`]). So a registrar key that leaks after its
//! rotation can make members that never get a ticket, and can't rejoin them
//! either.
//!
//! - **Rejoin.** Before then, a member asks the new registrar for a
//!   credential, signed under its old one with a basename for the new
//!   group: a pseudonym that's the same however often it asks, so it
//!   rejoins once, and with standing against the cheat list, so a known
//!   cheat can't. The town learns nothing else.
//! - **Two keys.** The wallet's new key takes every fresh credential; its
//!   old one stays to spend what it already holds. Those coins pass on, or
//!   swap, as any coin does while its ticket lasts.

use crate::node::Node;
use pave_kernel::hash::{encode, hash_of};
use pave_kernel::{Credential, Scheme, Sig};
use pave_protocol::Standing;
use pave_scheme_briolette::{join_nonce, BrioletteV1, HolderKey, JoinReply, JoinRequest, PendingKey};
use serde::{Deserialize, Serialize};

/// The basename a rejoin to `group` is signed under.
pub fn rejoin_basename(group: &[u8]) -> Vec<u8> {
    hash_of("pave/rejoin/nym/v1", &group.to_vec()).0.to_vec()
}

fn rejoin_bytes(group: &[u8], req: &JoinRequest) -> Vec<u8> {
    encode(&("pave/rejoin/v1", group, &req.public_key, &req.nonce))
}

/// A member's request to join the town's new group.
#[derive(Clone, Serialize, Deserialize)]
pub struct Rejoin {
    /// The new group, as the newest bundle names it.
    pub group: Vec<u8>,
    pub transfer: JoinRequest,
    /// A fresh credential of the old key, its signature under
    /// [`rejoin_basename`], and its standing.
    pub cred: Credential,
    pub sig: Sig,
    pub standing: Standing,
}

impl Node {
    /// The key holding `cred`: the current one, or an older one in the
    /// group `cred` is in.
    pub fn key_for(&self, cred: &Credential) -> &HolderKey {
        if self.old_keys.is_empty() {
            return &self.key;
        }
        let g = self.view.scheme().group_of(&cred.0);
        self.old_keys.iter().find(|(k, _)| Some(k) == g).map_or(&self.key, |(_, key)| key)
    }

    /// Whether `cred` may hold a ticket dated `epoch`: not if it's in a
    /// replaced registrar's group past its last epoch.
    pub fn ticketable(&self, cred: &Credential, epoch: u32) -> bool {
        let bundle = self.operator.as_ref().map(|o| &o.trust).or(self.know.trust());
        match (bundle, self.view.scheme().group_of(&cred.0)) {
            (Some(b), Some(g)) => b.tickets_group(g, epoch),
            _ => true,
        }
    }

    /// A credential in `state`'s history ticketed in a replaced group after
    /// its last epoch: a ticket no honest clerk issued.
    pub(crate) fn retired_hop(&self, state: &pave_kernel::hash::Hash) -> Option<Credential> {
        let coin = self.view.coin(state)?;
        coin.history.iter().find(|c| self.know.tickets.get(*c).is_some_and(|t| !self.ticketable(c, t.ticket.epoch))).cloned()
    }

    /// Member: ask to rejoin the town's newest group, with standing against
    /// `cheats` (the clerk's refill terms).
    pub fn rejoin_request(&self, cheats: &[(Vec<u8>, Vec<u8>)]) -> Result<(PendingKey, Rejoin), String> {
        let group = self.know.trust().and_then(|b| b.groups.last()).cloned().ok_or("no trust bundle naming the town's groups")?;
        if self.view.scheme().group_public_key == group {
            return Err("already in the town's newest group".into());
        }
        let (pending, transfer) = PendingKey::generate(&join_nonce());
        let s = self.view.scheme();
        let cred = s.credential(&self.key);
        let sig = s.sign(&self.key, &cred, &rejoin_bytes(&group, &transfer), Some(&rejoin_basename(&group)));
        let standing = Standing::prove(s, &self.key, &cred, cheats).ok_or("this wallet is a known cheat")?;
        Ok((pending, Rejoin { group, transfer, cred, sig, standing }))
    }

    /// Town: let a member of a replaced group rejoin, once, before that
    /// group's last epoch.
    pub fn answer_rejoin(&mut self, r: &Rejoin) -> Result<JoinReply, String> {
        let now = self.epoch_now()?;
        let terms = self.refill_terms()?;
        let s = self.view.scheme().clone();
        let op = self.operator.as_ref().ok_or("only the town's registrar rejoins members")?;
        if r.group != op.registrar.group_public_key {
            return Err("not the town's current group".into());
        }
        let old = s.group_of(&r.cred.0).filter(|g| **g != r.group).cloned().ok_or("not a credential of a group the town replaced")?;
        let last = op.trust.old_groups.iter().find(|g| g.group == old).map(|g| g.until).ok_or("not a group the town replaced")?;
        if now >= last {
            return Err("too late: that group's members could rejoin only until its last epoch".into());
        }
        if !s.verify(&r.cred, &rejoin_bytes(&r.group, &r.transfer), Some(&rejoin_basename(&r.group)), &r.sig) {
            return Err("the rejoin isn't signed".into());
        }
        let nym = s.nym(&r.sig).ok_or("the rejoin carries no pseudonym")?;
        if r.standing.credential != r.cred || !r.standing.covers(&terms.cheats) || !r.standing.verify(&s) {
            return Err("the rejoin lacks standing".into());
        }
        let reply = op.registrar.issue(&r.transfer)?;
        let op = self.operator.as_mut().unwrap();
        if !op.rejoined.insert(nym) {
            return Err("that member has already rejoined".into());
        }
        self.save()?;
        Ok(reply)
    }

    /// Member: finish rejoining. The new key takes fresh credentials; the
    /// old one stays to spend what it holds. Tickets prefetched for the old
    /// key are dropped: refill for the new one.
    pub fn finish_rejoin(&mut self, pending: PendingKey, group: &[u8], reply: &JoinReply) -> Result<(), String> {
        let key = pending.finish(&BrioletteV1::of(group.to_vec()), reply)?;
        let old = self.view.scheme().group_public_key.clone();
        let was = std::mem::replace(&mut self.key, key);
        self.old_keys.push((old.clone(), was));
        self.pool.clear();
        self.town.group_public_key = group.to_vec();
        if !self.town.groups.contains(&old) {
            self.town.groups.push(old);
        }
        self.view.scheme_mut().group_public_key = group.to_vec();
        self.refresh_groups();
        self.save()
    }
}
