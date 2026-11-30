//! Rejoining after the town rotates its registrar (docs/briolette.md;
//! Briolette rotates transfer-credential groups). The old group stays
//! trusted for the signatures already made under it, until it's dropped.
//! Its members' credentials get
//! tickets only before the epoch the trust bundle names
//! ([`pave_protocol::GroupKey`]). So a registrar key that leaks after its
//! rotation can make members that never get a ticket, and can't rejoin them
//! either.
//!
//! - **Rejoin.** Before then, a member asks the new registrar for a
//!   credential, answering every proven challenge on the groups it has
//!   been in, as Briolette's rejoin does (#60; board/src/eviction.rs): the
//!   registrar checks the answers against the transfer credential it issued
//!   the device, evicts a double spender, and moves the device's record to
//!   its new credential, so it rejoins once.
//! - **Two keys.** The wallet's new key takes every fresh credential; its
//!   old one stays to spend what it already holds. Those coins pass on, or
//!   swap, as any coin does while its ticket lasts.
//! - **Dropped.** The town's role keys are in a group of their own, so none
//!   is in the old one. Once every coin an old-group member signed for is
//!   past its hard expiry, the town drops the group ([`Node::drop_group`])
//!   and wallets stop trusting it at all. A coin of a schema with no hard
//!   expiry (a parcel, a pass) still in an old-group member's history then
//!   checks for no newcomer: its holder moves it on before the group's last
//!   epoch.

use crate::node::Node;
use crate::eviction::{Answers, Challenge};
use pave_kernel::Credential;
use pave_scheme_briolette::{join_nonce, BrioletteV1, HolderKey, JoinReply, JoinRequest, PendingKey};
use serde::{Deserialize, Serialize};

/// A member's request to join the town's new group.
#[derive(Clone, Serialize, Deserialize)]
pub struct Rejoin {
    /// The new group, as the newest bundle names it.
    pub group: Vec<u8>,
    pub transfer: JoinRequest,
    /// Its answers to the challenges, under the transfer credential it was issued.
    pub answers: Answers,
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
        match (self.trust_now(), self.view.scheme().group_of(&cred.0)) {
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

    /// Town: drop a replaced group outright, once every coin its members
    /// signed for is past its hard expiry: the group's last ticket epoch,
    /// plus the longest a coin a ticket received can then live (the gated
    /// schemas' soft and hard expiry). The next bundle says so, and wallets
    /// stop trusting the group for anything.
    pub fn drop_group(&mut self, group: &[u8]) -> Result<(), String> {
        let now = self.epoch_now()?;
        let op = self.operator.as_ref().ok_or("only the town drops its groups")?;
        let g = op.trust.old_groups.iter().find(|g| g.group == group).ok_or("not a group the town replaced")?;
        let life = op.trust.schemas.iter().map(|s| s.soft_expiry.unwrap_or(0) + s.hard_expiry.unwrap_or(0)).max().unwrap_or(0);
        if now < g.until + life {
            return Err(format!("not yet: coins its members signed for may live until epoch {}", g.until + life));
        }
        let op = self.operator.as_mut().unwrap();
        for g in op.trust.old_groups.iter_mut().filter(|g| g.group == group) {
            g.dropped = true;
        }
        op.trust.groups.retain(|g| g != group);
        self.town.groups.retain(|g| g != group);
        self.refresh_groups();
        self.save()
    }

    /// Registrar: the challenges the device issued `transfer` must answer:
    /// those on every access group it has been in.
    pub fn rejoin_challenges(&self, transfer: &Credential) -> Vec<Challenge> {
        let groups = self.operator.as_ref().and_then(|op| op.devices.values().find(|d| d.transfer == *transfer)).map(|d| d.groups.clone()).unwrap_or_default();
        self.challenges_for(&groups)
    }

    /// This wallet's base transfer credential, as its registrar issued it.
    pub fn transfer_credential(&self) -> Credential {
        Credential(self.key.base_credential().to_vec())
    }

    /// Member: ask to rejoin the town's newest group, answering
    /// `challenges` (the registrar's [`Node::rejoin_challenges`]).
    pub fn rejoin_request(&self, challenges: &[Challenge]) -> Result<(PendingKey, Rejoin), String> {
        let group = self.know.trust().and_then(|b| b.groups.last()).cloned().ok_or("no trust bundle naming the town's groups")?;
        if self.view.scheme().group_public_key == group {
            return Err("already in the town's newest group".into());
        }
        let (pending, transfer) = PendingKey::generate(&join_nonce());
        let answers = self.answer(challenges, &transfer)?;
        Ok((pending, Rejoin { group, transfer, answers }))
    }

    /// Town: let a member of a replaced group rejoin, once, before that
    /// group's last epoch, if its answers clear it.
    pub fn answer_rejoin(&mut self, r: &Rejoin) -> Result<JoinReply, String> {
        let now = self.epoch_now()?;
        let s = self.view.scheme().clone();
        let op = self.operator.as_ref().ok_or("only the town's registrar rejoins members")?;
        if r.group != op.registrar.group_public_key {
            return Err("not the town's current group".into());
        }
        let old = s.group_of(&r.answers.transfer.0).filter(|g| **g != r.group).cloned().ok_or("not a credential of a group the town replaced")?;
        let last = op.trust.old_groups.iter().find(|g| g.group == old).map(|g| g.until).ok_or("not a group the town replaced")?;
        if now >= last {
            return Err("too late: that group's members could rejoin only until its last epoch".into());
        }
        let id = self.check_answers(&r.answers, &r.transfer)?;
        let op = self.operator.as_mut().unwrap();
        let reply = op.registrar.issue(&r.transfer)?;
        op.devices.get_mut(&id).unwrap().transfer = Credential(reply.credential.clone());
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
