//! What a wallet knows beyond its view, and its acceptance policy.
//!
//! The kernel moves anything a holder signs. Whether to *accept* a coin is the
//! recipient's choice: honoring expiry, transfer limits, revocation and
//! evidence. This is the protocol's default policy (`HonestAcceptsInDate` and
//! `HonestNoKnownCheat` in the TLA+ models).
//!
//! Evidence names one credential, the one a cheat double spent under, and
//! links only the two signatures under that state's basename. Offline,
//! enforcement stops at that credential, the revocation bitfield and expiry,
//! as in Briolette: the cheat is evicted at its registrar when it next
//! rejoins (board/src/eviction.rs), and its revoked tickets expire.

use crate::epochs::{head, EpochData};
use crate::gossip::Hint;
use crate::tickets::SignedTicket;
use pave_kernel::{Credential, Hash, Op, Scheme, View};
use std::collections::{BTreeMap, BTreeSet};

/// A wallet's knowledge beyond its view: tickets it has seen (they travel
/// with a coin's provenance), epoch data, and unverified hints.
#[derive(Clone, Debug, Default)]
pub struct Knowledge {
    pub tickets: BTreeMap<Credential, SignedTicket>,
    pub epoch_data: BTreeMap<Hash, EpochData>,
    pub hints: BTreeSet<Hint>,
    /// Trust bundles some known epoch data commits to, by hash.
    pub bundles: BTreeMap<Hash, crate::epochs::TrustBundle>,
}

impl Knowledge {
    /// Keep a ticket only if its clerk's signature verifies.
    pub fn add_ticket<S: Scheme>(&mut self, scheme: &S, t: SignedTicket) -> bool {
        if !t.verify(scheme) {
            return false;
        }
        self.tickets.insert(t.ticket.credential.clone(), t);
        true
    }

    /// Keep a trust bundle only if known epoch data commits to it.
    pub fn add_bundle(&mut self, b: crate::epochs::TrustBundle) -> bool {
        let h = b.hash();
        // A table of lifetimes too long to keep its tiers large.
        if b.lifetimes().len() > crate::epochs::MAX_TIERS {
            return false;
        }
        let committed = self.epoch_data.values().any(|d| d.bundle == Some(h));
        if committed {
            self.bundles.insert(h, b);
            // The last few: enough to check a ticket by the bundle in force
            // when it was made, for as long as tickets live.
            let mut by_epoch: Vec<(u32, Hash)> = self.epoch_data.values().filter_map(|d| d.bundle.map(|b| (d.number, b))).collect();
            by_epoch.sort();
            let mut keep: BTreeSet<Hash> = BTreeSet::new();
            for (_, b) in by_epoch.into_iter().rev() {
                if keep.len() == KEPT_BUNDLES {
                    break;
                }
                keep.insert(b);
            }
            self.bundles.retain(|k, _| keep.contains(k));
        }
        committed
    }

    /// Whether a ticket made at `epoch` may carry `lifetime`: one the
    /// bundle in force then sets (#63), or, if this wallet doesn't hold that
    /// bundle, one some committed bundle it holds sets. With none, anything goes.
    pub fn lifetime_committed(&self, lifetime: Option<u32>, epoch: u32) -> bool {
        match self.trust_at(epoch) {
            Some(b) => b.commits_lifetime(lifetime),
            None => self.bundles.is_empty() || self.bundles.values().any(|b| b.commits_lifetime(lifetime)),
        }
    }

    /// The trust bundle in force at `epoch`: the newest one this wallet has
    /// whose epoch is no later.
    pub fn trust_at(&self, epoch: u32) -> Option<&crate::epochs::TrustBundle> {
        self.epoch_data.values().filter(|d| d.number <= epoch).filter_map(|d| d.bundle.and_then(|h| self.bundles.get(&h)).map(|b| (d.number, b))).max_by_key(|(n, _)| *n).map(|(_, b)| b)
    }

    /// The trust bundle of the newest epoch this wallet has one for.
    pub fn trust(&self) -> Option<&crate::epochs::TrustBundle> {
        self.epoch_data.values().filter_map(|d| d.bundle.and_then(|h| self.bundles.get(&h)).map(|b| (d.number, b))).max_by_key(|(n, _)| *n).map(|(_, b)| b)
    }

    /// Keep epoch data only if a signed roll in `view` commits to it.
    pub fn add_epoch_data<S: Scheme>(&mut self, view: &View<S>, d: EpochData) -> bool {
        let committed = crate::epochs::epoch_record(view, &d.sequence, d.number)
            .is_some_and(|r| matches!(r.op, pave_kernel::Op::Transfer { receipt, .. } if receipt == d.hash()));
        if committed {
            self.epoch_data.insert(d.hash(), d);
        }
        committed
    }
}

/// A recipient's policy. Every field is the recipient's own choice.
#[derive(Clone, Debug)]
pub struct Policy {
    /// Clerks whose tickets count, and the sequence each counts by.
    pub trusted_clerks: BTreeMap<Credential, Hash>,
    pub honor_expiry: bool,
    pub honor_transfer_limit: bool,
    pub refuse_known_cheats: bool,
    /// Hold off a coin offline while an unproven fork hint names its history.
    pub wait_on_hints: bool,
    /// Honor `max_spend` on the sender's and holder's tickets.
    pub honor_ticket_caps: bool,
    /// This recipient retires what it takes (a ramp cashing out, the
    /// town's swapper), so it may take coins over a respend limit: they go
    /// no further.
    pub retires: bool,
    /// Refuse a coin of a gated schema minted by a key the newest trust
    /// bundle didn't trust for it.
    pub trusted_mints: bool,
}


/// How many trust bundles a wallet keeps: its newest epochs' (#64).
pub const KEPT_BUNDLES: usize = 8;

impl Policy {
    /// The default wallet policy: honor everything, don't wait on hints.
    pub fn wallet(trusted_clerks: BTreeMap<Credential, Hash>) -> Self {
        Policy { trusted_clerks, honor_expiry: true, honor_transfer_limit: true, refuse_known_cheats: true, wait_on_hints: false, honor_ticket_caps: true, retires: false, trusted_mints: true }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    UnknownState,
    UnknownSchema,
    KnownCheat,
    OverTransferLimit,
    NoTicket(Credential),
    BadTicket(Credential),
    UntrustedClerk(Credential),
    UnknownSequence(Hash),
    EpochDataMissing(Hash),
    /// A ticket on the last hop is past the schema's soft expiry.
    Expired { credential: Credential, issued: u32, now: u32 },
    /// The coin is past the schema's hard expiry, counted from its first
    /// (mint-time) ticket.
    CoinExpired { issued: u32, now: u32 },
    Revoked { credential: Credential, group: u32 },
    HintPending(Hash),
    /// More than the sender's or holder's ticket allows in one coin.
    OverMaxSpend { credential: Credential, amount: u64, max: u64 },
    /// Passed on, now or earlier in its provenance, under a ticket whose
    /// respend limit is less than what was spent.
    OverRespend { credential: Credential, worth: u64, limit: u64 },
    /// Minted by a key the town's trust bundle didn't trust for this schema
    /// when the mint's first holder got its ticket.
    UntrustedMint { schema: Hash, holder: Credential },
}

/// The respend limit passing on the coin at `state` from `sender` would
/// breach, if any: the sender's own, or one in the coin's provenance that
/// something was already spent over. A recipient that doesn't retire what it
/// takes refuses on it; one that does (a ramp, a swapper) mustn't reissue
/// such a coin fresh, or it would wash the limit off.
pub fn respend_breach<S: Scheme>(view: &View<S>, know: &Knowledge, state: &Hash, sender: &Credential) -> Option<Refusal> {
    let coin = view.coin(state)?;
    let limit = |c: &Credential| know.tickets.get(c).and_then(|t| t.ticket.respend);
    if let Some(n) = limit(sender).filter(|n| coin.amount > *n) {
        return Some(Refusal::OverRespend { credential: sender.clone(), worth: coin.amount, limit: n });
    }
    for s in ancestry(view, state) {
        let Some(rec) = view.creator(&s) else { continue };
        let Some(n) = limit(&rec.signer) else { continue };
        let spent: u64 = rec.op.consumes().iter().map(|c| worth(view, c).unwrap_or(u64::MAX)).fold(0, u64::saturating_add);
        if spent > n {
            return Some(Refusal::OverRespend { credential: rec.signer.clone(), worth: spent, limit: n });
        }
    }
    None
}

/// What a state was worth when created, from the records that made it.
pub fn worth<S: Scheme>(view: &View<S>, state: &Hash) -> Option<u64> {
    if let Some(c) = view.coin(state) {
        return Some(c.amount);
    }
    let rec = view.creator(state)?;
    match &rec.op {
        Op::Mint { amount, .. } => (rec.output(0) == *state).then_some(*amount),
        Op::Transfer { state: from, .. } => worth(view, from),
        Op::Split { parts, .. } => (0..parts.len()).find(|&i| rec.output(i as u32) == *state).map(|i| parts[i].0),
        Op::Merge { states, .. } => states.iter().map(|s| worth(view, s)).sum(),
        _ => None,
    }
}

/// Every state in a coin's provenance, from its current state back to mint.
pub fn ancestry<S: Scheme>(view: &View<S>, state: &Hash) -> BTreeSet<Hash> {
    ancestry_until(view, state, |_| false)
}

/// As [`ancestry`], not going behind a record `stop` holds: a mint the
/// trust bundle vouches for needs nothing older.
pub fn ancestry_until<S: Scheme>(view: &View<S>, state: &Hash, stop: impl Fn(&pave_kernel::Record) -> bool) -> BTreeSet<Hash> {
    let mut out = BTreeSet::new();
    let mut todo = vec![*state];
    while let Some(s) = todo.pop() {
        if !out.insert(s) {
            continue;
        }
        if let Some(rec) = view.creator(&s).filter(|r| !stop(r)) {
            todo.extend(rec.op.consumes());
        }
    }
    out
}

/// Have `view` take what the newest trust bundle vouches for on its keys:
/// mints of the gated schemas without the budgets behind them, and records
/// under the town's rights without the capabilities behind them.
pub fn refresh_mints<S: Scheme>(view: &mut View<S>, know: &Knowledge) {
    let Some(b) = know.trust() else { return };
    for def in &b.schemas {
        let keys = b.mints.iter().filter(|m| m.schema == def.id()).map(|m| m.holder.clone()).collect();
        view.trust_mints(def.clone(), keys);
    }
    let rights: BTreeSet<&String> = b.authorities.iter().map(|a| &a.right).collect();
    for right in rights {
        view.trust_right(right, b.authorities.iter().filter(|a| a.right == *right).map(|a| a.holder.clone()).collect());
    }
}

/// Should the holder of `state` be accepted as payment from `sender`?
pub fn check<S: Scheme>(
    view: &View<S>,
    know: &Knowledge,
    state: &Hash,
    sender: &Credential,
    policy: &Policy,
) -> Result<(), Refusal> {
    let coin = view.coin(state).ok_or(Refusal::UnknownState)?;
    let schema = view.schema(&coin.schema).ok_or(Refusal::UnknownSchema)?;

    // Every mint the coin's value came from must be by a key the town's
    // trust bundle trusted for this schema, when the mint's first holder
    // got its ticket: a key dropped from the bundle mints nothing new.
    if policy.trusted_mints {
        if let Some(bundle) = know.trust().filter(|b| b.gates(&coin.schema)) {
            for s in ancestry(view, state) {
                let Some(rec) = view.creator(&s) else { continue };
                let Op::Mint { to, .. } = &rec.op else { continue };
                if rec.output(0) != s {
                    continue;
                }
                let at = know.tickets.get(to).ok_or_else(|| Refusal::NoTicket(to.clone()))?.ticket.epoch;
                if !bundle.trusts(&coin.schema, &rec.signer, at) {
                    return Err(Refusal::UntrustedMint { schema: coin.schema, holder: rec.signer.clone() });
                }
            }
        }
    }

    if policy.refuse_known_cheats && view.flagged().contains(sender) {
        return Err(Refusal::KnownCheat);
    }
    if policy.honor_transfer_limit {
        if let Some(limit) = schema.offline_transfers {
            if coin.hops >= limit {
                return Err(Refusal::OverTransferLimit);
            }
        }
    }

    // Ticket caps on the last hop, for both ends. Each recipient checks this
    // when it receives, so an honest chain enforces every hop. (A holder
    // that received over its cap and then split stays bounded by the cap
    // per payment it makes onward.)
    if policy.honor_ticket_caps {
        for cred in [sender, &coin.holder] {
            if let Some(max) = know.tickets.get(cred).and_then(|t| t.ticket.max_spend) {
                if coin.amount > max {
                    return Err(Refusal::OverMaxSpend { credential: cred.clone(), amount: coin.amount, max });
                }
            }
        }
    }

    // Respend limits. The sender passes the coin on now: it may be worth no
    // more than the sender's ticket's limit. (A limit binds passing on, not
    // receiving: a merchant takes payments of any size.) And nothing in the
    // coin's provenance was signed under a limited ticket spending more
    // than the limit, so a merchant can't split large takings into pieces,
    // to itself, and pass those on. A recipient that retires what it takes
    // is exempt.
    if !policy.retires {
        if let Some(r) = respend_breach(view, know, state, sender) {
            return Err(r);
        }
    }

    // Every credential the coin has been held under, each against its own
    // clerk's sequence (the `latestonly` fault: clerks roll at different
    // rates). Soft expiry looks only at the last hop, so an active coin
    // lives as long as its holders keep fresh tickets; hard expiry looks at
    // the first ticket, so every coin's life is capped from mint. Revoked
    // groups always stop the last hop, and stop earlier hops only within the
    // revocation's window.
    let last_hop = |c: &Credential| c == sender || c == &coin.holder;
    for (i, cred) in coin.history.iter().enumerate() {
        let t = know.tickets.get(cred).ok_or_else(|| Refusal::NoTicket(cred.clone()))?;
        if !t.verify(view.scheme()) {
            return Err(Refusal::BadTicket(cred.clone()));
        }
        // A lifetime the town never committed to would mark its holder.
        if !know.lifetime_committed(t.ticket.lifetime, t.ticket.epoch) {
            return Err(Refusal::BadTicket(cred.clone()));
        }
        let seq = policy.trusted_clerks.get(&t.clerk).ok_or_else(|| Refusal::UntrustedClerk(t.clerk.clone()))?;
        // A replaced clerk's tickets count only if dated before it was.
        if know.trust().is_some_and(|b| !b.trusts_clerk(&t.clerk, t.ticket.epoch)) {
            return Err(Refusal::UntrustedClerk(t.clerk.clone()));
        }
        if &t.ticket.sequence != seq {
            return Err(Refusal::BadTicket(cred.clone()));
        }
        let h = head(view, seq).ok_or(Refusal::UnknownSequence(*seq))?;
        if policy.honor_expiry {
            // The shorter of the schema's soft expiry and the ticket's own lifetime.
            let soft = match (schema.soft_expiry, t.ticket.lifetime) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            if let (true, Some(soft)) = (last_hop(cred), soft) {
                if h.number >= t.ticket.epoch.saturating_add(soft) {
                    return Err(Refusal::Expired { credential: cred.clone(), issued: t.ticket.epoch, now: h.number });
                }
            }
            if let (0, Some(hard)) = (i, schema.hard_expiry) {
                if h.number >= t.ticket.epoch.saturating_add(hard) {
                    return Err(Refusal::CoinExpired { issued: t.ticket.epoch, now: h.number });
                }
            }
        }
        if let Some(d) = h.data {
            let data = know.epoch_data.get(&d).ok_or(Refusal::EpochDataMissing(d))?;
            // The payer, not earlier hops: those are left to expiry (#67).
            if last_hop(cred) && data.revoked.contains_key(&t.ticket.group) {
                return Err(Refusal::Revoked { credential: cred.clone(), group: t.ticket.group });
            }
        }
    }

    if policy.wait_on_hints {
        let proven: BTreeSet<Hash> = view.evidence().map(|e| e.basename).collect();
        for s in ancestry(view, state) {
            if !proven.contains(&s) && know.hints.contains(&Hint::fork(&s)) {
                return Err(Refusal::HintPending(s));
            }
        }
    }
    Ok(())
}
