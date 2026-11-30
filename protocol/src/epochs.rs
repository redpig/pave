//! Epoch sequences. See "Standard schemas: Epochs" in `spec/protocol.md`.
//!
//! A sequence is an exclusive capability its issuer holds. Rolling to the next
//! epoch spends the current state and commits to that epoch's data through the
//! transfer's receipt, so two different epochs at one number are the same
//! state used twice: an ordinary kernel conflict. The epoch number is the
//! number of rolls since the sequence was minted (the state's `hops`). The
//! sequence is identified by its capability's origin.

use pave_kernel::hash::hash_of;
use pave_kernel::{sign, Coin, Credential, Hash, Op, Record, Schema, Scheme, View};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The schema epoch sequences use: one indivisible unit, no expiry of its own.
pub fn epoch_schema(label: &str) -> Schema {
    Schema {
        label: format!("epochs: {label}"),
        divisible: false,
        soft_expiry: None,
        hard_expiry: None,
        offline_transfers: None,
        max_per_holder: Some(1),
        sequence: None,
    }
}

/// What an epoch says. Committed by the roll's receipt, so it travels with
/// the signed record and can't be swapped afterward.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochData {
    pub sequence: Hash,
    pub number: u32,
    /// Ticket groups this issuer has revoked, for its own tickets only, each
    /// with the epoch it was revoked in.
    ///
    /// A ticket in a revoked group always stops the coin it is sending or
    /// receiving. Further back in a coin's history, it stops the coin only
    /// if it was issued within the recipient's window before the revocation
    /// (`Policy::revocation_window`): recent hops through a bad group, not
    /// coins that passed through long before the trouble. The window is in
    /// the issuer's own epochs, so an issuer that rolls faster when volume is
    /// high shortens it in wall time without anyone changing a setting.
    pub revoked: BTreeMap<u32, u32>,
    /// The hash of the issuer's trust bundle in force: what it trusts, as
    /// Briolette's extended epoch data is committed by its hash. Left out
    /// when there is none, so older epochs hash as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle: Option<Hash>,
}

/// A key trusted to mint a schema: for mints dated (by their first
/// holder's ticket) before `until`, once it's no longer trusted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintKey {
    pub schema: Hash,
    pub holder: Credential,
    pub until: Option<u32>,
}

/// A clerk whose tickets count, by the sequence they're dated in: for
/// tickets dated before `until`, once it's been replaced.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClerkKey {
    pub clerk: Credential,
    pub sequence: Hash,
    pub until: Option<u32>,
}

/// What an issuer trusts, committed by hash in its epoch data and carried
/// like it: Briolette's trust bundle. Wallets use the newest one they have.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustBundle {
    /// The keys that may mint each gated schema. A schema with no entry
    /// isn't gated: any budget rooted in the town mints it, as before.
    pub mints: Vec<MintKey>,
    /// The clerks whose tickets count. Empty: the clerk a wallet enrolled
    /// with, as before.
    #[serde(default)]
    pub clerks: Vec<ClerkKey>,
    /// Each class's ticket lifetime, where shorter than the schemas' soft
    /// expiry: what its tickets carry, published so anyone can see it.
    #[serde(default)]
    pub classes: Vec<ClassPolicy>,
    /// Classes' access-credential groups replaced but still accepted until
    /// the epoch given, so members have time to enroll again.
    #[serde(default)]
    pub old_access: Vec<AccessKey>,
    /// Where the town's services are, by name.
    #[serde(default)]
    pub services: Vec<(String, String)>,
    /// Every transfer-credential group the town trusts: its registrar's,
    /// and any it replaced whose members' signatures still circulate.
    #[serde(default)]
    pub groups: Vec<Vec<u8>>,
    /// Replaced registrars' groups: their members' credentials are ticketed
    /// only before the epoch given, so they must rejoin the new group by then.
    #[serde(default)]
    pub old_groups: Vec<GroupKey>,
    /// The gated schemas' definitions, so a wallet can take a mint by a
    /// trusted key without the budget behind it, as Briolette's bundle
    /// carries what each token is.
    #[serde(default)]
    pub schemas: Vec<Schema>,
    /// Keys trusted to exercise the town's rights, creating its scopes, say,
    /// without the capability chain from its root: so the root signs
    /// nothing a member needs and can stay offline.
    #[serde(default)]
    pub authorities: Vec<RightKey>,
}

/// A key trusted for one of the town's rights (`kernel::objects::rights`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RightKey {
    pub right: String,
    pub holder: Credential,
}

/// A replaced registrar's transfer-credential group, ticketed until an epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupKey {
    #[serde(with = "serde_bytes")]
    pub group: Vec<u8>,
    pub until: u32,
    /// No longer trusted at all: every coin a member of it signed for is
    /// past its hard expiry.
    #[serde(default)]
    pub dropped: bool,
}

/// The most ticket lifetimes a bundle may set. A ticket's lifetime shows
/// which tier its holder is in, so there are few, as in Briolette's tier
/// table: a bundle with more isn't kept.
pub const MAX_TIERS: usize = 4;

/// A class's access-credential group key, accepted until an epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessKey {
    pub class: String,
    #[serde(with = "serde_bytes")]
    pub group_public_key: Vec<u8>,
    pub until: u32,
}

/// A class's ticket policy, as Briolette's per-group policies are.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassPolicy {
    pub class: String,
    pub ticket_life: Option<u32>,
}

impl TrustBundle {
    pub fn hash(&self) -> Hash {
        hash_of("pave/trust-bundle", self)
    }

    /// Whether mints of `schema` must be by a key this bundle trusts.
    pub fn gates(&self, schema: &Hash) -> bool {
        self.mints.iter().any(|m| m.schema == *schema)
    }

    /// Whether `clerk`'s ticket dated `epoch` counts. A bundle that names no
    /// clerks leaves it to the wallet's own.
    pub fn trusts_clerk(&self, clerk: &Credential, epoch: u32) -> bool {
        self.clerks.is_empty() || self.clerks.iter().any(|c| c.clerk == *clerk && c.until.is_none_or(|u| epoch < u))
    }

    /// Whether a credential in transfer group `group` may hold a ticket dated `epoch`.
    pub fn tickets_group(&self, group: &[u8], epoch: u32) -> bool {
        self.old_groups.iter().all(|g| g.group != group || epoch < g.until)
    }

    /// Whether this bundle names `rec`'s signer as a mint key for the schema
    /// it mints, and defines that schema: the mint stands on that, not on
    /// the budget behind it.
    pub fn vouches(&self, rec: &Record) -> bool {
        matches!(&rec.op, Op::Mint { schema, .. } if self.mints.iter().any(|m| m.schema == *schema && m.holder == rec.signer) && self.schemas.iter().any(|s| s.id() == *schema))
    }

    /// The distinct ticket lifetimes this bundle sets: its tiers.
    pub fn lifetimes(&self) -> BTreeSet<u32> {
        self.classes.iter().filter_map(|c| c.ticket_life).collect()
    }

    /// Whether a ticket may carry `lifetime`: none (the schemas' soft
    /// expiry), or one of this bundle's tiers.
    pub fn commits_lifetime(&self, lifetime: Option<u32>) -> bool {
        lifetime.is_none_or(|l| self.lifetimes().contains(&l))
    }

    /// The lifetime this bundle gives `class`'s tickets.
    pub fn class_life(&self, class: &str) -> Option<u32> {
        self.classes.iter().find(|p| p.class == class).and_then(|p| p.ticket_life)
    }

    /// Whether this bundle trusts `holder` for `right`.
    pub fn authorizes(&self, right: &str, holder: &Credential) -> bool {
        self.authorities.iter().any(|a| a.right == right && a.holder == *holder)
    }

    /// Whether `holder` was trusted to mint `schema` at epoch `at`.
    pub fn trusts(&self, schema: &Hash, holder: &Credential, at: u32) -> bool {
        self.mints.iter().any(|m| m.schema == *schema && m.holder == *holder && m.until.is_none_or(|u| at < u))
    }
}

/// Does a ticket issued in epoch `issued`, in a group revoked in epoch `at`,
/// taint a coin's history under a window of `window` epochs?
pub fn taints(issued: u32, at: u32, window: u32) -> bool {
    issued.saturating_add(window) >= at
}

impl EpochData {
    pub fn hash(&self) -> Hash {
        hash_of("pave/epoch-data", self)
    }
}

/// Roll a sequence: spend the current epoch state, re-holding it under
/// `next` (a fresh credential of the issuer) and committing to `data`.
pub fn roll<S: Scheme>(
    scheme: &S,
    key: &S::HolderKey,
    holder: &Credential,
    current: &Coin,
    next: &Credential,
    data: &EpochData,
) -> Record {
    sign(scheme, key, holder, Op::Transfer { state: current.state, to: next.clone(), receipt: data.hash() })
}

/// Take the epoch `data` from the roll that commits to it, without the
/// sequence behind it, as Briolette's wallet takes the epoch its state key
/// signed. The roll must be signed by `clerk`, the clerk this wallet trusts
/// for the sequence; the epoch's sequence and number come from the data it
/// commits to. Later rolls follow from it the usual way.
pub fn take_epoch<S: Scheme>(view: &mut View<S>, roll: &Record, data: &EpochData, clerk: &Credential, schema: Schema) -> Result<(), String> {
    let Op::Transfer { to, receipt, .. } = &roll.op else { return Err("not a roll".into()) };
    if *receipt != data.hash() {
        return Err("the roll doesn't commit to that epoch data".into());
    }
    if roll.signer != *clerk {
        return Err("not rolled by the sequence's clerk".into());
    }
    let coin = Coin { state: roll.output(0), origin: data.sequence, kind: pave_kernel::Kind::Value, schema: schema.id(), amount: 1, holder: to.clone(), hops: data.number, history: vec![to.clone()] };
    view.trust_state(coin, schema, roll).map(|_| ()).map_err(|e| e.to_string())
}

/// Take, from `records`, each roll of a sequence this wallet can't chain
/// to but whose clerk it trusts for that sequence, committing to one of
/// `data`: an epoch update verified by its signer, as Briolette's wallets
/// verify the state key's, whoever passes it on. The clerks are the newest
/// trust bundle's (a replaced one counts for the epochs up to its
/// replacement) and `own`, the clerk and sequence of the wallet's own town
/// record. Only epochs later than this view's head. Returns how many it took.
pub fn take_epochs<S: Scheme>(view: &mut View<S>, bundle: Option<&TrustBundle>, own: Option<(&Credential, &Hash)>, records: &[Record], data: &[EpochData]) -> usize {
    let trusted = |c: &Credential, seq: &Hash, number: u32| {
        own.is_some_and(|(o, s)| o == c && s == seq) || bundle.is_some_and(|b| b.clerks.iter().any(|k| k.clerk == *c && k.sequence == *seq && k.until.is_none_or(|u| number <= u)))
    };
    let mut n = 0;
    for r in records {
        let Op::Transfer { receipt, .. } = &r.op else { continue };
        let Some(d) = data.iter().find(|d| d.hash() == *receipt) else { continue };
        if view.creator(&r.output(0)).is_some() || head(view, &d.sequence).is_some_and(|h| h.number >= d.number) {
            continue;
        }
        if !trusted(&r.signer, &d.sequence, d.number) {
            continue;
        }
        let Some(schema) = head(view, &d.sequence).and_then(|h| view.coin(&h.state)).and_then(|c| view.schema(&c.schema)).cloned() else { continue };
        n += take_epoch(view, r, d, &r.signer.clone(), schema).is_ok() as usize;
    }
    n
}

/// The latest epoch of a sequence a view knows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Head {
    pub sequence: Hash,
    pub number: u32,
    /// The epoch's state id. Two versions of one epoch have different states.
    pub state: Hash,
    /// The committed epoch data, if this epoch came from a roll.
    pub data: Option<Hash>,
}

/// The head of `sequence` in `view`, from signed records only: its deepest
/// epoch (a wallet that took a later one on its clerk's signature may still
/// hold an earlier one it never saw rolled on).
pub fn head<S: Scheme>(view: &View<S>, sequence: &Hash) -> Option<Head> {
    let coin = view.unspent().filter(|c| &c.origin == sequence).max_by_key(|c| c.hops)?;
    let data = match &view.creator(&coin.state)?.op {
        Op::Transfer { receipt, .. } => Some(*receipt),
        _ => None,
    };
    Some(Head { sequence: *sequence, number: coin.hops, state: coin.state, data })
}

/// The records of `sequence` after epoch `have`, oldest first: what a peer
/// at epoch `have` needs to reach this view's head.
pub fn chain_since<S: Scheme>(view: &View<S>, sequence: &Hash, have: u32) -> Vec<Record> {
    let mut out = Vec::new();
    let Some(h) = head(view, sequence) else { return out };
    let mut state = h.state;
    let mut number = h.number;
    while number > have {
        let Some(rec) = view.creator(&state) else { break };
        let Some(prev) = rec.op.consumes().first().copied() else { break };
        out.push(rec.clone());
        state = prev;
        number -= 1;
    }
    out.reverse();
    out
}

/// The record that made epoch `number` in this view, if it has one.
pub fn epoch_record<S: Scheme>(view: &View<S>, sequence: &Hash, number: u32) -> Option<Record> {
    let h = head(view, sequence)?;
    if number > h.number || number == 0 {
        return None;
    }
    chain_since(view, sequence, number - 1).into_iter().next()
}
