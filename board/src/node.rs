//! A node: one wallet's view, knowledge and keys, saved as a record log and
//! rebuilt by replay, on Briolette v1 credentials (ECDAA over BLS12-381).
//!
//! A wallet enrolls once with the registrar and gets a supply of prefetched
//! tickets, each certifying a fresh randomized credential. Every holding and
//! every role in a job (poster, replier) uses a fresh one, so a wallet's
//! actions are unlinkable unless it uses something twice. A town operator
//! node also holds the registrar key and the root, clerk and minter roles,
//! each under its own enrolled key.

use crate::board::{self, BoardMsg};
use crate::bulletin::{BoardInfo, Copy, Draft, Submission};
use pave_kernel::receipt::Receipt;
use pave_kernel::*;
use pave_kernel::objects::rights;
use pave_protocol::gossip::Hint;
use pave_protocol::*;
use pave_scheme_briolette::{join_nonce, randomize, BrioletteV1, HolderKey, Issuer, JoinReply, JoinRequest, PendingKey};
use serde::{Deserialize, Serialize};
use crate::vault::{Keystore, SoftwareKeystore};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub type S = BrioletteV1;

/// The identities a wallet starts with, from least to most identifiable:
/// one shared with a few people, one with its contacts, one public. Posting
/// with none is the anonymous tier.
pub const IDENTITY_TIERS: [&str; 3] = ["close", "contacts", "public"];

/// Tickets a wallet asks for at a time.
pub const PREFETCH: usize = 8;
/// Ticket groups are drawn at random from this many, one per batch.
pub const GROUPS: u32 = 4096;
/// Most credentials one ticket request may name.
pub const MAX_BATCH: usize = 16;
/// Ticket requests one wallet makes per epoch that can't be linked to each
/// other. More are served, each linked to an earlier one (see [`crate::slots`]).
pub const REFILL_SLOTS: u32 = 4;

/// A class of wallet: a kind of device or level of assurance. Each class has
/// its own network-access issuer, so a wallet's requests show its class and
/// nothing else, and its own ticket terms. Recipients see only the terms.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Class {
    pub group_public_key: Vec<u8>,
    /// Most one ticket may receive in one coin.
    pub max_spend: Option<u64>,
}

/// What every member of a town knows about it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Town {
    pub genesis: Genesis,
    pub group_public_key: Vec<u8>,
    /// Other transfer-credential groups the town still trusts, from a
    /// rotated registrar: a new member needs them to check the records it
    /// gets before it has a trust bundle.
    #[serde(default)]
    pub groups: Vec<Vec<u8>>,
    pub sequence: Hash,
    pub clerk: Credential,
    pub cash: Hash,
    pub classes: BTreeMap<String, Class>,
    /// The town's job board. Its host is the town.
    pub jobs: BoardInfo,
    /// The town's reports board, with its mirror and moderator roles.
    pub reports: BoardInfo,
    /// The parcel schema: packages in custody. See [`crate::parcel`].
    pub parcels: Hash,
    /// The post token schema, and the record deriving the board mint's
    /// capability to issue it. See [`crate::bulletin`].
    pub posts: Hash,
    pub post_mint: Record,
}

/// The operator: registrar plus the root, clerk and minter roles, each its
/// own enrolled key with a fixed credential.
#[derive(Clone, Serialize, Deserialize)]
pub struct Operator {
    /// Issues transfer credentials. One group for everyone, so coins don't
    /// show what kind of wallet holds them.
    pub registrar: Issuer,
    /// Issues the town's role keys (root, clerk, minter, scope key, its own
    /// wallet), apart from members, so rotating the registrar moves none.
    pub roles: Issuer,
    /// Issues network-access credentials, one issuer per class.
    pub access: BTreeMap<String, Issuer>,
    /// Classes no longer served, after a class break, until members re-attest.
    pub closed: BTreeSet<String>,
    /// Each ticket a refill issued, by its credential: the epoch and the
    /// request pseudonym it was asked for under. A double spender's
    /// revocation reaches every group of the tickets it asked for under the
    /// same pseudonym that epoch ([`Node::cheat_groups`]); nothing maps a
    /// group to a class or a wallet. Kept while the tickets can be live.
    #[serde(default)]
    pub requested: BTreeMap<Credential, (u32, Vec<u8>, String)>,
    /// Every device the registrar enrolled, by its identity
    /// (board/src/eviction.rs).
    #[serde(default)]
    pub devices: BTreeMap<Hash, crate::eviction::Device>,
    /// Every proven challenge: double spends, each on the access group its
    /// double spender's class had. Kept, not published.
    #[serde(default)]
    pub challenges: Vec<crate::eviction::Challenge>,
    /// Ticket groups revoked only because a hold covers them, so clearing
    /// the hold restores them.
    #[serde(default)]
    pub held_groups: BTreeSet<u32>,
    /// The registrars above this one whose signatures enrollment needs.
    #[serde(default)]
    pub upstream: crate::upstream::UpstreamPolicy,
    /// The people devices are bound to, by their pseudonyms here.
    #[serde(default)]
    pub users: BTreeMap<Vec<u8>, crate::upstream::User>,
    /// Every group revoked so far, with the epoch it was revoked in;
    /// revocation is cumulative.
    pub revoked: BTreeMap<u32, u32>,
    /// Ticket request pseudonyms this epoch, to see which are linked.
    #[serde(default)]
    pub refills: crate::slots::Seen,
    /// Certified merchants, by the pseudonym their requests show.
    #[serde(default)]
    pub merchants: BTreeMap<Vec<u8>, crate::merchant::Certificate>,
    /// Merchant tickets issued, by (pseudonym, epoch).
    #[serde(default)]
    pub merchant_issued: BTreeMap<(Vec<u8>, u32), u32>,
    /// Dispatches this operator runs. See [`crate::dispatch`].
    #[serde(default)]
    pub dispatches: BTreeMap<Hash, crate::dispatch::Book>,
    /// Elections this operator runs. See [`crate::election`].
    #[serde(default)]
    pub elections: BTreeMap<Hash, crate::election::Authority>,
    /// Post token request pseudonyms this epoch, to see which are linked.
    #[serde(default)]
    pub tokens: crate::slots::Seen,
    /// Swaps waiting out their hold.
    pub held: Vec<crate::swap::Held>,
    /// Pseudonyms held from new tickets until the town clears them: the
    /// signers of records a chargeback's trace ran through, between a
    /// visitor's top-up and the business it landed on (board/src/ramp.rs).
    #[serde(default)]
    pub holds: Vec<crate::ramp::Hold>,
    /// What the town trusts, published by hash in each epoch's data.
    #[serde(default)]
    pub trust: TrustBundle,
    /// What device attestations the town trusts, and which classes only an
    /// attestation grants. See [`crate::attest`].
    #[serde(default)]
    pub attest: crate::attest::Policy,
    pub root: HolderKey,
    pub root_cred: Credential,
    pub clerk: HolderKey,
    pub minter: HolderKey,
    pub minter_cred: Credential,
    /// Creates the town's scopes, on a right the root delegated once at
    /// founding; the trust bundle names it, so members take its scopes on
    /// its key and the root signs nothing they need.
    pub scoper: HolderKey,
    pub scoper_cred: Credential,
    /// Issues budgets after founding (ramps, parcels, passes, elections,
    /// dispatch), on the right the root delegated once, `issuing`; the
    /// trust bundle names it, so the root stays offline.
    pub issuer: HolderKey,
    pub issuer_cred: Credential,
    pub issuing: Hash,
    pub cash_budget: Hash,
}

/// A wallet's join request: a transfer key and a network-access key, both
/// generated on the wallet.
#[derive(Clone, Serialize, Deserialize)]
pub struct Join {
    pub transfer: JoinRequest,
    pub access: JoinRequest,
    /// The device's hardware attestation, binding [`crate::attest::challenge`]
    /// of this join. Needed for any class the town's policy says only an
    /// attestation grants.
    #[serde(default)]
    pub attestation: Option<crate::attest::Attestation>,
    /// A registrar above's signature over this request, if the town asks
    /// for one (board/src/upstream.rs).
    #[serde(default)]
    pub upstream: Option<crate::upstream::Upstream>,
}

/// The wallet's side of a join until the town answers. Keep it secret.
#[derive(Clone, Serialize, Deserialize)]
pub struct PendingJoin {
    pub transfer: PendingKey,
    pub access: PendingKey,
}

impl PendingJoin {
    pub fn generate() -> (PendingJoin, Join) {
        let (t, tr) = PendingKey::generate(&join_nonce());
        let (a, ar) = PendingKey::generate(&join_nonce());
        (PendingJoin { transfer: t, access: a }, Join { transfer: tr, access: ar, attestation: None, upstream: None })
    }
}

/// What the clerk asks of a ticket request this epoch.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RefillTerms {
    pub epoch: u32,
}

/// An anonymous ticket request. It is signed with a fresh randomization of
/// the wallet's access credential, with the epoch as basename: the clerk
/// learns the wallet's class and can count its requests this epoch, and
/// nothing links it to the wallet's tickets, its other requests or its name.
pub type RefillRequest = crate::request::Request<RefillBody>;

/// What a ticket request asks for: credentials, each in a group the
/// wallet chose.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RefillBody {
    pub creds: Vec<Credential>,
    /// Re-ticket credentials this wallet already holds tickets for, keeping
    /// each one's credential and group, with a fresh epoch: a persistent
    /// payment address that doesn't need a long-lived ticket.
    #[serde(default)]
    pub refresh: bool,
    /// The ticket group the wallet chose for each credential; none on a
    /// refresh, which keeps each ticket's own.
    #[serde(default)]
    pub groups: Vec<u32>,
}

/// The town's answer to a join request.
#[derive(Clone, Serialize, Deserialize)]
pub struct Enrollment {
    pub town: Town,
    pub transfer: JoinReply,
    pub access: JoinReply,
    pub class: String,
    pub group: u32,
    /// Credentials holding the test credit. The wallet's other tickets come
    /// from anonymous refills, so the town can't tie them to this enrollment.
    pub creds: Vec<Credential>,
    pub bundle: Bundle,
    /// The town's current epoch, by the roll that made it and the data it
    /// commits to: the new member starts there, not from the sequence's
    /// first epoch.
    #[serde(default)]
    pub epoch: Option<(Record, EpochData)>,
}

#[derive(Serialize, Deserialize)]
pub struct Saved {
    pub name: String,
    pub key: HolderKey,
    pub access: HolderKey,
    pub class: String,
    pub group: u32,
    pub pool: Vec<Credential>,
    pub mine: Vec<Credential>,
    pub town: Town,
    pub records: Vec<Record>,
    pub conflicts: Vec<Record>,
    pub evidence: Vec<Evidence>,
    pub tickets: Vec<SignedTicket>,
    pub epoch_data: Vec<EpochData>,
    #[serde(default)]
    pub bundles: Vec<TrustBundle>,
    pub hints: Vec<Hint>,
    pub operator: Option<Operator>,
    pub outbox: Vec<Record>,
    pub cheat_states: Vec<Hash>,
    pub swaps_held: Vec<Credential>,
    pub signed_log: Vec<(Hash, Record)>,
    pub invoices: Vec<(Credential, u64, Hash)>,
    /// Open invoices in a credit other than the town's cash.
    #[serde(default)]
    pub invoice_credit: Vec<(Credential, Hash)>,
    pub paid: Vec<(Hash, Credential)>,
    pub pending: Vec<Record>,
    /// Each board copy: its posts.
    #[serde(default)]
    pub boards: Vec<(Hash, Vec<Submission>)>,
    #[serde(default)]
    pub outgoing: Vec<Draft>,
    #[serde(default)]
    pub trade: Option<Credential>,
    #[serde(default)]
    pub old_keys: Vec<(Vec<u8>, HolderKey)>,
    #[serde(default)]
    pub recovery: crate::recovery::Recovery,
    #[serde(default)]
    pub identities: Vec<(String, Credential)>,
    #[serde(default)]
    pub contacts: Vec<(String, Credential)>,
    #[serde(default)]
    pub parcels: Vec<crate::parcel::Manifest>,
    #[serde(default)]
    pub codes: Vec<(Hash, String)>,
    #[serde(default)]
    pub labels: Vec<(Hash, String)>,
    #[serde(default)]
    pub shift_keys: Vec<Credential>,
    #[serde(default)]
    pub slots: crate::slots::Slots,
    #[serde(default)]
    pub originals: Vec<(Hash, Hash, serde_bytes::ByteBuf, serde_bytes::ByteBuf)>,
    #[serde(default)]
    pub drop_photos: Vec<(Hash, Hash)>,
    #[serde(default)]
    pub evidence_out: Vec<crate::evidence::Sealed>,
    #[serde(default)]
    pub held_evidence: Vec<crate::evidence::Sealed>,
    #[serde(default)]
    pub merchant_pool: Vec<Credential>,
    #[serde(default)]
    pub retires: bool,
    #[serde(default)]
    pub exposure_caps: Vec<(Hash, u64)>,
}

/// A summary of what a wallet has: id prefixes of its records, evidence
/// and epoch data.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Have {
    pub records: BTreeSet<crate::pay::Prefix>,
    pub evidence: BTreeSet<crate::pay::Prefix>,
    pub epochs: BTreeSet<crate::pay::Prefix>,
    /// Trust bundles held, so a peer sends one only when it's new (#64).
    #[serde(default)]
    pub bundles: BTreeSet<crate::pay::Prefix>,
}

/// What two nodes swap when they meet: records, and what travels with a
/// coin's provenance (tickets for the credentials in those records, epoch
/// data, evidence). Tickets for unused credentials are never shared.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Bundle {
    pub genesis: Hash,
    pub records: Vec<Record>,
    pub conflicts: Vec<Record>,
    pub evidence: Vec<Evidence>,
    pub tickets: Vec<SignedTicket>,
    pub epoch_data: Vec<EpochData>,
    /// Trust bundles the epoch data commits to.
    #[serde(default)]
    pub bundles: Vec<TrustBundle>,
}

pub struct Node {
    pub path: PathBuf,
    pub name: String,
    pub key: HolderKey,
    /// Network-access key, for anonymous requests to the town's services.
    pub access: HolderKey,
    pub class: String,
    /// The ticket group of this wallet's enrollment batch.
    pub group: u32,
    /// Credentials with tickets, not yet used.
    pub pool: Vec<Credential>,
    /// Every credential this wallet has a ticket for.
    pub mine: BTreeSet<Credential>,
    pub town: Town,
    pub view: View<S>,
    pub know: Knowledge,
    pub operator: Option<Operator>,
    pub outbox: Vec<Record>,
    pub cheat_states: BTreeSet<Hash>,
    /// Credentials a swapper owes a fresh coin to, after its hold.
    pub swaps_held: Vec<Credential>,
    /// Every state this wallet has signed away, and the record it released.
    pub signed_log: BTreeMap<Hash, Record>,
    /// Seals the saved state; see [`crate::vault`].
    pub vault: std::sync::Mutex<Box<dyn Keystore>>,
    /// In-person links open now, by token. Not saved: a link lasts while
    /// the app is open.
    pub links: BTreeMap<String, crate::link::Session>,
    /// Payee: open invoices, by receiving credential: (amount, memo).
    pub invoices: BTreeMap<Credential, (u64, Hash)>,
    /// Payee: the credit an open invoice is in, where it isn't the town's cash.
    pub invoice_credit: BTreeMap<Credential, Hash>,
    /// Payee: payments taken, by record id, so a resend is acknowledged again.
    pub paid: BTreeMap<Hash, Credential>,
    /// Payer: payments signed and sent but not yet acknowledged.
    pub pending: Vec<Record>,
    /// Copies of the town's boards, by scope. See [`crate::bulletin`].
    pub boards: BTreeMap<Hash, Copy>,
    /// Posts written and waiting for a server.
    pub outgoing: Vec<Draft>,
    /// This wallet's trade key, once it replies as a contractor.
    pub trade: Option<Credential>,
    /// Keys of groups the town replaced, by group, kept to spend what their
    /// credentials hold (board/src/rejoin.rs).
    pub old_keys: Vec<(Vec<u8>, HolderKey)>,
    /// Recovery bindings this node keeps as an issuer, and what it's
    /// recovered (board/src/recovery.rs).
    pub recovery: crate::recovery::Recovery,
    /// Stable credentials this wallet signs with for chosen audiences, by label.
    pub identities: BTreeMap<String, Credential>,
    /// Stable credentials others shared with this wallet, by the name it knows them by.
    pub contacts: BTreeMap<String, Credential>,
    /// Manifests of parcels this wallet shipped, carried or received.
    pub parcels: BTreeMap<Hash, crate::parcel::Manifest>,
    /// Delivery codes for parcels this wallet shipped by code.
    pub codes: BTreeMap<Hash, String>,
    /// Label codes printed on parcels this wallet shipped.
    pub labels: BTreeMap<Hash, String>,
    /// Shift keys from a dispatch, not yet used. See [`crate::dispatch`].
    pub shift_keys: Vec<Credential>,
    /// The next request slot per mint and period. See [`crate::slots`].
    pub slots: crate::slots::Slots,
    /// Originals this wallet committed to, by commitment: subject, salt, original.
    pub originals: BTreeMap<Hash, (Hash, Vec<u8>, Vec<u8>)>,
    /// The commitment of each parcel this wallet dropped.
    pub drop_photos: BTreeMap<Hash, Hash>,
    /// Evidence signed and waiting for the host.
    pub evidence_out: Vec<crate::evidence::Sealed>,
    /// Host: evidence held for panels, by subject.
    pub held_evidence: BTreeMap<Hash, Vec<crate::evidence::Sealed>>,
    /// Merchant tickets to receive under, as a certified merchant.
    pub merchant_pool: Vec<Credential>,
    /// This wallet retires what it takes (a ramp), so respend limits don't
    /// bind what it accepts.
    pub retires: bool,
    /// The most of a ramp's credit, by schema, this wallet takes in one
    /// payment that has already come through someone else's payment since
    /// its top-up (board/src/ramp.rs, exposure).
    pub exposure_caps: BTreeMap<Hash, u64>,
    /// The network access gate: connections per (epoch, pseudonym), barred
    /// pseudonyms, and the limit. Not saved.
    pub nac_seen: BTreeMap<(u32, Vec<u8>), u32>,
    pub nac_barred: BTreeSet<(u32, Vec<u8>)>,
    pub nac_limit: u32,
}

fn cash_schema() -> Schema {
    Schema {
        label: "test credit (no cash value)".into(),
        divisible: true,
        soft_expiry: Some(4),
        hard_expiry: Some(8),
        // Five hops from a member's first coin: the float's payment to it
        // is the first (board/src/float.rs).
        offline_transfers: Some(6),
        max_per_holder: None,
        sequence: None,
    }
}

pub(crate) fn apply_ok(view: &mut View<S>, rec: &Record) -> Result<(), String> {
    match view.apply(rec) {
        Ok(Applied::Accepted) | Ok(Applied::Duplicate) => Ok(()),
        other => Err(format!("{other:?}")),
    }
}

/// Every credential an operation names as a recipient.
pub(crate) fn op_recipients(op: &Op) -> Vec<&Credential> {
    match op {
        Op::Derive { to, .. } | Op::IssueBudget { to, .. } | Op::Transfer { to, .. } | Op::Merge { to, .. } => vec![to],
        Op::Mint { to, change_to, .. } => vec![to, change_to],
        Op::Split { parts, .. } => parts.iter().map(|(_, c)| c).collect(),
        _ => vec![],
    }
}


/// The classes a test town starts with.
fn default_classes() -> Vec<(&'static str, Option<u64>)> {
    vec![("hardware", None), ("software", Some(50))]
}

impl Node {
    fn scheme(&self) -> &S {
        self.view.scheme()
    }

    /// Create a town: a registrar, enrolled role keys, genesis, the clerk's
    /// epoch sequence, a test-credit budget and an open board scope.
    pub fn init_town(path: &Path, label: &str) -> Result<Node, String> {
        let registrar = Issuer::new();
        // The town's role keys come from an issuer of their own, as
        // Briolette's operator keys aren't in the transfer group: rotating
        // the members' registrar touches no role.
        let roles = Issuer::new();
        let roles_group = roles.group_public_key.clone();
        let s = BrioletteV1 { group_public_key: registrar.group_public_key.clone(), also: vec![roles.group_public_key.clone()] };
        let (root, clerk, minter, me, scoper) = (roles.join_locally(), roles.join_locally(), roles.join_locally(), roles.join_locally(), roles.join_locally());
        let issuer = roles.join_locally();
        let ic = s.credential(&issuer);
        let sc = s.credential(&scoper);
        let (rc, cc, mc) = (s.credential(&root), s.credential(&clerk), s.credential(&minter));
        let genesis = Genesis { label: label.into(), root_rules: ScopeRules::default(), rooting: rc.clone() };
        let mut view = View::new(s.clone(), genesis.clone());
        let auth = genesis.rooting_capability();

        let seq_budget = sign(&s, &root, &rc, Op::IssueBudget { authority: auth, schema: epoch_schema(label), amount: 1, to: cc.clone() });
        apply_ok(&mut view, &seq_budget)?;
        let seq = sign(&s, &clerk, &cc, Op::Mint { budget: seq_budget.output(0), schema: seq_budget.op.issued_schema().ok_or("not a budget")?, amount: 1, to: cc.clone(), change_to: cc.clone() });
        apply_ok(&mut view, &seq)?;
        let cash = sign(&s, &root, &rc, Op::IssueBudget { authority: auth, schema: cash_schema(), amount: 1_000_000, to: mc.clone() });
        apply_ok(&mut view, &cash)?;
        // The root delegates creating scopes, once; the scope key makes them.
        let scoping = sign(&s, &root, &rc, Op::Derive { parent: auth, rights: [rights::CREATE_SCOPE.to_string()].into_iter().collect(), to: sc.clone() });
        apply_ok(&mut view, &scoping)?;
        // And issuing budgets, once, to the issuer key.
        let issuing = sign(&s, &root, &rc, Op::Derive { parent: auth, rights: [rights::ISSUE.to_string()].into_iter().collect(), to: ic.clone() });
        apply_ok(&mut view, &issuing)?;
        let jobs = sign(&s, &scoper, &sc, Op::CreateScope { parent: genesis.root_scope(), rules: ScopeRules::default(), authority: scoping.output(0) });
        apply_ok(&mut view, &jobs)?;
        let reports = sign(&s, &scoper, &sc, Op::CreateScope { parent: genesis.root_scope(), rules: ScopeRules::default(), authority: scoping.output(0) });
        apply_ok(&mut view, &reports)?;
        // The board mint: the minter's capability to issue post tokens.
        let post_mint = sign(&s, &root, &rc, Op::Derive { parent: auth, rights: [rights::ISSUE.to_string()].into_iter().collect(), to: mc.clone() });
        apply_ok(&mut view, &post_mint)?;

        let access: BTreeMap<String, Issuer> = default_classes().iter().map(|(c, _)| (c.to_string(), Issuer::new())).collect();
        let classes = default_classes()
            .into_iter()
            .map(|(c, max_spend)| (c.to_string(), Class { group_public_key: access[c].group_public_key.clone(), max_spend }))
            .collect();
        let town = Town {
            genesis,
            group_public_key: registrar.group_public_key.clone(),
            groups: vec![roles.group_public_key.clone()],
            sequence: seq.output(0),
            clerk: cc.clone(),
            cash: cash_schema().id(),
            classes,
            parcels: crate::parcel::parcel_schema().id(),
            posts: crate::bulletin::post_schema().id(),
            post_mint,
            jobs: BoardInfo { scope: jobs.output(0), host: s.credential(&me), roles: [("escrow".to_string(), s.credential(&me))].into_iter().collect() },
            reports: BoardInfo {
                scope: reports.output(0),
                host: s.credential(&me),
                roles: [("mirror".to_string(), s.credential(&me)), ("moderator".to_string(), s.credential(&me))].into_iter().collect(),
            },
        };
        let my_access = access["hardware"].join_locally();
        let operator = Operator {
            registrar,
            roles,
            access,
            closed: BTreeSet::new(),
            requested: BTreeMap::new(),
            revoked: BTreeMap::new(),
            refills: Default::default(),
            merchants: BTreeMap::new(),
            merchant_issued: BTreeMap::new(),
            tokens: Default::default(),
            elections: BTreeMap::new(),
            dispatches: BTreeMap::new(),
            held: vec![],
            holds: vec![],
            devices: BTreeMap::new(),
            challenges: vec![],
            held_groups: BTreeSet::new(),
            upstream: Default::default(),
            users: BTreeMap::new(),
            trust: TrustBundle { mints: vec![MintKey { schema: cash_schema().id(), holder: mc.clone(), until: None }], clerks: vec![ClerkKey { clerk: cc.clone(), sequence: seq.output(0), until: None }], classes: vec![], old_access: vec![], services: vec![], groups: vec![town.group_public_key.clone(), roles_group.clone()], old_groups: vec![], schemas: vec![cash_schema()], authorities: vec![RightKey { right: rights::CREATE_SCOPE.into(), holder: sc.clone() }, RightKey { right: rights::ISSUE.into(), holder: ic.clone() }] },
            attest: Default::default(),
            root,
            root_cred: rc,
            clerk,
            minter,
            minter_cred: mc,
            scoper,
            scoper_cred: sc,
            issuer,
            issuer_cred: ic,
            issuing: issuing.output(0),
            cash_budget: cash.output(0),
        };
        let mut node = Node {
            links: BTreeMap::new(),
            path: path.into(),
            name: "town".into(),
            key: me,
            access: my_access,
            class: "hardware".into(),
            group: 0,
            pool: vec![],
            mine: BTreeSet::new(),
            town,
            view,
            know: Knowledge::default(),
            operator: Some(operator),
            outbox: vec![],
            cheat_states: BTreeSet::new(),
            swaps_held: vec![],
            signed_log: BTreeMap::new(),
            invoices: BTreeMap::new(),
            invoice_credit: BTreeMap::new(),
            paid: BTreeMap::new(),
            pending: vec![],
            boards: BTreeMap::new(),
            outgoing: vec![],
            trade: None,
            old_keys: vec![],
            recovery: Default::default(),
            identities: BTreeMap::new(),
            contacts: BTreeMap::new(),
            parcels: BTreeMap::new(),
            codes: BTreeMap::new(),
            labels: BTreeMap::new(),
            shift_keys: vec![],
            slots: Default::default(),
            originals: BTreeMap::new(),
            drop_photos: BTreeMap::new(),
            evidence_out: vec![],
            merchant_pool: vec![],
            retires: false,
            exposure_caps: BTreeMap::new(),
            held_evidence: BTreeMap::new(),
            nac_seen: BTreeMap::new(),
            nac_barred: BTreeSet::new(),
            nac_limit: crate::nac::NAC_LIMIT,
            vault: std::sync::Mutex::new(Box::new(SoftwareKeystore::for_state(path)?)),
        };
        node.open_boards()?;
        node.save()?;
        Ok(node)
    }

    /// Operator: a budget of `amount` of `schema` for `to`, signed by the
    /// issuer key under the right the root delegated at founding, so the
    /// root needn't come online for it.
    pub(crate) fn issue_budget(&self, schema: Schema, amount: u64, to: Credential) -> Result<Record, String> {
        let op = self.operator.as_ref().ok_or("only the town issues budgets")?;
        Ok(sign(self.view.scheme(), &op.issuer, &op.issuer_cred, Op::IssueBudget { authority: op.issuing, schema, amount, to }))
    }

    /// A ticket group drawn uniformly from those not revoked, as a wallet
    /// draws its own: for the tickets the town issues itself (enrollment
    /// credit, its floats). A group says nothing of a class.
    fn new_group(&mut self, _class: &str) -> Result<u32, String> {
        let op = self.operator.as_ref().ok_or("only the town operator assigns groups")?;
        if op.revoked.len() as u32 >= GROUPS - 1 {
            return Err("every ticket group is revoked".into());
        }
        loop {
            let g = rand::Rng::gen_range(&mut rand::rngs::OsRng, 1..GROUPS);
            if !op.revoked.contains_key(&g) {
                return Ok(g);
            }
        }
    }

    /// Wallet: a ticket group for each of `n` tickets, each drawn uniformly
    /// from those this wallet doesn't know to be revoked, as Briolette's
    /// wallets choose theirs: a clerk that chose could partition wallets
    /// unseen, and a skewed spread of groups in token histories shows it.
    fn choose_groups(&self, n: usize) -> Result<Vec<u32>, String> {
        let usable: Vec<u32> = (1..GROUPS).filter(|g| !self.is_revoked(&self.town.sequence, *g)).collect();
        if usable.is_empty() {
            return Err("every ticket group is revoked".into());
        }
        Ok((0..n).map(|_| usable[rand::Rng::gen_range(&mut rand::rngs::OsRng, 0..usable.len())]).collect())
    }

    /// Operator: the ticket groups to revoke for a double spender holding
    /// `cheat`: those of every ticket asked for under the same request
    /// pseudonym, in the same epoch, as its own. A ticket the town issued
    /// itself links only to its own group.
    pub fn cheat_groups(&self, cheat: &Credential) -> BTreeSet<u32> {
        let mut out: BTreeSet<u32> = self.know.tickets.get(cheat).map(|t| t.ticket.group).into_iter().collect();
        if let Some(op) = &self.operator {
            if let Some(link) = op.requested.get(cheat) {
                out.extend(op.requested.iter().filter(|(_, l)| *l == link).filter_map(|(c, _)| self.know.tickets.get(c)).map(|t| t.ticket.group));
            }
        }
        out
    }

    /// Operator: the clerk certifies a batch of credentials from `class`, in
    /// a fresh random group, at the current epoch, on the class's terms.
    pub fn issue_tickets(&mut self, creds: &[Credential], class: &str) -> Result<(u32, Vec<SignedTicket>), String> {
        self.issue_tickets_tagged(creds, class, None)
    }

    /// As [`Node::issue_tickets`], each ticket carrying `tag`.
    pub fn issue_tickets_tagged(&mut self, creds: &[Credential], class: &str, tag: Option<Tag>) -> Result<(u32, Vec<SignedTicket>), String> {
        self.issue_tickets_with(creds, class, tag, None)
    }

    /// As [`Node::issue_tickets_tagged`], each ticket carrying a respend limit.
    pub fn issue_tickets_with(&mut self, creds: &[Credential], class: &str, tag: Option<Tag>, respend: Option<u64>) -> Result<(u32, Vec<SignedTicket>), String> {
        let group = self.new_group(class)?;
        self.issue_in_group(creds, class, group, tag, respend)
    }

    /// As [`Node::issue_tickets_with`], into a given group: a refresh keeps
    /// a ticket's group. Each carries its class's lifetime, from the trust
    /// bundle.
    fn issue_in_group(&mut self, creds: &[Credential], class: &str, group: u32, tag: Option<Tag>, respend: Option<u64>) -> Result<(u32, Vec<SignedTicket>), String> {
        let max_spend = self.town.classes.get(class).ok_or("unknown class")?.max_spend;
        let op = self.operator.as_ref().ok_or("only the town operator issues tickets")?;
        // Only a lifetime a published bundle commits to: a new policy takes
        // effect when the next epoch publishes it.
        let lifetime = self.know.trust().and_then(|b| b.class_life(class));
        let epoch = head(&self.view, &self.town.sequence).ok_or("no epoch")?.number;
        if creds.iter().any(|c| !self.ticketable(c, epoch)) {
            return Err("a credential of a group the town replaced, past its last epoch: rejoin first".into());
        }
        let s = self.view.scheme().clone();
        let out: Vec<SignedTicket> = creds
            .iter()
            .map(|c| SignedTicket::issue(&s, &op.clerk, &self.town.clerk, Ticket { credential: c.clone(), sequence: self.town.sequence, epoch, group, max_spend, respend, tag: tag.clone(), lifetime }))
            .collect();
        for t in &out {
            self.know.add_ticket(&s, t.clone());
        }
        Ok((group, out))
    }

    /// Operator: enroll a person (online, once) into a class. The wallet
    /// generated its own keys and sends only public keys with proofs, so the
    /// registrar never holds a member's secret. The town answers with a
    /// transfer credential, an access credential for the class, and test
    /// credit minted to ticketed credentials. Everything else the wallet gets
    /// later through anonymous refills.
    pub fn enroll(&mut self, join: &Join, class: &str, credits: &[u64]) -> Result<Enrollment, String> {
        let user = self.check_upstream(join)?;
        let op = self.operator.as_mut().ok_or("only the town operator can enroll")?;
        if op.closed.contains(class) {
            return Err(format!("class {class} is closed"));
        }
        // A class an attestation earns is granted only on one that verifies
        // and earns it, never on the operator's say-so.
        if op.attest.attested_classes().any(|c| c == class) {
            let a = join.attestation.as_ref().ok_or(format!("class {class} needs a hardware attestation"))?;
            let got = crate::attest::verify(&op.attest, a, &crate::attest::challenge(join), crate::bulletin::now())?;
            if op.attest.earns.get(&got) != Some(&class.to_string()) {
                return Err(format!("a {got:?} attestation doesn't earn class {class}"));
            }
        }
        let transfer = op.registrar.issue(&join.transfer)?;
        let issuer = op.access.get(class).ok_or("unknown class")?;
        let access = issuer.issue(&join.access)?;
        let access_group = issuer.group_public_key.clone();
        // The device registers once: by its attested key, else its join's.
        let id = match &join.attestation {
            Some(crate::attest::Attestation::Android { chain }) => pave_kernel::hash::hash_of("pave/device/android/v1", &chain.first().map(|c| c.to_vec()).unwrap_or_default()),
            Some(crate::attest::Attestation::Apple { key_id, .. }) => pave_kernel::hash::hash_of("pave/device/apple/v1", &key_id.to_vec()),
            None => pave_kernel::hash::hash_of("pave/device/join/v1", &join.transfer.public_key),
        };
        self.register_device(id, Credential(transfer.credential.clone()), class, access_group)?;
        if let Some(nym) = user {
            self.bind_user(nym, id);
        }
        let creds: Vec<Credential> = credits.iter().map(|_| randomize(&transfer.credential)).collect();
        let group = if creds.is_empty() { 0 } else { self.issue_tickets(&creds, class)?.0 };
        // Its credit's tickets link to this enrollment alone.
        let epoch = head(&self.view, &self.town.sequence).map_or(0, |h| h.number);
        let link = id.0.to_vec();
        let op = self.operator.as_mut().unwrap();
        for c in &creds {
            op.requested.insert(c.clone(), (epoch, link.clone(), class.to_string()));
        }
        // Paid from the town's float, never minted to the member: the
        // minter signs only refills (board/src/float.rs).
        let cash = self.town.cash;
        for (i, amount) in credits.iter().enumerate() {
            self.pay_from_float(&cash, vec![(*amount, creds[i].clone())], pave_kernel::hash::hash_of("pave/town/enrollment/v1", &creds[i]), crate::float::CASH_FLOAT)?;
        }
        self.save()?;
        // Only what the new member needs: its coins' provenance, the epoch
        // sequence and the board scope. Never the rest of the town's view.
        let mut keep: std::collections::BTreeMap<Hash, Record> = BTreeMap::new();
        let mut roots: Vec<Hash> = (0..credits.len()).filter_map(|i| self.view.coins_held_by(&creds[i]).next().map(|c| c.state)).collect();
        // The current epoch, which the new member takes on the clerk's
        // signature. Just after a clerk rotation the head was rolled by the
        // old clerk: then the whole sequence, until the next roll.
        let mut epoch = None;
        if let Some(h) = head(&self.view, &self.town.sequence) {
            let roll = self.view.creator(&h.state).filter(|r| r.signer == self.town.clerk).cloned();
            match (roll, h.data.and_then(|d| self.know.epoch_data.get(&d)).cloned()) {
                (Some(r), Some(d)) => epoch = Some((r, d)),
                _ => roots.push(h.state),
            }
        }
        for st in roots {
            for r in self.provenance(&st) {
                keep.insert(r.id(), r);
            }
        }
        // The board scopes, and the delegation behind each unless the
        // published bundle trusts its key, as before the first epoch.
        let vouched = |r: &Record| self.know.trust().is_some_and(|b| b.authorizes(rights::CREATE_SCOPE, &r.signer));
        for r in self.view.records().iter().filter(|r| matches!(r.op, Op::CreateScope { .. })) {
            keep.insert(r.id(), r.clone());
            if let Op::CreateScope { authority, .. } = &r.op {
                if let Some(d) = self.view.records().iter().find(|d| d.output(0) == *authority && matches!(d.op, Op::Derive { .. })).filter(|_| !vouched(r)) {
                    keep.insert(d.id(), d.clone());
                }
            }
        }
        // The delegation to the issuer key, until a published bundle names it:
        // what it issues (a parcel budget, an election) checks without it then.
        let issuing = self.operator.as_ref().map(|op| (op.issuing, op.issuer_cred.clone()));
        if let Some((cap, issuer)) = issuing {
            if !self.know.trust().is_some_and(|b| b.authorizes(rights::ISSUE, &issuer)) {
                if let Some(d) = self.view.records().iter().find(|d| d.output(0) == cap) {
                    keep.insert(d.id(), d.clone());
                }
            }
        }
        let mut bundle = self.bundle();
        bundle.records = self.view.records().iter().filter(|r| keep.contains_key(&r.id())).cloned().collect();
        bundle.conflicts.clear();
        // The tickets of its credentials, and of every credential its coins'
        // provenance names (the float's).
        let named: BTreeSet<&Credential> = keep.values().flat_map(|r| std::iter::once(&r.signer).chain(op_recipients(&r.op))).collect();
        bundle.tickets = self.know.tickets.values().filter(|t| creds.contains(&t.ticket.credential) || named.contains(&t.ticket.credential)).cloned().collect();
        Ok(Enrollment { town: self.town.clone(), transfer, access, class: class.into(), group, creds, bundle, epoch })
    }

    /// Wallet: finish enrolling with the town's answer to this wallet's join
    /// request, checking that both credentials are bound to its own keys.
    pub fn finish_enrollment(pending: PendingJoin, e: &Enrollment, name: &str, out: &Path) -> Result<Node, String> {
        Self::finish_enrollment_with(pending, e, name, out, Box::new(SoftwareKeystore::for_state(out)?))
    }

    /// As [`Node::finish_enrollment`], sealing the state under `vault`: on a
    /// phone, the platform keystore.
    pub fn finish_enrollment_with(pending: PendingJoin, e: &Enrollment, name: &str, out: &Path, vault: Box<dyn Keystore>) -> Result<Node, String> {
        let s = BrioletteV1 { group_public_key: e.town.group_public_key.clone(), also: e.town.groups.clone() };
        let class = e.town.classes.get(&e.class).ok_or("unknown class")?;
        let key = pending.transfer.finish(&s, &e.transfer)?;
        let access = pending.access.finish(&BrioletteV1::of(class.group_public_key.clone()), &e.access)?;
        let mut person = Node {
            links: BTreeMap::new(),
            path: out.into(),
            name: name.into(),
            key,
            access,
            class: e.class.clone(),
            group: e.group,
            pool: vec![],
            mine: e.creds.iter().cloned().collect(),
            town: e.town.clone(),
            view: View::new(s.clone(), e.town.genesis.clone()),
            know: Knowledge::default(),
            operator: None,
            outbox: vec![],
            cheat_states: BTreeSet::new(),
            swaps_held: vec![],
            signed_log: BTreeMap::new(),
            invoices: BTreeMap::new(),
            invoice_credit: BTreeMap::new(),
            paid: BTreeMap::new(),
            pending: vec![],
            boards: BTreeMap::new(),
            outgoing: vec![],
            trade: None,
            old_keys: vec![],
            recovery: Default::default(),
            identities: BTreeMap::new(),
            contacts: BTreeMap::new(),
            parcels: BTreeMap::new(),
            codes: BTreeMap::new(),
            labels: BTreeMap::new(),
            shift_keys: vec![],
            slots: Default::default(),
            originals: BTreeMap::new(),
            drop_photos: BTreeMap::new(),
            evidence_out: vec![],
            merchant_pool: vec![],
            retires: false,
            exposure_caps: BTreeMap::new(),
            held_evidence: BTreeMap::new(),
            nac_seen: BTreeMap::new(),
            nac_barred: BTreeSet::new(),
            nac_limit: crate::nac::NAC_LIMIT,
            vault: std::sync::Mutex::new(vault),
        };
        for c in &e.creds {
            let sig = s.sign(&person.key, c, b"pave/enroll-check", None);
            if !s.verify(c, b"pave/enroll-check", None, &sig) {
                return Err("enrollment credential is not ours".into());
            }
        }
        if let Some((roll, data)) = &e.epoch {
            pave_protocol::take_epoch(&mut person.view, roll, data, &e.town.clerk, epoch_schema(&e.town.genesis.label))?;
        }
        person.absorb_bundle(&e.bundle);
        person.open_boards()?;
        // One identity per privacy tier, ready before the first post.
        for tier in IDENTITY_TIERS {
            let c = s.credential(&person.key);
            person.identities.insert(tier.to_string(), c);
        }
        person.save()?;
        Ok(person)
    }

    /// Load a wallet sealed by the software keystore beside it.
    pub fn load(path: &Path) -> Result<Node, String> {
        Self::load_with(path, Box::new(SoftwareKeystore::for_state(path)?))
    }

    /// Load a wallet sealed by `vault`.
    pub fn load_with(path: &Path, vault: Box<dyn Keystore>) -> Result<Node, String> {
        let sealed = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let bytes = vault.open(&sealed)?;
        let saved: Saved = ciborium::from_reader(bytes.as_slice()).map_err(|e| e.to_string())?;
        let scheme = BrioletteV1 { group_public_key: saved.town.group_public_key.clone(), also: saved.town.groups.clone() };
        let mut node = Node {
            links: BTreeMap::new(),
            path: path.into(),
            name: saved.name,
            key: saved.key,
            access: saved.access,
            class: saved.class,
            group: saved.group,
            pool: saved.pool,
            mine: saved.mine.into_iter().collect(),
            town: saved.town.clone(),
            view: View::new(scheme, saved.town.genesis.clone()),
            know: Knowledge::default(),
            operator: saved.operator,
            outbox: saved.outbox,
            cheat_states: saved.cheat_states.into_iter().collect(),
            swaps_held: saved.swaps_held,
            signed_log: saved.signed_log.into_iter().collect(),
            invoices: saved.invoices.into_iter().map(|(c, a, m)| (c, (a, m))).collect(),
            invoice_credit: saved.invoice_credit.into_iter().collect(),
            paid: saved.paid.into_iter().collect(),
            pending: saved.pending,
            boards: BTreeMap::new(),
            outgoing: saved.outgoing,
            trade: saved.trade,
            old_keys: saved.old_keys,
            recovery: saved.recovery,
            identities: saved.identities.into_iter().collect(),
            contacts: saved.contacts.into_iter().collect(),
            parcels: saved.parcels.into_iter().map(|m| (m.parcel, m)).collect(),
            codes: saved.codes.into_iter().collect(),
            labels: saved.labels.into_iter().collect(),
            shift_keys: saved.shift_keys,
            slots: saved.slots,
            originals: saved.originals.into_iter().map(|(c, sub, s, b)| (c, (sub, s.into_vec(), b.into_vec()))).collect(),
            drop_photos: saved.drop_photos.into_iter().collect(),
            evidence_out: saved.evidence_out,
            merchant_pool: saved.merchant_pool,
            retires: saved.retires,
            exposure_caps: saved.exposure_caps.into_iter().collect(),
            held_evidence: saved.held_evidence.into_iter().fold(BTreeMap::new(), |mut m, e| {
                m.entry(e.subject).or_insert_with(Vec::new).push(e);
                m
            }),
            nac_seen: BTreeMap::new(),
            nac_barred: BTreeSet::new(),
            nac_limit: crate::nac::NAC_LIMIT,
            vault: std::sync::Mutex::new(vault),
        };
        node.absorb_bundle(&Bundle {
            genesis: saved.town.genesis.root_scope(),
            records: saved.records,
            conflicts: saved.conflicts,
            evidence: saved.evidence,
            tickets: saved.tickets,
            epoch_data: saved.epoch_data,
            bundles: saved.bundles,
        });
        pave_protocol::gossip::absorb_hints(&mut node.know, &saved.hints);
        node.open_boards()?;
        for (scope, posts) in saved.boards {
            node.absorb_posts(&scope, &posts);
        }
        Ok(node)
    }

    pub fn save(&self) -> Result<(), String> {
        let saved = Saved {
            name: self.name.clone(),
            key: self.key.clone(),
            access: self.access.clone(),
            class: self.class.clone(),
            group: self.group,
            pool: self.pool.clone(),
            mine: self.mine.iter().cloned().collect(),
            town: self.town.clone(),
            records: self.view.records().to_vec(),
            conflicts: self.view.conflicts().to_vec(),
            evidence: self.view.evidence().cloned().collect(),
            tickets: self.know.tickets.values().cloned().collect(),
            epoch_data: self.know.epoch_data.values().cloned().collect(),
            bundles: self.know.bundles.values().cloned().collect(),
            hints: self.know.hints.iter().copied().collect(),
            operator: self.operator.clone(),
            outbox: self.outbox.clone(),
            cheat_states: self.cheat_states.iter().copied().collect(),
            swaps_held: self.swaps_held.clone(),
            signed_log: self.signed_log.iter().map(|(h, r)| (*h, r.clone())).collect(),
            invoices: self.invoices.iter().map(|(c, (a, m))| (c.clone(), *a, *m)).collect(),
            invoice_credit: self.invoice_credit.iter().map(|(c, h)| (c.clone(), *h)).collect(),
            paid: self.paid.iter().map(|(h, c)| (*h, c.clone())).collect(),
            pending: self.pending.clone(),
            boards: self.boards.iter().map(|(s, c)| (*s, c.submissions())).collect(),
            outgoing: self.outgoing.clone(),
            trade: self.trade.clone(),
            old_keys: self.old_keys.clone(),
            recovery: self.recovery.clone(),
            identities: self.identities.iter().map(|(l, c)| (l.clone(), c.clone())).collect(),
            contacts: self.contacts.iter().map(|(n, c)| (n.clone(), c.clone())).collect(),
            parcels: self.parcels.values().cloned().collect(),
            codes: self.codes.iter().map(|(p, c)| (*p, c.clone())).collect(),
            labels: self.labels.iter().map(|(p, c)| (*p, c.clone())).collect(),
            shift_keys: self.shift_keys.clone(),
            slots: self.slots.clone(),
            originals: self.originals.iter().map(|(c, (sub, s, b))| (*c, *sub, serde_bytes::ByteBuf::from(s.clone()), serde_bytes::ByteBuf::from(b.clone()))).collect(),
            drop_photos: self.drop_photos.iter().map(|(p, c)| (*p, *c)).collect(),
            evidence_out: self.evidence_out.clone(),
            merchant_pool: self.merchant_pool.clone(),
            retires: self.retires,
            exposure_caps: self.exposure_caps.iter().map(|(s, c)| (*s, *c)).collect(),
            held_evidence: self.held_evidence.values().flatten().cloned().collect(),
        };
        let bytes = pave_kernel::hash::encode(&saved);
        let mut vault = self.vault.lock().unwrap();
        let sealed = vault.seal(&bytes)?;
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, sealed).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &self.path).map_err(|e| e.to_string())?;
        vault.commit()
    }

    /// Move this wallet's state to another keystore, such as a device's.
    pub fn use_keystore(&mut self, vault: Box<dyn Keystore>) -> Result<(), String> {
        self.vault = std::sync::Mutex::new(vault);
        self.save()
    }

    pub fn bundle(&self) -> Bundle {
        // An honest wallet shares everything it has seen. A cheating one
        // hides its other spends of the states it double-spent.
        // Post tokens go between a wallet, the mint and a board server, never
        // between wallets: they would show which keys posted.
        let hidden = |r: &Record| r.op.consumes().iter().any(|s| self.cheat_states.contains(s)) || self.post_record(r);
        let mut records: Vec<Record> = self.view.records().iter().filter(|r| !hidden(r)).cloned().collect();
        records.extend(self.outbox.iter().cloned());
        let conflicts: Vec<Record> = self.view.conflicts().iter().filter(|r| !hidden(r)).cloned().collect();
        // Tickets only for credentials those records name: never the pool.
        let named: BTreeSet<&Credential> = records
            .iter()
            .chain(conflicts.iter())
            .flat_map(|r| std::iter::once(&r.signer).chain(op_recipients(&r.op)))
            .collect();
        Bundle {
            genesis: self.town.genesis.root_scope(),
            tickets: self.know.tickets.values().filter(|t| named.contains(&t.ticket.credential)).cloned().collect(),
            records,
            conflicts,
            evidence: self.view.evidence().filter(|e| !self.cheat_states.contains(&e.basename)).cloned().collect(),
            epoch_data: self.know.epoch_data.values().cloned().collect(),
            bundles: self.know.bundles.values().cloned().collect(),
        }
    }

    /// What this wallet already has, as 8-byte id prefixes, so a peer can
    /// send only the rest.
    pub fn have(&self) -> Have {
        use crate::pay::prefix;
        Have {
            records: self.view.records().iter().chain(self.view.conflicts().iter()).map(|r| prefix(&r.id())).collect(),
            evidence: self.view.evidence().map(|e| prefix(&e.basename)).collect(),
            epochs: self.know.epoch_data.keys().map(prefix).collect(),
            bundles: self.know.bundles.keys().map(prefix).collect(),
        }
    }

    /// The bundle, less what the peer already has. A prefix collision only
    /// means a record isn't sent; the peer asks again next time.
    pub fn bundle_for(&self, have: &Have) -> Bundle {
        use crate::pay::prefix;
        let mut b = self.bundle();
        b.records.retain(|r| !have.records.contains(&prefix(&r.id())));
        b.conflicts.retain(|r| !have.records.contains(&prefix(&r.id())));
        b.evidence.retain(|e| !have.evidence.contains(&prefix(&e.basename)));
        b.epoch_data.retain(|d| !have.epochs.contains(&prefix(&d.hash())));
        b.bundles.retain(|t| !have.bundles.contains(&prefix(&t.hash())));
        let named: BTreeSet<&Credential> = b.records.iter().chain(b.conflicts.iter()).flat_map(|r| std::iter::once(&r.signer).chain(op_recipients(&r.op))).collect();
        b.tickets.retain(|t| named.contains(&t.ticket.credential));
        b
    }

    /// Whether a record makes or moves a post token.
    pub fn post_record(&self, r: &Record) -> bool {
        match &r.op {
            Op::IssueBudget { schema, .. } => schema.id() == self.town.posts,
            op => op.consumes().iter().any(|s| self.view.coin(s).is_some_and(|c| c.schema == self.town.posts)),
        }
    }

    /// Merge what a peer sent. Returns the states with new evidence.
    pub fn absorb_bundle(&mut self, b: &Bundle) -> Vec<Hash> {
        let before: BTreeSet<Hash> = self.view.evidence().map(|e| e.basename).collect();
        // Board posts don't travel between wallets; they go to their host.
        let boards: BTreeSet<Hash> = [self.town.jobs.scope, self.town.reports.scope].into_iter().collect();
        for r in b.records.iter().chain(b.conflicts.iter()) {
            if matches!(&r.op, Op::Send { scope, .. } if boards.contains(scope)) || self.post_record(r) {
                continue;
            }
            let _ = self.view.apply(r);
        }
        for e in &b.evidence {
            if !before.contains(&e.basename) {
                self.view.import_evidence(e);
            }
        }
        let s = self.view.scheme().clone();
        for t in &b.tickets {
            if self.know.tickets.get(&t.ticket.credential) != Some(t) {
                self.know.add_ticket(&s, t.clone());
            }
        }
        // Epochs this view can't chain to, on their clerks' signatures.
        pave_protocol::epochs::take_epochs(&mut self.view, self.know.trust(), Some((&self.town.clerk, &self.town.sequence)), &b.records, &b.epoch_data);
        for d in &b.epoch_data {
            if !self.know.epoch_data.contains_key(&d.hash()) {
                self.know.add_epoch_data(&self.view, d.clone());
            }
        }
        let mut learned = false;
        for t in &b.bundles {
            if !self.know.bundles.contains_key(&t.hash()) {
                learned |= self.know.add_bundle(t.clone());
            }
        }
        if learned {
            self.refresh_clerks();
            self.refresh_groups();
            // A new bundle may vouch for mints that came with it: take them now.
            pave_protocol::accept::refresh_mints(&mut self.view, &self.know);
            for r in &b.records {
                if !self.post_record(r) && !matches!(&r.op, Op::Send { scope, .. } if boards.contains(scope)) {
                    let _ = self.view.apply(r);
                }
            }
        }
        self.view.evidence().map(|e| e.basename).filter(|h| !before.contains(h)).collect()
    }

    pub fn policy(&self) -> Policy {
        // The town swaps and a ramp cashes out: what they take goes no
        // further, so neither respend limits nor the offline-transfer limit,
        // which bound how far a coin travels offline, bind them.
        let retires = self.retires || self.operator.is_some();
        let clerks = self.clerk_keys().into_iter().map(|c| (c.clerk, c.sequence)).collect();
        Policy { retires, honor_transfer_limit: !retires, ..Policy::wallet(clerks) }
    }

    /// The clerks whose tickets this wallet counts: those the newest trust
    /// bundle names, or the one it enrolled with.
    pub fn clerk_keys(&self) -> Vec<ClerkKey> {
        match self.know.trust().filter(|b| !b.clerks.is_empty()) {
            Some(b) => b.clerks.clone(),
            None => vec![ClerkKey { clerk: self.town.clerk.clone(), sequence: self.town.sequence, until: None }],
        }
    }

    /// The access-credential groups whose requests this town takes, by
    /// class: each class's current group, and any replaced one still in its
    /// grace period.
    pub fn access_groups(&self) -> Vec<(String, Vec<u8>)> {
        let now = head(&self.view, &self.town.sequence).map_or(0, |h| h.number);
        let mut g: Vec<(String, Vec<u8>)> = self.town.classes.iter().map(|(n, c)| (n.clone(), c.group_public_key.clone())).collect();
        let old = self.operator.as_ref().map(|op| op.trust.old_access.clone()).or_else(|| self.know.trust().map(|b| b.old_access.clone())).unwrap_or_default();
        g.extend(old.into_iter().filter(|k| now < k.until).map(|k| (k.class, k.group_public_key)));
        g
    }

    /// Operator: replace a class's access-credential issuer, as Briolette
    /// rotates network-credential groups. New enrollments get the new
    /// group; requests under the old one are taken for `grace` more epochs.
    pub fn rotate_access(&mut self, class: &str, grace: u32) -> Result<(), String> {
        let now = head(&self.view, &self.town.sequence).map_or(0, |h| h.number);
        let old = self.town.classes.get(class).ok_or_else(|| format!("unknown class {class}"))?.group_public_key.clone();
        let op = self.operator.as_mut().ok_or("only the town operator rotates access keys")?;
        let issuer = Issuer::new();
        let gpk = issuer.group_public_key.clone();
        op.access.insert(class.into(), issuer);
        op.trust.old_access.push(AccessKey { class: class.into(), group_public_key: old, until: now + grace });
        self.town.classes.get_mut(class).unwrap().group_public_key = gpk;
        self.save()
    }

    /// Operator: say where a service is, in the next epoch's trust bundle.
    pub fn set_service(&mut self, name: &str, address: &str) -> Result<(), String> {
        let op = self.operator.as_mut().ok_or("only the town operator names its services")?;
        op.trust.services.retain(|(n, _)| n != name);
        op.trust.services.push((name.into(), address.into()));
        op.trust.services.sort();
        self.save()
    }

    /// Where the town says a service is, from its newest trust bundle.
    pub fn service(&self, name: &str) -> Option<String> {
        self.know.trust()?.services.iter().find(|(n, _)| n == name).map(|(_, a)| a.clone())
    }

    /// The trust bundle this node goes by: the town's own, or the newest
    /// it has.
    pub fn trust_now(&self) -> Option<&TrustBundle> {
        self.operator.as_ref().map(|o| &o.trust).or(self.know.trust())
    }

    /// Whether a ticket from `clerk` dated `epoch` is one of this town's.
    pub fn trusts_clerk(&self, clerk: &Credential, epoch: u32) -> bool {
        self.clerk_keys().iter().any(|c| c.clerk == *clerk && c.until.is_none_or(|u| epoch < u))
    }

    /// Trust the transfer groups the newest bundle names, beside this
    /// wallet's own, so signatures from a rotated registrar's members check.
    pub fn refresh_groups(&mut self) {
        let own = self.view.scheme().group_public_key.clone();
        let mut also: Vec<Vec<u8>> = self.town.groups.clone();
        if let Some(b) = self.know.trust() {
            also.extend(b.groups.iter().cloned());
        }
        also.retain(|g| *g != own);
        // A group the bundle has dropped isn't trusted for anything.
        if let Some(b) = self.trust_now() {
            also.retain(|g| !b.old_groups.iter().any(|o| o.dropped && o.group == *g));
        }
        also.sort();
        also.dedup();
        self.view.scheme_mut().also = also;
    }

    /// Operator: replace the registrar's transfer-credential issuer, as
    /// Briolette rotates transfer-credential groups. New members join the
    /// new group; the old one stays trusted, in the bundle and in the town
    /// record new members get, for the signatures made under it. Its
    /// members' credentials are ticketed for `grace` epochs after the next,
    /// their time to rejoin (board/src/rejoin.rs). The town's role keys are
    /// in a group of their own and don't move. Once what the old group's
    /// members signed for is dead, [`Node::drop_group`] drops it.
    pub fn rotate_registrar(&mut self, grace: u32) -> Result<Vec<u8>, String> {
        let now = self.epoch_now()?;
        let op = self.operator.as_mut().ok_or("only the town operator rotates its registrar")?;
        let old = self.town.group_public_key.clone();
        op.registrar = Issuer::new();
        let new = op.registrar.group_public_key.clone();
        if !op.trust.groups.contains(&old) {
            op.trust.groups.push(old.clone());
        }
        op.trust.groups.push(new.clone());
        op.trust.old_groups.push(pave_protocol::GroupKey { group: old.clone(), until: now + 1 + grace, dropped: false });
        self.town.group_public_key = new.clone();
        self.town.groups.push(old);
        self.view.scheme_mut().group_public_key = new.clone();
        self.refresh_groups();
        self.save()?;
        Ok(new)
    }

    /// Tell the board copies which clerks' tickets count, after the bundle changes.
    pub(crate) fn refresh_clerks(&mut self) {
        let clerks: Vec<(Credential, Option<u32>)> = self.clerk_keys().into_iter().map(|c| (c.clerk, c.until)).collect();
        for copy in self.boards.values_mut() {
            copy.set_clerks(clerks.clone());
        }
    }

    pub fn carries(&self) -> BTreeSet<Hash> {
        [self.town.sequence].into_iter().collect()
    }

    /// States in the history of coins this wallet holds: what fork hints matter to.
    pub fn watch(&self) -> BTreeSet<Hash> {
        let mut w = BTreeSet::new();
        for c in self.my_coins() {
            w.extend(pave_protocol::accept::ancestry(&self.view, &c.state));
        }
        w
    }

    pub fn my_coins(&self) -> Vec<Coin> {
        self.my_coins_in(&self.town.cash)
    }

    /// The coins this wallet holds in a credit, largest first.
    pub fn my_coins_in(&self, credit: &Hash) -> Vec<Coin> {
        let mut v: Vec<Coin> = self
            .view
            .unspent()
            .filter(|c| self.mine.contains(&c.holder) && c.kind == Kind::Value && &c.schema == credit && c.amount > 0)
            .cloned()
            .collect();
        v.sort_by_key(|c| std::cmp::Reverse(c.amount));
        v
    }

    /// A fresh credential with a ticket, from the prefetched pool.
    pub fn fresh(&mut self) -> Result<Credential, String> {
        self.pool.pop().ok_or_else(|| "out of tickets: refill when you next meet the town".into())
    }

    /// Operator: what a ticket request must meet this epoch.
    pub fn refill_terms(&self) -> Result<RefillTerms, String> {
        let epoch = head(&self.view, &self.town.sequence).ok_or("no epoch")?.number;
        Ok(RefillTerms { epoch })
    }

    /// Ask for `count` more tickets, anonymously: fresh credentials, each
    /// with standing against every cheat the clerk knows of, signed with a
    /// fresh randomization of this wallet's access credential.
    /// The clerk's request spec: slotted per epoch of the town's sequence.
    pub fn refill_spec(&self) -> crate::request::RequestSpec {
        crate::request::RequestSpec { domain: "pave/ticket-request/v2".into(), scope: self.town.sequence, linkage: crate::request::Linkage::Slots(REFILL_SLOTS), max_skew_ms: None }
    }

    pub fn refill_request(&mut self, terms: &RefillTerms, count: usize) -> Result<RefillRequest, String> {
        let groups = self.choose_groups(count)?;
        self.refill_request_in(terms, groups)
    }

    /// As [`Node::refill_request`], one ticket in each of `groups`, as this
    /// wallet chose them.
    pub fn refill_request_in(&mut self, terms: &RefillTerms, groups: Vec<u32>) -> Result<RefillRequest, String> {
        let count = groups.len();
        let slot = self.slots.take(&self.town.sequence, terms.epoch as u64, REFILL_SLOTS);
        let s = self.scheme();
        let creds: Vec<Credential> = (0..count).map(|_| s.credential(&self.key)).collect();
        let group = self.town.classes[&self.class].group_public_key.clone();
        self.refill_spec().sign(&self.access, &group, terms.epoch as u64, slot, RefillBody { creds, refresh: false, groups }, &[], &[])
    }

    /// Ask to refresh the tickets of `creds`, which this wallet holds: the
    /// same credentials, so the same payment addresses, newly dated. As
    /// linkable as a refill: one of the epoch's request slots.
    pub fn refresh_request(&mut self, terms: &RefillTerms, creds: &[Credential]) -> Result<RefillRequest, String> {
        if creds.iter().any(|c| !self.mine.contains(c)) {
            return Err("not a credential of this wallet's".into());
        }
        let slot = self.slots.take(&self.town.sequence, terms.epoch as u64, REFILL_SLOTS);
        let group = self.town.classes[&self.class].group_public_key.clone();
        self.refill_spec().sign(&self.access, &group, terms.epoch as u64, slot, RefillBody { creds: creds.to_vec(), refresh: true, groups: vec![] }, &[], &[])
    }

    /// Operator: set a class's ticket lifetime, published in the next
    /// epoch's trust bundle and carried by its tickets from then on.
    pub fn set_ticket_life(&mut self, class: &str, life: Option<u32>) -> Result<(), String> {
        if !self.town.classes.contains_key(class) {
            return Err(format!("unknown class {class}"));
        }
        let op = self.operator.as_mut().ok_or("only the town operator sets ticket policy")?;
        let mut classes = op.trust.classes.clone();
        classes.retain(|p| p.class != class);
        classes.push(ClassPolicy { class: class.into(), ticket_life: life });
        if classes.iter().filter_map(|p| p.ticket_life).collect::<BTreeSet<_>>().len() > MAX_TIERS {
            return Err(format!("more than {MAX_TIERS} ticket lifetimes: each marks who holds it"));
        }
        op.trust.classes = classes;
        self.save()
    }

    /// Operator: answer an anonymous ticket request. The access signature
    /// shows the class; its pseudonym is fresh for each of a wallet's first
    /// [`REFILL_SLOTS`] requests an epoch, and links any later one to an
    /// earlier; standing keeps known cheats out; each batch gets a fresh
    /// random group.
    pub fn answer_refill(&mut self, req: &RefillRequest) -> Result<Vec<SignedTicket>, String> {
        let terms = self.refill_terms()?;
        if req.period != terms.epoch as u64 {
            return Err(format!("stale request: the clerk is at epoch {}", terms.epoch));
        }
        let b = &req.body;
        if b.creds.is_empty() || b.creds.len() > MAX_BATCH {
            return Err(format!("ask for 1 to {MAX_BATCH} tickets"));
        }
        let groups = self.access_groups();
        let v = self.refill_spec().verify(req, groups.iter().map(|(n, g)| (n, g)), &[])?;
        let (class, nym) = (v.group, v.nym);
        let op = self.operator.as_mut().ok_or("only the town operator issues tickets")?;
        if op.closed.contains(&class) {
            return Err(format!("class {class} is closed: update the wallet and enroll again"));
        }
        op.refills.note(req.period, nym.clone());
        if b.refresh {
            // Each must be a ticket this town issued, in a group of the
            // requesting class that isn't revoked; it keeps its group.
            let mut out = vec![];
            for c in &b.creds {
                let t = self.know.tickets.get(c).cloned().ok_or("no ticket to refresh for that credential")?;
                if !self.trusts_clerk(&t.clerk, t.ticket.epoch) {
                    return Err("not one of this town's tickets".into());
                }
                let op = self.operator.as_ref().unwrap();
                if op.revoked.contains_key(&t.ticket.group) {
                    return Err("that ticket's group is revoked".into());
                }
                out.extend(self.issue_in_group(std::slice::from_ref(c), &class, t.ticket.group, t.ticket.tag.clone(), t.ticket.respend)?.1);
            }
            return Ok(out);
        }
        // Each ticket in the group the wallet chose, if it may be had.
        if b.groups.len() != b.creds.len() {
            return Err("a ticket group for each credential".into());
        }
        let op = self.operator.as_ref().unwrap();
        for g in &b.groups {
            if *g == 0 || *g >= GROUPS {
                return Err("a ticket group out of range".into());
            }
            if op.revoked.contains_key(g) {
                return Err("that ticket group is revoked".into());
            }
        }
        let mut out = vec![];
        for (c, g) in b.creds.iter().zip(&b.groups) {
            out.extend(self.issue_in_group(std::slice::from_ref(c), &class, *g, None, None)?.1);
        }
        // Each ticket remembers what it was asked for under, while it can be
        // live, so a double spender's revocation reaches its batch.
        let keep = self.view.schema(&self.town.cash).and_then(|s| s.hard_expiry).unwrap_or(8);
        let op = self.operator.as_mut().unwrap();
        op.requested.retain(|_, (e, _, _)| *e + keep > terms.epoch);
        for c in &b.creds {
            op.requested.insert(c.clone(), (terms.epoch, nym.clone(), class.clone()));
        }
        Ok(out)
    }

    pub fn take_tickets(&mut self, tickets: Vec<SignedTicket>) -> usize {
        let s = self.view.scheme().clone();
        let mut n = 0;
        for t in tickets {
            let c = t.ticket.credential.clone();
            // This wallet's own tickets carry its class's lifetime, as some
            // committed bundle sets it: a clerk can't single it out.
            if !self.know.bundles.is_empty() && !self.know.bundles.values().any(|b| b.class_life(&self.class) == t.ticket.lifetime) {
                continue;
            }
            if self.know.add_ticket(&s, t) && self.mine.insert(c.clone()) {
                self.pool.push(c);
                n += 1;
            }
        }
        n
    }

    pub(crate) fn signed(&mut self, signer: &Credential, op: Op) -> Result<Record, String> {
        let rec = sign(self.scheme(), self.key_for(signer), signer, op);
        self.guard(rec)
    }

    /// The signing log: refuse to release a signature that uses a state this
    /// wallet already signed away, unless it is the very same operation, in
    /// which case hand back the record released before (a retry after a
    /// crash). The log is saved before the signature leaves, so a crash
    /// can't forget it. Every role key the town holds goes through here too:
    /// an issuer that signs one epoch twice is caught like any cheat.
    pub(crate) fn guard(&mut self, rec: Record) -> Result<Record, String> {
        for b in rec.op.consumes() {
            if let Some(prior) = self.signed_log.get(&b) {
                return if prior.op == rec.op && prior.signer == rec.signer {
                    Ok(prior.clone())
                } else {
                    Err(format!("refusing to sign state {} a second time", hex::encode(&b.0[..6])))
                };
            }
        }
        for b in rec.op.consumes() {
            self.signed_log.insert(b, rec.clone());
        }
        self.save()?;
        Ok(rec)
    }

    /// Post to the job board as `signer`, queued for the town.
    fn send_as(&mut self, signer: &Credential, msg: BoardMsg) -> Result<Hash, String> {
        let thread = msg.job();
        let scope = self.town.jobs.scope;
        self.compose(&scope, signer, msg.kind(), thread, msg.encode(), None)
    }

    /// The job board as this wallet's copy has it.
    pub fn jobs(&self) -> BTreeMap<Hash, board::Job> {
        self.copy(&self.town.jobs.scope).map(board::jobs).unwrap_or_default()
    }

    /// A contractor's reputation on the job board: distinct people per job
    /// type, and the vouches that count.
    pub fn reputation(&self, who: &Hash) -> (BTreeMap<String, usize>, Vec<board::Vouched>) {
        self.copy(&self.town.jobs.scope).map(|c| board::reputation(c, &self.contacts, who)).unwrap_or_default()
    }

    /// The vouch coins this wallet holds, by state.
    pub fn vouch_coins(&self) -> Vec<Hash> {
        let Some(who) = self.contractor() else { return vec![] };
        self.reputation(&who).1.into_iter().map(|v| v.coin).filter(|c| self.view.coin(c).is_some_and(|c| self.mine.contains(&c.holder))).collect()
    }

    fn job(&self, id: &Hash) -> Result<board::Job, String> {
        self.jobs().remove(id).ok_or_else(|| "unknown job".into())
    }

    /// Post a job under a fresh credential, with a zero-value split of a coin
    /// covering the pay as proof of means, committing to the terms.
    pub fn post(&mut self, title: &str, pay: u64) -> Result<Hash, String> {
        self.post_about(title, pay, None, None, None)
    }

    /// As [`Node::post`], for a job whose worker must be known as `known`
    /// says. Replies stay anonymous; the one accepted shows its key.
    pub fn post_known(&mut self, title: &str, pay: u64, known: board::Known) -> Result<Hash, String> {
        self.post_about(title, pay, Some(known), None, None)
    }

    /// Post a job, saying how its worker must be known, what it is about,
    /// and by when (board-clock seconds) the worker must finish.
    pub fn post_about(&mut self, title: &str, pay: u64, known: Option<board::Known>, about: Option<Hash>, due: Option<u64>) -> Result<Hash, String> {
        let poster = self.fresh()?;
        self.post_as(poster, title, pay, known, about, due)
    }

    /// Post a job under `poster`, a key of this wallet's.
    pub(crate) fn post_as(&mut self, poster: Credential, title: &str, pay: u64, known: Option<board::Known>, about: Option<Hash>, due: Option<u64>) -> Result<Hash, String> {
        let coin = self.my_coins().into_iter().find(|c| c.amount >= pay).ok_or("no single coin covers the pay")?;
        let terms = Receipt::Node(vec![
            ("public".into(), Receipt::leaf(format!("{title} | pay {pay}").into_bytes())),
            ("parties".into(), Receipt::leaf(b"terms: done when the poster signs off".to_vec())),
        ]);
        let proof = self.signed(&coin.holder, Op::Split { state: coin.state, parts: vec![(coin.amount, poster.clone()), (0, poster.clone())], receipt: terms.root() })?;
        apply_ok(&mut self.view, &proof)?;
        self.send_as(&poster, BoardMsg::Post { title: title.into(), pay, means: proof.id(), terms: terms.root(), known: known.map(Box::new), about, due })
    }

    /// Reply under a fresh credential; that credential is who gets accepted and paid.
    pub fn reply(&mut self, job: Hash, note: &str) -> Result<Hash, String> {
        let me = self.fresh()?;
        self.send_as(&me, BoardMsg::Reply { job, note: note.into(), trade: None })
    }

    /// This wallet's identity for `label`: a stable credential it can sign
    /// posts with, made on first use. A wallet starts with one per privacy
    /// tier ([`IDENTITY_TIERS`]). Share each with the people who should
    /// recognize what it signs. Everything signed with one links to
    /// everything else signed with it.
    pub fn identity(&mut self, label: &str) -> Result<Credential, String> {
        if !self.identities.contains_key(label) {
            let c = self.scheme().credential(&self.key);
            self.identities.insert(label.into(), c);
            self.save()?;
        }
        Ok(self.identities[label].clone())
    }

    /// Recognize what `name`'s stable credential signs from now on.
    pub fn add_contact(&mut self, name: &str, cred: Credential) -> Result<(), String> {
        self.contacts.insert(name.into(), cred);
        self.save()
    }

    /// This wallet's trade key: the stable identity its vouches name. It is
    /// made on first use, and links every job replied to under it.
    pub fn trade_key(&mut self) -> Result<Credential, String> {
        if self.trade.is_none() {
            self.trade = Some(self.scheme().credential(&self.key));
            self.save()?;
        }
        Ok(self.trade.clone().unwrap())
    }

    /// The contractor this wallet is known as, if it has a trade key.
    pub fn contractor(&self) -> Option<Hash> {
        self.trade.as_ref().map(board::contractor)
    }

    /// Reply as a contractor, opting into a vouch: the fresh credential
    /// that will be paid, signed over by this wallet's trade key.
    pub fn reply_as_contractor(&mut self, job: Hash, note: &str) -> Result<Hash, String> {
        let me = self.fresh()?;
        let key = self.trade_key()?;
        let sig = self.scheme().sign(self.key_for(&key), &key, &board::trade_bytes(&job, &me), None);
        self.send_as(&me, BoardMsg::Reply { job, note: note.into(), trade: Some(board::Trade { key, sig }) })
    }

    pub fn accept(&mut self, job: Hash, worker: Credential) -> Result<Hash, String> {
        if self.job(&job)?.known.is_some() {
            return Err("this job's worker must be known: accept what the worker shows".into());
        }
        self.assign(job, worker, None)
    }

    /// Poster: release an accepted job its worker didn't finish by its due
    /// time. Readers honour it only if the board's clock on the release is
    /// past due; before that, a worker who didn't show is a dispute.
    pub fn release(&mut self, job: Hash) -> Result<Hash, String> {
        let j = self.job(&job)?;
        if !self.mine.contains(&j.poster) {
            return Err("only the poster releases".into());
        }
        if j.status != board::Status::Accepted {
            return Err(format!("job is {:?}, not Accepted", j.status));
        }
        let due = j.due.ok_or("this job has no due time to release it after")?;
        if crate::bulletin::now() <= due {
            return Err("not yet past due".into());
        }
        self.send_as(&j.poster, BoardMsg::Release { job })
    }

    /// Whether `sequence`'s latest tick, as this wallet has it, revokes `group`.
    pub fn is_revoked(&self, sequence: &Hash, group: u32) -> bool {
        pave_protocol::head(&self.view, sequence).and_then(|h| h.data).and_then(|d| self.know.epoch_data.get(&d)).is_some_and(|d| d.revoked.contains_key(&group))
    }

    /// Worker: show the poster of `job` this wallet's stable key, signed
    /// over the credential this wallet replied under: its trade key, or for
    /// a job that needs a badge, the key the job's roster badged (best the
    /// trade key itself, so one reputation carries over). Only the poster
    /// need see it before accepting; the accept then publishes it with the
    /// job, so the work counts toward that key.
    pub fn show_known(&mut self, job: Hash) -> Result<board::Shown, String> {
        let j = self.job(&job)?;
        let known = j.known.as_ref().ok_or("this job's worker needn't be known")?;
        let worker = j.replies.iter().map(|(c, _)| c).find(|c| self.mine.contains(*c)).ok_or("this wallet hasn't replied")?.clone();
        let (key, ticket) = match known {
            board::Known::Stable => (self.trade_key()?, None),
            board::Known::Badge(d) => {
                let t = self.know.tickets.values().find(|t| self.mine.contains(&t.ticket.credential) && d.badge_of(self.view.scheme(), t).is_some()).ok_or("no badge from this job's roster")?;
                (t.ticket.credential.clone(), Some(t.clone()))
            }
        };
        let sig = self.scheme().sign(self.key_for(&key), &key, &board::trade_bytes(&job, &worker), None);
        Ok(board::Shown { ticket, trade: board::Trade { key, sig } })
    }

    /// Poster: give `job` to `worker` on what it showed, once it checks out
    /// and any badge isn't revoked as far as this wallet knows. Before
    /// accepting, the poster can read the shown key's reputation.
    pub fn accept_shown(&mut self, job: Hash, worker: Credential, shown: board::Shown) -> Result<Hash, String> {
        let j = self.job(&job)?;
        let known = j.known.as_ref().ok_or("this job's worker needn't be known")?;
        let (id, _) = board::shown_by(self.view.scheme(), known, &job, &worker, &shown).ok_or("not what this job needs, or not signed for this worker")?;
        if let (board::Known::Badge(d), Some(t)) = (known, &shown.ticket) {
            if self.is_revoked(&d.id, t.ticket.group) {
                return Err(format!("{}'s badge is revoked", id.unwrap_or_default()));
            }
        }
        self.assign(job, worker, Some(shown))
    }

    fn assign(&mut self, job: Hash, worker: Credential, badge: Option<board::Shown>) -> Result<Hash, String> {
        let j = self.job(&job)?;
        if !self.mine.contains(&j.poster) {
            return Err("only the poster accepts".into());
        }
        // Give the job by transferring its state: a second accept would be a
        // second use of it.
        let state = board::job_state(&j.means);
        let rec = self.signed(&j.poster, Op::Transfer { state, to: worker.clone(), receipt: board::accept_receipt(&job, &worker) })?;
        let _ = self.view.apply(&rec);
        self.send_as(&j.poster, BoardMsg::Accept { job, worker, assignment: Some(rec), badge: badge.map(Box::new) })
    }

    pub fn done(&mut self, job: Hash) -> Result<Hash, String> {
        let worker = self.job(&job)?.worker.ok_or("no worker accepted")?;
        if !self.mine.contains(&worker) {
            return Err("only the accepted worker marks done".into());
        }
        self.send_as(&worker, BoardMsg::Done { job })
    }

    /// Pay the accepted worker: a transfer, or a split with change to a fresh
    /// credential, whose receipt commits to the job.
    pub fn pay(&mut self, job_id: Hash) -> Result<Hash, String> {
        self.pay_with(job_id, None)
    }

    /// Pay the accepted worker and vouch for them for `category`: the
    /// payment's second output is a zero-value vouch coin to the worker,
    /// and the vouch is posted, counted, in the contractor's thread. The
    /// worker must have replied as a contractor.
    /// With `as_stable`, the vouch is also signed with that stable
    /// credential, so whoever was given it knows the vouch is this wallet's.
    pub fn pay_and_vouch(&mut self, job_id: Hash, category: &str, note: &str, identity: Option<&str>) -> Result<Hash, String> {
        self.pay_with(job_id, Some((category, note, identity)))
    }

    fn pay_with(&mut self, job_id: Hash, vouch: Option<(&str, &str, Option<&str>)>) -> Result<Hash, String> {
        let job = self.job(&job_id)?;
        if !self.mine.contains(&job.poster) {
            return Err("only the poster pays".into());
        }
        let worker = job.worker.clone().ok_or("no worker accepted")?;
        if job.status != board::Status::Done {
            return Err(format!("job is {:?}, not Done", job.status));
        }
        let coin = self.my_coins().into_iter().find(|c| c.amount >= job.pay).ok_or("no single coin covers the pay")?;
        let who = match vouch {
            Some(_) => Some(*job.contractors.get(&worker).ok_or("the worker didn't reply as a contractor")?),
            None => None,
        };
        let rec = match (vouch, who) {
            (Some((category, _, _)), Some(who)) => {
                let mut parts = vec![(job.pay, worker.clone()), (0, worker)];
                if coin.amount > job.pay {
                    parts.push((coin.amount - job.pay, self.fresh()?));
                }
                self.signed(&coin.holder, Op::Split { state: coin.state, parts, receipt: board::vouch_receipt(&job_id, &who, category) })?
            }
            _ if coin.amount == job.pay => self.signed(&coin.holder, Op::Transfer { state: coin.state, to: worker, receipt: board::pay_receipt(&job_id) })?,
            _ => {
                let change = self.fresh()?;
                self.signed(&coin.holder, Op::Split { state: coin.state, parts: vec![(job.pay, worker), (coin.amount - job.pay, change)], receipt: board::pay_receipt(&job_id) })?
            }
        };
        apply_ok(&mut self.view, &rec)?;
        let payment = rec.output(0);
        self.send_as(&job.poster, BoardMsg::Paid { job: job_id, payment })?;
        if let (Some((category, note, identity)), Some(who)) = (vouch, who) {
            let msg = BoardMsg::Vouch { job: job_id, category: category.into(), note: note.into(), payment: Box::new(rec) };
            let scope = self.town.jobs.scope;
            self.compose_as(&scope, &job.poster, msg.kind(), Some(who), msg.encode(), Some(crate::bulletin::purpose(&scope, "vouch", &who)), identity)?;
        }
        Ok(payment)
    }

    /// A fresh credential to be paid at.
    pub fn receive(&mut self) -> Result<Credential, String> {
        self.fresh()
    }

    /// Plain transfer of a whole coin.
    pub fn spend(&mut self, state: Hash, to: Credential) -> Result<Hash, String> {
        let holder = self.view.coin(&state).filter(|c| self.mine.contains(&c.holder)).ok_or("not a coin this wallet holds")?.holder.clone();
        let rec = self.signed(&holder, Op::Transfer { state, to, receipt: Hash([0; 32]) })?;
        apply_ok(&mut self.view, &rec)?;
        Ok(rec.output(0))
    }

    /// A dishonest wallet: sign another transfer of `state` without applying
    /// it locally, hide the earlier spend, and hand it to the next peer met.
    pub fn cheat(&mut self, state: Hash, to: Credential) -> Result<Hash, String> {
        let holder = match (self.view.coin(&state), self.view.spender(&state)) {
            (Some(c), _) if self.mine.contains(&c.holder) => c.holder.clone(),
            (_, Some(r)) if self.mine.contains(&r.signer) => r.signer.clone(),
            _ => return Err("not a state this wallet held".into()),
        };
        // A tampered wallet: it skips its own signing log.
        let rec = sign(self.scheme(), self.key_for(&holder), &holder, Op::Transfer { state, to, receipt: Hash([0; 32]) });
        self.outbox.push(rec.clone());
        self.cheat_states.insert(state);
        Ok(rec.output(0))
    }

    /// Operator: roll the clerk's epoch, revoking ticket groups and whole
    /// classes. Revocation is cumulative. A revoked class is closed: its
    /// wallets get no tickets until they update and enroll again.
    pub fn roll_epoch(&mut self, groups: BTreeSet<u32>, classes: BTreeSet<String>) -> Result<u32, String> {
        self.roll_epoch_to(groups, classes, None)
    }

    /// Operator: replace the clerk's key, as Briolette rotates its epoch and
    /// ticket keys through the trust bundle. The next epoch is rolled to
    /// the new key, which signs tickets and epochs from then on; the old
    /// clerk's tickets dated before it count until they expire. Returns the
    /// new clerk.
    pub fn rotate_clerk(&mut self) -> Result<Credential, String> {
        let op = self.operator.as_ref().ok_or("only the town operator rotates its clerk")?;
        let key = op.roles.join_locally();
        let cred = self.view.scheme().credential(&key);
        let at = head(&self.view, &self.town.sequence).ok_or("no epoch")?.number + 1;
        let (old, seq) = (self.town.clerk.clone(), self.town.sequence);
        let op = self.operator.as_mut().unwrap();
        for c in op.trust.clerks.iter_mut().filter(|c| c.clerk == old && c.until.is_none()) {
            c.until = Some(at);
        }
        op.trust.clerks.push(ClerkKey { clerk: cred.clone(), sequence: seq, until: None });
        self.roll_epoch_to(BTreeSet::new(), BTreeSet::new(), Some((key, cred.clone())))?;
        Ok(cred)
    }

    fn roll_epoch_to(&mut self, groups: BTreeSet<u32>, classes: BTreeSet<String>, next: Option<(HolderKey, Credential)>) -> Result<u32, String> {
        let at = head(&self.view, &self.town.sequence).ok_or("no epoch")?.number + 1;
        // Rulings revoke the ticket groups of the posts they rule on.
        let ruled = self.boards.get(&self.town.reports.scope).map(crate::report::ruled_groups).unwrap_or_default();
        // New double spends: proven challenges, their classes' access groups
        // replaced, and their linked ticket groups revoked.
        let cheats = self.challenge_new(at);
        let op = self.operator.as_mut().ok_or("only the town operator rolls epochs")?;
        // A revocation lapses once every ticket issued in the group before
        // it has expired, so the list stays bounded by a ticket lifetime.
        let life = op.trust.schemas.iter().filter_map(|s| s.soft_expiry).max().unwrap_or(4);
        op.revoked.retain(|_, r| at < *r + life);
        // Holds revoke the groups of the batches a chargeback ran through.
        let held: BTreeSet<u32> = op.holds.iter().flat_map(|h| h.groups.iter().copied()).collect();
        for g in held {
            if !op.revoked.contains_key(&g) {
                op.revoked.insert(g, at);
                op.held_groups.insert(g);
            }
        }
        for c in &classes {
            if !op.access.contains_key(c) {
                return Err(format!("unknown class {c}"));
            }
        }
        // A closed class gets no more tickets; its groups are everyone's,
        // so they aren't revoked with it.
        for g in groups.into_iter().chain(ruled).chain(cheats) {
            op.revoked.entry(g).or_insert(at);
        }
        op.closed.extend(classes);
        let revoked = op.revoked.clone();
        let op = self.operator.as_ref().unwrap();
        let h = head(&self.view, &self.town.sequence).ok_or("no epoch")?;
        let coin = self.view.coin(&h.state).ok_or("epoch state missing")?.clone();
        // The epoch commits to the town's trust bundle, which travels with it.
        let trust = op.trust.clone();
        let data = EpochData { sequence: self.town.sequence, number: h.number + 1, revoked, bundle: Some(trust.hash()) };
        let to = next.as_ref().map_or(self.town.clerk.clone(), |(_, c)| c.clone());
        let rec = roll(self.view.scheme(), &op.clerk, &self.town.clerk, &coin, &to, &data);
        let rec = self.guard(rec)?;
        apply_ok(&mut self.view, &rec)?;
        self.know.add_epoch_data(&self.view, data);
        self.know.add_bundle(trust);
        if let Some((key, cred)) = next {
            self.operator.as_mut().unwrap().clerk = key;
            self.town.clerk = cred;
        }
        self.refresh_clerks();
        self.save()?;
        Ok(h.number + 1)
    }

    /// Would this wallet accept the coin at `state`?
    /// As [`Node::check`], also trusting `extra` clerks, each with its sequence.
    pub fn check_trusting(&self, state: &Hash, extra: &[(Credential, Hash)]) -> Result<(), Refusal> {
        let coin = self.view.coin(state).ok_or(Refusal::UnknownState)?;
        let n = coin.history.len();
        let sender = if n >= 2 { coin.history[n - 2].clone() } else { coin.holder.clone() };
        let mut policy = self.policy();
        policy.trusted_clerks.extend(extra.iter().cloned());
        check(&self.view, &self.know, state, &sender, &policy)
    }

    pub fn check(&self, state: &Hash) -> Result<(), Refusal> {
        let coin = self.view.coin(state).ok_or(Refusal::UnknownState)?;
        let n = coin.history.len();
        let sender = if n >= 2 { coin.history[n - 2].clone() } else { coin.holder.clone() };
        check(&self.view, &self.know, state, &sender, &self.policy())
    }

    /// The ticket group behind a credential, if this wallet has its ticket.
    pub fn group_of(&self, c: &Credential) -> Option<u32> {
        self.know.tickets.get(c).map(|t| t.ticket.group)
    }
}
