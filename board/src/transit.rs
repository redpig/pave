//! Transit passes (docs/walkthroughs.md, "A visitor with a three-day
//! transit pass"), built from what pave has:
//!
//! - **A pass** is an indivisible coin of the agency's pass schema, which
//!   the town issues it a budget for. The agency mints one and transfers it
//!   to the buyer's key with a receipt committing to its terms: what kind
//!   it is, and the wall-clock window it's valid in. The state that
//!   transfer makes is the pass's serial.
//! - **A ride** is a zero-value split of the pass: the pass goes on to a
//!   fresh key of the rider's, and a part worth nothing goes to the bus's
//!   reader, with a receipt naming the bus and the reader's clock. It
//!   proves the rider holds the pass and moves nothing. The reader checks
//!   it offline: the pass's history back to the agency's mint, its terms,
//!   the window by its own clock (whose clock counts is the reader's), and
//!   that it hasn't seen this pass state ridden before.
//! - **Sharing** a pass is a double spend: two phones riding one pass state
//!   on different buses leave conflicting records, which meet at the depot
//!   as evidence. The agency revokes the pass's serial, and readers refuse
//!   it once they've synced. A lost phone's pass is revoked the same way and
//!   issued again.

use crate::node::{apply_ok, Node};
use pave_kernel::hash::{hash_of, Hash};
use pave_kernel::{Credential, Op, Record, Schema};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// A transit agency's passes: indivisible, no epoch expiry (a pass's
/// window is in its terms, on the reader's clock), and no limit on hops,
/// since every ride is one.
pub fn pass_schema(label: &str) -> Schema {
    Schema { label: label.into(), divisible: false, soft_expiry: None, hard_expiry: None, offline_transfers: None, max_per_holder: None, sequence: None }
}

/// What the town posts about an agency's passes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassInfo {
    pub label: String,
    pub schema: Hash,
}

/// What a pass is: its kind and the wall-clock window it's valid in, in
/// milliseconds since 1970.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassTerms {
    pub kind: String,
    pub from_ms: u64,
    pub until_ms: u64,
    pub nonce: [u8; 16],
}

/// The receipt the agency's transfer of a pass commits to.
pub fn pass_receipt(t: &PassTerms) -> Hash {
    hash_of("pave/transit/pass/v1", t)
}

/// The receipt a ride commits to: the bus and the reader's clock.
pub fn ride_receipt(bus: &str, at_ms: u64) -> Hash {
    hash_of("pave/transit/ride/v1", &(bus, at_ms))
}

/// What a rider shows a reader: the ride, the pass's history, and its terms.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Ride {
    pub record: Record,
    pub history: Vec<Record>,
    pub terms: PassTerms,
}

/// The agency's side: what it sold, and what it has revoked, which its
/// readers carry.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Agency {
    pub sold: BTreeMap<Hash, PassTerms>,
    pub revoked: BTreeSet<Hash>,
}

impl Node {
    /// Town: issue an agency a budget of `amount` passes of a schema of its
    /// own, labelled `label`, to `to`.
    pub fn issue_pass_budget(&mut self, label: &str, amount: u64, to: Credential) -> Result<PassInfo, String> {
        let op = self.operator.as_ref().ok_or("only the town issues pass budgets")?;
        let schema = pass_schema(label);
        let id = schema.id();
        let rec = pave_kernel::sign(self.view.scheme(), &op.root, &op.root_cred, Op::IssueBudget { authority: self.town.genesis.rooting_capability(), schema, amount, to });
        apply_ok(&mut self.view, &rec)?;
        self.save()?;
        Ok(PassInfo { label: label.into(), schema: id })
    }

    /// Agency: issue a pass on `terms` to the buyer's key `to`: mint one
    /// to a fresh key of its own, and transfer it with a receipt committing
    /// to the terms. Returns the transfer; its output is the pass's serial.
    pub fn issue_pass(&mut self, info: &PassInfo, agency: &mut Agency, to: Credential, terms: PassTerms) -> Result<Record, String> {
        let budget = self
            .view
            .unspent()
            .find(|c| c.kind == pave_kernel::Kind::MintBudget && c.schema == info.schema && c.amount >= 1 && self.mine.contains(&c.holder))
            .cloned()
            .ok_or("the agency's pass budget is spent")?;
        let me = self.fresh()?;
        let mint = self.signed(&budget.holder, Op::Mint { budget: budget.state, schema: budget.schema, amount: 1, to: me.clone(), change_to: budget.holder.clone() })?;
        apply_ok(&mut self.view, &mint)?;
        let give = self.signed(&me, Op::Transfer { state: mint.output(0), to, receipt: pass_receipt(&terms) })?;
        apply_ok(&mut self.view, &give)?;
        agency.sold.insert(give.output(0), terms);
        self.save()?;
        Ok(give)
    }

    /// Agency: revoke a pass, shared or lost, and issue its holder another
    /// on the same terms, to `to`.
    pub fn reissue_pass(&mut self, info: &PassInfo, agency: &mut Agency, serial: &Hash, to: Credential) -> Result<Record, String> {
        let terms = agency.sold.get(serial).cloned().ok_or("no pass with that serial was sold here")?;
        agency.revoked.insert(*serial);
        self.issue_pass(info, agency, to, terms)
    }

    /// Rider: the passes this wallet holds, as their current states.
    pub fn passes_held(&self, info: &PassInfo) -> Vec<Hash> {
        self.view.unspent().filter(|c| c.schema == info.schema && self.mine.contains(&c.holder)).map(|c| c.state).collect()
    }

    /// Rider: the current state of the pass with serial `serial`, if held.
    pub fn pass_now(&self, info: &PassInfo, serial: &Hash) -> Option<Hash> {
        self.passes_held(info).into_iter().find(|p| self.pass_serial(info, p).map(|(s, _)| s) == Some(*serial))
    }

    /// Rider: ride on the bus `bus` whose reader is `reader` and whose clock
    /// reads `at_ms`, with the pass now at `state`: a zero-value split of
    /// it, the pass going on to a fresh key.
    pub fn ride(&mut self, state: &Hash, terms: &PassTerms, reader: &Credential, bus: &str, at_ms: u64) -> Result<Ride, String> {
        let state = *state;
        let coin = self.view.coin(&state).cloned().filter(|c| self.mine.contains(&c.holder)).ok_or("this wallet doesn't hold that pass")?;
        let history = self.provenance(&state);
        let me = self.fresh()?;
        let record = self.signed(&coin.holder, Op::Split { state, parts: vec![(1, me), (0, reader.clone())], receipt: ride_receipt(bus, at_ms) })?;
        apply_ok(&mut self.view, &record)?;
        self.save()?;
        Ok(Ride { record, history, terms: terms.clone() })
    }

    /// The serial of the pass a state descends from, and its issuing
    /// receipt: back through rides to the agency's transfer off a mint of
    /// the pass schema.
    pub fn pass_serial(&self, info: &PassInfo, state: &Hash) -> Option<(Hash, Hash)> {
        self.pass_serial_in(info, state, &[])
    }

    /// As [`Node::pass_serial`], walking `records` as well as this view: a
    /// ride's own history, which may fork from what this view has seen.
    fn pass_serial_in(&self, info: &PassInfo, state: &Hash, records: &[Record]) -> Option<(Hash, Hash)> {
        // A pass's history is mints (two outputs), transfers (one) and rides (two).
        let made: BTreeMap<Hash, &Record> = records.iter().flat_map(|r| (0..2u32).map(move |i| (r.output(i), r))).collect();
        let mut at = *state;
        for _ in 0..100_000 {
            let rec = made.get(&at).copied().or_else(|| self.view.creator(&at))?;
            match &rec.op {
                Op::Split { state: from, parts, .. } if parts.len() == 2 && parts[0].0 == 1 && parts[1].0 == 0 => at = *from,
                Op::Transfer { state: from, receipt, .. } => {
                    let mint = self.view.creator(from)?;
                    return match &mint.op {
                        Op::Mint { budget, .. } if self.budget_schema(budget) == Some(info.schema) => Some((rec.output(0), *receipt)),
                        _ => None,
                    };
                }
                _ => return None,
            }
        }
        None
    }

    /// Reader: check a ride offline. Its history and record go into this
    /// reader's view; the record must be a zero-value split of a pass this
    /// reader hasn't seen ridden, to this reader's key, for this bus at this
    /// clock; the pass must come from the agency's mint, its terms be the
    /// ones it was issued on, the clock inside their window, and its serial
    /// not revoked. Returns the serial.
    pub fn check_ride(&mut self, info: &PassInfo, ride: &Ride, revoked: &BTreeSet<Hash>, bus: &str, now_ms: u64) -> Result<Hash, String> {
        let Op::Split { state, parts, receipt } = &ride.record.op else { return Err("not a ride".into()) };
        if parts.len() != 2 || parts[0].0 != 1 || parts[1].0 != 0 || !self.mine.contains(&parts[1].1) {
            return Err("not a ride to this reader".into());
        }
        if *receipt != ride_receipt(bus, now_ms) {
            return Err("not a ride on this bus, now".into());
        }
        // A record in its history that conflicts with one this reader has
        // seen: another copy of the pass rode it on. The evidence stays.
        let mut copied = false;
        for r in &ride.history {
            copied |= matches!(self.view.apply(r), Ok(pave_kernel::Applied::Conflict(_)));
        }
        let pass = self.pass_serial_in(info, state, &ride.history);
        if copied {
            self.save()?;
        }
        let (serial, issued) = pass.ok_or(if copied { "this pass was ridden already: a copy of it" } else { "not one of the agency's passes" })?;
        if issued != pass_receipt(&ride.terms) {
            return Err("not the terms the pass was issued on".into());
        }
        if now_ms < ride.terms.from_ms || now_ms > ride.terms.until_ms {
            return Err("the pass isn't valid now".into());
        }
        if revoked.contains(&serial) {
            return Err("the pass is revoked".into());
        }
        if copied {
            return Err("this pass was ridden already: a copy of it".into());
        }
        match self.view.apply(&ride.record) {
            Ok(pave_kernel::Applied::Accepted) => {
                self.save()?;
                Ok(serial)
            }
            Ok(pave_kernel::Applied::Duplicate) => Err("this ride was already taken".into()),
            // The evidence stays in this reader's view, for the depot.
            Ok(pave_kernel::Applied::Conflict(_)) => {
                self.save()?;
                Err("this pass was ridden already: a copy of it".into())
            }
            Err(e) => Err(format!("{e:?}")),
        }
    }

    /// Agency, at the depot: the serials of passes ridden twice, from the
    /// evidence in its view once the readers' records have met there.
    pub fn shared_passes(&self, info: &PassInfo) -> BTreeSet<Hash> {
        self.view.evidence().filter_map(|e| self.pass_serial(info, &e.basename).map(|(s, _)| s)).collect()
    }
}
