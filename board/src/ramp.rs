//! Ramps: an accountable clerk at the edge of a town that exchanges credit
//! for something outside (spec/ramps.md). This is the pave side, the same
//! whatever is on the other side; `pave-ramp` holds a Bitcoin pool.
//!
//! - **Its own credit.** The town issues each ramp a budget for a schema of
//!   its own, "Pine sats, backed by ramp R", so a ramp that fails hurts
//!   only its own credit.
//! - **Deposits.** The depositor's wallet makes a fresh credential and a
//!   commitment to it, and puts the commitment on the outside system with
//!   the deposit. Once confirmed, the ramp pays it from its float
//!   (board/src/float.rs: its budget mints only to the float), less the
//!   fee to the town, with a receipt naming the deposit. A deposit credited
//!   twice shows as two receipts naming it.
//! - **Withdrawals.** An ordinary payment to the ramp, against an invoice
//!   whose memo commits to the payout address and amount, so standing, the
//!   cheat list and the acceptance check all apply. The ramp pays out
//!   after the challenge period and retires the credit.
//! - **Audit.** Every view keeps what each schema has minted and retired,
//!   and what's still in the ramp's float; what's outstanding (minted, less
//!   retired, less the float) should never exceed what the pool holds.

use crate::node::{apply_ok, Node};
use crate::pay::Invoice;
use pave_kernel::hash::{hash_of, Hash};
use pave_kernel::{Credential, Op, Record, Schema, Scheme};
use pave_protocol::accept::ancestry;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// A ramp's backed credit: one unit is one of the outside system's smallest
/// units (a satoshi, a cent).
pub fn ramp_schema(label: &str) -> Schema {
    Schema {
        label: label.into(),
        divisible: true,
        soft_expiry: Some(4),
        hard_expiry: Some(8),
        offline_transfers: Some(5),
        max_per_holder: None,
        sequence: None,
    }
}

/// What the town posts about a ramp.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RampInfo {
    pub label: String,
    /// The ramp's credit.
    pub schema: Hash,
    /// The key holding the ramp's budget.
    pub key: Credential,
    /// The town's share of each deposit and withdrawal, in basis points.
    pub fee_bps: u16,
    /// Where fees go: the town's operations key.
    pub treasury: Credential,
    /// The outside system, and the pool's address on it.
    pub chain: String,
    pub pool: String,
    /// Confirmations a deposit needs before it's credited.
    pub min_conf: u32,
    /// What a refill of the ramp's float mints: the most its online key
    /// holds at once, unless one deposit is larger.
    #[serde(default)]
    pub float: u64,
}

impl RampInfo {
    pub fn fee(&self, amount: u64) -> u64 {
        amount * self.fee_bps as u64 / 10_000
    }
}

/// What a depositor gives the ramp, beside the deposit itself: the
/// credential to credit and the nonce in its commitment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositClaim {
    pub to: Credential,
    pub nonce: [u8; 16],
}

/// The commitment a deposit carries on the outside system: 32 bytes.
pub fn deposit_commitment(schema: &Hash, claim: &DepositClaim) -> Hash {
    hash_of(
        "pave/ramp/deposit/v1",
        &[
            schema.0.as_slice(),
            claim.to.0.as_slice(),
            claim.nonce.as_slice(),
        ],
    )
}

/// A top-up at checkout: the card pays the invoice itself. The ramp pays
/// the merchant's invoice credential straight from its float, so the
/// purchase and the top-up are one payment, and a chargeback ties to it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurchaseClaim {
    /// The invoice's credential, its memo and its amount.
    pub to: Credential,
    pub memo: Hash,
    pub amount: u64,
    pub nonce: [u8; 16],
}

/// The reference a checkout top-up carries: 32 bytes.
pub fn purchase_commitment(schema: &Hash, claim: &PurchaseClaim) -> Hash {
    hash_of("pave/ramp/purchase/v1", &(schema, &claim.to, &claim.memo, claim.amount, &claim.nonce))
}

/// A confirmed deposit, as the outside system shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deposit {
    /// Its id there: a txid and output, a transfer reference.
    pub id: String,
    pub amount: u64,
    pub commitment: Hash,
    pub confirmations: u32,
}

/// The receipt on the split that credits `d`.
pub fn deposit_receipt(d: &Deposit) -> Hash {
    hash_of(
        "pave/ramp/credit/v1",
        &[
            d.id.as_bytes(),
            d.commitment.0.as_slice(),
            &d.amount.to_be_bytes(),
        ],
    )
}

/// The memo a withdrawal invoice commits to.
pub fn withdraw_memo(schema: &Hash, address: &str, amount: u64, nonce: &[u8; 16]) -> Hash {
    hash_of(
        "pave/ramp/withdraw/v1",
        &[
            schema.0.as_slice(),
            address.as_bytes(),
            &amount.to_be_bytes(),
            nonce.as_slice(),
        ],
    )
}

/// The receipt on the split that takes the town's fee from a withdrawal.
pub fn withdraw_fee_receipt(paid: &Hash) -> Hash {
    hash_of("pave/ramp/withdraw-fee/v1", &paid.0)
}

/// What the ramp's own records and the view show.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ledger {
    pub minted: u64,
    pub retired: u64,
    /// Minted to the ramp's float and not yet paid out.
    #[serde(default)]
    pub float: u64,
    /// Deposit receipts that credited more than once.
    pub double_credits: Vec<Hash>,
}

impl Ledger {
    pub fn outstanding(&self) -> u64 {
        self.minted.saturating_sub(self.retired).saturating_sub(self.float)
    }
}

impl Node {
    /// Operator: issue a ramp a budget of `amount` units of its own credit,
    /// labelled `label`, to `to`. Returns the schema.
    pub fn issue_ramp_budget(
        &mut self,
        label: &str,
        amount: u64,
        to: Credential,
    ) -> Result<Hash, String> {
        self.operator.as_ref().ok_or("only the town issues ramp budgets")?;
        let schema = ramp_schema(label);
        let id = schema.id();
        let rec = self.issue_budget(schema, amount, to.clone())?;
        apply_ok(&mut self.view, &rec)?;
        // The ramp's budget key is the one trusted to mint its credit.
        self.trust_mint(&id, &to)?;
        Ok(id)
    }

    /// Payer at checkout: a claim that pays the invoice `inv` straight from
    /// a top-up, and the commitment the card payment carries. The invoice
    /// must be in the ramp's credit, `schema`.
    pub fn purchase_claim(&mut self, schema: &Hash, inv: &crate::pay::Invoice) -> Result<(PurchaseClaim, Hash), String> {
        if inv.credit != Some(*schema) {
            return Err("the invoice isn't in this ramp's credit".into());
        }
        self.check_invoice(inv)?;
        let claim = PurchaseClaim { to: inv.to.clone(), memo: inv.memo, amount: inv.amount, nonce: rand::random() };
        let c = purchase_commitment(schema, &claim);
        Ok((claim, c))
    }

    /// Depositor: a fresh credential to be credited, and the commitment to
    /// put on the outside system with the deposit.
    pub fn deposit_claim(&mut self, schema: &Hash) -> Result<(DepositClaim, Hash), String> {
        let to = self.fresh()?;
        let claim = DepositClaim {
            to,
            nonce: rand::random(),
        };
        let c = deposit_commitment(schema, &claim);
        self.save()?;
        Ok((claim, c))
    }

    /// Ramp: credit a confirmed deposit to the claim it commits to, paid
    /// from the ramp's float: the depositor's share and the town's fee,
    /// with a receipt naming the deposit. The caller
    /// keeps which deposits it has credited; a second credit shows in the
    /// [`Node::ramp_ledger`] of anyone who sees both.
    pub fn credit_deposit(
        &mut self,
        info: &RampInfo,
        d: &Deposit,
        claim: &DepositClaim,
    ) -> Result<Record, String> {
        self.credit_deposit_with_fee(info, d, claim, info.fee(d.amount))
    }

    /// As [`Node::credit_deposit`], with the town's `fee` given rather
    /// than its rate: a ramp may charge a top-up differently from a
    /// withdrawal (free under a cap, or a one-time enrollment fee).
    pub fn credit_deposit_with_fee(
        &mut self,
        info: &RampInfo,
        d: &Deposit,
        claim: &DepositClaim,
        fee: u64,
    ) -> Result<Record, String> {
        if fee > d.amount {
            return Err("the fee is more than the deposit".into());
        }
        if deposit_commitment(&info.schema, claim) != d.commitment {
            return Err("the deposit doesn't commit to this claim".into());
        }
        if d.confirmations < info.min_conf {
            return Err(format!(
                "{} confirmations, {} needed",
                d.confirmations, info.min_conf
            ));
        }
        let mut parts = vec![(d.amount - fee, claim.to.clone())];
        if fee > 0 {
            parts.push((fee, info.treasury.clone()));
        }
        let credit = self.pay_from_float(&info.schema, parts, deposit_receipt(d), info.float)?;
        self.save()?;
        Ok(credit)
    }

    /// Ramp: an invoice for a withdrawal of `amount` to `address`. Returns
    /// it and the nonce its memo commits to.
    pub fn withdraw_invoice(
        &mut self,
        info: &RampInfo,
        address: &str,
        amount: u64,
    ) -> Result<(Invoice, [u8; 16]), String> {
        let nonce: [u8; 16] = rand::random();
        let inv = self.invoice_in(
            info.schema,
            amount,
            withdraw_memo(&info.schema, address, amount, &nonce),
        )?;
        Ok((inv, nonce))
    }

    /// Ramp: reissue `amount` of its credit to `to`, for a coin taken in a
    /// swap: minted to a fresh key of its own, then transferred with a
    /// receipt naming the coin it replaces. Not a credit: it isn't a split
    /// off a mint, so no audit counts it as one.
    pub fn reissue_ramp_credit(&mut self, info: &RampInfo, amount: u64, to: Credential, replaces: &Hash) -> Result<Record, String> {
        self.pay_from_float(&info.schema, vec![(amount, to)], hash_of("pave/ramp/swap/v1", replaces), info.float)
    }

    /// Ramp: retire a coin of its credit once its value has been paid out.
    pub fn retire_paid(&mut self, info: &RampInfo, state: &Hash) -> Result<Record, String> {
        let c = self.view.coin(state).cloned().ok_or("no such coin")?;
        if c.schema != info.schema || !self.mine.contains(&c.holder) {
            return Err("not this ramp's credit, held here".into());
        }
        let rec = self.signed(&c.holder, Op::Retire { state: *state })?;
        apply_ok(&mut self.view, &rec)?;
        self.save()?;
        Ok(rec)
    }

    /// Ramp: settle a paid withdrawal once its payout is out: the town's
    /// fee goes to the treasury, and the rest is retired. Returns what was
    /// retired, which is what the payout carried.
    pub fn settle_withdrawal(&mut self, info: &RampInfo, state: &Hash) -> Result<u64, String> {
        let c = self.view.coin(state).cloned().ok_or("no such coin")?;
        if c.schema != info.schema || !self.mine.contains(&c.holder) {
            return Err("not this ramp's credit, held here".into());
        }
        let fee = info.fee(c.amount);
        let rest = if fee == 0 {
            *state
        } else {
            let me = self.fresh()?;
            let split = self.signed(
                &c.holder,
                Op::Split {
                    state: *state,
                    parts: vec![(c.amount - fee, me), (fee, info.treasury.clone())],
                    receipt: withdraw_fee_receipt(state),
                },
            )?;
            apply_ok(&mut self.view, &split)?;
            split.output(0)
        };
        self.retire_paid(info, &rest)?;
        Ok(c.amount - fee)
    }

    /// Anyone: what this view shows of a ramp's credit, minted and retired,
    /// and any deposit credited twice.
    /// The schema a budget state issues, back through the mints that spent
    /// it and left change.
    pub(crate) fn budget_schema(&self, budget: &Hash) -> Option<Hash> {
        let mut at = *budget;
        loop {
            match &self.view.creator(&at)?.op {
                Op::IssueBudget { schema, .. } => return Some(schema.id()),
                Op::Mint { budget, .. } => at = *budget,
                _ => return None,
            }
        }
    }

    /// How much of `state`'s value came from `sources`, and its value:
    /// each source state is claimed for up to the amount given, and the
    /// claim follows value forward. A transfer carries it whole, a split
    /// shares it among the parts pro rata (any remainder to the first,
    /// within its value), and a merge adds up its inputs'. A coin that
    /// mixes 30 of a disputed payment with 970 of other takings is exposed
    /// for 30, not 1,000. `(0, 0)` for a state this view doesn't know.
    pub fn traced(&self, state: &Hash, sources: &BTreeMap<Hash, u64>) -> (u64, u64) {
        let mut memo = BTreeMap::new();
        self.trace(state, sources, &mut memo)
    }

    fn trace(&self, state: &Hash, sources: &BTreeMap<Hash, u64>, memo: &mut BTreeMap<Hash, (u64, u64)>) -> (u64, u64) {
        if let Some(v) = memo.get(state) {
            return *v;
        }
        let (tainted, value) = match self.view.creator(state) {
            None => (0, 0),
            Some(rec) => match &rec.op {
                Op::Transfer { state: from, .. } => self.trace(from, sources, memo),
                Op::Split { state: from, parts, .. } => {
                    let (t, v) = self.trace(from, sources, memo);
                    let shares: Vec<u64> = parts.iter().map(|(a, _)| if v == 0 { 0 } else { (t as u128 * *a as u128 / v as u128) as u64 }).collect();
                    let rest = t.saturating_sub(shares.iter().sum());
                    let i = (0..parts.len()).find(|&i| rec.output(i as u32) == *state).unwrap_or(0);
                    let mine = if i == 0 { (shares[0] + rest).min(parts[0].0) } else { shares[i] };
                    (mine, parts[i].0)
                }
                Op::Merge { states, .. } => states.iter().map(|s| self.trace(s, sources, memo)).fold((0, 0), |(a, b), (c, d)| (a + c, b + d)),
                Op::Mint { amount, .. } if rec.output(0) == *state => (0, *amount),
                _ => (0, 0),
            },
        };
        let tainted = sources.get(state).map_or(tainted, |c| (tainted + c).min(value));
        memo.insert(*state, (tainted, value));
        (tainted, value)
    }

    pub fn ramp_ledger(&self, schema: &Hash) -> Ledger {
        let t = self.view.totals(schema);
        Ledger {
            minted: t.minted,
            retired: t.retired_value,
            float: self.float_held(schema),
            double_credits: self
                .ramp_credits(schema)
                .into_iter()
                .filter(|(_, n)| *n > 1)
                .map(|(r, _)| r)
                .collect(),
        }
    }

    /// Each deposit receipt this view shows credited in a ramp's credit,
    /// and how many times: a credit is a payment from a float of the
    /// schema, which only the ramp holds. The ramp reads which deposits it
    /// has credited from here, so a restart can't credit one again.
    pub fn ramp_credits(&self, schema: &Hash) -> BTreeMap<Hash, u32> {
        self.float_payouts(schema)
            .into_iter()
            .filter_map(|r| receipt_of(&r.op))
            .fold(BTreeMap::new(), |mut m, r| {
                *m.entry(r).or_default() += 1;
                m
            })
    }

    /// The depositor's coin a deposit with this receipt credited, if this
    /// view has the credit.
    pub fn ramp_credit(&self, schema: &Hash, receipt: &Hash) -> Option<Hash> {
        self.float_payouts(schema).into_iter().find(|r| receipt_of(&r.op) == Some(*receipt)).map(|r| r.output(0))
    }

    /// Each refill of a ramp's float: the minted coin, its amount, and the
    /// credential it was minted to (whose ticket dates it, and everything
    /// paid from it, for hard expiry).
    pub fn ramp_mints(&self, schema: &Hash) -> Vec<(Hash, u64, Credential)> {
        let floats = self.float_states(schema);
        self.view
            .records()
            .iter()
            .filter_map(|r| match &r.op {
                Op::Mint { amount, to, .. } if floats.contains_key(&r.output(0)) => Some((r.output(0), *amount, to.clone())),
                _ => None,
            })
            .collect()
    }

    /// Every payment from a float of the schema: a split or transfer of a
    /// float coin, which only the float's holder can make.
    fn float_payouts(&self, schema: &Hash) -> Vec<&Record> {
        let floats = self.float_states(schema);
        self.view
            .records()
            .iter()
            .filter(|r| matches!(&r.op, Op::Split { state, .. } | Op::Transfer { state, .. } if floats.contains_key(state)))
            .collect()
    }
}

/// How a coin's value of a ramp's credit has travelled since a float paid
/// it out: value its holders have kept since then (the depositor's own
/// credit and its change), value that has come through one payment, and
/// value that has come through two or more.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Travelled {
    pub fresh: u64,
    pub once: u64,
    pub more: u64,
}

impl Travelled {
    /// What a payee taking this coin would take on: card credit its payer
    /// was itself paid, not credit it topped up. A chargeback follows it.
    pub fn exposure(&self) -> u64 {
        self.once + self.more
    }

    fn share(&self, of: u64, part: u64) -> Travelled {
        if of == 0 {
            return Travelled::default();
        }
        let f = |x: u64| (x as u128 * part as u128 / of as u128) as u64;
        let (fresh, once) = (f(self.fresh), f(self.once));
        Travelled { fresh, once, more: part.saturating_sub(fresh + once).min(f(self.more) + 2) }
    }

    fn paid_on(self) -> Travelled {
        Travelled { fresh: 0, once: self.fresh, more: self.once + self.more }
    }
}

/// A hold on the signer of `record`: the ticket groups of every ticket
/// asked for in the same request as its own, revoked from the next roll, as
/// Briolette revokes a double spender's linked groups. No pseudonym is held:
/// a wallet answers only proven double-spend challenges.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hold {
    pub record: Hash,
    pub groups: BTreeSet<u32>,
}

impl Node {
    /// Anyone: how `state`'s value of `schema` has travelled since a
    /// float paid it out. A payment is a transfer, or a split's part other
    /// than its last (a payer's change); a merge adds up its inputs.
    pub fn travelled(&self, schema: &Hash, state: &Hash) -> Travelled {
        let floats = self.float_states(schema);
        self.travel(&floats, state, &mut BTreeMap::new())
    }

    fn travel(&self, floats: &BTreeMap<Hash, Credential>, state: &Hash, memo: &mut BTreeMap<Hash, Travelled>) -> Travelled {
        if let Some(t) = memo.get(state) {
            return *t;
        }
        let t = match self.view.creator(state) {
            _ if floats.contains_key(state) => Travelled::default(),
            None => Travelled::default(),
            Some(rec) => match &rec.op {
                Op::Merge { states, .. } => states.iter().map(|s| self.travel(floats, s, memo)).fold(Travelled::default(), |a, b| Travelled { fresh: a.fresh + b.fresh, once: a.once + b.once, more: a.more + b.more }),
                Op::Transfer { state: from, .. } | Op::Split { state: from, .. } => {
                    let (paid, part) = match &rec.op {
                        Op::Split { parts, .. } => {
                            let i = (0..parts.len()).find(|&i| rec.output(i as u32) == *state).unwrap_or(0);
                            (parts.len() == 1 || i + 1 < parts.len(), Some(parts[i].0))
                        }
                        _ => (true, None),
                    };
                    let value = self.view.coin(state).map(|c| c.amount).or(part).unwrap_or_else(|| self.traced(state, &BTreeMap::new()).1);
                    if floats.contains_key(from) {
                        // Paid out of the float: a top-up's credit, fresh.
                        Travelled { fresh: value, once: 0, more: 0 }
                    } else {
                        let before = self.travel(floats, from, memo);
                        let of = before.fresh + before.once + before.more;
                        let t = before.share(of, value.min(of));
                        if paid { t.paid_on() } else { t }
                    }
                }
                _ => Travelled::default(),
            },
        };
        memo.insert(*state, t);
        t
    }

    /// Payee: the card credit in `state` that its holder was paid by
    /// someone else since its top-up: what a chargeback could follow to
    /// whoever takes it.
    pub fn exposure(&self, schema: &Hash, state: &Hash) -> u64 {
        self.travelled(schema, state).exposure()
    }

    /// Business: the most of `schema` it takes in one payment that has
    /// already come through someone else's payment, or none for no limit.
    pub fn set_exposure_cap(&mut self, schema: &Hash, cap: Option<u64>) -> Result<(), String> {
        match cap {
            Some(c) => self.exposure_caps.insert(*schema, c),
            None => self.exposure_caps.remove(schema),
        };
        self.save()
    }

    /// Anyone: the records on the way to `state` that paid on credit their
    /// signer had itself been paid: the people in the middle between a
    /// top-up and whoever holds it now.
    pub fn passers(&self, schema: &Hash, state: &Hash) -> Vec<Record> {
        let floats = self.float_states(schema);
        let mut memo = BTreeMap::new();
        let up = ancestry(&self.view, state);
        self.provenance(state)
            .into_iter()
            .filter(|r| matches!(r.op, Op::Transfer { .. } | Op::Split { .. }))
            .filter(|r| {
                let from = r.op.consumes()[0];
                let paid_to = match &r.op {
                    Op::Split { parts, .. } if parts.len() > 1 => (0..parts.len() - 1).any(|i| up.contains(&r.output(i as u32))),
                    _ => up.contains(&r.output(0)),
                };
                paid_to && self.travel(&floats, &from, &mut memo).exposure() > 0
            })
            .collect()
    }

    /// Town: hold the signer of `rec`: the groups of the tickets it asked
    /// for with its own are revoked from the next roll. Until cleared, or
    /// until those tickets would have expired anyway.
    pub fn hold(&mut self, rec: &Record) -> Result<Hold, String> {
        let state = *rec.op.consumes().first().ok_or("a record that spends nothing")?;
        let sig = rec.sigs.first().ok_or("an unsigned record")?;
        if !self.view.scheme().verify(&rec.signer, &rec.op.signing_bytes(), Some(state.as_bytes()), sig) {
            return Err("the record isn't signed by its signer".into());
        }
        let groups = self.cheat_groups(&rec.signer);
        if groups.is_empty() {
            return Err("no ticket of the town's for its signer".into());
        }
        let op = self.operator.as_mut().ok_or("only the town holds")?;
        let h = Hold { record: rec.id(), groups };
        if !op.holds.contains(&h) {
            op.holds.push(h.clone());
        }
        self.save()?;
        Ok(h)
    }

    /// Town: clear a hold, once its signer has come forward: the groups it
    /// alone revoked are restored at the next roll.
    pub fn clear_hold(&mut self, record: &Hash) -> Result<(), String> {
        let op = self.operator.as_mut().ok_or("only the town clears holds")?;
        let Some(i) = op.holds.iter().position(|h| h.record == *record) else { return Ok(()) };
        let h = op.holds.remove(i);
        let still: BTreeSet<u32> = op.holds.iter().flat_map(|h| h.groups.iter().copied()).collect();
        for g in h.groups.difference(&still) {
            if op.held_groups.remove(g) {
                op.revoked.remove(g);
            }
        }
        self.save()
    }
}

fn receipt_of(op: &Op) -> Option<Hash> {
    match op {
        Op::Split { receipt, .. } | Op::Transfer { receipt, .. } => Some(*receipt),
        _ => None,
    }
}
