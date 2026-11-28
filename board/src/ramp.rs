//! Ramps: an accountable clerk at the edge of a town that exchanges credit
//! for something outside (spec/ramps.md). This is the pave side, the same
//! whatever is on the other side; `pave-ramp` holds a Bitcoin pool.
//!
//! - **Its own credit.** The town issues each ramp a budget for a schema of
//!   its own, "Pine sats, backed by ramp R", so a ramp that fails hurts
//!   only its own credit.
//! - **Deposits.** The depositor's wallet makes a fresh credential and a
//!   commitment to it, and puts the commitment on the outside system with
//!   the deposit. Once confirmed, the ramp mints the amount to a fresh key
//!   of its own and splits it to the depositor, less the fee to the town,
//!   with a receipt naming the deposit. A deposit credited twice shows as
//!   two receipts naming it.
//! - **Withdrawals.** An ordinary payment to the ramp, against an invoice
//!   whose memo commits to the payout address and amount, so standing, the
//!   cheat list and the acceptance check all apply. The ramp pays out
//!   after the challenge period and retires the credit.
//! - **Audit.** Every view keeps what each schema has minted and retired;
//!   what's outstanding should never exceed what the pool holds.

use crate::node::{apply_ok, Node};
use crate::pay::Invoice;
use pave_kernel::hash::{hash_of, Hash};
use pave_kernel::{Credential, Op, Record, Schema};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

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
    /// Deposit receipts that credited more than once.
    pub double_credits: Vec<Hash>,
}

impl Ledger {
    pub fn outstanding(&self) -> u64 {
        self.minted.saturating_sub(self.retired)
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
        let op = self
            .operator
            .as_ref()
            .ok_or("only the town issues ramp budgets")?;
        let schema = ramp_schema(label);
        let id = schema.id();
        let rec = pave_kernel::sign(
            self.view.scheme(),
            &op.root,
            &op.root_cred,
            Op::IssueBudget {
                authority: self.town.genesis.rooting_capability(),
                schema,
                amount,
                to,
            },
        );
        apply_ok(&mut self.view, &rec)?;
        self.save()?;
        Ok(id)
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

    /// Ramp: credit a confirmed deposit to the claim it commits to. Mints
    /// to a fresh key of the ramp's, then splits it: the depositor's share
    /// and the town's fee, with a receipt naming the deposit. The caller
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
        let budget = self
            .view
            .unspent()
            .find(|c| {
                c.kind == pave_kernel::Kind::MintBudget
                    && c.schema == info.schema
                    && c.amount >= d.amount
                    && self.mine.contains(&c.holder)
            })
            .cloned()
            .ok_or("the ramp's budget can't cover this deposit")?;
        let me = self.fresh()?;
        let mint = self.signed(
            &budget.holder,
            Op::Mint {
                budget: budget.state,
                amount: d.amount,
                to: me.clone(),
                change_to: budget.holder.clone(),
            },
        )?;
        apply_ok(&mut self.view, &mint)?;
        let mut parts = vec![(d.amount - fee, claim.to.clone())];
        if fee > 0 {
            parts.push((fee, info.treasury.clone()));
        }
        let split = self.signed(
            &me,
            Op::Split {
                state: mint.output(0),
                parts,
                receipt: deposit_receipt(d),
            },
        )?;
        apply_ok(&mut self.view, &split)?;
        self.save()?;
        Ok(split)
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
        let budget = self
            .view
            .unspent()
            .find(|c| c.kind == pave_kernel::Kind::MintBudget && c.schema == info.schema && c.amount >= amount && self.mine.contains(&c.holder))
            .cloned()
            .ok_or("the ramp's budget can't cover this")?;
        let me = self.fresh()?;
        let mint = self.signed(&budget.holder, Op::Mint { budget: budget.state, amount, to: me.clone(), change_to: budget.holder.clone() })?;
        apply_ok(&mut self.view, &mint)?;
        let give = self.signed(&me, Op::Transfer { state: mint.output(0), to, receipt: hash_of("pave/ramp/swap/v1", replaces) })?;
        apply_ok(&mut self.view, &give)?;
        self.save()?;
        Ok(give)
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
            double_credits: self
                .ramp_credits(schema)
                .into_iter()
                .filter(|(_, n)| *n > 1)
                .map(|(r, _)| r)
                .collect(),
        }
    }

    /// Each deposit receipt this view shows credited in a ramp's credit,
    /// and how many times: a credit is a split straight off a mint of the
    /// schema, which only the ramp can make. The ramp reads which deposits
    /// it has credited from here, so a restart can't credit one again.
    pub fn ramp_credits(&self, schema: &Hash) -> BTreeMap<Hash, u32> {
        self.credit_splits(schema)
            .map(|r| match &r.op {
                Op::Split { receipt, .. } => *receipt,
                _ => unreachable!(),
            })
            .fold(BTreeMap::new(), |mut m, r| {
                *m.entry(r).or_default() += 1;
                m
            })
    }

    /// The depositor's coin a deposit with this receipt credited, if this
    /// view has the credit.
    pub fn ramp_credit(&self, schema: &Hash, receipt: &Hash) -> Option<Hash> {
        self.credit_splits(schema).find(|r| matches!(&r.op, Op::Split { receipt: x, .. } if x == receipt)).map(|r| r.output(0))
    }

    /// Each mint a ramp's credits were split from: the minted coin, its
    /// amount, and the credential it was minted to (whose ticket dates it,
    /// and so its hard expiry).
    pub fn ramp_mints(&self, schema: &Hash) -> Vec<(Hash, u64, Credential)> {
        self.credit_splits(schema)
            .filter_map(|r| match &r.op {
                Op::Split { state, .. } => match &self.view.creator(state)?.op {
                    Op::Mint { amount, to, .. } => Some((*state, *amount, to.clone())),
                    _ => None,
                },
                _ => None,
            })
            .collect()
    }

    /// Every credit of a ramp's: a split straight off a mint of its
    /// schema, which only the ramp can make.
    fn credit_splits<'a>(&'a self, schema: &'a Hash) -> impl Iterator<Item = &'a Record> + 'a {
        self.view.records().iter().filter(move |r| match &r.op {
            Op::Split { state, .. } => self.view.creator(state).and_then(|m| match &m.op {
                Op::Mint { budget, .. } => self.budget_schema(budget),
                _ => None,
            }) == Some(*schema),
            _ => false,
        })
    }
}
