//! Floats: where a mint's coins go (spec/protocol.md, "Mint" and
//! "Swapper"). A mint issues only to a float: a credential of its issuer's
//! own, topped up in bounded amounts. Everything paid to holders (a
//! deposit's credit, a swap, enrollment cash, a panel's pay) is a split of
//! a float coin whose change stays with the float. So the key holding a
//! budget signs nothing but refills, and an online key that pays people
//! can lose at most what its float holds.
//!
//! Anyone can tell float coins from the records alone: a mint's output,
//! and the last part of a split of a float coin back to the same
//! credential. What's in floats isn't in circulation, so a ramp's ledger
//! leaves it out of what's outstanding.
//!
//! A float coin's hard expiry counts from its credential's ticket, and so
//! does everything paid from it, so a float lives [`FLOAT_LIFE`] epochs:
//! what's left then is retired, and the next payment refills.
//!
//! A refill's float takes a ticket younger than [`FLOAT_LIFE`], so what it
//! pays out isn't born near its hard expiry.
//!
//! Once the town's published trust bundle names the mint key, a coin's
//! provenance starts at the refill it was paid from: the mint and the
//! float's payouts since. A wallet takes the mint on the bundle's key, as
//! Briolette takes a token's base, without the budget chain behind it
//! (`View::trust_mints`). Before the first bundle, it's the whole chain.

use crate::node::{apply_ok, Node};
use pave_kernel::hash::Hash;
use pave_kernel::{Coin, Credential, Kind, Op, Record, Scheme};
use pave_protocol::{head, MintKey};
use std::collections::{BTreeMap, BTreeSet};

/// Epochs a float pays from before what's left is retired: the credit it
/// pays out loses at most this much of its hard expiry.
pub const FLOAT_LIFE: u32 = 2;

/// The town's cash float: what a refill mints, or the payment it's for if
/// that's more.
pub const CASH_FLOAT: u64 = 10_000;

impl Node {
    /// Town: trust `holder` to mint `schema`, in the trust bundle the next
    /// epoch publishes.
    pub fn trust_mint(&mut self, schema: &Hash, holder: &Credential) -> Result<(), String> {
        let def = self.view.schema(schema).cloned().ok_or("an unknown schema")?;
        let op = self.operator.as_mut().ok_or("only the town sets what it trusts")?;
        op.trust.mints.push(MintKey { schema: *schema, holder: holder.clone(), until: None });
        if !op.trust.schemas.iter().any(|s| s.id() == *schema) {
            op.trust.schemas.push(def);
        }
        self.save()
    }

    /// Town: stop trusting `holder` to mint `schema`, as of this epoch: a
    /// mint whose first holder is ticketed from now on is refused by
    /// wallets once they have the next epoch's bundle. Coins it minted
    /// before stay good.
    pub fn untrust_mint(&mut self, schema: &Hash, holder: &Credential) -> Result<(), String> {
        let now = head(&self.view, &self.town.sequence).map_or(0, |h| h.number);
        let op = self.operator.as_mut().ok_or("only the town sets what it trusts")?;
        let mut found = false;
        for m in op.trust.mints.iter_mut().filter(|m| m.schema == *schema && m.holder == *holder && m.until.is_none()) {
            m.until = Some(now);
            found = true;
        }
        if !found {
            return Err("that key isn't trusted to mint that schema".into());
        }
        self.save()
    }

    /// Anyone: every float state of `schema` this view has seen, spent or
    /// not, with the credential holding it.
    pub fn float_states(&self, schema: &Hash) -> BTreeMap<Hash, Credential> {
        let mut budgets: BTreeSet<Hash> = BTreeSet::new();
        let mut floats = BTreeMap::new();
        for r in self.view.records() {
            match &r.op {
                Op::IssueBudget { schema: s, .. } if s.id() == *schema => {
                    budgets.insert(r.output(0));
                }
                Op::Mint { budget, to, .. } if budgets.contains(budget) => {
                    budgets.insert(r.output(1));
                    floats.insert(r.output(0), to.clone());
                }
                Op::Split { state, parts, .. } if parts.len() > 1 => {
                    if let Some(h) = floats.get(state).cloned() {
                        if parts.last().is_some_and(|(_, to)| *to == h) {
                            floats.insert(r.output(parts.len() as u32 - 1), h);
                        }
                    }
                }
                _ => {}
            }
        }
        floats
    }

    /// Anyone: what's held in floats of `schema`, unspent.
    pub fn float_held(&self, schema: &Hash) -> u64 {
        let floats = self.float_states(schema);
        self.view.unspent().filter(|c| floats.contains_key(&c.state)).map(|c| c.amount).sum()
    }

    /// Anyone: the float states that left the float without paying anyone:
    /// what's unspent in a float, and what was retired from one. Their
    /// value never circulated.
    pub fn float_unpaid(&self, schema: &Hash) -> Vec<Hash> {
        let floats = self.float_states(schema);
        let retired: BTreeSet<Hash> = self.view.records().iter().filter_map(|r| match &r.op {
            Op::Retire { state } if floats.contains_key(state) => Some(*state),
            _ => None,
        }).collect();
        let unspent: BTreeSet<Hash> = self.view.unspent().map(|c| c.state).collect();
        floats.keys().filter(|s| retired.contains(*s) || unspent.contains(*s)).copied().collect()
    }

    /// The epoch the ticket of `cred` was issued in, if this view knows it.
    fn ticket_epoch(&self, cred: &Credential) -> Option<u32> {
        self.know.tickets.get(cred).map(|t| t.ticket.epoch)
    }

    /// Issuer: mint `amount` of `schema` to a fresh float credential of its
    /// own: the only mint there is. The town's cash comes from its
    /// minter's budget; any other credit from a budget this wallet holds.
    pub fn refill_float(&mut self, schema: &Hash, amount: u64) -> Result<Record, String> {
        let rec = if *schema == self.town.cash && self.operator.is_some() {
            let cred = self.view.scheme().credential(&self.key);
            let class = self.class.clone();
            self.issue_tickets(std::slice::from_ref(&cred), &class)?;
            self.mine.insert(cred.clone());
            let s = self.view.scheme().clone();
            let op = self.operator.as_ref().unwrap();
            let mint = pave_kernel::sign(&s, &op.minter, &op.minter_cred, Op::Mint { budget: op.cash_budget, schema: *schema, amount, to: cred, change_to: op.minter_cred.clone() });
            let mint = self.guard(mint)?;
            apply_ok(&mut self.view, &mint)?;
            self.operator.as_mut().unwrap().cash_budget = mint.output(1);
            mint
        } else {
            let budget = self
                .view
                .unspent()
                .find(|c| c.kind == Kind::MintBudget && c.schema == *schema && c.amount >= amount && self.mine.contains(&c.holder))
                .cloned()
                .ok_or("the budget can't cover a refill")?;
            // What a float pays out lives from the float's ticket: one too
            // old to outlast the float would make its credit born dying.
            let now = head(&self.view, &self.town.sequence).ok_or("no epoch")?.number;
            let i = self.pool.iter().rposition(|c| self.ticket_epoch(c).is_some_and(|e| now < e + FLOAT_LIFE)).ok_or("no ticket fresh enough for a float: refill tickets first")?;
            let cred = self.pool.remove(i);
            let mint = self.signed(&budget.holder, Op::Mint { budget: budget.state, schema: budget.schema, amount, to: cred, change_to: budget.holder.clone() })?;
            apply_ok(&mut self.view, &mint)?;
            mint
        };
        self.save()?;
        Ok(rec)
    }

    /// Payer from a float: pay `parts` of `schema` with `receipt`, from a
    /// float coin of this wallet's that covers them, its change staying in
    /// the float. Floats past their life are retired first; if none covers
    /// the payment, it refills `refill`, or the payment if that's more. The
    /// payees' coins are the record's first outputs, in order.
    pub fn pay_from_float(&mut self, schema: &Hash, parts: Vec<(u64, Credential)>, receipt: Hash, refill: u64) -> Result<Record, String> {
        let need: u64 = parts.iter().map(|(a, _)| a).sum();
        if need == 0 || parts.iter().any(|(a, _)| *a == 0) {
            return Err("a payment of nothing".into());
        }
        let now = head(&self.view, &self.town.sequence).ok_or("no epoch")?.number;
        let floats = self.float_states(schema);
        let mine: Vec<Coin> = self.view.unspent().filter(|c| floats.contains_key(&c.state) && self.mine.contains(&c.holder)).cloned().collect();
        let mut live = vec![];
        for c in mine {
            if self.ticket_epoch(&c.holder).is_none_or(|e| now >= e.saturating_add(FLOAT_LIFE)) {
                let r = self.signed(&c.holder, Op::Retire { state: c.state })?;
                apply_ok(&mut self.view, &r)?;
            } else {
                live.push(c);
            }
        }
        let coin = match live.into_iter().filter(|c| c.amount >= need).min_by_key(|c| c.amount) {
            Some(c) => c,
            None => {
                // A budget near its end refills just what's needed.
                let mint = match self.refill_float(schema, refill.max(need)) {
                    Ok(m) => m,
                    Err(_) if refill > need => self.refill_float(schema, need)?,
                    Err(e) => return Err(e),
                };
                self.view.coin(&mint.output(0)).cloned().ok_or("the refill is missing")?
            }
        };
        let rest = coin.amount - need;
        let op = if rest == 0 && parts.len() == 1 {
            Op::Transfer { state: coin.state, to: parts[0].1.clone(), receipt }
        } else {
            let mut parts = parts;
            if rest > 0 {
                parts.push((rest, coin.holder.clone()));
            }
            Op::Split { state: coin.state, parts, receipt }
        };
        let rec = self.signed(&coin.holder, op)?;
        apply_ok(&mut self.view, &rec)?;
        self.save()?;
        Ok(rec)
    }
}
