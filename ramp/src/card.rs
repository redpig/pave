//! A card ramp (spec/ramps.md): a town's credit topped up by card through a
//! payment service provider, and cashed out only by the town's businesses,
//! to their bank accounts. Visitors don't cash out: what's left on their
//! card stays town credit.
//!
//! - **Rails.** [`Rails`] is what the ramp needs of the provider, in the
//!   shape of Briolette's `L1Client` for a bank: captured top-ups carrying
//!   the depositor's commitment, the issuer's chargebacks, answering them,
//!   payouts, and the balance that backs the credit. [`SimPsp`] is one in
//!   memory.
//! - **Top-ups** are credited when captured. A share of each (the reserve)
//!   isn't minted, so the ramp's balance holds more than its credit.
//! - **Cash-outs.** A business registers a payout account under its trade
//!   key, the stable pseudonym it's known by, and proves each cash-out with
//!   it. What it may be paid each epoch grows with its record: twice its
//!   average over the trailing epochs, or the terms' allowance for a new
//!   business. More waits. A new or changed account waits too.
//! - **Chargebacks follow the money.** A coin a business cashes out carries
//!   its history back to the mint, so the ramp can trace how much of it came
//!   from a disputed payment ([`Node::traced`]). The cardholder names the
//!   payment it disputes and files an ordinary pave dispute on it. If the
//!   panel rules it was for something not provided, the payment's branch is
//!   reversed: whoever cashes out value from it is withheld that share, and
//!   a business already paid out owes it from later payouts. What isn't
//!   ruled a scam is friendly fraud: the reserve covers it first, and only
//!   what the reserve can't is reversed pro rata across the top-up's value.

use crate::{keystore, read_sealed, write_sealed};
use pave_board::board::{contractor, Trade};
use pave_board::dispute::{final_outcome, open_dispute, root_of, settled, Answer, Dispute};
use pave_board::node::Node;
use pave_board::pay::{Ack, Invoice};
use pave_board::ramp::{deposit_receipt, Deposit, DepositClaim, RampInfo};
use pave_board::vault::Keystore;
use pave_kernel::hash::{encode, hash_of, Hash};
use pave_kernel::{Op, Record, Scheme};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// A card payment the provider captured: a top-up, with the depositor's
/// commitment as its reference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capture {
    pub id: String,
    pub amount: u64,
    pub reference: [u8; 32],
}

/// Where a chargeback stands with the card network.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Decision {
    Open,
    /// The ramp keeps the money.
    Won,
    /// The cardholder gets it back.
    Lost,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Chargeback {
    pub id: String,
    /// The capture it charges back.
    pub payment: String,
    pub amount: u64,
    pub decision: Decision,
}

/// What a card ramp needs of a payment service provider.
pub trait Rails {
    fn captures(&self) -> Result<Vec<Capture>, String>;
    /// The issuers' chargebacks against the ramp's captures. The provider
    /// takes the amount from the ramp's balance when one opens, and gives
    /// it back if the ramp wins.
    fn chargebacks(&self) -> Result<Vec<Chargeback>, String>;
    /// Answer a chargeback with evidence.
    fn respond(&mut self, chargeback: &str, evidence: &[u8]) -> Result<(), String>;
    /// Pay a business's bank account.
    fn payout(&mut self, account: &str, amount: u64, reference: &str) -> Result<String, String>;
    /// What the ramp's merchant account holds: under zero after a
    /// chargeback it couldn't cover.
    fn balance(&self) -> Result<i64, String>;
}

/// A payment service provider in memory, for tests: cardholders top up,
/// issuers charge back, the network decides.
#[derive(Default)]
pub struct SimPsp {
    captures: Vec<Capture>,
    chargebacks: Vec<Chargeback>,
    pub responses: Vec<(String, Vec<u8>)>,
    pub payouts: Vec<(String, u64, String)>,
    balance: i64,
    n: u32,
}

impl SimPsp {
    pub fn new() -> SimPsp {
        SimPsp::default()
    }

    fn id(&mut self, kind: &str) -> String {
        self.n += 1;
        format!("{kind}_{}", self.n)
    }

    /// A cardholder tops up `amount` with `reference`.
    pub fn top_up(&mut self, amount: u64, reference: [u8; 32]) -> String {
        let id = self.id("pay");
        self.captures.push(Capture { id: id.clone(), amount, reference });
        self.balance += amount as i64;
        id
    }

    /// The cardholder's issuer charges back `amount` of `payment`.
    pub fn charge_back(&mut self, payment: &str, amount: u64) -> String {
        let id = self.id("cb");
        self.chargebacks.push(Chargeback { id: id.clone(), payment: payment.into(), amount, decision: Decision::Open });
        self.balance -= amount as i64;
        id
    }

    /// The card network decides a chargeback.
    pub fn decide(&mut self, chargeback: &str, d: Decision) {
        if let Some(c) = self.chargebacks.iter_mut().find(|c| c.id == chargeback && c.decision == Decision::Open) {
            c.decision = d;
            if d == Decision::Won {
                self.balance += c.amount as i64;
            }
        }
    }

    /// What an account has been paid.
    pub fn paid(&self, account: &str) -> u64 {
        self.payouts.iter().filter(|(a, _, _)| a == account).map(|(_, v, _)| v).sum()
    }
}

impl Rails for SimPsp {
    fn captures(&self) -> Result<Vec<Capture>, String> {
        Ok(self.captures.clone())
    }

    fn chargebacks(&self) -> Result<Vec<Chargeback>, String> {
        Ok(self.chargebacks.clone())
    }

    fn respond(&mut self, chargeback: &str, evidence: &[u8]) -> Result<(), String> {
        self.responses.push((chargeback.into(), evidence.to_vec()));
        Ok(())
    }

    fn payout(&mut self, account: &str, amount: u64, reference: &str) -> Result<String, String> {
        let id = self.id("po");
        self.payouts.push((account.into(), amount, reference.into()));
        self.balance -= amount as i64;
        Ok(id)
    }

    fn balance(&self) -> Result<i64, String> {
        Ok(self.balance)
    }
}

/// A card ramp's terms, posted by the town.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardTerms {
    pub label: String,
    pub budget: u64,
    /// The town's share of each top-up and cash-out, in basis points.
    pub fee_bps: u16,
    /// The share of each top-up kept back, unminted, as the reserve that
    /// covers chargebacks no business is ruled liable for.
    pub reserve_bps: u16,
    /// What a business with no record may be paid per epoch.
    pub allowance: u64,
    /// The epochs a business's allowance grows with: it may be paid twice
    /// its average per epoch over them, or `allowance` if that's more.
    pub trailing: u32,
    /// Epochs a new or changed payout account waits before it's paid.
    pub new_account_hold: u32,
}

impl CardTerms {
    /// A 1% fee, a 2% reserve, 2,000 an epoch for a new business, growing
    /// with seven epochs of its record, and a new account held one epoch.
    pub fn new(label: &str, budget: u64) -> CardTerms {
        CardTerms { label: label.into(), budget, fee_bps: 100, reserve_bps: 200, allowance: 2_000, trailing: 7, new_account_hold: 1 }
    }
}

/// What a business signs with its trade key to register a payout account.
pub fn register_bytes(schema: &Hash, account: &str) -> Vec<u8> {
    encode(&("pave/ramp/card/register/v1", schema, account))
}

/// What a business signs with its trade key to ask to cash out.
pub fn cashout_bytes(schema: &Hash, amount: u64, epoch: u32) -> Vec<u8> {
    encode(&("pave/ramp/card/cashout/v1", schema, amount, epoch))
}

/// The subject of a cardholder's dispute about `payment` (a payment's
/// output state) made from a top-up it charged back.
pub fn chargeback_subject(chargeback: &str, payment: &Hash) -> Hash {
    hash_of("pave/ramp/card/chargeback/v1", &(chargeback, payment))
}

/// The question a chargeback's dispute asks. Yes: the payment's branch is
/// reversed.
pub const QUESTION: &str = "Was this payment for something not provided?";

/// Sign `bytes` with this wallet's trade key.
pub fn trade(node: &mut Node, bytes: &[u8]) -> Result<Trade, String> {
    let key = node.trade_key()?;
    let sig = node.view.scheme().sign(&node.key, &key, bytes, None);
    Ok(Trade { key, sig })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Business {
    pub account: String,
    /// The epoch the account was registered or last changed.
    pub since: u32,
    /// Each payout: the epoch and amount.
    pub paid: Vec<(u32, u64)>,
    /// Owed from payouts that turned out to carry reversed value, netted
    /// from later ones.
    pub owed: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Cashout {
    pub business: Hash,
    pub amount: u64,
    pub invoice: Invoice,
    /// The coin it was paid with, once taken.
    pub state: Option<Hash>,
    /// What it carries once the town's fee is taken: the most a business
    /// can be paid for it, or owe for it.
    pub net: u64,
    /// Still to pay out.
    pub due: u64,
    /// Kept back for reversals, or netted for what the business owed.
    pub withheld: u64,
    /// What reversals have claimed of it, paid or not.
    pub claimed: u64,
}

/// Value a chargeback claims back: up to `amount` of what descends from
/// `source`, `left` still to collect.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reversal {
    pub chargeback: String,
    pub source: Hash,
    pub amount: u64,
    pub left: u64,
    /// Ruled a scam (the payment's branch), or friendly fraud the reserve
    /// couldn't cover (the whole top-up, pro rata).
    pub scam: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Case {
    pub chargeback: String,
    pub capture: String,
    pub amount: u64,
    /// The payment the cardholder disputes: its output state.
    pub named: Option<Hash>,
    pub done: bool,
}

/// What a round did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CardEvent {
    Credited(Hash),
    /// A chargeback answered with the ramp's records.
    Answered(String),
    Reversed { chargeback: String, source: Hash, amount: u64, scam: bool },
    /// What the reserve covered of a chargeback.
    FromReserve { chargeback: String, amount: u64 },
    Withheld { business: Hash, amount: u64 },
    Owed { business: Hash, amount: u64 },
    PaidOut { business: Hash, amount: u64 },
    Waiting { business: Hash, amount: u64 },
}

#[derive(Serialize, Deserialize)]
struct SavedCard {
    info: RampInfo,
    terms: CardTerms,
    claims: Vec<(Hash, DepositClaim)>,
    businesses: Vec<(Hash, Business)>,
    cashouts: Vec<Cashout>,
    cases: Vec<Case>,
    reversals: Vec<Reversal>,
}

pub struct CardRamp {
    pub info: RampInfo,
    pub terms: CardTerms,
    claims: BTreeMap<Hash, DepositClaim>,
    pub businesses: BTreeMap<Hash, Business>,
    pub cashouts: Vec<Cashout>,
    pub cases: Vec<Case>,
    pub reversals: Vec<Reversal>,
    path: PathBuf,
    vault: std::sync::Mutex<Box<dyn Keystore>>,
}

impl CardRamp {
    /// Set up a card ramp: the town's budget for its credit, issued to
    /// `ramp_node`'s key, and its state sealed at `path`.
    pub fn open(town: &mut Node, ramp_node: &mut Node, terms: CardTerms, treasury: pave_kernel::Credential, path: &Path) -> Result<CardRamp, String> {
        let holder = ramp_node.receive()?;
        let schema = town.issue_ramp_budget(&terms.label, terms.budget, holder.clone())?;
        let info = RampInfo { label: terms.label.clone(), schema, key: holder, fee_bps: terms.fee_bps, treasury, chain: "card".into(), pool: "the ramp's merchant account".into(), min_conf: 0 };
        let r = CardRamp { info, terms, claims: BTreeMap::new(), businesses: BTreeMap::new(), cashouts: vec![], cases: vec![], reversals: vec![], path: path.into(), vault: std::sync::Mutex::new(Box::new(keystore(path)?)) };
        r.save()?;
        Ok(r)
    }

    pub fn load(path: &Path) -> Result<CardRamp, String> {
        let vault = keystore(path)?;
        let s: SavedCard = ciborium::from_reader(read_sealed(&vault, path)?.as_slice()).map_err(|e| e.to_string())?;
        Ok(CardRamp { info: s.info, terms: s.terms, claims: s.claims.into_iter().collect(), businesses: s.businesses.into_iter().collect(), cashouts: s.cashouts, cases: s.cases, reversals: s.reversals, path: path.into(), vault: std::sync::Mutex::new(Box::new(vault)) })
    }

    pub fn save(&self) -> Result<(), String> {
        let s = SavedCard {
            info: self.info.clone(),
            terms: self.terms.clone(),
            claims: self.claims.iter().map(|(h, c)| (*h, c.clone())).collect(),
            businesses: self.businesses.iter().map(|(h, b)| (*h, b.clone())).collect(),
            cashouts: self.cashouts.clone(),
            cases: self.cases.clone(),
            reversals: self.reversals.clone(),
        };
        write_sealed(&mut **self.vault.lock().unwrap(), &self.path, &encode(&s))
    }

    /// The share of a top-up kept back as reserve.
    pub fn reserve(&self, amount: u64) -> u64 {
        amount * self.terms.reserve_bps as u64 / 10_000
    }

    /// A top-up's credit, as the ramp's records name it.
    fn deposit(&self, c: &Capture) -> Deposit {
        Deposit { id: c.id.clone(), amount: c.amount - self.reserve(c.amount), commitment: Hash(c.reference), confirmations: 0 }
    }

    /// A depositor hands over the claim its top-up's reference names.
    pub fn claim(&mut self, commitment: Hash, claim: DepositClaim) -> Result<(), String> {
        self.claims.insert(commitment, claim);
        self.save()
    }

    /// Credit every captured top-up with a claim, once each, less the
    /// reserve. What's credited is read from the ramp's own records.
    pub fn scan(&mut self, node: &mut Node, rails: &impl Rails) -> Result<Vec<Record>, String> {
        let mut credited: std::collections::BTreeSet<Hash> = node.ramp_credits(&self.info.schema).into_keys().collect();
        let mut out = vec![];
        for c in rails.captures()? {
            let Some(claim) = self.claims.get(&Hash(c.reference)) else { continue };
            let dep = self.deposit(&c);
            if !credited.insert(deposit_receipt(&dep)) {
                continue;
            }
            out.push(node.credit_deposit(&self.info, &dep, claim)?);
        }
        Ok(out)
    }

    /// The depositor's coin a captured top-up credited, from the ramp's records.
    pub fn credited(&self, node: &Node, rails: &impl Rails, capture: &str) -> Result<Option<Hash>, String> {
        let Some(c) = rails.captures()?.into_iter().find(|c| c.id == capture) else { return Ok(None) };
        Ok(node.ramp_credit(&self.info.schema, &deposit_receipt(&self.deposit(&c))))
    }

    /// A business registers its payout account, signed with its trade key.
    /// A new or changed account waits `new_account_hold` epochs.
    pub fn register(&mut self, node: &Node, t: &Trade, account: &str, epoch: u32) -> Result<Hash, String> {
        if !node.view.scheme().verify(&t.key, &register_bytes(&self.info.schema, account), None, &t.sig) {
            return Err("not signed by that trade key".into());
        }
        let id = contractor(&t.key);
        let b = self.businesses.entry(id).or_insert(Business { account: account.into(), since: epoch, paid: vec![], owed: 0 });
        if b.account != account {
            b.account = account.into();
            b.since = epoch;
        }
        self.save()?;
        Ok(id)
    }

    /// A business asks to cash out `amount`, signed with its trade key: an
    /// invoice in the ramp's credit to pay.
    pub fn request_cashout(&mut self, node: &mut Node, t: &Trade, amount: u64, epoch: u32) -> Result<Invoice, String> {
        if !node.view.scheme().verify(&t.key, &cashout_bytes(&self.info.schema, amount, epoch), None, &t.sig) {
            return Err("not signed by that trade key".into());
        }
        let business = contractor(&t.key);
        let account = self.businesses.get(&business).ok_or("no payout account registered for this business")?.account.clone();
        let (invoice, _) = node.withdraw_invoice(&self.info, &account, amount)?;
        self.cashouts.push(Cashout { business, amount, invoice: invoice.clone(), state: None, net: 0, due: 0, withheld: 0, claimed: 0 });
        self.save()?;
        Ok(invoice)
    }

    /// What reversals claim of a coin, up to `cap`, taken from what they
    /// have left.
    fn claim_from(&mut self, node: &Node, state: &Hash, cap: u64) -> u64 {
        let mut total = 0;
        for r in self.reversals.iter_mut().filter(|r| r.left > 0) {
            let (exposed, _) = node.traced(state, &BTreeMap::from([(r.source, r.amount)]));
            let take = exposed.min(r.left).min(cap - total);
            r.left -= take;
            total += take;
        }
        total
    }

    /// Take a business's payment for a cash-out: retire the credit (the
    /// town's fee to the treasury), and keep back what reversals claim of
    /// the coin. The rest is paid out as the business's allowance allows.
    pub fn take_cashout(&mut self, node: &mut Node, rec: &Record) -> Result<Ack, String> {
        let to = match &rec.op {
            Op::Transfer { to, .. } => to.clone(),
            Op::Split { parts, .. } => parts.first().ok_or("an empty split")?.1.clone(),
            _ => return Err("not a payment".into()),
        };
        let i = self.cashouts.iter().position(|c| c.invoice.to == to && c.state.is_none()).ok_or("no cash-out waiting on that payment")?;
        let ack = node.take_payment(rec)?;
        let state = rec.output(0);
        let rest = node.settle_withdrawal(&self.info, &state)?;
        let withheld = self.claim_from(node, &state, rest);
        let c = &mut self.cashouts[i];
        c.state = Some(state);
        c.net = rest;
        c.withheld = withheld;
        c.claimed = withheld;
        c.due = rest - withheld;
        self.save()?;
        Ok(ack)
    }

    /// What a business may still be paid in `epoch`.
    pub fn allowance(&self, business: &Hash, epoch: u32) -> u64 {
        let Some(b) = self.businesses.get(business) else { return 0 };
        if epoch < b.since + self.terms.new_account_hold {
            return 0;
        }
        let t = self.terms.trailing.max(1);
        let recent: u64 = b.paid.iter().filter(|(e, _)| *e < epoch && *e + t >= epoch).map(|(_, v)| v).sum();
        let now: u64 = b.paid.iter().filter(|(e, _)| *e == epoch).map(|(_, v)| v).sum();
        (2 * recent / t as u64).max(self.terms.allowance).saturating_sub(now)
    }

    /// Pay out what's due, oldest first, within each business's allowance,
    /// after netting what it owes.
    pub fn release(&mut self, rails: &mut impl Rails, epoch: u32) -> Result<Vec<CardEvent>, String> {
        let mut ev = vec![];
        for i in 0..self.cashouts.len() {
            let business = self.cashouts[i].business;
            if self.cashouts[i].due == 0 {
                continue;
            }
            let b = self.businesses.get_mut(&business).ok_or("a cash-out for an unknown business")?;
            let net = b.owed.min(self.cashouts[i].due);
            if net > 0 {
                b.owed -= net;
                self.cashouts[i].due -= net;
                self.cashouts[i].withheld += net;
                ev.push(CardEvent::Withheld { business, amount: net });
            }
            let pay = self.cashouts[i].due.min(self.allowance(&business, epoch));
            if pay > 0 {
                let account = self.businesses[&business].account.clone();
                rails.payout(&account, pay, &format!("pave cash-out {i}"))?;
                self.cashouts[i].due -= pay;
                self.businesses.get_mut(&business).unwrap().paid.push((epoch, pay));
                ev.push(CardEvent::PaidOut { business, amount: pay });
            }
            if self.cashouts[i].due > 0 {
                ev.push(CardEvent::Waiting { business, amount: self.cashouts[i].due });
            }
        }
        self.save()?;
        Ok(ev)
    }

    /// The cardholder names the payment it disputes, from a top-up it
    /// charged back. It must have been paid from that top-up's credit.
    pub fn name_payment(&mut self, node: &Node, rails: &impl Rails, chargeback: &str, payment: &Hash) -> Result<(), String> {
        let cb = rails.chargebacks()?.into_iter().find(|c| c.id == chargeback).ok_or("no such chargeback")?;
        let root = self.credited(node, rails, &cb.payment)?.ok_or("that top-up wasn't credited")?;
        if node.traced(payment, &BTreeMap::from([(root, u64::MAX)])).0 == 0 {
            return Err("that payment wasn't made from the charged-back top-up".into());
        }
        let case = self.case(&cb);
        self.cases[case].named = Some(*payment);
        self.save()
    }

    fn case(&mut self, cb: &Chargeback) -> usize {
        match self.cases.iter().position(|c| c.chargeback == cb.id) {
            Some(i) => i,
            None => {
                self.cases.push(Case { chargeback: cb.id.clone(), capture: cb.payment.clone(), amount: cb.amount, named: None, done: false });
                self.cases.len() - 1
            }
        }
    }

    /// Reverse up to `amount` of what descends from `source`, collecting
    /// first from cash-outs already taken: what's still due is withheld,
    /// what's been paid is owed by the business.
    fn reverse(&mut self, node: &Node, chargeback: &str, source: Hash, amount: u64, scam: bool, ev: &mut Vec<CardEvent>) {
        let mut r = Reversal { chargeback: chargeback.into(), source, amount, left: amount, scam };
        for c in self.cashouts.iter_mut() {
            let Some(s) = c.state else { continue };
            let take = node.traced(&s, &BTreeMap::from([(source, amount)])).0.min(r.left).min(c.net - c.claimed);
            if take == 0 {
                continue;
            }
            r.left -= take;
            c.claimed += take;
            let from_due = take.min(c.due);
            c.due -= from_due;
            c.withheld += from_due;
            if from_due > 0 {
                ev.push(CardEvent::Withheld { business: c.business, amount: from_due });
            }
            if take > from_due {
                self.businesses.get_mut(&c.business).unwrap().owed += take - from_due;
                ev.push(CardEvent::Owed { business: c.business, amount: take - from_due });
            }
        }
        ev.push(CardEvent::Reversed { chargeback: chargeback.into(), source, amount, scam });
        self.reversals.push(r);
    }

    /// What the ramp owes against what it holds: credit outstanding that no
    /// reversal claims, and cash-outs due, less what businesses owe.
    pub fn obligations(&self, node: &Node) -> i64 {
        let outstanding = node.ramp_ledger(&self.info.schema).outstanding() as i64;
        let claimed: u64 = self.reversals.iter().map(|r| r.left).sum();
        let due: u64 = self.cashouts.iter().map(|c| c.due).sum();
        let owed: u64 = self.businesses.values().map(|b| b.owed).sum();
        outstanding - claimed as i64 + due as i64 - owed as i64
    }

    /// Whether a named payment's dispute has settled, and how: `None` while
    /// it's being decided, `Some(None)` if there's none or it decided
    /// nothing.
    fn ruling(disputes: &BTreeMap<Hash, Dispute>, subject: &Hash, now: u32) -> Option<Option<Answer>> {
        if open_dispute(disputes, subject) {
            return None;
        }
        let roots: Vec<Hash> = disputes.values().filter(|d| d.subject == *subject).map(|d| root_of(disputes, d)).collect();
        if roots.iter().any(|r| !settled(disputes, r, now)) {
            return None;
        }
        Some(final_outcome(disputes, subject))
    }

    /// Follow chargebacks: answer each with the ramp's records, and once
    /// one is lost and any dispute about its named payment has settled,
    /// reverse what's owed.
    pub fn follow(&mut self, node: &Node, rails: &mut impl Rails, disputes: &BTreeMap<Hash, Dispute>, epoch: u32) -> Result<Vec<CardEvent>, String> {
        let mut ev = vec![];
        for cb in rails.chargebacks()? {
            let fresh = !self.cases.iter().any(|c| c.chargeback == cb.id);
            let i = self.case(&cb);
            if fresh {
                let credit = self.credited(node, rails, &cb.payment)?;
                rails.respond(&cb.id, &encode(&("pave/ramp/card/evidence/v1", &cb.payment, credit)))?;
                ev.push(CardEvent::Answered(cb.id.clone()));
            }
            if self.cases[i].done || cb.decision == Decision::Open {
                continue;
            }
            if cb.decision == Decision::Won {
                self.cases[i].done = true;
                continue;
            }
            // Lost: the cardholder has the money back.
            let mut scam = 0;
            if let Some(p) = self.cases[i].named {
                match Self::ruling(disputes, &chargeback_subject(&cb.id, &p), epoch) {
                    None => continue,
                    Some(Some(Answer::Yes)) => {
                        scam = cb.amount.min(node.traced(&p, &BTreeMap::new()).1);
                        self.reverse(node, &cb.id, p, scam, true, &mut ev);
                    }
                    Some(_) => {}
                }
            }
            // The rest is friendly fraud: the reserve first, then pro rata.
            let friendly = cb.amount - scam;
            let short = (self.obligations(node) - rails.balance()?).max(0) as u64;
            let spread = short.min(friendly);
            if friendly > spread {
                ev.push(CardEvent::FromReserve { chargeback: cb.id.clone(), amount: friendly - spread });
            }
            if spread > 0 {
                let root = self.credited(node, rails, &cb.payment)?.ok_or("a chargeback on a top-up that wasn't credited")?;
                self.reverse(node, &cb.id, root, spread, false, &mut ev);
            }
            self.cases[i].done = true;
        }
        self.save()?;
        Ok(ev)
    }

    /// One round: credit top-ups, follow chargebacks, pay out.
    pub fn tick(&mut self, node: &mut Node, rails: &mut impl Rails, disputes: &BTreeMap<Hash, Dispute>, epoch: u32) -> Result<Vec<CardEvent>, String> {
        let mut ev: Vec<CardEvent> = self.scan(node, &*rails)?.iter().map(|r| CardEvent::Credited(r.id())).collect();
        ev.extend(self.follow(node, rails, disputes, epoch)?);
        ev.extend(self.release(rails, epoch)?);
        Ok(ev)
    }
}
