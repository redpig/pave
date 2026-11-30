//! A card ramp (spec/ramps.md): a town's credit topped up by card through a
//! payment service provider, and cashed out only by the town's businesses,
//! to their bank accounts. Visitors don't cash out: what's left on their
//! card stays town credit.
//!
//! - **Rails.** [`Rails`] is what the ramp needs of the provider, in the
//!   shape of Briolette's `L1Client` for a bank: captured top-ups carrying
//!   the depositor's commitment, bank transfers in, the issuers'
//!   chargebacks, answering them, payouts, and the balance that backs the
//!   credit. [`SimPsp`] is one in memory.
//! - **Top-ups** are credited when captured. A share of each (the reserve)
//!   isn't minted, so the ramp's balance holds more than its credit.
//! - **Businesses.** A business registers a payout account under its trade
//!   key, the stable pseudonym it's known by, and proves each cash-out with
//!   it. What it may be paid each epoch grows with its record (twice its
//!   average over the trailing epochs) or with a bond it posts, from that
//!   same account by bank transfer. A new or changed account waits.
//! - **Chargebacks follow the money, deterministically.** A lost chargeback
//!   is traced through the top-up's value ([`Node::traced`]) to the
//!   businesses it reached. Each business's share is paid by its earned
//!   coverage (a share of its trailing volume, which the reserve pays),
//!   then by its bond, and the rest is withheld from what it's due or owed
//!   from later payouts. No one has to file anything.
//! - **Counterclaims.** While a chargeback is open a business can hand the
//!   ramp evidence, which it passes to the provider. If it's lost anyway,
//!   that business can dispute whether the reserve should pay its share. A
//!   cardholder can dispute the other way: a payment it names, ruled a
//!   scam, is the business's to pay, whatever its coverage.

use crate::{keystore, read_sealed, write_sealed};
use pave_board::board::{contractor, Trade};
use pave_board::dispute::{final_outcome, open_dispute, root_of, settled, Answer, Dispute};
use pave_board::node::Node;
use pave_board::pay::{Ack, Invoice};
use pave_board::ramp::{deposit_receipt, Deposit, DepositClaim, PurchaseClaim, RampInfo};
use pave_board::vault::Keystore;
use pave_kernel::hash::{encode, hash_of, Hash};
use pave_kernel::{Op, Record, Scheme};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// A card payment the provider captured: a top-up, with the depositor's
/// commitment as its reference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capture {
    pub id: String,
    pub amount: u64,
    pub reference: [u8; 32],
    /// The card's fingerprint, as the provider shows it: the same card
    /// gives the same one, without its number.
    #[serde(default)]
    pub card: String,
}

/// A bank transfer into the ramp's account: not reversible, and from a
/// named account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transfer {
    pub id: String,
    pub from: String,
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
    /// Bank transfers in.
    fn transfers(&self) -> Result<Vec<Transfer>, String>;
    /// The issuers' chargebacks against the ramp's captures. The provider
    /// takes the amount from the ramp's balance when one opens, and gives
    /// it back if the ramp wins.
    fn chargebacks(&self) -> Result<Vec<Chargeback>, String>;
    /// Answer a chargeback with evidence.
    fn respond(&mut self, chargeback: &str, evidence: &[u8]) -> Result<(), String>;
    /// Pay a bank account.
    fn payout(&mut self, account: &str, amount: u64, reference: &str) -> Result<String, String>;
    /// What the ramp's merchant account holds: under zero after a
    /// chargeback it couldn't cover.
    fn balance(&self) -> Result<i64, String>;
    /// Charge a card the ramp has on file `amount`, under the terms its
    /// holder accepted when topping up: the charge's id, or none if the
    /// card declines.
    fn charge(&mut self, card: &str, amount: u64, reference: &str) -> Result<Option<String>, String>;
    /// Give `amount` of a capture back to its card.
    fn refund(&mut self, capture: &str, amount: u64) -> Result<(), String>;
    /// The provider's signature over a capture (`capture_bytes`): what the
    /// ramp posts so anyone can check its credit was paid in.
    fn attest(&self, capture: &Capture) -> Result<Vec<u8>, String>;
}

/// What a provider signs to attest a capture: its id, amount and reference.
pub fn capture_bytes(c: &Capture) -> [u8; 32] {
    hash_of("pave/ramp/card/capture/v1", &(&c.id, c.amount, &c.reference)).0
}

/// A payment service provider in memory, for tests: cardholders top up,
/// businesses send bank transfers, issuers charge back, the network decides.
#[derive(Default)]
pub struct SimPsp {
    captures: Vec<Capture>,
    transfers: Vec<Transfer>,
    chargebacks: Vec<Chargeback>,
    pub responses: Vec<(String, Vec<u8>)>,
    pub payouts: Vec<(String, u64, String)>,
    /// Cards that decline a charge.
    pub declines: BTreeSet<String>,
    /// Charges to cards on file: card, amount, id.
    pub charges: Vec<(String, u64, String)>,
    /// Captures given back: capture, amount.
    pub refunds: Vec<(String, u64)>,
    /// The provider's signing key, for attesting captures.
    key: Option<bitcoin::secp256k1::SecretKey>,
    balance: i64,
    n: u32,
}

impl SimPsp {
    pub fn new() -> SimPsp {
        SimPsp { key: Some(bitcoin::secp256k1::SecretKey::new(&mut bitcoin::secp256k1::rand::thread_rng())), ..Default::default() }
    }

    /// The key the provider attests captures with, as it publishes it.
    pub fn attest_key(&self) -> bitcoin::secp256k1::PublicKey {
        self.key.expect("a provider made with SimPsp::new").public_key(&bitcoin::secp256k1::Secp256k1::new())
    }

    fn id(&mut self, kind: &str) -> String {
        self.n += 1;
        format!("{kind}_{}", self.n)
    }

    /// A cardholder tops up `amount` with `reference`, from a card of its
    /// own (one per reference).
    pub fn top_up(&mut self, amount: u64, reference: [u8; 32]) -> String {
        let card = format!("card {:02x}{:02x}{:02x}{:02x}", reference[0], reference[1], reference[2], reference[3]);
        self.top_up_with(&card, amount, reference)
    }

    /// A top-up of `amount` with `reference` from the card `card`.
    pub fn top_up_with(&mut self, card: &str, amount: u64, reference: [u8; 32]) -> String {
        let id = self.id("pay");
        self.captures.push(Capture { id: id.clone(), amount, reference, card: card.into() });
        self.balance += amount as i64;
        id
    }

    /// A bank transfer of `amount` in from `from`, with `reference`.
    pub fn bank_transfer(&mut self, from: &str, amount: u64, reference: [u8; 32]) -> String {
        let id = self.id("tr");
        self.transfers.push(Transfer { id: id.clone(), from: from.into(), amount, reference });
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

    fn transfers(&self) -> Result<Vec<Transfer>, String> {
        Ok(self.transfers.clone())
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

    fn charge(&mut self, card: &str, amount: u64, _reference: &str) -> Result<Option<String>, String> {
        if self.declines.contains(card) {
            return Ok(None);
        }
        let id = self.id("ch");
        self.charges.push((card.into(), amount, id.clone()));
        self.balance += amount as i64;
        Ok(Some(id))
    }

    fn refund(&mut self, capture: &str, amount: u64) -> Result<(), String> {
        self.refunds.push((capture.into(), amount));
        self.balance -= amount as i64;
        Ok(())
    }

    fn attest(&self, capture: &Capture) -> Result<Vec<u8>, String> {
        let key = self.key.ok_or("this provider has no attesting key")?;
        let msg = bitcoin::secp256k1::Message::from_digest(capture_bytes(capture));
        Ok(bitcoin::secp256k1::Secp256k1::new().sign_ecdsa(&msg, &key).serialize_der().to_vec())
    }
}

/// A card ramp's terms, posted by the town.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardTerms {
    pub label: String,
    pub budget: u64,
    /// The town's share of each top-up and cash-out, in basis points.
    pub fee_bps: u16,
    /// The share of each top-up kept back, unminted, as the reserve.
    pub reserve_bps: u16,
    /// What a business with no record or bond may be paid per epoch.
    pub allowance: u64,
    /// The epochs a business's record counts over: its allowance, its
    /// coverage, and how long a bond stays after its last chargeback.
    pub trailing: u32,
    /// Epochs a new or changed payout account waits before it's paid.
    pub new_account_hold: u32,
    /// The coverage a business earns: this share, in basis points, of what
    /// it cashed out over the trailing epochs, which the reserve pays of
    /// its chargebacks.
    pub coverage_bps: u16,
    /// Epochs a cardholder who names a payment has to dispute it, before
    /// the chargeback is settled without.
    pub dispute_window: u32,
    /// The town's share of a top-up, in basis points: none by default, so
    /// loading credit is free, and nothing tells anyone to load or spend
    /// less.
    pub topup_bps: u16,
    /// Paid once, from a card's first top-up, to the treasury: joining.
    pub enrollment_fee: u64,
    /// Epochs between patronage refunds, or none if 0: what the reserve
    /// holds beyond its target goes back to the businesses, by the
    /// cash-out fees they paid.
    pub refund_period: u32,
    /// The reserve's target, in basis points of the credit outstanding...
    pub reserve_target_bps: u16,
    /// ...or what it paid out over this many epochs, if that's more: the
    /// hold, which the town votes on.
    pub hold_epochs: u32,
    /// What a refill of the ramp's float mints (board/src/float.rs): the
    /// most credit its online key holds at once, unless one top-up is
    /// larger.
    #[serde(default)]
    pub float: u64,
    /// The most a business may register as its cap: what it takes in one
    /// payment of card credit that already came through someone else's
    /// payment, and what the reserve covers of a chargeback share that
    /// reached it that way.
    #[serde(default)]
    pub max_cap: u64,
    /// Accounts the town lets fund the reserve: its treasury's, an
    /// insurer's. What they send is first-loss money, free to cover
    /// businesses, and never refunded to them as patronage.
    #[serde(default)]
    pub funders: Vec<String>,
    /// The service fee on a top-up at checkout, which pays one purchase:
    /// a share and a fixed part, as the provider charges the ramp for each
    /// card payment.
    #[serde(default)]
    pub purchase_bps: u16,
    #[serde(default)]
    pub purchase_fixed: u64,
}

impl CardTerms {
    /// A 1% fee, a 2% reserve, 2,000 an epoch for a new business, seven
    /// epochs of record, a new account held one epoch, coverage of 1%, two
    /// epochs for a cardholder to dispute a payment it names, free top-ups
    /// and no enrollment fee, and overages refunded every seven epochs above
    /// a reserve of 5% of the credit outstanding or seven epochs of what it
    /// paid out.
    pub fn new(label: &str, budget: u64) -> CardTerms {
        CardTerms { label: label.into(), budget, fee_bps: 100, reserve_bps: 200, allowance: 2_000, trailing: 7, new_account_hold: 1, coverage_bps: 100, dispute_window: 2, topup_bps: 0, enrollment_fee: 0, refund_period: 7, reserve_target_bps: 500, hold_epochs: 7, float: 100_000, max_cap: 5_000, funders: vec![], purchase_bps: 250, purchase_fixed: 30 }
    }
}

/// A budget policy the town's board adopted: the ramp's terms from epoch
/// `from` on. Numbered, so an older one can't be adopted after a newer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resolution {
    pub number: u32,
    pub from: u32,
    pub terms: CardTerms,
}

/// What each board member signs with its trade key to adopt a resolution.
pub fn resolution_bytes(schema: &Hash, r: &Resolution) -> Vec<u8> {
    encode(&("pave/ramp/card/resolution/v1", schema, r))
}

/// The town's board, as the members elected it: their trade keys (as
/// contractor ids), and how many must sign a resolution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Board {
    pub members: Vec<Hash>,
    pub quorum: usize,
}

/// What a business signs with its trade key to register a payout account.
pub fn register_bytes(schema: &Hash, account: &str) -> Vec<u8> {
    encode(&("pave/ramp/card/register/v1", schema, account))
}

/// What a business signs with its trade key to ask to cash out.
pub fn cashout_bytes(schema: &Hash, amount: u64, epoch: u32) -> Vec<u8> {
    encode(&("pave/ramp/card/cashout/v1", schema, amount, epoch))
}

/// What a business signs with its trade key to contest a chargeback.
pub fn contest_bytes(schema: &Hash, chargeback: &str, evidence: &[u8]) -> Vec<u8> {
    encode(&("pave/ramp/card/contest/v1", schema, chargeback, evidence))
}

/// What a business signs with its trade key to have its bond back.
pub fn unbond_bytes(schema: &Hash, epoch: u32) -> Vec<u8> {
    encode(&("pave/ramp/card/unbond/v1", schema, epoch))
}

/// The reference on a bank transfer that funds a card ramp's reserve.
pub fn reserve_reference(schema: &Hash) -> [u8; 32] {
    hash_of("pave/ramp/card/reserve/v1", schema).0
}

/// What a replacement trade key signs to stand for `business`.
pub fn rekey_bytes(schema: &Hash, business: &Hash) -> Vec<u8> {
    encode(&("pave/ramp/card/rekey/v1", schema, business))
}

/// The reference on the bank transfer, from the business's own payout
/// account, that puts a replacement trade key `new` in force.
pub fn rekey_reference(schema: &Hash, business: &Hash, new: &Hash) -> [u8; 32] {
    hash_of("pave/ramp/card/rekey-transfer/v1", &(schema, business, new)).0
}

/// Trade keys replaced, and their replacements.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Keys {
    /// A replacement key's id, and the business it stands for.
    pub alias: BTreeMap<Hash, Hash>,
    /// Keys that were replaced: they speak for no one.
    pub retired: BTreeSet<Hash>,
    /// Replacements asked for, waiting for their bank transfer.
    pub pending: Vec<(Hash, pave_kernel::Credential)>,
}

/// What a business signs with its trade key to register its cap.
pub fn cap_bytes(schema: &Hash, cap: u64) -> Vec<u8> {
    encode(&("pave/ramp/card/cap/v1", schema, cap))
}

/// The reference a business's bond transfer carries.
pub fn bond_reference(schema: &Hash, business: &Hash) -> [u8; 32] {
    hash_of("pave/ramp/card/bond/v1", &(schema, business)).0
}

/// The subject of a cardholder's dispute about `payment` (a payment's
/// output state) made from a top-up it charged back.
pub fn chargeback_subject(chargeback: &str, payment: &Hash) -> Hash {
    hash_of("pave/ramp/card/chargeback/v1", &(chargeback, payment))
}

/// The subject of a business's dispute about its share of a chargeback.
pub fn share_subject(chargeback: &str, business: &Hash) -> Hash {
    hash_of("pave/ramp/card/share/v1", &(chargeback, business))
}

/// What a business signs, with its trade key and as the coin's holder, to
/// claim for a coin of the ramp's credit that a double spend left it
/// holding.
pub fn spend_claim_bytes(schema: &Hash, coin: &Hash) -> Vec<u8> {
    encode(&("pave/ramp/card/double-spend/v1", schema, coin))
}

/// A business's claim for a coin no one will take: the other payment from
/// the same state reached the ramp first. The coin, its provenance, and
/// signatures by the business's trade key and by the coin's holder.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SpendClaim {
    pub coin: Hash,
    pub records: Vec<Record>,
    pub trade: Trade,
    pub holder: Trade,
}

/// Business: claim for `coin`, which a double spend left this wallet
/// holding.
pub fn spend_claim(node: &mut Node, schema: &Hash, coin: &Hash) -> Result<SpendClaim, String> {
    let c = node.view.coin(coin).filter(|c| node.mine.contains(&c.holder)).cloned().ok_or("this wallet doesn't hold that coin")?;
    let bytes = spend_claim_bytes(schema, coin);
    let t = trade(node, &bytes)?;
    let sig = node.view.scheme().sign(node.key_for(&c.holder), &c.holder, &bytes, None);
    Ok(SpendClaim { coin: *coin, records: node.provenance(coin), trade: t, holder: Trade { key: c.holder, sig } })
}

/// What a card owes a business for credit of its that was spent twice.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Debt {
    pub card: String,
    pub business: Hash,
    pub left: u64,
}

/// Double spends of the ramp's credit, made the card's to pay.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Spends {
    /// Coins claimed for, each once.
    pub claimed: BTreeSet<Hash>,
    /// What cards owe, where a charge was declined.
    pub debts: Vec<Debt>,
    /// Cards whose credit was spent twice: their top-ups aren't credited,
    /// but pay what they owe, and the rest goes back to the card.
    pub barred: BTreeSet<String>,
    /// Top-ups from barred cards, already handled.
    pub refused: BTreeSet<String>,
    /// The ramp's own charges to cards, which a cardholder may charge back.
    pub charges: BTreeSet<String>,
}

/// What a cardholder's dispute asks. Yes: the business pays.
pub const QUESTION: &str = "Was this payment for something not provided?";

/// What a business's dispute asks. Yes: the reserve pays its share.
pub const SHARE_QUESTION: &str = "Should the reserve pay this business's share of the chargeback?";

/// Sign `bytes` with this wallet's trade key.
pub fn trade(node: &mut Node, bytes: &[u8]) -> Result<Trade, String> {
    let key = node.trade_key()?;
    let sig = node.view.scheme().sign(node.key_for(&key), &key, bytes, None);
    Ok(Trade { key, sig })
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Business {
    pub account: String,
    /// The epoch the account was registered or last changed.
    pub since: u32,
    /// Each payout: the epoch and amount.
    pub paid: Vec<(u32, u64)>,
    /// What it cashed out, after the fee, by epoch: its volume.
    pub volume: Vec<(u32, u64)>,
    /// What the reserve paid of its chargebacks, by epoch.
    pub covered: Vec<(u32, u64)>,
    /// Its bond, held for it.
    pub bond: u64,
    /// The last epoch a chargeback was charged to it.
    pub charged: Option<u32>,
    /// Owed from payouts that turned out to carry charged-back value,
    /// netted from later ones.
    pub owed: u64,
    /// Due back to it, after a ruling that the reserve pays its share.
    pub refund: u64,
    /// The town's fee on each cash-out, by epoch: what patronage refunds
    /// are shared by.
    #[serde(default)]
    pub fees: Vec<(u32, u64)>,
    /// What it takes in one payment of card credit its payer was itself
    /// paid, as its wallet enforces: the reserve covers its share of a
    /// chargeback that reached it that way, up to this.
    #[serde(default)]
    pub cap: u64,
    /// The account it had before a change, and when that was registered:
    /// for `trailing` epochs after a change, only this account can replace
    /// its trade key.
    #[serde(default)]
    pub previous: Option<(String, u32)>,
}

impl Business {
    fn trailing(v: &[(u32, u64)], epoch: u32, t: u32) -> u64 {
        v.iter().filter(|(e, _)| *e <= epoch && *e + t > epoch).map(|(_, a)| a).sum()
    }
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
    /// Kept back for chargebacks, or netted for what the business owed.
    pub withheld: u64,
    /// What chargebacks have claimed of it, however paid.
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
    /// A payment ruled a scam: the business pays, whatever its coverage.
    pub scam: bool,
}

/// How a business's share of a chargeback was paid.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Share {
    pub chargeback: String,
    pub business: Hash,
    /// By the reserve, under its coverage.
    pub covered: u64,
    /// By the reserve, in good faith: what reached the business through
    /// someone else's payment, within its cap.
    #[serde(default)]
    pub fair: u64,
    pub bonded: u64,
    pub withheld: u64,
    pub owed: u64,
    /// A dispute about it has settled.
    pub resolved: bool,
}

impl Share {
    /// What the business paid, one way or another.
    pub fn paid(&self) -> u64 {
        self.bonded + self.withheld + self.owed
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Case {
    pub chargeback: String,
    pub capture: String,
    pub amount: u64,
    /// The payment the cardholder disputes (its output state), and the
    /// epoch it was named.
    pub named: Option<(Hash, u32)>,
    /// Businesses that contested it while it was open.
    pub contested: Vec<Hash>,
    pub done: bool,
}

/// What a round did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CardEvent {
    Credited(Hash),
    /// A chargeback answered with the ramp's records.
    Answered(String),
    /// A business's evidence passed on to the provider.
    Contested { chargeback: String, business: Hash },
    Reversed { chargeback: String, source: Hash, amount: u64, scam: bool },
    /// What the reserve paid of a business's share, under its coverage.
    Covered { business: Hash, amount: u64 },
    /// What the reserve paid of a chargeback that was never credit: the
    /// share of the top-up kept back.
    FromReserve { chargeback: String, amount: u64 },
    FromBond { business: Hash, amount: u64 },
    Withheld { business: Hash, amount: u64 },
    Owed { business: Hash, amount: u64 },
    /// Given back after a ruling that the reserve pays.
    Refunded { business: Hash, amount: u64 },
    PaidOut { business: Hash, amount: u64 },
    Waiting { business: Hash, amount: u64 },
    Bonded { business: Hash, amount: u64 },
    /// A transfer that isn't a bond from a business's own account, sent back.
    Returned { account: String, amount: u64 },
    Unbonded { business: Hash, amount: u64 },
    /// A business's share of what the reserve held beyond its target.
    Patronage { business: Hash, amount: u64 },
    /// A board resolution's terms in force from this round.
    Adopted { number: u32 },
    /// A card charged for its credit that was spent twice, for a business.
    CardCharged { card: String, business: Hash, amount: u64 },
    /// A card that declined: what it owes a business until it tops up again.
    CardOwes { card: String, business: Hash, amount: u64 },
    /// A top-up from a barred card: what it paid of the card's debts, and
    /// what went back to it.
    Refused { capture: String, paid: u64, returned: u64 },
    /// What the reserve paid of a business's share in good faith: it
    /// reached the business through someone else's payment, within its cap.
    GoodFaith { business: Hash, amount: u64 },
    /// A top-up at checkout paid its invoice: the merchant's coin.
    Purchased { capture: String, payment: Hash },
    /// A checkout top-up that couldn't pay its invoice (too little), given
    /// back to the card.
    PurchaseRefunded { capture: String, amount: u64 },
    /// The reserve funded from one of the town's funders' accounts.
    ReserveFunded { account: String, amount: u64 },
    /// A business's trade key replaced, confirmed by a transfer from this
    /// account, which is its payout account again.
    Rekeyed { business: Hash, account: String },
    /// A record a chargeback's trace ran through, between the top-up and
    /// the business: its signer, in the middle, for the town to hold from
    /// new tickets until cleared.
    Hold { record: Record },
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
    shares: Vec<Share>,
    transfers: Vec<String>,
    #[serde(default)]
    cards: Vec<(String, Vec<(u32, u64)>)>,
    #[serde(default)]
    losses: Vec<(u32, u64)>,
    #[serde(default)]
    last_refund: u32,
    #[serde(default)]
    board: Option<Board>,
    #[serde(default)]
    pending: Vec<Resolution>,
    #[serde(default)]
    adopted: u32,
    #[serde(default)]
    swaps: Vec<(pave_kernel::Credential, u64)>,
    #[serde(default)]
    swapped: Vec<Hash>,
    #[serde(default)]
    spends: Spends,
    #[serde(default)]
    held: Vec<Hash>,
    #[serde(default)]
    keys: Keys,
    #[serde(default)]
    funded: Vec<(String, u64)>,
    #[serde(default)]
    purchases: Vec<(Hash, PurchaseClaim)>,
}

pub struct CardRamp {
    pub info: RampInfo,
    pub terms: CardTerms,
    claims: BTreeMap<Hash, DepositClaim>,
    pub businesses: BTreeMap<Hash, Business>,
    pub cashouts: Vec<Cashout>,
    pub cases: Vec<Case>,
    pub reversals: Vec<Reversal>,
    pub shares: Vec<Share>,
    /// Bank transfers already seen.
    transfers: BTreeSet<String>,
    /// What each card has topped up, of credit, by epoch.
    cards: BTreeMap<String, Vec<(u32, u64)>>,
    /// What the reserve has paid out, by epoch: covering shares, what was
    /// never credit, relief.
    pub losses: Vec<(u32, u64)>,
    last_refund: u32,
    /// The town's board, which sets the ramp's terms by resolution.
    pub board: Option<Board>,
    /// Resolutions adopted and waiting for their epoch.
    pub pending: Vec<Resolution>,
    /// The number of the last resolution in force.
    pub adopted: u32,
    /// Swap invoices waiting for their coin: to whom, and how much.
    swaps: Vec<(pave_kernel::Credential, u64)>,
    /// Coins taken in swaps, retired.
    pub swapped: Vec<Hash>,
    pub spends: Spends,
    /// Records already reported for holding.
    pub held: BTreeSet<Hash>,
    pub keys: Keys,
    /// What each funder has put into the reserve.
    pub funded: BTreeMap<String, u64>,
    /// Checkout top-ups' claims, by the commitment their payment carries.
    purchases: BTreeMap<Hash, PurchaseClaim>,
    path: PathBuf,
    vault: std::sync::Mutex<Box<dyn Keystore>>,
}

impl CardRamp {
    /// Set up a card ramp: the town's budget for its credit, issued to
    /// `ramp_node`'s key, and its state sealed at `path`.
    pub fn open(town: &mut Node, ramp_node: &mut Node, terms: CardTerms, treasury: pave_kernel::Credential, path: &Path) -> Result<CardRamp, String> {
        let holder = ramp_node.receive()?;
        // It retires what businesses cash out, so respend limits don't bind it.
        ramp_node.set_retires(true)?;
        let schema = town.issue_ramp_budget(&terms.label, terms.budget, holder.clone())?;
        let info = RampInfo { label: terms.label.clone(), schema, key: holder, fee_bps: terms.fee_bps, treasury, chain: "card".into(), pool: "the ramp's merchant account".into(), min_conf: 0, float: terms.float };
        let r = CardRamp { info, terms, claims: BTreeMap::new(), businesses: BTreeMap::new(), cashouts: vec![], cases: vec![], reversals: vec![], shares: vec![], transfers: BTreeSet::new(), cards: BTreeMap::new(), losses: vec![], last_refund: 0, board: None, pending: vec![], adopted: 0, swaps: vec![], swapped: vec![], spends: Spends::default(), held: BTreeSet::new(), keys: Keys::default(), funded: BTreeMap::new(), purchases: BTreeMap::new(), path: path.into(), vault: std::sync::Mutex::new(Box::new(keystore(path)?)) };
        r.save()?;
        Ok(r)
    }

    pub fn load(path: &Path) -> Result<CardRamp, String> {
        let vault = keystore(path)?;
        let s: SavedCard = ciborium::from_reader(read_sealed(&vault, path)?.as_slice()).map_err(|e| e.to_string())?;
        Ok(CardRamp {
            info: s.info,
            terms: s.terms,
            claims: s.claims.into_iter().collect(),
            businesses: s.businesses.into_iter().collect(),
            cashouts: s.cashouts,
            cases: s.cases,
            reversals: s.reversals,
            shares: s.shares,
            transfers: s.transfers.into_iter().collect(),
            cards: s.cards.into_iter().collect(),
            losses: s.losses,
            last_refund: s.last_refund,
            board: s.board,
            pending: s.pending,
            adopted: s.adopted,
            swaps: s.swaps,
            swapped: s.swapped,
            spends: s.spends,
            held: s.held.into_iter().collect(),
            keys: s.keys,
            funded: s.funded.into_iter().collect(),
            purchases: s.purchases.into_iter().collect(),
            path: path.into(),
            vault: std::sync::Mutex::new(Box::new(vault)),
        })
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
            shares: self.shares.clone(),
            transfers: self.transfers.iter().cloned().collect(),
            cards: self.cards.iter().map(|(c, v)| (c.clone(), v.clone())).collect(),
            losses: self.losses.clone(),
            last_refund: self.last_refund,
            board: self.board.clone(),
            pending: self.pending.clone(),
            adopted: self.adopted,
            swaps: self.swaps.clone(),
            swapped: self.swapped.clone(),
            spends: self.spends.clone(),
            held: self.held.iter().copied().collect(),
            keys: self.keys.clone(),
            funded: self.funded.iter().map(|(a, v)| (a.clone(), *v)).collect(),
            purchases: self.purchases.iter().map(|(h, c)| (*h, c.clone())).collect(),
        };
        write_sealed(&mut **self.vault.lock().unwrap(), &self.path, &encode(&s))
    }

    /// The town seats the board that sets this ramp's terms, once.
    pub fn seat_board(&mut self, board: Board) -> Result<(), String> {
        if self.board.is_some() {
            return Err("a board is already seated".into());
        }
        if board.quorum == 0 || board.quorum > board.members.len() {
            return Err("the quorum must be between 1 and the number of members".into());
        }
        self.board = Some(board);
        self.save()
    }

    /// Adopt a budget policy the board resolved: newer than any adopted or
    /// waiting, for this ramp's credit and budget, with rates within 100%,
    /// and signed by a quorum of distinct members. It's in force from its
    /// epoch.
    pub fn adopt(&mut self, node: &Node, r: &Resolution, sigs: &[Trade]) -> Result<(), String> {
        let board = self.board.as_ref().ok_or("no board is seated to set this ramp's terms")?;
        let last = self.pending.iter().map(|p| p.number).max().unwrap_or(self.adopted).max(self.adopted);
        if r.number <= last {
            return Err(format!("resolution {} is no newer than {last}", r.number));
        }
        if r.terms.label != self.terms.label || r.terms.budget != self.terms.budget {
            return Err("a resolution can't change the ramp's credit or the town's budget for it".into());
        }
        let t = &r.terms;
        if [t.fee_bps, t.reserve_bps, t.coverage_bps, t.topup_bps, t.reserve_target_bps].iter().any(|b| *b > 10_000) {
            return Err("a rate over 100%".into());
        }
        let bytes = resolution_bytes(&self.info.schema, r);
        let signed: BTreeSet<Hash> = sigs.iter().filter(|t| node.view.scheme().verify(&t.key, &bytes, None, &t.sig)).map(|t| contractor(&t.key)).filter(|id| board.members.contains(id)).collect();
        if signed.len() < board.quorum {
            return Err(format!("{} of the board signed; {} needed", signed.len(), board.quorum));
        }
        self.pending.push(r.clone());
        self.save()
    }

    /// Put in force every resolution whose epoch has come, in order.
    fn in_force(&mut self, epoch: u32) -> Result<Vec<CardEvent>, String> {
        let mut ev = vec![];
        self.pending.sort_by_key(|r| r.number);
        while let Some(k) = self.pending.iter().position(|r| r.from <= epoch) {
            let r = self.pending.remove(k);
            self.info.fee_bps = r.terms.fee_bps;
            self.terms = r.terms;
            self.adopted = r.number;
            ev.push(CardEvent::Adopted { number: r.number });
        }
        if !ev.is_empty() {
            self.save()?;
        }
        Ok(ev)
    }

    /// The share of a top-up kept back as reserve.
    pub fn reserve(&self, amount: u64) -> u64 {
        amount * self.terms.reserve_bps as u64 / 10_000
    }

    /// A top-up's credit, as the ramp's records name it.
    fn deposit(&self, c: &Capture) -> Deposit {
        Deposit { id: c.id.clone(), amount: c.amount - self.reserve(c.amount), commitment: Hash(c.reference), confirmations: 0 }
    }

    /// A payer at checkout hands over the claim its card payment's
    /// reference names.
    pub fn claim_purchase(&mut self, commitment: Hash, claim: PurchaseClaim) -> Result<(), String> {
        self.purchases.insert(commitment, claim);
        self.save()
    }

    /// What a checkout top-up from `card` leaves to pay with, of a card
    /// payment of `charged`: less the reserve kept back, the service fee,
    /// and the enrollment fee if it's the card's first.
    pub fn purchase_credit(&self, card: &str, charged: u64) -> u64 {
        let fee = charged * self.terms.purchase_bps as u64 / 10_000 + self.terms.purchase_fixed;
        let enroll = if self.cards.get(card).is_none_or(|v| v.is_empty()) { self.terms.enrollment_fee } else { 0 };
        charged.saturating_sub(self.reserve(charged) + fee + enroll)
    }

    /// What a payer's card is charged at checkout for a purchase of
    /// `amount`: the least that leaves `amount` to pay with.
    pub fn purchase_quote(&self, card: &str, amount: u64) -> u64 {
        // Each unit charged adds at most a unit of credit, so stepping up
        // by the shortfall never passes the least charge that pays.
        let mut c = amount + self.terms.purchase_fixed;
        while self.purchase_credit(card, c) < amount {
            c += amount - self.purchase_credit(card, c);
        }
        c
    }

    /// The merchant's coin a checkout top-up paid, read from the ramp's
    /// records: a payment from its float to the claim's invoice, with its
    /// memo.
    fn purchased(&self, node: &Node, claim: &PurchaseClaim) -> Option<Hash> {
        let floats = node.float_states(&self.info.schema);
        node.view.records().iter().find_map(|r| match &r.op {
            Op::Split { state, parts, receipt } if floats.contains_key(state) && *receipt == claim.memo && parts.first().is_some_and(|(_, to)| *to == claim.to) => Some(r.output(0)),
            Op::Transfer { state, to, receipt } if floats.contains_key(state) && *receipt == claim.memo && *to == claim.to => Some(r.output(0)),
            _ => None,
        })
    }

    /// Pay each captured checkout top-up's invoice from the float, once:
    /// what it leaves after the reserve and fees to the merchant, the rest
    /// of the credit to the treasury. One that leaves too little goes back
    /// to the card.
    fn purchase(&mut self, node: &mut Node, rails: &mut impl Rails, epoch: u32) -> Result<Vec<CardEvent>, String> {
        let mut ev = vec![];
        let captures = rails.captures()?;
        // One card payment pays an invoice: the provider's first that
        // leaves enough. Worked out afresh each time, so a restart agrees.
        let mut payer: BTreeMap<pave_kernel::Credential, String> = BTreeMap::new();
        for c in &captures {
            if let Some(claim) = self.purchases.get(&Hash(c.reference)) {
                if !self.spends.barred.contains(&c.card) && self.purchase_credit(&c.card, c.amount) >= claim.amount {
                    payer.entry(claim.to.clone()).or_insert(c.id.clone());
                }
            }
        }
        for c in captures {
            let Some(claim) = self.purchases.get(&Hash(c.reference)).cloned() else { continue };
            if self.spends.refused.contains(&c.id) || self.spends.barred.contains(&c.card) {
                continue;
            }
            let credit = self.purchase_credit(&c.card, c.amount);
            if credit < claim.amount || payer.get(&claim.to) != Some(&c.id) {
                // Too little, or another card payment already pays it.
                rails.refund(&c.id, c.amount)?;
                self.spends.refused.insert(c.id.clone());
                ev.push(CardEvent::PurchaseRefunded { capture: c.id, amount: c.amount });
                continue;
            }
            if self.purchased(node, &claim).is_some() {
                continue;
            }
            let mut parts = vec![(claim.amount, claim.to.clone())];
            if credit > claim.amount {
                parts.push((credit - claim.amount, self.info.treasury.clone()));
            }
            let rec = node.pay_from_float(&self.info.schema, parts, claim.memo, self.info.float)?;
            self.cards.entry(c.card.clone()).or_default().push((epoch, credit));
            ev.push(CardEvent::Purchased { capture: c.id, payment: rec.output(0) });
        }
        self.save()?;
        Ok(ev)
    }

    /// A depositor hands over the claim its top-up's reference names.
    pub fn claim(&mut self, commitment: Hash, claim: DepositClaim) -> Result<(), String> {
        self.claims.insert(commitment, claim);
        self.save()
    }

    /// The town's fee on a top-up of `credit` from `card`: the enrollment
    /// fee if it's the card's first, and the top-up rate.
    pub fn topup_fee(&self, card: &str, credit: u64) -> u64 {
        let enroll = if self.cards.get(card).is_none_or(|v| v.is_empty()) { self.terms.enrollment_fee } else { 0 };
        (enroll + credit * self.terms.topup_bps as u64 / 10_000).min(credit)
    }

    /// Credit every captured top-up with a claim, once each, less the
    /// reserve and the top-up's fee. What's credited is read from the
    /// ramp's own records.
    pub fn scan(&mut self, node: &mut Node, rails: &impl Rails, epoch: u32) -> Result<Vec<Record>, String> {
        let mut credited: BTreeSet<Hash> = node.ramp_credits(&self.info.schema).into_keys().collect();
        let mut out = vec![];
        for c in rails.captures()? {
            let Some(claim) = self.claims.get(&Hash(c.reference)).cloned() else { continue };
            if self.spends.barred.contains(&c.card) {
                continue;
            }
            let dep = self.deposit(&c);
            if !credited.insert(deposit_receipt(&dep)) {
                continue;
            }
            let fee = self.topup_fee(&c.card, dep.amount);
            out.push(node.credit_deposit_with_fee(&self.info, &dep, &claim, fee)?);
            self.cards.entry(c.card.clone()).or_default().push((epoch, dep.amount));
        }
        self.save()?;
        Ok(out)
    }

    /// The depositor's coin a captured top-up credited, from the ramp's records.
    pub fn credited(&self, node: &Node, rails: &impl Rails, capture: &str) -> Result<Option<Hash>, String> {
        let Some(c) = rails.captures()?.into_iter().find(|c| c.id == capture) else { return Ok(None) };
        if let Some(claim) = self.purchases.get(&Hash(c.reference)) {
            // Only the card payment that paid it: one given back credited nothing.
            return Ok(if self.spends.refused.contains(&c.id) { None } else { self.purchased(node, claim) });
        }
        Ok(node.ramp_credit(&self.info.schema, &deposit_receipt(&self.deposit(&c))))
    }

    fn signed(node: &Node, t: &Trade, bytes: &[u8]) -> Result<Hash, String> {
        if !node.view.scheme().verify(&t.key, bytes, None, &t.sig) {
            return Err("not signed by that trade key".into());
        }
        Ok(contractor(&t.key))
    }

    /// The business a signature under a trade key speaks for: its own id,
    /// or the one a replacement key stands for. A replaced key speaks for
    /// no one.
    fn signer(&self, node: &Node, t: &Trade, bytes: &[u8]) -> Result<Hash, String> {
        let id = Self::signed(node, t, bytes)?;
        if self.keys.retired.contains(&id) {
            return Err("that trade key was replaced".into());
        }
        Ok(self.keys.alias.get(&id).copied().unwrap_or(id))
    }

    /// A business registers its payout account, signed with its trade key.
    /// A new or changed account waits `new_account_hold` epochs.
    pub fn register(&mut self, node: &Node, t: &Trade, account: &str, epoch: u32) -> Result<Hash, String> {
        let id = self.signer(node, t, &register_bytes(&self.info.schema, account))?;
        let trailing = self.terms.trailing;
        let b = self.businesses.entry(id).or_insert(Business { account: account.into(), since: epoch, ..Default::default() });
        if b.account != account {
            // The account before a run of changes stays the one that can
            // replace the trade key, however often the account changes.
            if !(b.previous.is_some() && epoch < b.since + trailing) {
                b.previous = Some((b.account.clone(), b.since));
            }
            b.account = account.into();
            b.since = epoch;
        }
        self.save()?;
        Ok(id)
    }

    /// A business registers its cap, signed with its trade key: what its
    /// wallet takes in one payment of card credit that already came
    /// through someone else's payment, and so what the reserve covers of a
    /// share that reached it that way. At most the terms' `max_cap`.
    pub fn set_cap(&mut self, node: &Node, t: &Trade, cap: u64) -> Result<Hash, String> {
        let id = self.signer(node, t, &cap_bytes(&self.info.schema, cap))?;
        if cap > self.terms.max_cap {
            return Err(format!("a cap of at most {}", self.terms.max_cap));
        }
        self.businesses.get_mut(&id).ok_or("no such business")?.cap = cap;
        self.save()?;
        Ok(id)
    }

    /// A business asks to replace its trade key with `t.key`, a new
    /// wallet's, which signs for it: after a phone is lost or copied. It
    /// takes effect on a bank transfer from the business's payout account
    /// naming the new key (`rekey_reference`), or, for `trailing` epochs
    /// after the account changed, from the account before, so whoever
    /// changed it with a stolen key can't.
    pub fn request_rekey(&mut self, node: &Node, business: &Hash, t: &Trade) -> Result<(), String> {
        let new = Self::signed(node, t, &rekey_bytes(&self.info.schema, business))?;
        if !self.businesses.contains_key(business) {
            return Err("no such business".into());
        }
        if self.businesses.contains_key(&new) || self.keys.alias.contains_key(&new) || self.keys.retired.contains(&new) {
            return Err("that key already speaks for a business".into());
        }
        self.keys.pending.push((*business, t.key.clone()));
        self.save()
    }

    /// Take bank transfers in: a bond is one whose reference names a
    /// business and that comes from that business's own payout account.
    /// Any other is sent back where it came from, so a bond can't be paid
    /// from someone else's account.
    pub fn bonds(&mut self, rails: &mut impl Rails, epoch: u32) -> Result<Vec<CardEvent>, String> {
        let mut ev = vec![];
        for t in rails.transfers()? {
            if !self.transfers.insert(t.id.clone()) {
                continue;
            }
            let schema = self.info.schema;
            // The reserve's funding, from an account the town lists.
            if t.reference == reserve_reference(&schema) && self.terms.funders.contains(&t.from) {
                *self.funded.entry(t.from.clone()).or_default() += t.amount;
                ev.push(CardEvent::ReserveFunded { account: t.from, amount: t.amount });
                continue;
            }
            // A transfer confirming a replacement trade key: from the payout
            // account, or, for `trailing` epochs after the account changed,
            // only from the account before.
            if let Some(k) = self.keys.pending.iter().position(|(b, key)| rekey_reference(&schema, b, &contractor(key)) == t.reference) {
                let (b, key) = self.keys.pending[k].clone();
                let biz = self.businesses.get_mut(&b).ok_or("a replacement for an unknown business")?;
                let from_ok = match &biz.previous {
                    Some((prev, _)) if epoch < biz.since + self.terms.trailing => *prev == t.from,
                    _ => biz.account == t.from,
                };
                if from_ok {
                    if let Some((prev, since)) = biz.previous.take().filter(|(p, _)| *p == t.from) {
                        biz.account = prev;
                        biz.since = since;
                    }
                    biz.bond += t.amount;
                    let new = contractor(&key);
                    let old: Vec<Hash> = std::iter::once(b).chain(self.keys.alias.iter().filter(|(_, v)| **v == b).map(|(k, _)| *k)).filter(|k| *k != new).collect();
                    self.keys.retired.extend(old);
                    self.keys.alias.insert(new, b);
                    self.keys.pending.retain(|(x, _)| *x != b);
                    ev.push(CardEvent::Rekeyed { business: b, account: t.from });
                    continue;
                }
            }
            match self.businesses.iter_mut().find(|(id, b)| bond_reference(&schema, id) == t.reference && b.account == t.from) {
                Some((id, b)) => {
                    b.bond += t.amount;
                    ev.push(CardEvent::Bonded { business: *id, amount: t.amount });
                }
                None => {
                    rails.payout(&t.from, t.amount, &format!("returned {}", t.id))?;
                    ev.push(CardEvent::Returned { account: t.from, amount: t.amount });
                }
            }
        }
        self.save()?;
        Ok(ev)
    }

    /// A business asks for its bond back, signed with its trade key: once
    /// it owes nothing, no share of its is in dispute, and no chargeback
    /// has been charged to it for `trailing` epochs.
    pub fn unbond(&mut self, node: &Node, rails: &mut impl Rails, t: &Trade, epoch: u32) -> Result<u64, String> {
        let id = self.signer(node, t, &unbond_bytes(&self.info.schema, epoch))?;
        let open = self.shares.iter().any(|s| s.business == id && !s.resolved && self.cases.iter().any(|c| c.chargeback == s.chargeback && c.contested.contains(&id)));
        let b = self.businesses.get_mut(&id).ok_or("no such business")?;
        if b.owed > 0 || open || b.charged.is_some_and(|e| epoch < e + self.terms.trailing) {
            return Err("the bond stays while chargebacks could still reach it".into());
        }
        let amount = std::mem::take(&mut b.bond);
        if amount > 0 {
            let account = b.account.clone();
            rails.payout(&account, amount, "pave bond returned")?;
        }
        self.save()?;
        Ok(amount)
    }

    /// A business asks to cash out `amount`, signed with its trade key: an
    /// invoice in the ramp's credit to pay.
    pub fn request_cashout(&mut self, node: &mut Node, t: &Trade, amount: u64, epoch: u32) -> Result<Invoice, String> {
        let business = self.signer(node, t, &cashout_bytes(&self.info.schema, amount, epoch))?;
        let account = self.businesses.get(&business).ok_or("no payout account registered for this business")?.account.clone();
        let (invoice, _) = node.withdraw_invoice(&self.info, &account, amount)?;
        self.cashouts.push(Cashout { business, amount, invoice: invoice.clone(), state: None, net: 0, due: 0, withheld: 0, claimed: 0 });
        self.save()?;
        Ok(invoice)
    }

    /// The coverage a business has left at `epoch`: its share of what it
    /// cashed out over the trailing epochs, less what the reserve has paid
    /// for it in them.
    pub fn coverage(&self, business: &Hash, epoch: u32) -> u64 {
        let Some(b) = self.businesses.get(business) else { return 0 };
        let t = self.terms.trailing.max(1);
        (Business::trailing(&b.volume, epoch, t) * self.terms.coverage_bps as u64 / 10_000).saturating_sub(Business::trailing(&b.covered, epoch, t))
    }

    /// Charge a business `amount` of a chargeback, on cash-out `i`, while
    /// it's still counted as claimed. Unless it's a scam, its coverage pays
    /// first, as far as the reserve is free (`balance` is the account's);
    /// then its bond; then what the cash-out still has due is withheld;
    /// the rest it owes.
    #[allow(clippy::too_many_arguments)]
    fn charge(&mut self, node: &Node, i: usize, amount: u64, chargeback: &str, scam: bool, epoch: u32, balance: i64, ev: &mut Vec<CardEvent>) {
        let business = self.cashouts[i].business;
        let free = (balance - self.obligations(node, epoch)).max(0) as u64;
        let covered = if scam { 0 } else { amount.min(self.coverage(&business, epoch)).min(free) };
        // What reached the business through someone else's payment (two
        // payments or more from the top-up) is covered in good faith, up to
        // its cap, scam or not: the scam was the payer's. And the people in
        // the middle are held from new tickets until they're cleared.
        let paid_in = self.cashouts[i].state.and_then(|s| node.view.creator(&s)).and_then(|r| r.op.consumes().first().copied());
        let mut fair = 0;
        if let Some(c_in) = paid_in {
            let t = node.travelled(&self.info.schema, &c_in);
            let value = t.fresh + t.once + t.more;
            let exposed = if value == 0 { 0 } else { (amount as u128 * t.more as u128 / value as u128) as u64 };
            if exposed > 0 {
                let cap = self.businesses[&business].cap;
                let had: u64 = self.shares.iter().filter(|s| s.chargeback == chargeback && s.business == business).map(|s| s.fair).sum();
                fair = exposed.min(cap.saturating_sub(had)).min(amount - covered).min(free - covered);
                for r in node.passers(&self.info.schema, &c_in) {
                    if self.held.insert(r.id()) {
                        ev.push(CardEvent::Hold { record: r });
                    }
                }
            }
        }
        let b = self.businesses.get_mut(&business).unwrap();
        if fair > 0 {
            self.losses.push((epoch, fair));
            ev.push(CardEvent::GoodFaith { business, amount: fair });
        }
        let covered_all = covered + fair;
        let bonded = (amount - covered_all).min(b.bond);
        b.bond -= bonded;
        b.charged = Some(epoch);
        if covered > 0 {
            self.losses.push((epoch, covered));
            b.covered.push((epoch, covered));
            ev.push(CardEvent::Covered { business, amount: covered });
        }
        if bonded > 0 {
            ev.push(CardEvent::FromBond { business, amount: bonded });
        }
        let rest = amount - covered_all - bonded;
        let c = &mut self.cashouts[i];
        let withheld = rest.min(c.due);
        c.due -= withheld;
        c.withheld += withheld;
        if withheld > 0 {
            ev.push(CardEvent::Withheld { business, amount: withheld });
        }
        let owed = rest - withheld;
        if owed > 0 {
            b.owed += owed;
            ev.push(CardEvent::Owed { business, amount: owed });
        }
        let share = match self.shares.iter().position(|s| s.chargeback == chargeback && s.business == business) {
            Some(k) => k,
            None => {
                self.shares.push(Share { chargeback: chargeback.into(), business, covered: 0, fair: 0, bonded: 0, withheld: 0, owed: 0, resolved: false });
                self.shares.len() - 1
            }
        };
        let s = &mut self.shares[share];
        s.covered += covered;
        s.fair += fair;
        s.bonded += bonded;
        s.withheld += withheld;
        s.owed += owed;
    }

    /// Collect what open reversals claim of cash-out `i`'s coin, within
    /// what it carries.
    fn collect(&mut self, node: &Node, i: usize, epoch: u32, balance: i64, ev: &mut Vec<CardEvent>) {
        let Some(state) = self.cashouts[i].state else { return };
        for r in 0..self.reversals.len() {
            let (source, amount, left) = (self.reversals[r].source, self.reversals[r].amount, self.reversals[r].left);
            let c = &self.cashouts[i];
            let take = node.traced(&state, &BTreeMap::from([(source, amount)])).0.min(left).min(c.net - c.claimed);
            if take == 0 {
                continue;
            }
            let (cb, scam) = (self.reversals[r].chargeback.clone(), self.reversals[r].scam);
            self.charge(node, i, take, &cb, scam, epoch, balance, ev);
            self.reversals[r].left -= take;
            self.cashouts[i].claimed += take;
        }
    }

    /// What the reserve has free to pay with: the account, less what the
    /// ramp owes.
    pub fn free_reserve(&self, node: &Node, rails: &impl Rails, epoch: u32) -> Result<i64, String> {
        Ok(rails.balance()? - self.obligations(node, epoch))
    }

    /// Take a business's payment for a cash-out: retire the credit (the
    /// town's fee to the treasury), and charge it whatever chargebacks
    /// claim of the coin. The rest is paid out as the business's allowance
    /// allows.
    pub fn take_cashout(&mut self, node: &mut Node, rails: &impl Rails, rec: &Record, epoch: u32) -> Result<(Ack, Vec<CardEvent>), String> {
        let to = match &rec.op {
            Op::Transfer { to, .. } => to.clone(),
            Op::Split { parts, .. } => parts.first().ok_or("an empty split")?.1.clone(),
            _ => return Err("not a payment".into()),
        };
        let i = self.cashouts.iter().position(|c| c.invoice.to == to && c.state.is_none()).ok_or("no cash-out waiting on that payment")?;
        let ack = node.take_payment(rec)?;
        let state = rec.output(0);
        let rest = node.settle_withdrawal(&self.info, &state)?;
        let balance = rails.balance()?;
        let c = &mut self.cashouts[i];
        c.state = Some(state);
        c.net = rest;
        c.due = rest;
        let business = c.business;
        let b = self.businesses.get_mut(&business).unwrap();
        b.volume.push((epoch, rest));
        b.fees.push((epoch, self.cashouts[i].amount - rest));
        let mut ev = vec![];
        self.collect(node, i, epoch, balance, &mut ev);
        self.save()?;
        Ok((ack, ev))
    }

    /// A business claims for a coin a double spend left it holding: the
    /// other payment from the same state reached the ramp first, so no one
    /// will take it. The coin must come, through the records given, from a
    /// payment the ramp holds evidence of: two payments from one state. The
    /// card whose credit that state was is charged for it, for the
    /// business, and barred from topping up again; if it declines, what it
    /// owes waits for its next top-up.
    pub fn claim_double_spend(&mut self, node: &mut Node, rails: &mut impl Rails, claim: &SpendClaim) -> Result<Vec<CardEvent>, String> {
        let bytes = spend_claim_bytes(&self.info.schema, &claim.coin);
        let business = self.signer(node, &claim.trade, &bytes)?;
        if !self.businesses.contains_key(&business) {
            return Err("not a registered business".into());
        }
        if !node.view.scheme().verify(&claim.holder.key, &bytes, None, &claim.holder.sig) {
            return Err("not signed by the coin's holder".into());
        }
        if self.spends.claimed.contains(&claim.coin) {
            return Err("that coin was already claimed for".into());
        }
        for r in &claim.records {
            let _ = node.view.apply(r);
        }
        // Back from the coin, through the records given, to the payment
        // that spent a state already spent in the ramp's view.
        let mut made: BTreeMap<Hash, (&Record, pave_kernel::Credential, Option<u64>)> = BTreeMap::new();
        for r in &claim.records {
            match &r.op {
                Op::Transfer { to, .. } => {
                    made.insert(r.output(0), (r, to.clone(), None));
                }
                Op::Split { parts, .. } => {
                    for (i, (a, to)) in parts.iter().enumerate() {
                        made.insert(r.output(i as u32), (r, to.clone(), Some(*a)));
                    }
                }
                _ => {}
            }
        }
        let (_, holder, mut value) = made.get(&claim.coin).cloned().ok_or("the coin isn't in the records given")?;
        if holder != claim.holder.key {
            return Err("not signed by the coin's holder".into());
        }
        let twice: BTreeSet<Hash> = node.view.evidence().map(|e| e.basename).collect();
        let mut at = claim.coin;
        let spent = loop {
            let (rec, _, _) = made.get(&at).ok_or("the coin doesn't come from a double spend the ramp knows of")?;
            let from = *rec.op.consumes().first().ok_or("not a payment")?;
            if twice.contains(&from) && node.view.creator(&rec.output(0)).map(|r| r.id()) != Some(rec.id()) {
                break from;
            }
            at = from;
            if value.is_none() {
                value = made.get(&at).and_then(|m| m.2);
            }
        };
        let (_, worth) = node.traced(&spent, &BTreeMap::new());
        let amount = value.unwrap_or(worth).min(worth);
        // Whose card credit the state spent twice was.
        let mut shares: Vec<(String, u64)> = vec![];
        for c in rails.captures()? {
            if let Some(root) = self.credited(node, rails, &c.id)? {
                let v = node.traced(&root, &BTreeMap::new()).1;
                let s = node.traced(&spent, &BTreeMap::from([(root, v)])).0;
                if s > 0 {
                    shares.push((c.card.clone(), s));
                }
            }
        }
        let total: u64 = shares.iter().map(|(_, s)| s).sum();
        if total == 0 {
            return Err("that state wasn't card credit".into());
        }
        let mut parts: Vec<(String, u64)> = shares.iter().map(|(c, s)| (c.clone(), (amount as u128 * *s as u128 / total as u128) as u64)).collect();
        parts[0].1 += amount - parts.iter().map(|(_, a)| a).sum::<u64>();
        let mut ev = vec![];
        for (card, part) in parts.into_iter().filter(|(_, a)| *a > 0) {
            self.spends.barred.insert(card.clone());
            match rails.charge(&card, part, &format!("pave double spend {:?}", claim.coin))? {
                Some(id) => {
                    self.spends.charges.insert(id);
                    self.businesses.get_mut(&business).unwrap().refund += part;
                    ev.push(CardEvent::CardCharged { card, business, amount: part });
                }
                None => {
                    self.spends.debts.push(Debt { card: card.clone(), business, left: part });
                    ev.push(CardEvent::CardOwes { card, business, amount: part });
                }
            }
        }
        self.spends.claimed.insert(claim.coin);
        self.save()?;
        Ok(ev)
    }

    /// Top-ups from barred cards since they were barred: each pays what
    /// its card owes, and the rest goes back to it. None of it is credited.
    fn refuse_barred(&mut self, node: &Node, rails: &mut impl Rails) -> Result<Vec<CardEvent>, String> {
        let mut ev = vec![];
        if self.spends.barred.is_empty() {
            return Ok(ev);
        }
        let credited = node.ramp_credits(&self.info.schema);
        for c in rails.captures()? {
            if !self.spends.barred.contains(&c.card) || self.spends.refused.contains(&c.id) || credited.contains_key(&deposit_receipt(&self.deposit(&c))) {
                continue;
            }
            let mut left = c.amount;
            for d in self.spends.debts.iter_mut().filter(|d| d.card == c.card && d.left > 0) {
                let take = d.left.min(left);
                d.left -= take;
                left -= take;
                if let Some(b) = self.businesses.get_mut(&d.business) {
                    b.refund += take;
                }
            }
            if left > 0 {
                rails.refund(&c.id, left)?;
            }
            self.spends.refused.insert(c.id.clone());
            ev.push(CardEvent::Refused { capture: c.id, paid: c.amount - left, returned: left });
        }
        if !ev.is_empty() {
            self.save()?;
        }
        Ok(ev)
    }

    /// A holder asks to swap a coin of `amount`: an invoice to pay it to.
    /// For a coin too many hops from its mint to pass on, as a wallet's
    /// change gets after a few payments.
    pub fn swap_invoice(&mut self, node: &mut Node, amount: u64) -> Result<Invoice, String> {
        let inv = node.invoice_in(self.info.schema, amount, hash_of("pave/ramp/swap-invoice/v1", &amount))?;
        self.swaps.push((inv.to.clone(), amount));
        self.save()?;
        Ok(inv)
    }

    /// Whether the ramp would swap the coin at `state`, held by `holder`:
    /// asked before the holder signs it to a swap invoice, as the town's
    /// swapper answers at its quote. A coin a respend limit binds isn't
    /// reissued fresh, or the swap would wash the limit off: a merchant's
    /// large takings go out by cash-out.
    pub fn swap_check(&self, node: &Node, state: &Hash, holder: &pave_kernel::Credential) -> Result<(), String> {
        if pave_protocol::accept::respend_breach(&node.view, &node.know, state, holder).is_some() {
            return Err("a merchant's takings over its respend limit go out by cash-out, not a swap".into());
        }
        Ok(())
    }

    /// Recover a lost wallet's credit of this ramp, under its delegate's
    /// claim, from the ramp's float (board/src/recovery.rs): its dead coins
    /// registered with this ramp are paid afresh. The coins are published
    /// in the node's recovery record, which the float's audit checks.
    pub fn recover(&self, node: &mut Node, claim: &pave_board::recovery::Claim) -> Result<Record, String> {
        node.recover_in(claim, &self.info.schema, self.info.float)
    }

    /// Take a coin paid to a swap invoice: retire it and reissue its worth
    /// to `to`, fresh. Any chargeback's claim on the old coin moves to the
    /// new one, so a swap washes nothing off. Credit past its hard expiry is
    /// refused when it's paid, like any expired coin: it's dead.
    pub fn swap(&mut self, node: &mut Node, rec: &Record, to: pave_kernel::Credential) -> Result<(Ack, Record), String> {
        let payee = match &rec.op {
            Op::Transfer { to, .. } => to.clone(),
            Op::Split { parts, .. } => parts.first().ok_or("an empty split")?.1.clone(),
            _ => return Err("not a payment".into()),
        };
        let k = self.swaps.iter().position(|(c, _)| *c == payee).ok_or("no swap waiting on that payment")?;
        // Checked again here, for a wallet that didn't ask first.
        let old = rec.op.consumes().first().copied().ok_or("not a payment")?;
        self.swap_check(node, &old, &rec.signer)?;
        let (_, amount) = self.swaps.remove(k);
        let ack = node.take_payment(rec)?;
        let state = rec.output(0);
        node.retire_paid(&self.info, &state)?;
        self.swapped.push(state);
        let new = node.reissue_ramp_credit(&self.info, amount, to, &state)?;
        for r in 0..self.reversals.len() {
            let (source, total, left) = (self.reversals[r].source, self.reversals[r].amount, self.reversals[r].left);
            let carried = node.traced(&state, &BTreeMap::from([(source, total)])).0.min(left);
            if carried > 0 {
                self.reversals[r].left -= carried;
                let (chargeback, scam) = (self.reversals[r].chargeback.clone(), self.reversals[r].scam);
                self.reversals.push(Reversal { chargeback, source: new.output(0), amount: carried, left: carried, scam });
            }
        }
        self.save()?;
        Ok((ack, new))
    }

    /// What a business may still be paid in `epoch`: the terms' allowance,
    /// twice its average over the trailing epochs, or its bond, whichever
    /// is most, less what it's been paid this epoch. Nothing while a new
    /// account waits.
    pub fn allowance(&self, business: &Hash, epoch: u32) -> u64 {
        let Some(b) = self.businesses.get(business) else { return 0 };
        if epoch < b.since + self.terms.new_account_hold {
            return 0;
        }
        let t = self.terms.trailing.max(1);
        let recent: u64 = b.paid.iter().filter(|(e, _)| *e < epoch && *e + t >= epoch).map(|(_, v)| v).sum();
        let now: u64 = b.paid.iter().filter(|(e, _)| *e == epoch).map(|(_, v)| v).sum();
        (2 * recent / t as u64).max(self.terms.allowance).max(b.bond).saturating_sub(now)
    }

    /// Pay out refunds, then what's due, oldest first, within each
    /// business's allowance, after netting what it owes.
    pub fn release(&mut self, rails: &mut impl Rails, epoch: u32) -> Result<Vec<CardEvent>, String> {
        let mut ev = vec![];
        for (id, b) in self.businesses.iter_mut() {
            let r = std::mem::take(&mut b.refund);
            if r > 0 {
                rails.payout(&b.account, r, "pave refund")?;
                ev.push(CardEvent::PaidOut { business: *id, amount: r });
            }
        }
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
    pub fn name_payment(&mut self, node: &Node, rails: &impl Rails, chargeback: &str, payment: &Hash, epoch: u32) -> Result<(), String> {
        let cb = rails.chargebacks()?.into_iter().find(|c| c.id == chargeback).ok_or("no such chargeback")?;
        let root = self.credited(node, rails, &cb.payment)?.ok_or("that top-up wasn't credited")?;
        if node.traced(payment, &BTreeMap::from([(root, u64::MAX)])).0 == 0 {
            return Err("that payment wasn't made from the charged-back top-up".into());
        }
        let case = self.case(&cb);
        self.cases[case].named = Some((*payment, epoch));
        self.save()
    }

    /// A business contests an open chargeback, signed with its trade key:
    /// its evidence goes to the provider. If the chargeback is lost anyway,
    /// it may dispute its share.
    pub fn contest(&mut self, node: &Node, rails: &mut impl Rails, t: &Trade, chargeback: &str, evidence: &[u8]) -> Result<(), String> {
        let business = self.signer(node, t, &contest_bytes(&self.info.schema, chargeback, evidence))?;
        if !self.businesses.contains_key(&business) {
            return Err("not a registered business".into());
        }
        let cb = rails.chargebacks()?.into_iter().find(|c| c.id == chargeback).ok_or("no such chargeback")?;
        if cb.decision != Decision::Open {
            return Err("the chargeback is already decided".into());
        }
        rails.respond(chargeback, evidence)?;
        let i = self.case(&cb);
        if !self.cases[i].contested.contains(&business) {
            self.cases[i].contested.push(business);
        }
        self.save()
    }

    fn case(&mut self, cb: &Chargeback) -> usize {
        match self.cases.iter().position(|c| c.chargeback == cb.id) {
            Some(i) => i,
            None => {
                self.cases.push(Case { chargeback: cb.id.clone(), capture: cb.payment.clone(), amount: cb.amount, named: None, contested: vec![], done: false });
                self.cases.len() - 1
            }
        }
    }

    /// Reverse up to `amount` of what descends from `source`, charging it
    /// first to cash-outs already taken. What's left is collected from
    /// cash-outs to come.
    #[allow(clippy::too_many_arguments)]
    fn reverse(&mut self, node: &Node, chargeback: &str, source: Hash, amount: u64, scam: bool, epoch: u32, balance: i64, ev: &mut Vec<CardEvent>) {
        ev.push(CardEvent::Reversed { chargeback: chargeback.into(), source, amount, scam });
        self.reversals.push(Reversal { chargeback: chargeback.into(), source, amount, left: amount, scam });
        let r = self.reversals.len() - 1;
        for i in 0..self.cashouts.len() {
            let Some(s) = self.cashouts[i].state else { continue };
            let c = &self.cashouts[i];
            let take = node.traced(&s, &BTreeMap::from([(source, amount)])).0.min(self.reversals[r].left).min(c.net - c.claimed);
            if take == 0 {
                continue;
            }
            self.charge(node, i, take, chargeback, scam, epoch, balance, ev);
            self.reversals[r].left -= take;
            self.cashouts[i].claimed += take;
        }
    }

    /// The refills of the ramp's float whose credit is past its hard expiry
    /// at `epoch`, counted from the ticket each was minted under, as every
    /// hop's is: none of it can be spent, so what wasn't cashed out never
    /// will be.
    pub fn expired(&self, node: &Node, epoch: u32) -> Vec<(Hash, u64)> {
        let Some(hard) = node.view.schema(&self.info.schema).and_then(|s| s.hard_expiry) else { return vec![] };
        node.ramp_mints(&self.info.schema)
            .into_iter()
            .filter(|(_, _, to)| node.know.tickets.get(to).is_some_and(|t| epoch >= t.ticket.epoch.saturating_add(hard)))
            .map(|(m, a, _)| (m, a))
            .collect()
    }

    /// What's still outstanding of the dead refills `dead`: what each paid
    /// out, less what has come back since, cashed out or swapped. What
    /// never left the float (still there, or retired from it) was never
    /// outstanding.
    fn dead_credit(&self, node: &Node, dead: &[(Hash, u64)]) -> u64 {
        let left: Vec<Hash> = self.cashouts.iter().filter_map(|c| c.state).chain(self.swapped.iter().copied()).chain(node.float_unpaid(&self.info.schema)).collect();
        let back = |m: &Hash, a: u64| -> u64 { left.iter().map(|s| node.traced(s, &BTreeMap::from([(*m, a)])).0).sum() };
        dead.iter().map(|(m, a)| a.saturating_sub(back(m, *a))).sum()
    }

    /// What the ramp owes at `epoch`: credit outstanding that's still live
    /// and that no reversal claims, cash-outs due, refunds, and bonds it
    /// holds. Expired credit isn't owed: its backing is the reserve's.
    /// What businesses owe isn't counted against it until it's netted: a
    /// shop that took a scam's money and left may never pay.
    pub fn obligations(&self, node: &Node, epoch: u32) -> i64 {
        let outstanding = node.ramp_ledger(&self.info.schema).outstanding() as i64;
        let dead = self.expired(node, epoch);
        let under = |s: &Hash| dead.iter().any(|(m, _)| node.traced(s, &BTreeMap::from([(*m, u64::MAX)])).0 > 0);
        let expired = self.dead_credit(node, &dead);
        let claimed: u64 = self.reversals.iter().filter(|r| !under(&r.source)).map(|r| r.left).sum();
        let due: u64 = self.cashouts.iter().map(|c| c.due).sum();
        let held: u64 = self.businesses.values().map(|b| b.bond + b.refund).sum();
        outstanding - expired as i64 - claimed as i64 + due as i64 + held as i64
    }

    /// The reserve's target at `epoch`: a share of the live credit, or what
    /// it paid out over the hold, whichever is more.
    pub fn reserve_target(&self, node: &Node, epoch: u32) -> u64 {
        let live = node.ramp_ledger(&self.info.schema).outstanding().saturating_sub(self.dead_credit(node, &self.expired(node, epoch)));
        let share = live * self.terms.reserve_target_bps as u64 / 10_000;
        share.max(Business::trailing(&self.losses, epoch, self.terms.hold_epochs.max(1)))
    }

    /// A patronage refund, if one is due: what the reserve has free beyond
    /// its target goes back to the businesses, each by the cash-out fees it
    /// paid since the last, and at most those fees: it returns what they
    /// overpaid. Anything beyond stays in the reserve, for the town to vote
    /// on (lower fees, say).
    pub fn patronage(&mut self, node: &Node, rails: &mut impl Rails, epoch: u32) -> Result<Vec<CardEvent>, String> {
        if self.terms.refund_period == 0 || epoch < self.last_refund + self.terms.refund_period {
            return Ok(vec![]);
        }
        let since = self.last_refund;
        self.last_refund = epoch;
        // What the town's funders put in is first-loss money, theirs, and
        // never refunded to businesses: what's over is beyond it too.
        let funded: u64 = self.funded.values().sum();
        let surplus = (self.free_reserve(node, rails, epoch)? - self.reserve_target(node, epoch) as i64 - funded as i64).max(0) as u64;
        let fees: Vec<(Hash, u64)> = self.businesses.iter().map(|(id, b)| (*id, b.fees.iter().filter(|(e, _)| *e >= since && *e < epoch).map(|(_, f)| f).sum())).filter(|(_, f)| *f > 0).collect();
        let total: u64 = fees.iter().map(|(_, f)| f).sum();
        let mut ev = vec![];
        if surplus > 0 && total > 0 {
            for (id, f) in fees {
                let share = ((surplus as u128 * f as u128 / total as u128) as u64).min(f);
                if share > 0 {
                    let account = self.businesses[&id].account.clone();
                    rails.payout(&account, share, "pave patronage refund")?;
                    ev.push(CardEvent::Patronage { business: id, amount: share });
                }
            }
        }
        self.save()?;
        Ok(ev)
    }

    /// Whether disputes on `subject` have settled, and how: `None` while
    /// one is being decided, `Some(None)` if there's none or it decided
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

    /// Follow chargebacks. Answer each with the ramp's records. Once one is
    /// lost (and any dispute the cardholder filed about a payment has
    /// settled), reverse it: a payment ruled a scam is its business's to
    /// pay; the rest is traced through the top-up to whoever it reached.
    /// Then settle disputes businesses filed about their shares.
    pub fn follow(&mut self, node: &Node, rails: &mut impl Rails, disputes: &BTreeMap<Hash, Dispute>, epoch: u32) -> Result<Vec<CardEvent>, String> {
        let mut ev = vec![];
        // What's free of the reserve is the account less what the ramp owes,
        // reckoned afresh at each charge: a chargeback's claim comes off what
        // the ramp owes once it's made, and the share of a top-up that was
        // never credit is never claimed, so the reserve pays it.
        let balance = rails.balance()?;
        for cb in rails.chargebacks()? {
            let fresh = !self.cases.iter().any(|c| c.chargeback == cb.id);
            let i = self.case(&cb);
            if fresh {
                let credit = self.credited(node, rails, &cb.payment)?;
                // A checkout top-up names its purchase: the payment it made
                // is the one in dispute, from when the chargeback opened.
                let at_checkout = rails.captures()?.into_iter().any(|c| c.id == cb.payment && self.purchases.contains_key(&Hash(c.reference)));
                if let (true, Some(p)) = (at_checkout, credit) {
                    self.cases[i].named = Some((p, epoch));
                }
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
            // The ramp's own charge for a double spend, charged back: it
            // was never credit, and the reserve pays it.
            if self.spends.charges.contains(&cb.payment) {
                ev.push(CardEvent::FromReserve { chargeback: cb.id.clone(), amount: cb.amount });
                self.losses.push((epoch, cb.amount));
                self.cases[i].done = true;
                continue;
            }
            // Lost: the cardholder has the money back. A payment it named
            // waits for its dispute, for a while.
            let mut ruled_scam = None;
            if let Some((p, at)) = self.cases[i].named {
                let subject = chargeback_subject(&cb.id, &p);
                if !disputes.values().any(|d| d.subject == subject) && epoch < at + self.terms.dispute_window {
                    continue;
                }
                match Self::ruling(disputes, &subject, epoch) {
                    None => continue,
                    Some(Some(Answer::Yes)) => ruled_scam = Some(p),
                    Some(_) => {}
                }
            }
            let mut scam = 0;
            if let Some(p) = ruled_scam {
                scam = cb.amount.min(node.traced(&p, &BTreeMap::new()).1);
                self.reverse(node, &cb.id, p, scam, true, epoch, balance, &mut ev);
            }
            // The rest is traced from the depositor's credit, as far as it
            // holds: the share kept back as reserve and the town's fee were
            // never the depositor's to spend, and the reserve pays them.
            let root = self.credited(node, rails, &cb.payment)?.ok_or("a chargeback on a top-up that wasn't credited")?;
            let spread = (cb.amount - scam).min(node.traced(&root, &BTreeMap::new()).1);
            if spread > 0 {
                self.reverse(node, &cb.id, root, spread, false, epoch, balance, &mut ev);
            }
            if cb.amount - scam > spread {
                ev.push(CardEvent::FromReserve { chargeback: cb.id.clone(), amount: cb.amount - scam - spread });
                self.losses.push((epoch, cb.amount - scam - spread));
            }
            self.cases[i].done = true;
        }
        // A business that contested may dispute its share: ruled for it,
        // the reserve takes it on, as far as the reserve has free.
        for k in 0..self.shares.len() {
            let s = self.shares[k].clone();
            if s.resolved || !self.cases.iter().any(|c| c.chargeback == s.chargeback && c.contested.contains(&s.business)) {
                continue;
            }
            let subject = share_subject(&s.chargeback, &s.business);
            if !disputes.values().any(|d| d.subject == subject) {
                continue;
            }
            match Self::ruling(disputes, &subject, epoch) {
                None => continue,
                Some(Some(Answer::Yes)) => {
                    // What it owes is forgiven; what it paid comes back as
                    // far as the reserve is free to pay it.
                    let b = self.businesses.get_mut(&s.business).unwrap();
                    let cancel = s.owed.min(b.owed);
                    b.owed -= cancel;
                    let cash = (s.paid() - cancel).min((balance - self.obligations(node, epoch)).max(0) as u64);
                    if cash > 0 {
                        self.losses.push((epoch, cash));
                    }
                    let b = self.businesses.get_mut(&s.business).unwrap();
                    let bond = cash.min(s.bonded);
                    b.bond += bond;
                    b.refund += cash - bond;
                    ev.push(CardEvent::Refunded { business: s.business, amount: cancel + cash });
                }
                Some(_) => {}
            }
            self.shares[k].resolved = true;
        }
        self.save()?;
        Ok(ev)
    }

    /// One round: put in force what the board resolved, credit top-ups,
    /// take bonds, follow chargebacks, pay out, and refund what the reserve
    /// holds beyond its target when that's due.
    pub fn tick(&mut self, node: &mut Node, rails: &mut impl Rails, disputes: &BTreeMap<Hash, Dispute>, epoch: u32) -> Result<Vec<CardEvent>, String> {
        let mut ev = self.in_force(epoch)?;
        ev.extend(self.refuse_barred(node, rails)?);
        ev.extend(self.purchase(node, rails, epoch)?);
        ev.extend(self.scan(node, &*rails, epoch)?.iter().map(|r| CardEvent::Credited(r.id())));
        ev.extend(self.bonds(rails, epoch)?);
        ev.extend(self.follow(node, rails, disputes, epoch)?);
        ev.extend(self.release(rails, epoch)?);
        ev.extend(self.patronage(node, rails, epoch)?);
        Ok(ev)
    }
}

/// A capture the ramp credited, with the provider's signature over it, and
/// what's needed to see which credit it backs: the reserve share kept back
/// when it was credited, and a checkout top-up's claim.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Attestation {
    pub capture: Capture,
    pub sig: Vec<u8>,
    pub reserve_bps: u16,
    pub purchase: Option<PurchaseClaim>,
}

/// What an audit of a ramp's float found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Audit {
    /// Payments from the float that no attestation or retire record backs.
    pub unbacked: Vec<Hash>,
    /// Attestations whose signature doesn't check, or that don't match.
    pub bad: Vec<String>,
}

impl CardRamp {
    /// The attestations the ramp posts: one per capture it credited, signed
    /// by the provider.
    pub fn attestations(&self, node: &Node, rails: &impl Rails) -> Result<Vec<Attestation>, String> {
        let mut out = vec![];
        for c in rails.captures()? {
            if self.credited(node, rails, &c.id)?.is_none() {
                continue;
            }
            let sig = rails.attest(&c)?;
            let purchase = self.purchases.get(&Hash(c.reference)).cloned();
            out.push(Attestation { reserve_bps: self.terms.reserve_bps, capture: c, sig, purchase });
        }
        Ok(out)
    }
}

/// Anyone: audit a card ramp's float against its posted attestations and
/// recoveries. Every payment from the float must be backed: a top-up's
/// credit by a capture the provider signed, a checkout purchase by its
/// capture and claim, a swap by the retire of the coin it replaced, worth
/// as much, and a recovery by the dead coins it names, each still unspent,
/// past its hard expiry and the cooling-off, and named by no other.
/// Anything else, such as a stolen budget key paying itself, is unbacked.
pub fn audit(node: &Node, info: &RampInfo, provider: &bitcoin::secp256k1::PublicKey, attests: &[Attestation], recoveries: &[pave_board::recovery::Recovered]) -> Audit {
    let secp = bitcoin::secp256k1::Secp256k1::verification_only();
    let mut audit = Audit::default();
    // What each backed receipt may pay out.
    let mut backed: BTreeMap<Hash, u64> = BTreeMap::new();
    for a in attests {
        let msg = bitcoin::secp256k1::Message::from_digest(capture_bytes(&a.capture));
        let ok = bitcoin::secp256k1::ecdsa::Signature::from_der(&a.sig).is_ok_and(|s| secp.verify_ecdsa(&msg, &s, provider).is_ok());
        if !ok {
            audit.bad.push(a.capture.id.clone());
            continue;
        }
        let credit = a.capture.amount - a.capture.amount * a.reserve_bps as u64 / 10_000;
        match &a.purchase {
            Some(claim) if pave_board::ramp::purchase_commitment(&info.schema, claim) == Hash(a.capture.reference) => {
                backed.insert(claim.memo, credit);
            }
            Some(_) => audit.bad.push(a.capture.id.clone()),
            None => {
                let d = Deposit { id: a.capture.id.clone(), amount: credit, commitment: Hash(a.capture.reference), confirmations: 0 };
                backed.insert(deposit_receipt(&d), credit);
            }
        }
    }
    // Swaps: the retire of the coin each replaced.
    for r in node.view.records() {
        if let Op::Retire { state } = &r.op {
            if let Some(v) = retired_worth(node, state) {
                backed.insert(hash_of("pave/ramp/swap/v1", state), v);
            }
        }
    }
    // Recoveries: a lost wallet's dead credit, paid afresh to its new one.
    let now = node.epoch();
    let mut recovered: BTreeSet<Hash> = BTreeSet::new();
    for r in recoveries.iter().filter(|r| r.schema == info.schema) {
        let worth: Option<u64> = r
            .states
            .iter()
            .map(|s| {
                let c = node.view.coin(s).filter(|c| c.schema == info.schema)?;
                (now >= node.recoverable_at(s)? && recovered.insert(*s)).then_some(c.amount)
            })
            .sum();
        if let Some(v) = worth {
            backed.insert(pave_board::recovery::recovery_receipt(&r.binding, &r.states), v);
        }
    }
    let floats = node.float_states(&info.schema);
    // Each backing pays out once.
    let mut used: BTreeSet<Hash> = BTreeSet::new();
    for r in node.view.records() {
        let (from, receipt, paid) = match &r.op {
            Op::Split { state, parts, receipt } => {
                let to_float = parts.last().map(|(_, c)| c) == floats.get(state);
                let paid: u64 = parts.iter().take(parts.len() - to_float as usize).map(|(a, _)| a).sum();
                (*state, *receipt, paid)
            }
            Op::Transfer { state, receipt, .. } => (*state, *receipt, node.traced(state, &BTreeMap::new()).1),
            _ => continue,
        };
        if !floats.contains_key(&from) {
            continue;
        }
        match backed.get(&receipt) {
            Some(v) if paid <= *v && used.insert(receipt) => {}
            _ => audit.unbacked.push(r.id()),
        }
    }
    audit
}

/// What a retired coin was worth, if this view knows it. A swap's receipt
/// names the very state, so no other coin can stand in for it.
fn retired_worth(node: &Node, state: &Hash) -> Option<u64> {
    Some(node.traced(state, &BTreeMap::new()).1).filter(|v| *v > 0)
}
