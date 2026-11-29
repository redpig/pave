//! A pave ramp on Bitcoin (spec/ramps.md): deposits into a Taproot pool
//! become the ramp's own credit in a town, and that credit retired becomes
//! a payout from the pool, co-signed by the town's auditors.
//!
//! - [`pool`]: the pool's Taproot output (ramp and `k` of `n` co-signers,
//!   or the co-signers alone after a long timelock), its spends, and the
//!   `OP_RETURN` formats.
//! - [`chain`]: the [`chain::L1`] a ramp needs, and a chain with regtest's
//!   rules in memory that implements it.
//! - [`bitcoind`]: the same over a bitcoind's JSON-RPC, on regtest.
//! - [`Ramp`]: the ramp's side, over a pave wallet (`pave_board::ramp`).
//!   Its keys and state are sealed to disk, and what it has credited is
//!   read back from its own records. Payouts are batched, sized by fee
//!   rate, spend only final outputs, and are written down before they're
//!   broadcast; old pool outputs are moved back to the pool before the
//!   recovery leaf opens on them.
//! - [`Cosigner`]: an auditor's side. It signs a payout only after the
//!   challenge period, for withdrawals whose payments commit to those
//!   addresses and amounts, in the ramp's credit, with no double spend of
//!   the coins in its view, once each.
//! - [`Sweep`]: if the ramp is gone, the co-signers alone move the pool
//!   through its recovery leaf, once its outputs are past the timelock.
//! - [`auto`]: the ramp and its co-signers running on their own, a round
//!   per block.
//! - [`card`]: a ramp over card payments through a payment service
//!   provider, where chargebacks follow the money to whoever holds it.

pub mod auto;
pub mod bitcoind;
pub mod card;
pub mod chain;
pub mod pool;

use bitcoin::absolute::LockTime;
use bitcoin::key::{Keypair, Secp256k1, XOnlyPublicKey};
use bitcoin::secp256k1::{schnorr, SecretKey};
use bitcoin::transaction::Version;
use bitcoin::{
    Address, Amount, KnownHrp, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut,
    Txid, Witness,
};
use chain::{TxStatus, L1};
use pave_board::node::Node;
use pave_board::pay::{Ack, Invoice};
use pave_board::ramp::{deposit_receipt, withdraw_memo, Deposit, DepositClaim, Ledger, RampInfo};
use pave_board::vault::{Keystore, SoftwareKeystore};
use pave_kernel::hash::{hash_of, Hash};
use pave_kernel::{Op, Record};
use pool::Pool;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The hash an epoch's anchor carries: the town's tick head, the ramp's
/// ledger, and the town's trust bundle (the keys it trusts, as Briolette's
/// bridge anchors its key registry), or zeros before there is one.
pub fn anchor_hash(head: &Hash, ledger: &Ledger, bundle: Option<&Hash>) -> [u8; 32] {
    let bundle = bundle.copied().unwrap_or(Hash([0; 32]));
    hash_of(
        "pave/ramp/anchor/v3",
        &[
            head.0.as_slice(),
            &ledger.minted.to_be_bytes(),
            &ledger.retired.to_be_bytes(),
            &ledger.float.to_be_bytes(),
            bundle.0.as_slice(),
        ],
    )
    .0
}

fn regtest_spk(address: &str) -> Result<ScriptBuf, String> {
    Ok(address
        .parse::<Address<_>>()
        .map_err(|e| format!("{e}"))?
        .require_network(Network::Regtest)
        .map_err(|e| format!("{e}"))?
        .script_pubkey())
}

/// The least a Taproot output can carry and still relay.
pub const DUST: u64 = 330;

/// How many of `values`, taken in order, cover `need` with change of
/// none or at least dust: change under dust can't be an output, and the
/// pool must get back all it doesn't pay out.
pub fn select(values: &[u64], need: u64) -> Option<usize> {
    let mut have = 0;
    for (n, v) in std::iter::once(&0).chain(values).enumerate() {
        have += v;
        if have == need || have >= need + DUST {
            return Some(n);
        }
    }
    None
}

/// A ramp's terms: what the town posts beside its [`RampInfo`], and what
/// its co-signers hold it to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Terms {
    pub label: String,
    /// The most credit the town lets the ramp issue.
    pub budget: u64,
    /// The town's share of each deposit and withdrawal, in basis points.
    pub fee_bps: u16,
    /// Confirmations a deposit needs before it's credited, or before the
    /// pool spends it.
    pub min_conf: u32,
    /// Blocks a withdrawal waits, from when the ramp took its payment,
    /// before its payout is co-signed.
    pub challenge: u64,
    /// The pool's recovery timelock, in blocks.
    pub recovery: u16,
    /// How deep a pool output gets before the ramp moves it back to the
    /// pool, so the recovery leaf never opens while the ramp is there.
    pub refresh_at: u32,
    /// How many pool outputs the ramp lets build up before folding them into one.
    pub consolidate_at: usize,
    /// Sats per vbyte when the chain has no estimate.
    pub fee_rate: u64,
    /// What a refill of the ramp's float mints (board/src/float.rs): the
    /// most of its credit its online key holds at once.
    #[serde(default)]
    pub float: u64,
}

impl Terms {
    /// A 1% fee, three confirmations, six blocks to challenge, and the
    /// default recovery timelock, refreshed at three quarters of it.
    pub fn new(label: &str, budget: u64) -> Terms {
        Terms {
            label: label.into(),
            budget,
            fee_bps: 100,
            min_conf: 3,
            challenge: 6,
            recovery: pool::RECOVERY,
            refresh_at: pool::RECOVERY as u32 * 3 / 4,
            consolidate_at: 20,
            fee_rate: 2,
            float: 1_000_000,
        }
    }

    /// The same with a recovery timelock of `blocks`, refreshed at three quarters of it.
    pub fn with_recovery(mut self, blocks: u16) -> Terms {
        self.recovery = blocks;
        self.refresh_at = blocks as u32 * 3 / 4;
        self
    }
}

/// A withdrawal the ramp has invoiced.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Withdrawal {
    pub address: String,
    pub spk: ScriptBuf,
    pub amount: u64,
    pub nonce: [u8; 16],
    pub invoice: Invoice,
    /// The payment, once taken, and the chain height then.
    pub paid: Option<(Record, u64)>,
    /// The payout that carries it.
    pub done: Option<Txid>,
    /// Why the co-signers won't pay it out, if they won't.
    pub held: Option<String>,
}

/// One withdrawal in a payout, as a co-signer reviews it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Item {
    /// Its index among the ramp's withdrawals.
    pub withdrawal: usize,
    pub address: String,
    pub amount: u64,
    pub nonce: [u8; 16],
    pub payment: Record,
    /// The chain height when the ramp took the payment.
    pub paid_at: u64,
}

/// A payout for co-signers to review: withdrawal `i` paid by output `i`,
/// each its amount less the town's fee and an equal share of the miners'
/// fee, and any change back to the pool.
#[derive(Clone, Debug)]
pub struct Review {
    pub items: Vec<Item>,
    /// Each withdrawal's share of the miners' fee.
    pub miner_fee: u64,
    pub tx: Transaction,
    pub prevouts: Vec<TxOut>,
}

/// The ramp moving pool outputs back into the pool, as one output, before
/// the recovery leaf opens on them. The miners' fee comes from the ramp's
/// own fee output, so the pool keeps every sat.
#[derive(Clone, Debug)]
pub struct Refresh {
    pub tx: Transaction,
    pub prevouts: Vec<TxOut>,
}

/// What following the ramp's sent spends found.
#[derive(Clone, Debug, Default)]
pub struct Followed {
    pub confirmed: Vec<Txid>,
    /// Dropped by the chain, and sent again.
    pub again: Vec<Txid>,
    /// Refused by the chain now: their inputs went elsewhere.
    pub lost: Vec<(Txid, String)>,
}

/// A payout a co-signer signed, and its inputs.
type SignedPayout = (Txid, Vec<OutPoint>);

/// A pool spend the ramp has signed: written down before it's broadcast,
/// so a ramp that stops in between sends it again rather than another.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Sent {
    pub tx: Transaction,
    /// The withdrawals it pays out, if it's a payout.
    pub withdrawals: Vec<usize>,
    /// Whether the credit they paid has been settled.
    pub settled: bool,
}

#[derive(Serialize, Deserialize)]
struct SavedRamp {
    info: RampInfo,
    terms: Terms,
    key: [u8; 32],
    fee_key: [u8; 32],
    cosigners: Vec<XOnlyPublicKey>,
    threshold: usize,
    claims: Vec<(Hash, DepositClaim)>,
    withdrawals: Vec<Withdrawal>,
    sent: Vec<Sent>,
    own: Vec<Txid>,
    offered: Vec<OutPoint>,
}

fn keypair(secret: &[u8; 32]) -> Result<Keypair, String> {
    let sk = SecretKey::from_slice(secret).map_err(|e| e.to_string())?;
    Ok(Keypair::from_secret_key(&Secp256k1::new(), &sk))
}

fn random_key() -> Keypair {
    Keypair::new(&Secp256k1::new(), &mut bitcoin::secp256k1::rand::thread_rng())
}

/// The keystore for state at `path`: `<path>.vault`, the whole name kept,
/// so it can't be the same file as a wallet's beside it (a wallet at
/// `ramp` keeps `ramp.vault`; this at `ramp.state` keeps `ramp.state.vault`).
pub(crate) fn keystore(path: &Path) -> Result<SoftwareKeystore, String> {
    let mut p = path.as_os_str().to_owned();
    p.push(".state");
    SoftwareKeystore::for_state(Path::new(&p))
}

/// Seal `bytes` under `vault` and write them to `path`, as a wallet does.
pub(crate) fn write_sealed(vault: &mut dyn Keystore, path: &Path, bytes: &[u8]) -> Result<(), String> {
    let sealed = vault.seal(bytes)?;
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, sealed).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    vault.commit()
}

pub(crate) fn read_sealed(vault: &dyn Keystore, path: &Path) -> Result<Vec<u8>, String> {
    vault.open(&std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?)
}

pub struct Ramp {
    pub info: RampInfo,
    pub terms: Terms,
    pub pool: Pool,
    key: Keypair,
    fee_key: Keypair,
    claims: BTreeMap<Hash, DepositClaim>,
    pub withdrawals: Vec<Withdrawal>,
    /// Pool spends sent and not yet confirmed.
    pub sent: Vec<Sent>,
    /// The ramp's own pool spends: their change can be spent once confirmed.
    own: BTreeSet<Txid>,
    /// The inputs of the last payout offered to the co-signers and not yet
    /// sent. The next payout spends them first, so a co-signer who signed
    /// that one can sign the next: the two conflict.
    offered: Vec<OutPoint>,
    path: PathBuf,
    vault: std::sync::Mutex<Box<dyn Keystore>>,
}

impl Ramp {
    /// Set up a ramp: its keys and pool, and the town's budget for its
    /// credit, issued to `ramp_node`'s key. Its state is sealed at `path`.
    /// The threshold must be a majority of the co-signers, so two payouts
    /// of one withdrawal can't each find enough co-signers who haven't
    /// signed the other.
    pub fn open(
        town: &mut Node,
        ramp_node: &mut Node,
        terms: Terms,
        cosigners: Vec<XOnlyPublicKey>,
        threshold: usize,
        treasury: pave_kernel::Credential,
        path: &Path,
    ) -> Result<Ramp, String> {
        if 2 * threshold <= cosigners.len() {
            return Err("the threshold must be a majority of the co-signers".into());
        }
        if terms.refresh_at >= terms.recovery as u32 || terms.refresh_at < terms.min_conf {
            return Err("pool outputs must be refreshed after they're final and before the recovery timelock".into());
        }
        let (key, fee_key) = (random_key(), random_key());
        let pool = Pool::new(key.x_only_public_key().0, cosigners, threshold, terms.recovery)?;
        let holder = ramp_node.receive()?;
        // It retires what withdrawals pay it, so respend limits don't bind it.
        ramp_node.set_retires(true)?;
        let schema = town.issue_ramp_budget(&terms.label, terms.budget, holder.clone())?;
        let info = RampInfo {
            label: terms.label.clone(),
            schema,
            key: holder,
            fee_bps: terms.fee_bps,
            treasury,
            chain: "bitcoin-regtest".into(),
            pool: pool.address(KnownHrp::Regtest).to_string(),
            min_conf: terms.min_conf,
            float: terms.float,
        };
        let r = Ramp {
            info,
            terms,
            pool,
            key,
            fee_key,
            claims: BTreeMap::new(),
            withdrawals: vec![],
            sent: vec![],
            own: BTreeSet::new(),
            offered: vec![],
            path: path.into(),
            vault: std::sync::Mutex::new(Box::new(keystore(path)?)),
        };
        r.save()?;
        Ok(r)
    }

    /// The ramp as it was last saved at `path`.
    pub fn load(path: &Path) -> Result<Ramp, String> {
        let vault = keystore(path)?;
        let s: SavedRamp = ciborium::from_reader(read_sealed(&vault, path)?.as_slice()).map_err(|e| e.to_string())?;
        let key = keypair(&s.key)?;
        let pool = Pool::new(key.x_only_public_key().0, s.cosigners, s.threshold, s.terms.recovery)?;
        Ok(Ramp {
            info: s.info,
            terms: s.terms,
            pool,
            key,
            fee_key: keypair(&s.fee_key)?,
            claims: s.claims.into_iter().collect(),
            withdrawals: s.withdrawals,
            sent: s.sent,
            own: s.own.into_iter().collect(),
            offered: s.offered,
            path: path.into(),
            vault: std::sync::Mutex::new(Box::new(vault)),
        })
    }

    pub fn save(&self) -> Result<(), String> {
        let s = SavedRamp {
            info: self.info.clone(),
            terms: self.terms.clone(),
            key: self.key.secret_bytes(),
            fee_key: self.fee_key.secret_bytes(),
            cosigners: self.pool.cosigners.clone(),
            threshold: self.pool.threshold,
            claims: self.claims.iter().map(|(h, c)| (*h, c.clone())).collect(),
            withdrawals: self.withdrawals.clone(),
            sent: self.sent.clone(),
            own: self.own.iter().copied().collect(),
            offered: self.offered.clone(),
        };
        write_sealed(&mut **self.vault.lock().unwrap(), &self.path, &pave_kernel::hash::encode(&s))
    }

    /// A depositor hands over the claim its deposit's commitment names.
    pub fn claim(&mut self, commitment: Hash, claim: DepositClaim) -> Result<(), String> {
        self.claims.insert(commitment, claim);
        self.save()
    }

    /// Credit every confirmed deposit with a claim, once each. What's been
    /// credited is read from the ramp's own records, so a ramp that
    /// restarts, or loses this state, doesn't credit a deposit again.
    pub fn scan(&mut self, node: &mut Node, chain: &impl L1) -> Result<Vec<Record>, String> {
        let mut credited: BTreeSet<Hash> = node.ramp_credits(&self.info.schema).into_keys().collect();
        let mut out = vec![];
        for d in chain.deposits(&self.pool.script_pubkey())? {
            if d.confirmations < self.info.min_conf {
                continue;
            }
            let Some(claim) = self.claims.get(&Hash(d.commitment)) else {
                continue;
            };
            let dep = Deposit {
                id: format!("{}:{}", d.outpoint.txid, d.outpoint.vout),
                amount: d.sats,
                commitment: Hash(d.commitment),
                // The receipt names the deposit, not how deep it was when credited.
                confirmations: d.confirmations,
            };
            if !credited.insert(deposit_receipt(&dep)) {
                continue;
            }
            out.push(node.credit_deposit(&self.info, &dep, claim)?);
        }
        Ok(out)
    }

    /// The fee rate payouts use: the chain's estimate, or the terms'.
    pub fn fee_rate(&self, chain: &impl L1) -> Result<u64, String> {
        Ok(chain.fee_rate()?.unwrap_or(self.terms.fee_rate).max(1))
    }

    /// The miners' fee a withdrawal to `spk` pays at today's rate, paid out
    /// alone from one pool output with change: the most it pays, since a
    /// batch shares the rest of the transaction.
    pub fn miner_fee_alone(&self, chain: &impl L1, spk: &ScriptBuf) -> Result<u64, String> {
        let input = TxIn { previous_output: OutPoint::null(), script_sig: ScriptBuf::new(), sequence: Sequence::ENABLE_RBF_NO_LOCKTIME, witness: Witness::new() };
        let output = vec![TxOut { value: Amount::ZERO, script_pubkey: spk.clone() }, TxOut { value: Amount::ZERO, script_pubkey: self.pool.script_pubkey() }];
        let tx = Transaction { version: Version::TWO, lock_time: LockTime::ZERO, input: vec![input], output };
        let prev = TxOut { value: Amount::ZERO, script_pubkey: self.pool.script_pubkey() };
        Ok(self.fee_rate(chain)? * self.pool.max_vsize(&tx, &[prev]))
    }

    /// What a withdrawal of `amount` to `address` would send at most today:
    /// less the town's fee and the miners'.
    pub fn quote(&self, chain: &impl L1, address: &str, amount: u64) -> Result<u64, String> {
        let spk = regtest_spk(address)?;
        Ok(amount.saturating_sub(self.info.fee(amount)).saturating_sub(self.miner_fee_alone(chain, &spk)?))
    }

    /// Invoice a withdrawal of `amount` to a regtest `address`.
    pub fn request_withdrawal(
        &mut self,
        node: &mut Node,
        chain: &impl L1,
        address: &str,
        amount: u64,
    ) -> Result<Invoice, String> {
        let spk = regtest_spk(address)?;
        if self.quote(chain, address, amount)? < DUST {
            return Err("too small to pay out at today's fee rate".into());
        }
        let (invoice, nonce) = node.withdraw_invoice(&self.info, address, amount)?;
        self.withdrawals.push(Withdrawal {
            address: address.into(),
            spk,
            amount,
            nonce,
            invoice: invoice.clone(),
            paid: None,
            done: None,
            held: None,
        });
        self.save()?;
        Ok(invoice)
    }

    /// Take the payment for a withdrawal. The invoice is in this ramp's
    /// credit, so the wallet refuses payment in any other.
    pub fn take_payment(
        &mut self,
        node: &mut Node,
        rec: &Record,
        height: u64,
    ) -> Result<Ack, String> {
        let to = match &rec.op {
            Op::Transfer { to, .. } => to.clone(),
            Op::Split { parts, .. } => parts.first().ok_or("an empty split")?.1.clone(),
            _ => return Err("not a payment".into()),
        };
        let i = self
            .withdrawals
            .iter()
            .position(|w| w.invoice.to == to && w.paid.is_none())
            .ok_or("no withdrawal waiting on that payment")?;
        let ack = node.take_payment(rec)?;
        self.withdrawals[i].paid = Some((rec.clone(), height));
        self.save()?;
        Ok(ack)
    }

    /// Pool outputs the ramp can spend: final ones (`min_conf` deep, so a
    /// reorg can't take a deposit out from under a payout), or the change
    /// of its own pool spends once confirmed. Each with its depth: those
    /// last offered for a payout first, then the largest.
    pub fn spendable(&self, chain: &impl L1) -> Result<Vec<(OutPoint, TxOut, u32)>, String> {
        let mut u: Vec<_> = chain
            .utxos(&self.pool.script_pubkey())?
            .into_iter()
            .filter(|(op, _, conf)| *conf >= self.terms.min_conf || self.own.contains(&op.txid))
            .collect();
        u.sort_by_key(|(op, o, _)| (!self.offered.contains(op), std::cmp::Reverse(o.value), *op));
        Ok(u)
    }

    /// A payout of these withdrawals, with each one's share of the miners'
    /// fee, whatever it leaves them.
    fn build(&self, chain: &impl L1, which: &[usize]) -> Result<Review, String> {
        let items = which
            .iter()
            .map(|&i| {
                let w = &self.withdrawals[i];
                let (payment, paid_at) = w.paid.clone().ok_or("not paid yet")?;
                Ok(Item { withdrawal: i, address: w.address.clone(), amount: w.amount, nonce: w.nonce, payment, paid_at })
            })
            .collect::<Result<Vec<_>, String>>()?;
        if items.is_empty() {
            return Err("no withdrawals to pay out".into());
        }
        // The pool pays out exactly what is retired: each amount less the town's fee.
        let need: u64 = items.iter().map(|it| it.amount - self.info.fee(it.amount)).sum();
        let utxos = self.spendable(chain)?;
        let take = select(&utxos.iter().map(|(_, o, _)| o.value.to_sat()).collect::<Vec<_>>(), need).ok_or("the pool can't cover it")?;
        let (input, prevouts): (Vec<TxIn>, Vec<TxOut>) = utxos
            .into_iter()
            .take(take)
            .map(|(op, o, _)| (TxIn { previous_output: op, script_sig: ScriptBuf::new(), sequence: Sequence::ENABLE_RBF_NO_LOCKTIME, witness: Witness::new() }, o))
            .unzip();
        let have: u64 = prevouts.iter().map(|o| o.value.to_sat()).sum();
        let mut output: Vec<TxOut> = which.iter().map(|&i| TxOut { value: Amount::ZERO, script_pubkey: self.withdrawals[i].spk.clone() }).collect();
        if have > need {
            output.push(TxOut { value: Amount::from_sat(have - need), script_pubkey: self.pool.script_pubkey() });
        }
        let mut tx = Transaction { version: Version::TWO, lock_time: LockTime::ZERO, input, output };
        let miner_fee = (self.fee_rate(chain)? * self.pool.max_vsize(&tx, &prevouts)).div_ceil(items.len() as u64);
        for (o, it) in tx.output.iter_mut().zip(&items) {
            o.value = Amount::from_sat((it.amount - self.info.fee(it.amount)).saturating_sub(miner_fee));
        }
        Ok(Review { items, miner_fee, tx, prevouts })
    }

    /// The unsigned payout of withdrawals `which`, whether or not their
    /// challenge period has passed: the co-signers check that.
    pub fn payout_for(&self, chain: &impl L1, which: &[usize]) -> Result<Review, String> {
        let r = self.build(chain, which)?;
        if let Some(i) = r.tx.output.iter().zip(&r.items).position(|(o, _)| o.value.to_sat() < DUST) {
            return Err(format!("withdrawal {} would be left under dust by the miners' fee", r.items[i].withdrawal));
        }
        Ok(r)
    }

    /// One payout of every withdrawal ready at `height`: paid, past its
    /// challenge period, not held and not paid out. One the miners' fee
    /// would leave under dust waits for a lower fee.
    pub fn payout(&self, chain: &impl L1, height: u64) -> Result<Option<Review>, String> {
        let mut ready: Vec<usize> = self
            .withdrawals
            .iter()
            .enumerate()
            .filter(|(_, w)| w.done.is_none() && w.held.is_none() && w.paid.as_ref().is_some_and(|(_, at)| height >= at + self.terms.challenge))
            .map(|(i, _)| i)
            .collect();
        while !ready.is_empty() {
            let r = self.build(chain, &ready)?;
            let small: Vec<usize> = r.tx.output.iter().zip(&r.items).filter(|(o, _)| o.value.to_sat() < DUST).map(|(_, it)| it.withdrawal).collect();
            if small.is_empty() {
                return Ok(Some(r));
            }
            ready.retain(|i| !small.contains(i));
        }
        Ok(None)
    }

    /// Note a payout as offered to the co-signers, so the next one spends
    /// its inputs first.
    pub fn offer(&mut self, r: &Review) -> Result<(), String> {
        self.offered = r.tx.input.iter().map(|i| i.previous_output).collect();
        self.save()
    }

    /// The ramp's signature on each input of a pool spend: every pool input
    /// by the co-signed leaf.
    pub fn sign(&self, tx: &Transaction, prevouts: &[TxOut]) -> Vec<Option<schnorr::Signature>> {
        (0..tx.input.len())
            .map(|i| (prevouts[i].script_pubkey == self.pool.script_pubkey()).then(|| pool::sign(&self.key, &self.pool.sighash(tx, prevouts, i))))
            .collect()
    }

    /// Put the ramp's signatures and the co-signers' (`cosigned[c][j]`:
    /// co-signer `c`'s on input `j`, if it signed) on every pool input, and
    /// a key-path signature from the fee key on any other.
    fn witness(&self, tx: &mut Transaction, prevouts: &[TxOut], cosigned: &[Vec<Option<schnorr::Signature>>]) {
        let mine = self.sign(tx, prevouts);
        let unsigned = tx.clone();
        for (j, input) in tx.input.iter_mut().enumerate() {
            input.witness = match mine[j] {
                Some(m) => {
                    let theirs: Vec<Option<schnorr::Signature>> = (0..self.pool.cosigners.len()).map(|c| cosigned.get(c).and_then(|s| s.get(j).copied()).flatten()).collect();
                    self.pool.witness(&m, &theirs)
                }
                None => pool::key_spend(&self.fee_key, &unsigned, prevouts, j),
            };
        }
    }

    /// Write a signed pool spend down, then broadcast it. If the chain
    /// refuses it, it's struck off again: the co-signers' logs keep a
    /// spend of the same withdrawals that doesn't conflict from being
    /// signed, so one that went out unseen can't be paid twice.
    fn send(&mut self, chain: &mut impl L1, tx: Transaction, withdrawals: Vec<usize>) -> Result<Txid, String> {
        let txid = tx.compute_txid();
        self.sent.push(Sent { tx: tx.clone(), withdrawals: withdrawals.clone(), settled: withdrawals.is_empty() });
        for &i in &withdrawals {
            self.withdrawals[i].done = Some(txid);
        }
        self.own.insert(txid);
        self.save()?;
        if let Err(e) = chain.broadcast(tx) {
            self.sent.retain(|s| s.tx.compute_txid() != txid);
            for &i in &withdrawals {
                self.withdrawals[i].done = None;
            }
            self.own.remove(&txid);
            self.save()?;
            return Err(e);
        }
        Ok(txid)
    }

    /// Settle the credit every sent payout paid, but those in `except`,
    /// once: the town's fee to the treasury, the rest retired. A coin
    /// already gone from the wallet was settled before the ramp last saved.
    fn settle(&mut self, node: &mut Node, except: &[Txid]) -> Result<(), String> {
        for k in 0..self.sent.len() {
            if self.sent[k].settled || except.contains(&self.sent[k].tx.compute_txid()) {
                continue;
            }
            for i in self.sent[k].withdrawals.clone() {
                let state = self.withdrawals[i].paid.as_ref().ok_or("a payout of an unpaid withdrawal")?.0.output(0);
                if node.view.coin(&state).is_some() {
                    node.settle_withdrawal(&self.info, &state)?;
                }
            }
            self.sent[k].settled = true;
        }
        self.save()
    }

    /// Put the signatures on a payout, send it, and settle its credit. The
    /// credit is retired as the sats leave, never after, so what's
    /// outstanding stays within what the pool holds.
    pub fn complete(
        &mut self,
        node: &mut Node,
        chain: &mut impl L1,
        mut r: Review,
        cosigned: &[Vec<Option<schnorr::Signature>>],
    ) -> Result<Txid, String> {
        self.witness(&mut r.tx, &r.prevouts, cosigned);
        let txid = self.send(chain, r.tx, r.items.iter().map(|it| it.withdrawal).collect())?;
        self.settle(node, &[])?;
        Ok(txid)
    }

    /// Follow what's been sent: settle what isn't, forget what's confirmed,
    /// and send again what the chain has dropped.
    pub fn follow(&mut self, node: &mut Node, chain: &mut impl L1) -> Result<Followed, String> {
        let (mut confirmed, mut again, mut refused) = (vec![], vec![], vec![]);
        for s in self.sent.clone() {
            let txid = s.tx.compute_txid();
            match chain.status(&txid)? {
                TxStatus::Confirmed(_) => confirmed.push(txid),
                TxStatus::Mempool => {}
                TxStatus::Gone => match chain.broadcast(s.tx.clone()) {
                    Ok(_) => again.push(txid),
                    Err(e) => refused.push((txid, e)),
                },
            }
        }
        // Not those the chain refuses: their sats haven't left.
        self.settle(node, &refused.iter().map(|(t, _)| *t).collect::<Vec<_>>())?;
        self.sent.retain(|s| !confirmed.contains(&s.tx.compute_txid()));
        self.save()?;
        Ok(Followed { confirmed, again, lost: refused })
    }

    /// A refresh, if one is due: some spendable pool output is `refresh_at`
    /// deep, or there are `consolidate_at` of them. It folds every
    /// spendable pool output into one, so the recovery timelock starts
    /// again on all of them; the fee output pays the miners.
    pub fn refresh_due(&self, chain: &impl L1) -> Result<Option<Refresh>, String> {
        let utxos = self.spendable(chain)?;
        let oldest = utxos.iter().map(|(_, _, c)| *c).max().unwrap_or(0);
        if oldest < self.terms.refresh_at && utxos.len() < self.terms.consolidate_at.max(2) {
            return Ok(None);
        }
        let (op, fund) = chain
            .unspent(&self.fee_spk())?
            .into_iter()
            .max_by_key(|(_, o)| o.value)
            .ok_or(format!("a pool output is {oldest} blocks deep, {} from the recovery timelock: fund the fee address to refresh it", self.terms.recovery as u32 - oldest.min(self.terms.recovery as u32)))?;
        let held: u64 = utxos.iter().map(|(_, o, _)| o.value.to_sat()).sum();
        let mut input: Vec<TxIn> = utxos.iter().map(|(op, _, _)| TxIn { previous_output: *op, script_sig: ScriptBuf::new(), sequence: Sequence::ENABLE_RBF_NO_LOCKTIME, witness: Witness::new() }).collect();
        input.push(TxIn { previous_output: op, script_sig: ScriptBuf::new(), sequence: Sequence::ENABLE_RBF_NO_LOCKTIME, witness: Witness::new() });
        let mut prevouts: Vec<TxOut> = utxos.into_iter().map(|(_, o, _)| o).collect();
        prevouts.push(fund.clone());
        let output = vec![TxOut { value: Amount::from_sat(held), script_pubkey: self.pool.script_pubkey() }, TxOut { value: Amount::ZERO, script_pubkey: self.fee_spk() }];
        let mut tx = Transaction { version: Version::TWO, lock_time: LockTime::ZERO, input, output };
        let fee = self.fee_rate(chain)? * self.pool.max_vsize(&tx, &prevouts);
        let change = fund.value.to_sat().checked_sub(fee).ok_or("too little in the fee address to refresh the pool")?;
        if change < DUST {
            tx.output.pop();
        } else {
            tx.output[1].value = Amount::from_sat(change);
        }
        Ok(Some(Refresh { tx, prevouts }))
    }

    /// Put the signatures on a refresh and send it.
    pub fn complete_refresh(&mut self, chain: &mut impl L1, mut r: Refresh, cosigned: &[Vec<Option<schnorr::Signature>>]) -> Result<Txid, String> {
        self.witness(&mut r.tx, &r.prevouts, cosigned);
        self.send(chain, r.tx, vec![])
    }

    /// Where to send sats for the ramp's anchors and refreshes.
    pub fn fee_spk(&self) -> ScriptBuf {
        pool::key_spk(&self.fee_key)
    }

    /// Anchor `epoch` on the chain: the town's tick head and the ramp's
    /// ledger, paid from the ramp's fee output.
    pub fn anchor(
        &self,
        node: &Node,
        chain: &mut impl L1,
        epoch: u64,
        head: &Hash,
    ) -> Result<Txid, String> {
        let spk = self.fee_spk();
        let (op, o) = chain
            .unspent(&spk)?
            .into_iter()
            .next()
            .ok_or("no sats for anchors: fund the fee address")?;
        let change = o
            .value
            .to_sat()
            .checked_sub(300)
            .ok_or("too little for an anchor")?;
        let data = pool::anchor_data(
            epoch,
            &anchor_hash(head, &node.ramp_ledger(&self.info.schema), node.know.trust().map(|b| b.hash()).as_ref()),
        );
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: op,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![
                TxOut {
                    value: Amount::from_sat(change),
                    script_pubkey: spk,
                },
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: pool::op_return(&data),
                },
            ],
        };
        tx.input[0].witness = pool::key_spend(&self.fee_key, &tx, &[o], 0);
        chain.broadcast(tx)
    }
}

/// Why a co-signer won't sign a payout. `item` names the withdrawal at
/// fault, by its place in the review, when it's one withdrawal's fault and
/// not the ramp's; `hold` says it won't sign that one until a ruling, as
/// opposed to not yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub item: Option<usize>,
    pub hold: bool,
    pub why: String,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

fn refuse(why: impl Into<String>) -> Refusal {
    Refusal { item: None, hold: false, why: why.into() }
}

#[derive(Serialize, Deserialize)]
struct SavedCosigner {
    key: [u8; 32],
    max_fee_rate: u64,
    signed: Vec<(Hash, Vec<SignedPayout>)>,
}

/// One of the town's auditors, co-signing the pool.
pub struct Cosigner {
    key: Keypair,
    /// The highest miners' fee rate, in sats per vbyte, it signs for.
    pub max_fee_rate: u64,
    /// Each payout it has signed, and its inputs, by the payment it paid out.
    signed: BTreeMap<Hash, Vec<SignedPayout>>,
    path: Option<PathBuf>,
}

impl Default for Cosigner {
    fn default() -> Self {
        Self::new()
    }
}

impl Cosigner {
    /// A co-signer that keeps nothing on disk.
    pub fn new() -> Cosigner {
        Cosigner { key: random_key(), max_fee_rate: 100, signed: BTreeMap::new(), path: None }
    }

    /// The co-signer sealed at `path`, or a new one there.
    pub fn at(path: &Path) -> Result<Cosigner, String> {
        if !path.exists() {
            let c = Cosigner { path: Some(path.into()), ..Cosigner::new() };
            c.save()?;
            return Ok(c);
        }
        let vault = keystore(path)?;
        let s: SavedCosigner = ciborium::from_reader(read_sealed(&vault, path)?.as_slice()).map_err(|e| e.to_string())?;
        Ok(Cosigner { key: keypair(&s.key)?, max_fee_rate: s.max_fee_rate, signed: s.signed.into_iter().collect(), path: Some(path.into()) })
    }

    fn save(&self) -> Result<(), String> {
        let Some(path) = &self.path else { return Ok(()) };
        let s = SavedCosigner { key: self.key.secret_bytes(), max_fee_rate: self.max_fee_rate, signed: self.signed.iter().map(|(h, v)| (*h, v.clone())).collect() };
        write_sealed(&mut keystore(path)?, path, &pave_kernel::hash::encode(&s))
    }

    pub fn public(&self) -> XOnlyPublicKey {
        self.key.x_only_public_key().0
    }

    /// Review a payout against this auditor's own view (`node`, its pave
    /// wallet) and sign it if it holds up. For each withdrawal:
    /// - the challenge period has passed since the ramp took the payment;
    /// - the payment commits to its address and amount, and paid that
    ///   amount in the ramp's credit;
    /// - no double spend of the coin it paid with is in this view;
    /// - it's in this payout once, and every other payout of it this
    ///   co-signer signed either conflicts with this one (they share an
    ///   input) or is dead on its chain: gone, with an input spent
    ///   elsewhere;
    /// - its output pays its address its amount, less the town's fee and
    ///   its share of the miners'.
    ///
    /// And for the payout: every input is the pool's, every other output
    /// is change to it, the miners get exactly the withdrawals' shares, and
    /// that is within this co-signer's fee rate. `chain` is this
    /// co-signer's own view of the chain.
    pub fn review(
        &mut self,
        node: &Node,
        info: &RampInfo,
        terms: &Terms,
        pool: &Pool,
        r: &Review,
        chain: &dyn L1,
    ) -> Result<Vec<schnorr::Signature>, Refusal> {
        let height = chain.height().map_err(refuse)?;
        let unspent: BTreeSet<OutPoint> = chain.unspent(&pool.script_pubkey()).map_err(refuse)?.into_iter().map(|(op, _)| op).collect();
        let dead = |(txid, ins): &SignedPayout| -> Result<bool, Refusal> { Ok(chain.status(txid).map_err(refuse)? == TxStatus::Gone && ins.iter().any(|op| !unspent.contains(op))) };
        let k = r.items.len();
        if k == 0 || r.tx.output.len() < k || r.prevouts.len() != r.tx.input.len() {
            return Err(refuse("not a payout"));
        }
        let inputs: BTreeSet<OutPoint> = r.tx.input.iter().map(|i| i.previous_output).collect();
        let mut seen = BTreeSet::new();
        for (n, it) in r.items.iter().enumerate() {
            let fault = |hold: bool, why: String| Refusal { item: Some(n), hold, why };
            if height < it.paid_at + terms.challenge {
                return Err(fault(false, format!("the challenge period runs {} more blocks", it.paid_at + terms.challenge - height)));
            }
            let (receipt, spent) = match &it.payment.op {
                Op::Transfer { state, receipt, .. } | Op::Split { state, receipt, .. } => (*receipt, *state),
                _ => return Err(fault(true, "not a payment".into())),
            };
            if receipt != withdraw_memo(&info.schema, &it.address, it.amount, &it.nonce) {
                return Err(fault(true, "the payment doesn't commit to this address and amount".into()));
            }
            // A conflicting record leaves evidence too; evidence alone arrives
            // by gossip. First, since a view that saw the other spend first
            // also lacks this payment's coin.
            if node.view.evidence().any(|e| e.basename == spent) {
                return Err(fault(true, "the coin this withdrawal paid with was spent twice".into()));
            }
            if node.view.coin(&it.payment.output(0)).is_none_or(|c| c.schema != info.schema || c.amount != it.amount) {
                return Err(fault(true, "the payment isn't this amount of the ramp's credit, as this auditor sees it".into()));
            }
            let paid = it.payment.output(0);
            if !seen.insert(paid) {
                return Err(refuse("a withdrawal is in this payout twice"));
            }
            for earlier in self.signed.get(&paid).into_iter().flatten() {
                if earlier.1.iter().all(|op| !inputs.contains(op)) && !dead(earlier)? {
                    return Err(refuse("this co-signer signed a payout of this withdrawal that this one doesn't conflict with"));
                }
            }
            let send = (it.amount - info.fee(it.amount)).checked_sub(r.miner_fee).ok_or_else(|| refuse("the miners' fee is more than the withdrawal"))?;
            let spk = regtest_spk(&it.address).map_err(|e| fault(true, e))?;
            if r.tx.output[n].script_pubkey != spk || r.tx.output[n].value.to_sat() != send {
                return Err(refuse("the payout doesn't send the recipient its share"));
            }
        }
        if r.tx.output.iter().skip(k).any(|o| o.script_pubkey != pool.script_pubkey()) || r.prevouts.iter().any(|o| o.script_pubkey != pool.script_pubkey()) {
            return Err(refuse("the payout spends or pays outside the pool"));
        }
        let (inn, out): (u64, u64) = (r.prevouts.iter().map(|o| o.value.to_sat()).sum(), r.tx.output.iter().map(|o| o.value.to_sat()).sum());
        let miners = k as u64 * r.miner_fee;
        if inn.checked_sub(out) != Some(miners) {
            return Err(refuse("the miners would get other than the withdrawals' shares"));
        }
        if miners > self.max_fee_rate * pool.max_vsize(&r.tx, &r.prevouts) {
            return Err(refuse("the miners' fee is over this co-signer's rate"));
        }
        for it in &r.items {
            self.signed.entry(it.payment.output(0)).or_default().push((r.tx.compute_txid(), inputs.iter().copied().collect()));
        }
        self.save().map_err(refuse)?;
        Ok((0..r.tx.input.len()).map(|i| pool::sign(&self.key, &pool.sighash(&r.tx, &r.prevouts, i))).collect())
    }

    /// Sign a refresh if it keeps every sat in the pool: what it takes
    /// from pool outputs goes back to the pool, and whatever else it spends
    /// and pays is the ramp's. One signature per input, on the pool's.
    pub fn review_refresh(&self, pool: &Pool, r: &Refresh) -> Result<Vec<Option<schnorr::Signature>>, String> {
        let spk = pool.script_pubkey();
        if r.prevouts.len() != r.tx.input.len() {
            return Err("not a refresh".into());
        }
        let from: u64 = r.prevouts.iter().filter(|o| o.script_pubkey == spk).map(|o| o.value.to_sat()).sum();
        let to: u64 = r.tx.output.iter().filter(|o| o.script_pubkey == spk).map(|o| o.value.to_sat()).sum();
        if from == 0 || from != to {
            return Err("a refresh must put back in the pool what it takes out".into());
        }
        Ok((0..r.tx.input.len()).map(|i| (r.prevouts[i].script_pubkey == spk).then(|| pool::sign(&self.key, &pool.sighash(&r.tx, &r.prevouts, i)))).collect())
    }

    /// Sign a sweep of the pool through the recovery leaf, if every input
    /// is the pool's and every output pays `to`: where the town agreed the
    /// pool goes, such as a new ramp's pool.
    pub fn review_sweep(&self, pool: &Pool, s: &Sweep, to: &ScriptBuf) -> Result<Vec<schnorr::Signature>, String> {
        if s.prevouts.iter().any(|o| o.script_pubkey != pool.script_pubkey()) {
            return Err("the sweep spends outside the pool".into());
        }
        if s.tx.output.is_empty() || s.tx.output.iter().any(|o| &o.script_pubkey != to) {
            return Err("the sweep pays somewhere other than where the town agreed".into());
        }
        Ok((0..s.tx.input.len())
            .map(|i| pool::sign(&self.key, &pool.recovery_sighash(&s.tx, &s.prevouts, i)))
            .collect())
    }
}

/// The co-signers moving the pool without the ramp, through its recovery
/// leaf: pool outputs in, one output to `to` less the miners' fee. Each
/// input's sequence is the timelock, which the leaf's `CHECKSEQUENCEVERIFY`
/// checks, and which the chain holds until the output is that deep.
#[derive(Clone, Debug)]
pub struct Sweep {
    pub tx: Transaction,
    pub prevouts: Vec<TxOut>,
}

impl Sweep {
    /// Sweep these pool outputs to `to`, leaving `fee` to the miners.
    pub fn new(pool: &Pool, utxos: Vec<(OutPoint, TxOut)>, to: ScriptBuf, fee: u64) -> Result<Sweep, String> {
        let have: u64 = utxos.iter().map(|(_, o)| o.value.to_sat()).sum();
        if utxos.is_empty() || have < fee + DUST {
            return Err("too little in the pool to sweep".into());
        }
        let input = utxos.iter().map(|(op, _)| TxIn { previous_output: *op, script_sig: ScriptBuf::new(), sequence: pool.recovery_sequence(), witness: Witness::new() }).collect();
        let tx = Transaction { version: Version::TWO, lock_time: LockTime::ZERO, input, output: vec![TxOut { value: Amount::from_sat(have - fee), script_pubkey: to }] };
        Ok(Sweep { tx, prevouts: utxos.into_iter().map(|(_, o)| o).collect() })
    }

    /// Sweep every pool output that is past the recovery timelock.
    pub fn ready(pool: &Pool, chain: &impl L1, to: ScriptBuf, fee: u64) -> Result<Sweep, String> {
        let utxos = chain.unspent_deep(&pool.script_pubkey(), pool.recovery as u32)?;
        if utxos.is_empty() {
            return Err("no pool output is past the recovery timelock".into());
        }
        Sweep::new(pool, utxos, to, fee)
    }

    /// Put the co-signers' signatures on (`cosigned[c][j]`: co-signer `c`'s
    /// on input `j`, if it signed) and broadcast.
    pub fn complete(mut self, pool: &Pool, chain: &mut impl L1, cosigned: &[Vec<Option<schnorr::Signature>>]) -> Result<Txid, String> {
        for (j, input) in self.tx.input.iter_mut().enumerate() {
            let theirs: Vec<Option<schnorr::Signature>> = (0..pool.cosigners.len()).map(|c| cosigned.get(c).and_then(|s| s.get(j).copied()).flatten()).collect();
            input.witness = pool.recovery_witness(&theirs);
        }
        chain.broadcast(self.tx)
    }
}
