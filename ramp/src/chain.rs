//! What a ramp needs of a chain ([`L1`]), what a test needs besides
//! ([`Faucet`]), and a chain with regtest's rules in memory ([`SimChain`]):
//! blocks, confirmations and unspent outputs. Outside wallets pay into it;
//! the ramp and its co-signers spend the pool from it. Spends of the pool
//! are checked by [`Pool::verify`], by whichever leaf they name, key-path
//! spends by their signature, and every input's relative lock time by BIP
//! 68. A bitcoind on regtest implements the same traits
//! ([`crate::bitcoind`]).

use crate::pool::{op_return, op_return_data, verify_key_spend, Pool, ANCHOR_PREFIX, DEPOSIT_PREFIX};
use bitcoin::absolute::LockTime;
use bitcoin::relative;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use std::collections::BTreeMap;

/// A deposit to the pool, as the chain shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainDeposit {
    pub outpoint: OutPoint,
    pub sats: u64,
    pub commitment: [u8; 32],
    pub confirmations: u32,
}

/// Where a transaction the ramp sent stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxStatus {
    Confirmed(u32),
    Mempool,
    /// Neither: dropped from the mempool, or never seen.
    Gone,
}

/// What a ramp needs of a chain, as Briolette's `L1Client` has it.
pub trait L1 {
    fn height(&self) -> Result<u64, String>;
    /// Deposits to `pool` carrying a pave commitment.
    fn deposits(&self, pool: &ScriptBuf) -> Result<Vec<ChainDeposit>, String>;
    /// Confirmed unspent outputs to `spk`, with how many confirmations each has.
    fn utxos(&self, spk: &ScriptBuf) -> Result<Vec<(OutPoint, TxOut, u32)>, String>;
    /// Confirmed unspent outputs to `spk`, with their values.
    fn unspent(&self, spk: &ScriptBuf) -> Result<Vec<(OutPoint, TxOut)>, String> {
        self.unspent_deep(spk, 1)
    }
    /// Unspent outputs to `spk` with at least `confirmations`.
    fn unspent_deep(&self, spk: &ScriptBuf, confirmations: u32) -> Result<Vec<(OutPoint, TxOut)>, String> {
        Ok(self.utxos(spk)?.into_iter().filter(|(_, _, c)| *c >= confirmations).map(|(p, o, _)| (p, o)).collect())
    }
    fn status(&self, txid: &Txid) -> Result<TxStatus, String>;
    /// The chain's estimate of a fee rate that confirms soon, in sats per
    /// vbyte, if it has one.
    fn fee_rate(&self) -> Result<Option<u64>, String> {
        Ok(None)
    }
    fn balance(&self, spk: &ScriptBuf) -> Result<u64, String> {
        Ok(self.unspent(spk)?.iter().map(|(_, o)| o.value.to_sat()).sum())
    }
    fn broadcast(&mut self, tx: Transaction) -> Result<Txid, String>;
    /// Confirmed epoch anchors: (epoch, hash). A chain that only follows
    /// some addresses, as bitcoind's wallet does, shows those it pays from.
    fn anchors(&self) -> Result<Vec<(u64, [u8; 32])>, String>;
}

/// What a test drives a chain with, besides: an outside wallet's payments,
/// mining, and which addresses to follow.
pub trait Faucet: L1 {
    /// Follow the pool; on [`SimChain`], also check its spends.
    fn watch(&mut self, pool: &Pool) -> Result<(), String>;
    /// Follow an address.
    fn watch_spk(&mut self, spk: &ScriptBuf) -> Result<(), String>;
    /// Pay `sats` to `to`, with `data` in an `OP_RETURN` if given.
    fn pay(&mut self, to: ScriptBuf, sats: u64, data: Option<&[u8]>) -> Result<Txid, String>;
    fn mine(&mut self, n: u64) -> Result<(), String>;
    /// What a followed address has received, confirmed.
    fn received(&self, spk: &ScriptBuf) -> Result<u64, String>;
    /// Drop the mempool, as a node that restarts without it does, if this
    /// chain can. Whether it did.
    fn drop_mempool(&mut self) -> Result<bool, String> {
        Ok(false)
    }
}

/// The deposit commitment a transaction carries, if any.
pub fn deposit_in(tx: &Transaction) -> Option<[u8; 32]> {
    tx.output
        .iter()
        .filter_map(|o| op_return_data(&o.script_pubkey))
        .find_map(|d| (d.len() == 36 && d.starts_with(DEPOSIT_PREFIX)).then(|| <[u8; 32]>::try_from(&d[4..]).unwrap()))
}

/// The deposits to `pool` in a transaction with `confirmations`.
pub fn deposits_in(tx: &Transaction, pool: &ScriptBuf, confirmations: u32) -> Vec<ChainDeposit> {
    let Some(commitment) = deposit_in(tx) else { return vec![] };
    let txid = tx.compute_txid();
    tx.output
        .iter()
        .enumerate()
        .filter(|(_, o)| &o.script_pubkey == pool)
        .map(|(i, o)| ChainDeposit { outpoint: OutPoint { txid, vout: i as u32 }, sats: o.value.to_sat(), commitment, confirmations })
        .collect()
}

/// The epoch anchors a transaction carries.
pub fn anchors_in(tx: &Transaction) -> Vec<(u64, [u8; 32])> {
    tx.output
        .iter()
        .filter_map(|o| op_return_data(&o.script_pubkey))
        .filter(|d| d.len() == 44 && d.starts_with(ANCHOR_PREFIX))
        .map(|d| (u64::from_be_bytes(d[4..12].try_into().unwrap()), d[12..].try_into().unwrap()))
        .collect()
}

#[derive(Default)]
pub struct SimChain {
    height: u64,
    /// Each output, the height its transaction confirmed at (None in the mempool), and whether it's spent.
    outputs: BTreeMap<OutPoint, (TxOut, Option<u64>, bool)>,
    txs: Vec<(Transaction, Option<u64>)>,
    pools: Vec<Pool>,
    nonce: u32,
    /// What [`L1::fee_rate`] answers.
    pub fee_rate: Option<u64>,
}

impl SimChain {
    pub fn new() -> SimChain {
        SimChain::default()
    }

    /// Spends of this pool are checked against it.
    pub fn watch(&mut self, pool: &Pool) {
        self.pools.push(pool.clone());
    }

    fn add(&mut self, tx: Transaction, height: Option<u64>) -> Txid {
        let id = tx.compute_txid();
        for (i, o) in tx.output.iter().enumerate() {
            self.outputs.insert(
                OutPoint {
                    txid: id,
                    vout: i as u32,
                },
                (o.clone(), height, false),
            );
        }
        self.txs.push((tx, height));
        id
    }

    /// An outside wallet pays `sats` to `to`, with `data` in an `OP_RETURN`
    /// if given. Its inputs are the outside wallet's, not modelled here.
    pub fn pay(&mut self, to: ScriptBuf, sats: u64, data: Option<&[u8]>) -> Txid {
        self.nonce += 1;
        let mut output = vec![TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: to,
        }];
        if let Some(d) = data {
            output.push(TxOut {
                value: Amount::ZERO,
                script_pubkey: op_return(d),
            });
        }
        // A unique lock time keeps otherwise-identical payments apart.
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::from_consensus(self.nonce),
            input: vec![],
            output,
        };
        self.add(tx, None)
    }

    /// Mine `n` blocks, confirming the mempool in the first.
    pub fn mine(&mut self, n: u64) {
        for _ in 0..n {
            self.height += 1;
            let h = self.height;
            for (_, at) in self.txs.iter_mut().filter(|(_, at)| at.is_none()) {
                *at = Some(h);
            }
            for (_, at, _) in self.outputs.values_mut().filter(|(_, at, _)| at.is_none()) {
                *at = Some(h);
            }
        }
    }

    fn confirmations(&self, at: Option<u64>) -> u32 {
        at.map(|h| (self.height - h + 1) as u32).unwrap_or(0)
    }

    /// Drop every unconfirmed transaction, freeing what it spent.
    pub fn drop_mempool(&mut self) {
        let gone: Vec<Transaction> = self.txs.iter().filter(|(_, at)| at.is_none()).map(|(t, _)| t.clone()).collect();
        self.txs.retain(|(_, at)| at.is_some());
        for tx in gone {
            let id = tx.compute_txid();
            self.outputs.retain(|p, _| p.txid != id);
            for i in &tx.input {
                if let Some(o) = self.outputs.get_mut(&i.previous_output) {
                    o.2 = false;
                }
            }
        }
    }

    /// What an address has received, confirmed.
    pub fn received(&self, spk: &ScriptBuf) -> u64 {
        self.outputs
            .values()
            .filter(|(o, at, _)| &o.script_pubkey == spk && at.is_some())
            .map(|(o, _, _)| o.value.to_sat())
            .sum()
    }
}

impl L1 for SimChain {
    fn height(&self) -> Result<u64, String> {
        Ok(self.height)
    }

    fn deposits(&self, pool: &ScriptBuf) -> Result<Vec<ChainDeposit>, String> {
        Ok(self.txs.iter().flat_map(|(tx, at)| deposits_in(tx, pool, self.confirmations(*at))).collect())
    }

    fn utxos(&self, spk: &ScriptBuf) -> Result<Vec<(OutPoint, TxOut, u32)>, String> {
        Ok(self
            .outputs
            .iter()
            .filter(|(_, (o, at, spent))| &o.script_pubkey == spk && at.is_some() && !spent)
            .map(|(p, (o, at, _))| (*p, o.clone(), self.confirmations(*at)))
            .collect())
    }

    fn status(&self, txid: &Txid) -> Result<TxStatus, String> {
        Ok(match self.txs.iter().find(|(t, _)| t.compute_txid() == *txid) {
            Some((_, Some(h))) => TxStatus::Confirmed((self.height - h + 1) as u32),
            Some((_, None)) => TxStatus::Mempool,
            None => TxStatus::Gone,
        })
    }

    fn fee_rate(&self) -> Result<Option<u64>, String> {
        Ok(self.fee_rate)
    }

    fn broadcast(&mut self, tx: Transaction) -> Result<Txid, String> {
        // Sending what's already known is a no-op, as on bitcoind.
        let id = tx.compute_txid();
        if self.txs.iter().any(|(t, _)| t.compute_txid() == id) {
            return Ok(id);
        }
        let (prevouts, heights): (Vec<TxOut>, Vec<u64>) = tx
            .input
            .iter()
            .map(|i| match self.outputs.get(&i.previous_output) {
                Some((o, Some(h), false)) => Ok((o.clone(), *h)),
                Some((_, _, true)) => Err("an input is already spent".to_string()),
                _ => Err("an input isn't a confirmed output".to_string()),
            })
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .unzip();
        // BIP 68: from version 2, an input whose sequence carries a relative
        // lock can't go in a block until its output is that many blocks deep.
        if tx.version.0 as u32 >= 2 {
            for (i, at) in tx.input.iter().zip(&heights) {
                match i.sequence.to_relative_lock_time() {
                    Some(relative::LockTime::Blocks(n)) if at + n.value() as u64 > self.height + 1 => {
                        return Err("an input is younger than its relative lock time".into())
                    }
                    Some(relative::LockTime::Time(_)) => return Err("relative lock times in seconds aren't modelled".into()),
                    _ => {}
                }
            }
        }
        for (i, p) in prevouts.iter().enumerate() {
            match self.pools.iter().find(|pool| pool.script_pubkey() == p.script_pubkey) {
                Some(pool) => pool.verify(&tx, &prevouts, i)?,
                None => verify_key_spend(&tx, &prevouts, i)?,
            }
        }
        let (inn, out): (u64, u64) = (prevouts.iter().map(|o| o.value.to_sat()).sum(), tx.output.iter().map(|o| o.value.to_sat()).sum());
        if out > inn {
            return Err("outputs exceed inputs".into());
        }
        // Regtest's least relay fee: a sat a vbyte. (An outside wallet's
        // payments here have no inputs to pay it from.)
        if !tx.input.is_empty() && inn - out < tx.vsize() as u64 {
            return Err("min relay fee not met".into());
        }
        for i in &tx.input {
            self.outputs.get_mut(&i.previous_output).unwrap().2 = true;
        }
        Ok(self.add(tx, None))
    }

    fn anchors(&self) -> Result<Vec<(u64, [u8; 32])>, String> {
        Ok(self.txs.iter().filter(|(_, at)| at.is_some()).flat_map(|(tx, _)| anchors_in(tx)).collect())
    }
}

impl Faucet for SimChain {
    fn watch(&mut self, pool: &Pool) -> Result<(), String> {
        SimChain::watch(self, pool);
        Ok(())
    }

    fn watch_spk(&mut self, _: &ScriptBuf) -> Result<(), String> {
        Ok(())
    }

    fn pay(&mut self, to: ScriptBuf, sats: u64, data: Option<&[u8]>) -> Result<Txid, String> {
        Ok(SimChain::pay(self, to, sats, data))
    }

    fn mine(&mut self, n: u64) -> Result<(), String> {
        SimChain::mine(self, n);
        Ok(())
    }

    fn received(&self, spk: &ScriptBuf) -> Result<u64, String> {
        Ok(SimChain::received(self, spk))
    }

    fn drop_mempool(&mut self) -> Result<bool, String> {
        SimChain::drop_mempool(self);
        Ok(true)
    }
}
