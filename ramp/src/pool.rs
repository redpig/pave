//! The pool: a Taproot output no single key can spend.
//!
//! The internal key is the BIP 341 "nothing up my sleeve" point, so there
//! is no key path. Two script leaves:
//!
//! - **Co-signed:** the ramp's key and `k` of the town's `n` co-signers
//!   (`<ramp> CHECKSIGVERIFY <c1> CHECKSIG <c2> CHECKSIGADD … <k> NUMEQUAL`).
//!   Every withdrawal goes this way, so the ramp can't pay out alone.
//! - **Recovery:** `k` of the co-signers alone, once an output has been
//!   in the pool `recovery` blocks (`<recovery> CSV DROP <c1> CHECKSIG …`),
//!   in case the ramp is gone. The timelock is relative, so it runs from
//!   when each output confirmed: change a payout puts back starts again.
//!
//! Deposits carry `PAV\x02` and a 32-byte commitment in an `OP_RETURN`;
//! epoch anchors carry `PAV\x01`, the epoch and a 32-byte hash, 44 bytes in
//! all, as Briolette's bridge does with its own prefix.

use bitcoin::hashes::Hash as _;
use bitcoin::key::{Keypair, Secp256k1, TapTweak, XOnlyPublicKey};
use bitcoin::opcodes::all::{
    OP_CHECKSIG, OP_CHECKSIGADD, OP_CHECKSIGVERIFY, OP_CSV, OP_DROP, OP_NUMEQUAL, OP_RETURN,
};
use bitcoin::script::{Builder, PushBytesBuf};
use bitcoin::secp256k1::{schnorr, Message};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::{ControlBlock, LeafVersion, TaprootBuilder, TaprootSpendInfo};
use bitcoin::{Address, KnownHrp, ScriptBuf, Sequence, TapLeafHash, Transaction, TxOut, Witness};
use std::str::FromStr;

/// BIP 341's unspendable internal key.
const NUMS: &str = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";

pub const DEPOSIT_PREFIX: &[u8; 4] = b"PAV\x02";
pub const ANCHOR_PREFIX: &[u8; 4] = b"PAV\x01";

/// The recovery timelock a ramp's pool has unless it's given another:
/// 4,320 blocks, about thirty days.
pub const RECOVERY: u16 = 4320;

/// Who can spend the pool.
#[derive(Clone, Debug)]
pub struct Pool {
    pub ramp: XOnlyPublicKey,
    pub cosigners: Vec<XOnlyPublicKey>,
    pub threshold: usize,
    /// Blocks an output must have been in the pool before the co-signers
    /// alone can move it.
    pub recovery: u16,
    info: TaprootSpendInfo,
    cosigned: ScriptBuf,
    recover: ScriptBuf,
}

fn multisig(b: Builder, keys: &[XOnlyPublicKey], k: usize) -> Builder {
    let mut b = b;
    for (i, key) in keys.iter().enumerate() {
        b = b
            .push_x_only_key(key)
            .push_opcode(if i == 0 { OP_CHECKSIG } else { OP_CHECKSIGADD });
    }
    b.push_int(k as i64).push_opcode(OP_NUMEQUAL)
}

impl Pool {
    pub fn new(
        ramp: XOnlyPublicKey,
        cosigners: Vec<XOnlyPublicKey>,
        threshold: usize,
        recovery: u16,
    ) -> Result<Pool, String> {
        if threshold == 0 || threshold > cosigners.len() {
            return Err("the threshold must be between 1 and the number of co-signers".into());
        }
        if recovery == 0 {
            return Err("a recovery timelock of no blocks would let the co-signers spend without the ramp at once".into());
        }
        let secp = Secp256k1::verification_only();
        let cosigned = multisig(
            Builder::new()
                .push_x_only_key(&ramp)
                .push_opcode(OP_CHECKSIGVERIFY),
            &cosigners,
            threshold,
        )
        .into_script();
        let recover = multisig(
            Builder::new()
                .push_int(recovery as i64)
                .push_opcode(OP_CSV)
                .push_opcode(OP_DROP),
            &cosigners,
            threshold,
        )
        .into_script();
        let internal = XOnlyPublicKey::from_str(NUMS).unwrap();
        let info = TaprootBuilder::new()
            .add_leaf(1, cosigned.clone())
            .and_then(|b| b.add_leaf(1, recover.clone()))
            .map_err(|e| e.to_string())?
            .finalize(&secp, internal)
            .map_err(|_| "taproot tree didn't finalize".to_string())?;
        Ok(Pool {
            ramp,
            cosigners,
            threshold,
            recovery,
            info,
            cosigned,
            recover,
        })
    }

    pub fn script_pubkey(&self) -> ScriptBuf {
        ScriptBuf::new_p2tr_tweaked(self.info.output_key())
    }

    pub fn address(&self, hrp: KnownHrp) -> Address {
        Address::p2tr_tweaked(self.info.output_key(), hrp)
    }

    pub fn cosigned_leaf(&self) -> &ScriptBuf {
        &self.cosigned
    }

    pub fn recovery_leaf(&self) -> &ScriptBuf {
        &self.recover
    }

    fn control(&self, leaf: &ScriptBuf) -> ControlBlock {
        self.info
            .control_block(&(leaf.clone(), LeafVersion::TapScript))
            .expect("the leaf is in the tree")
    }

    /// What each signer signs for input `i` of `tx` spending the co-signed leaf.
    pub fn sighash(&self, tx: &Transaction, prevouts: &[TxOut], i: usize) -> Message {
        leaf_sighash(&self.cosigned, tx, prevouts, i)
    }

    /// What each co-signer signs for input `i` of `tx` spending the recovery leaf.
    pub fn recovery_sighash(&self, tx: &Transaction, prevouts: &[TxOut], i: usize) -> Message {
        leaf_sighash(&self.recover, tx, prevouts, i)
    }

    /// The co-signers' signatures, by index, as the leaves take them: the
    /// first co-signer's on top of the stack, so they go on in reverse.
    fn push_cosigners(&self, w: &mut Witness, cosigners: &[Option<schnorr::Signature>]) {
        for i in (0..self.cosigners.len()).rev() {
            match cosigners.get(i).copied().flatten() {
                Some(s) => w.push(s.as_ref()),
                None => w.push([]),
            }
        }
    }

    /// Put the ramp's signature and the co-signers' (by co-signer index,
    /// missing ones left empty) on input `i`.
    pub fn witness(
        &self,
        ramp: &schnorr::Signature,
        cosigners: &[Option<schnorr::Signature>],
    ) -> Witness {
        // The script takes the ramp's signature first from the top of the
        // stack, then each co-signer's in order.
        let mut w = Witness::new();
        self.push_cosigners(&mut w, cosigners);
        w.push(ramp.as_ref());
        w.push(self.cosigned.as_bytes());
        w.push(self.control(&self.cosigned).serialize());
        w
    }

    /// The recovery leaf's witness for one input: the co-signers' signatures
    /// (by index, missing ones left empty), without the ramp's.
    pub fn recovery_witness(&self, cosigners: &[Option<schnorr::Signature>]) -> Witness {
        let mut w = Witness::new();
        self.push_cosigners(&mut w, cosigners);
        w.push(self.recover.as_bytes());
        w.push(self.control(&self.recover).serialize());
        w
    }

    /// Check a spend of input `i` by whichever of the pool's leaves its
    /// witness names.
    pub fn verify(&self, tx: &Transaction, prevouts: &[TxOut], i: usize) -> Result<(), String> {
        let w: Vec<&[u8]> = tx.input[i].witness.iter().collect();
        if w.len() >= 2 && w[w.len() - 2] == self.recover.as_bytes() {
            self.verify_recovery(tx, prevouts, i)
        } else {
            self.verify_spend(tx, prevouts, i)
        }
    }

    /// The control block (last) commits `leaf` to the pool's output key.
    fn check_control(&self, control: &[u8], leaf: &ScriptBuf) -> Result<(), String> {
        let cb = ControlBlock::decode(control).map_err(|e| e.to_string())?;
        if !cb.verify_taproot_commitment(&Secp256k1::verification_only(), self.info.output_key().to_x_only_public_key(), leaf) {
            return Err("the control block doesn't commit to the pool".into());
        }
        Ok(())
    }

    /// Count the co-signers who signed `msg`, from their witness elements
    /// (the last co-signer's first), and require exactly the threshold:
    /// the leaves end `<k> NUMEQUAL`, so Bitcoin refuses more as it does fewer.
    fn check_cosigners(&self, els: &[&[u8]], msg: &Message) -> Result<(), String> {
        let secp = Secp256k1::verification_only();
        let mut count = 0;
        for (j, key) in self.cosigners.iter().enumerate() {
            let el = els[els.len() - 1 - j];
            if el.is_empty() {
                continue;
            }
            let s = schnorr::Signature::from_slice(el).map_err(|_| "a co-signer's signature is malformed")?;
            secp.verify_schnorr(&s, msg, key)
                .map_err(|_| "a co-signer's signature doesn't verify")?;
            count += 1;
        }
        if count < self.threshold {
            return Err(format!(
                "{count} co-signers signed; {} needed",
                self.threshold
            ));
        }
        if count > self.threshold {
            return Err(format!("{count} co-signers signed; the leaf takes exactly {}", self.threshold));
        }
        Ok(())
    }

    /// Check a recovery spend of input `i`: the leaf is the pool's recovery
    /// leaf, the transaction can satisfy its `CHECKSEQUENCEVERIFY` (BIP 112:
    /// version 2 or later, and the input's sequence a block-based relative
    /// lock of at least the timelock), and at least `threshold` co-signers
    /// signed. That the output really is that old is the chain's rule (BIP
    /// 68) on the sequence, not the script's.
    pub fn verify_recovery(&self, tx: &Transaction, prevouts: &[TxOut], i: usize) -> Result<(), String> {
        let w: Vec<&[u8]> = tx.input[i].witness.iter().collect();
        if w.len() != self.cosigners.len() + 2 {
            return Err("not a recovery spend of the pool".into());
        }
        if w[w.len() - 2] != self.recover.as_bytes() {
            return Err("not the pool's recovery leaf".into());
        }
        self.check_control(w[w.len() - 1], &self.recover)?;
        if (tx.version.0 as u32) < 2 {
            return Err("the recovery leaf needs a version 2 transaction".into());
        }
        let seq = tx.input[i].sequence;
        if !seq.is_height_locked() || (seq.to_consensus_u32() & 0xffff) < self.recovery as u32 {
            return Err("the input's sequence is under the recovery timelock".into());
        }
        self.check_cosigners(&w[..self.cosigners.len()], &self.recovery_sighash(tx, prevouts, i))
    }

    /// The virtual size of `tx` once signed, at most: inputs from the pool
    /// by the co-signed leaf with every co-signer signing, any others by a
    /// key-path signature. What fees are sized by.
    pub fn max_vsize(&self, tx: &Transaction, prevouts: &[TxOut]) -> u64 {
        let sig = schnorr::Signature::from_slice(&[1; 64]).expect("64 bytes");
        let mut t = tx.clone();
        for (i, p) in prevouts.iter().enumerate() {
            t.input[i].witness = if p.script_pubkey == self.script_pubkey() {
                self.witness(&sig, &vec![Some(sig); self.cosigners.len()])
            } else {
                Witness::from_slice(&[sig.as_ref()])
            };
        }
        t.vsize() as u64
    }

    /// The sequence a recovery spend's inputs carry: the timelock, in blocks.
    pub fn recovery_sequence(&self) -> Sequence {
        Sequence::from_height(self.recovery)
    }

    /// Check a co-signed spend of input `i`: the leaf is the pool's, the
    /// control block commits to the output key, the ramp signed, and at
    /// least `threshold` co-signers did. Our own check of what Bitcoin's
    /// script interpreter would run for this leaf.
    pub fn verify_spend(
        &self,
        tx: &Transaction,
        prevouts: &[TxOut],
        i: usize,
    ) -> Result<(), String> {
        let secp = Secp256k1::verification_only();
        let w: Vec<&[u8]> = tx.input[i].witness.iter().collect();
        if w.len() != self.cosigners.len() + 3 {
            return Err("not a co-signed spend of the pool".into());
        }
        let (control, script) = (w[w.len() - 1], w[w.len() - 2]);
        if script != self.cosigned.as_bytes() {
            return Err("not the pool's co-signed leaf".into());
        }
        self.check_control(control, &self.cosigned)?;
        let msg = self.sighash(tx, prevouts, i);
        let ramp = schnorr::Signature::from_slice(w[w.len() - 3]).map_err(|_| "the ramp didn't sign")?;
        secp.verify_schnorr(&ramp, &msg, &self.ramp)
            .map_err(|_| "the ramp's signature doesn't verify")?;
        self.check_cosigners(&w[..self.cosigners.len()], &msg)
    }
}

/// What a signer signs for input `i` of `tx` spending `leaf`.
fn leaf_sighash(leaf: &ScriptBuf, tx: &Transaction, prevouts: &[TxOut], i: usize) -> Message {
    let leaf = TapLeafHash::from_script(leaf, LeafVersion::TapScript);
    let h = SighashCache::new(tx)
        .taproot_script_spend_signature_hash(
            i,
            &Prevouts::All(prevouts),
            leaf,
            TapSighashType::Default,
        )
        .expect("prevouts cover the inputs");
    Message::from_digest(h.to_byte_array())
}

/// Sign `msg` with `key`.
pub fn sign(key: &Keypair, msg: &Message) -> schnorr::Signature {
    Secp256k1::new().sign_schnorr(msg, key)
}

/// An `OP_RETURN` carrying `data`.
pub fn op_return(data: &[u8]) -> ScriptBuf {
    Builder::new()
        .push_opcode(OP_RETURN)
        .push_slice(PushBytesBuf::try_from(data.to_vec()).expect("under 520 bytes"))
        .into_script()
}

/// The data an `OP_RETURN` script carries, if it is one with one push.
pub fn op_return_data(s: &ScriptBuf) -> Option<Vec<u8>> {
    let mut it = s.instructions();
    match (it.next()?.ok()?, it.next()) {
        (
            bitcoin::script::Instruction::Op(OP_RETURN),
            Some(Ok(bitcoin::script::Instruction::PushBytes(b))),
        ) => Some(b.as_bytes().to_vec()),
        _ => None,
    }
}

pub fn deposit_data(commitment: &[u8; 32]) -> Vec<u8> {
    [DEPOSIT_PREFIX.as_slice(), commitment].concat()
}

pub fn anchor_data(epoch: u64, hash: &[u8; 32]) -> Vec<u8> {
    [ANCHOR_PREFIX.as_slice(), &epoch.to_be_bytes(), hash].concat()
}

/// A single-key Taproot output, for the ramp's own fees (anchors).
pub fn key_spk(key: &Keypair) -> ScriptBuf {
    let secp = Secp256k1::new();
    ScriptBuf::new_p2tr(&secp, key.x_only_public_key().0, None)
}

/// Key-path signature for input `i`.
pub fn key_spend(key: &Keypair, tx: &Transaction, prevouts: &[TxOut], i: usize) -> Witness {
    let secp = Secp256k1::new();
    let tweaked = key.tap_tweak(&secp, None).to_keypair();
    let h = SighashCache::new(tx)
        .taproot_key_spend_signature_hash(i, &Prevouts::All(prevouts), TapSighashType::Default)
        .expect("prevouts cover the inputs");
    let s = secp.sign_schnorr(&Message::from_digest(h.to_byte_array()), &tweaked);
    Witness::from_slice(&[s.as_ref()])
}

/// Check a key-path spend of input `i` against the output key in its prevout.
pub fn verify_key_spend(tx: &Transaction, prevouts: &[TxOut], i: usize) -> Result<(), String> {
    let secp = Secp256k1::verification_only();
    let spk = &prevouts[i].script_pubkey;
    if !spk.is_p2tr() {
        return Err("not a Taproot output".into());
    }
    let key = XOnlyPublicKey::from_slice(&spk.as_bytes()[2..34]).map_err(|e| e.to_string())?;
    let w: Vec<&[u8]> = tx.input[i].witness.iter().collect();
    let s = w
        .first()
        .and_then(|b| schnorr::Signature::from_slice(b).ok())
        .ok_or("no key-path signature")?;
    let h = SighashCache::new(tx)
        .taproot_key_spend_signature_hash(i, &Prevouts::All(prevouts), TapSighashType::Default)
        .map_err(|e| e.to_string())?;
    secp.verify_schnorr(&s, &Message::from_digest(h.to_byte_array()), &key)
        .map_err(|_| "the key-path signature doesn't verify".to_string())
}
