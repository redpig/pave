//! Recovering a lost wallet's cash (docs/briolette.md; Briolette's
//! recovery design, on pave's pieces). Nothing acts as the holder
//! (principle 11): the old coins are never spent for it. Once they're dead,
//! the town pays their worth afresh from its float to a new wallet the
//! holder's chosen delegate names.
//!
//! - **The binding.** Before any loss, the holder registers a binding
//!   naming a delegate: another wallet of its own, a friend, an
//!   institution. It's signed under a pseudonym of the holder's key for
//!   that binding alone, unlinkable to anything else.
//! - **Holdings.** The holder registers the coins it holds, each signed by
//!   the credential holding it under the same pseudonym, which proves the
//!   same key holds them and nothing more. Like syncing to a tokenmap, it's
//!   the holder's choice, and it should be redone as coins change.
//! - **A claim.** After a loss, the delegate signs a claim naming the new
//!   wallet's credential. A coin recovers once it's past its hard expiry
//!   plus [`COOLING_OFF`] epochs: no wallet that honors expiry will take it
//!   then. It must also still be unspent in the town's view, not swapped or
//!   paid on, and not recovered before. Its worth is paid from the town's
//!   float.
//! - **After.** The binding's pseudonym is held from new tickets and from
//!   the town's swapper: a holder who wasn't really lost, or a thief with
//!   the phone, can't swap the dead coins back as well. Until a claim, the
//!   holder can cancel its binding with the same pseudonym.

use crate::node::Node;
use crate::ramp::Hold;
use pave_kernel::hash::{encode, hash_of, Hash};
use pave_kernel::{Credential, Record, Scheme, Sig};
use pave_protocol::head;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Epochs past a coin's hard expiry before it can be recovered: time for an
/// honest holder to swap it, which spends it and so stops its recovery.
pub const COOLING_OFF: u32 = 2;

/// The basename a binding's pseudonym is taken under.
pub fn recovery_basename(binding: &Hash) -> Vec<u8> {
    hash_of("pave/recovery/nym/v1", binding).0.to_vec()
}

fn binding_bytes(id: &Hash, delegate: &Credential) -> Vec<u8> {
    encode(&("pave/recovery/binding/v1", id, delegate))
}

fn holding_bytes(binding: &Hash, state: &Hash) -> Vec<u8> {
    encode(&("pave/recovery/holding/v1", binding, state))
}

fn claim_bytes(binding: &Hash, to: &Credential) -> Vec<u8> {
    encode(&("pave/recovery/claim/v1", binding, to))
}

fn cancel_bytes(binding: &Hash) -> Vec<u8> {
    encode(&("pave/recovery/cancel/v1", binding))
}

/// A holder's request to register a binding.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BindingRequest {
    pub id: Hash,
    pub delegate: Credential,
    /// A fresh credential of the holder's, and its signature under the
    /// binding's basename: the pseudonym.
    pub cred: Credential,
    pub sig: Sig,
}

/// A coin the holder registers under a binding.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Holding {
    pub binding: Hash,
    pub state: Hash,
    /// By the credential holding the coin, under the binding's basename.
    pub sig: Sig,
    /// The coin's provenance, so the town can check it.
    pub records: Vec<Record>,
}

/// The delegate's claim, after a loss: pay the recovered worth to `to`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Claim {
    pub binding: Hash,
    pub to: Credential,
    pub delegate: Credential,
    pub sig: Sig,
}

/// A binding, as the town keeps it.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Binding {
    #[serde(with = "serde_bytes")]
    pub nym: Vec<u8>,
    pub delegate: Option<Credential>,
    pub holdings: BTreeSet<Hash>,
    pub cancelled: bool,
    pub held: bool,
}

/// The town's recovery service.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Recovery {
    pub bindings: BTreeMap<Hash, Binding>,
    /// Coin states already recovered, which the swapper also refuses.
    pub recovered: BTreeSet<Hash>,
}

impl Node {
    /// Holder: a binding naming `delegate`, to register with the town.
    pub fn recovery_binding(&mut self, delegate: &Credential) -> Result<BindingRequest, String> {
        let id = Hash(rand::random());
        let cred = self.fresh()?;
        let sig = self.view.scheme().sign(self.key_for(&cred), &cred, &binding_bytes(&id, delegate), Some(&recovery_basename(&id)));
        Ok(BindingRequest { id, delegate: delegate.clone(), cred, sig })
    }

    /// Holder: register the coins of `schema` this wallet holds under `binding`.
    pub fn recovery_holdings(&self, binding: &Hash, schema: &Hash) -> Vec<Holding> {
        let bsn = recovery_basename(binding);
        self.my_coins_in(schema)
            .into_iter()
            .map(|c| Holding { binding: *binding, state: c.state, sig: self.view.scheme().sign(self.key_for(&c.holder), &c.holder, &holding_bytes(binding, &c.state), Some(&bsn)), records: self.provenance(&c.state) })
            .collect()
    }

    /// Holder: cancel a binding, if a claim is made that it didn't want.
    pub fn recovery_cancel(&mut self, binding: &Hash) -> Result<(Credential, Sig), String> {
        let cred = self.fresh()?;
        let sig = self.view.scheme().sign(self.key_for(&cred), &cred, &cancel_bytes(binding), Some(&recovery_basename(binding)));
        Ok((cred, sig))
    }

    /// Delegate: claim `binding`'s recovery for the new wallet's credential
    /// `to`, signed as `delegate`, the credential the binding named.
    pub fn recovery_claim(&self, binding: &Hash, delegate: &Credential, to: &Credential) -> Claim {
        Claim { binding: *binding, to: to.clone(), delegate: delegate.clone(), sig: self.view.scheme().sign(self.key_for(delegate), delegate, &claim_bytes(binding, to), None) }
    }

    /// The pseudonym a signature under `binding`'s basename carries, if it verifies.
    fn binding_nym(&self, binding: &Hash, cred: &Credential, msg: &[u8], sig: &Sig) -> Option<Vec<u8>> {
        let s = self.view.scheme();
        s.verify(cred, msg, Some(&recovery_basename(binding)), sig).then(|| s.nym(sig)).flatten()
    }

    /// Town: register a binding.
    pub fn register_binding(&mut self, req: &BindingRequest) -> Result<(), String> {
        let nym = self.binding_nym(&req.id, &req.cred, &binding_bytes(&req.id, &req.delegate), &req.sig).ok_or("the binding isn't signed")?;
        let op = self.operator.as_mut().ok_or("only the town keeps recovery bindings")?;
        if op.recovery.bindings.contains_key(&req.id) {
            return Err("that binding is already registered".into());
        }
        op.recovery.bindings.insert(req.id, Binding { nym, delegate: Some(req.delegate.clone()), ..Default::default() });
        self.save()
    }

    /// Town: register holdings. Each must be signed by the coin's holder
    /// under its binding's pseudonym. Returns how many it took.
    pub fn register_holdings(&mut self, holdings: &[Holding]) -> Result<usize, String> {
        let mut n = 0;
        for h in holdings {
            for r in &h.records {
                let _ = self.view.apply(r);
            }
            let Some(coin) = self.view.coin(&h.state).cloned() else { continue };
            let nym = self.binding_nym(&h.binding, &coin.holder, &holding_bytes(&h.binding, &h.state), &h.sig);
            let op = self.operator.as_mut().ok_or("only the town keeps recovery bindings")?;
            let Some(b) = op.recovery.bindings.get_mut(&h.binding) else { continue };
            if nym.as_ref() == Some(&b.nym) && !b.cancelled {
                n += b.holdings.insert(h.state) as usize;
            }
        }
        self.save()?;
        Ok(n)
    }

    /// Town: cancel a binding, on its holder's word under the same pseudonym.
    pub fn cancel_binding(&mut self, binding: &Hash, cred: &Credential, sig: &Sig) -> Result<(), String> {
        let nym = self.binding_nym(binding, cred, &cancel_bytes(binding), sig).ok_or("the cancellation isn't signed")?;
        let op = self.operator.as_mut().ok_or("only the town keeps recovery bindings")?;
        let b = op.recovery.bindings.get_mut(binding).ok_or("no such binding")?;
        if b.nym != nym {
            return Err("not the binding's holder".into());
        }
        b.cancelled = true;
        self.save()
    }

    /// Town: recover what's due under a claim. Pays the worth of the
    /// binding's coins that are dead and still unspent here, and not
    /// recovered before, from the town's float to the claim's credential;
    /// then holds the binding's pseudonym. Returns the payment.
    pub fn recover(&mut self, claim: &Claim) -> Result<Record, String> {
        let now = head(&self.view, &self.town.sequence).ok_or("no epoch")?.number;
        let op = self.operator.as_ref().ok_or("only the town recovers")?;
        let b = op.recovery.bindings.get(&claim.binding).cloned().ok_or("no such binding")?;
        if b.cancelled {
            return Err("its holder cancelled the binding".into());
        }
        if b.delegate.as_ref() != Some(&claim.delegate) || !self.view.scheme().verify(&claim.delegate, &claim_bytes(&claim.binding, &claim.to), None, &claim.sig) {
            return Err("not signed by the binding's delegate".into());
        }
        if !self.know.tickets.contains_key(&claim.to) {
            return Err("no ticket for the credential to pay".into());
        }
        let cash = self.town.cash;
        let hard = self.view.schema(&cash).and_then(|s| s.hard_expiry).ok_or("cash has no hard expiry to wait out")?;
        let mut due = vec![];
        let mut waiting = false;
        for s in &b.holdings {
            if op.recovery.recovered.contains(s) {
                continue;
            }
            // Spent since it was registered: swapped, or paid on. Not the holder's.
            let Some(coin) = self.view.coin(s) else { continue };
            let first = coin.history.first().and_then(|c| self.know.tickets.get(c)).map(|t| t.ticket.epoch).ok_or("a holding with no dated first ticket")?;
            if now < first + hard + COOLING_OFF {
                waiting = true;
                continue;
            }
            due.push((*s, coin.amount));
        }
        let total: u64 = due.iter().map(|(_, a)| a).sum();
        if total == 0 {
            return Err(if waiting { "not yet: its coins aren't past their hard expiry and the cooling-off" } else { "nothing to recover" }.into());
        }
        let pay = self.pay_from_float(&cash, vec![(total, claim.to.clone())], hash_of("pave/recovery/pay/v1", &claim.binding), crate::float::CASH_FLOAT)?;
        let op = self.operator.as_mut().unwrap();
        op.recovery.recovered.extend(due.iter().map(|(s, _)| *s));
        let b = op.recovery.bindings.get_mut(&claim.binding).unwrap();
        if !b.held {
            b.held = true;
            let h = Hold { record: claim.binding, basename: recovery_basename(&claim.binding), nym: b.nym.clone() };
            op.holds.push(h);
        }
        self.save()?;
        Ok(pay)
    }

    /// Whether the town's swapper must refuse `state`: recovered already.
    pub(crate) fn recovered(&self, state: &Hash) -> bool {
        self.operator.as_ref().is_some_and(|op| op.recovery.recovered.contains(state))
    }
}
