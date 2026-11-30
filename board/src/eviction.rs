//! Evicting a double spender, as Briolette does (#60), with no cryptography
//! beyond the ECDAA signatures every wallet already makes.
//!
//! - **The registrar knows its devices.** Each enrollment registers a
//!   device: by its attested key where there is one, else by the join's
//!   key. It records the transfer credential it issued and the access
//!   groups the device has been in. A device registers once. As in
//!   Briolette, eviction holds only as far as that identity is stable.
//! - **A double spend becomes a proven challenge.** At each roll the town
//!   takes the double spends it has evidence of: each is a challenge on
//!   the access group of the class the double spender's ticket was asked
//!   for under. That class's group is replaced at once, with no grace, and
//!   the double spender's linked ticket groups are revoked. Challenges
//!   aren't published: the registrar keeps them, every one, so a double
//!   spender can't wait one out.
//! - **Members answer once, when they rejoin.** A wallet whose access group
//!   was replaced fetches the challenges on the groups it has been in,
//!   checks each one's evidence, and signs each one's basename, the double
//!   spent state, under the transfer credential it was issued. An honest
//!   wallet's pseudonym under that basename is unrelated to the double
//!   spender's; the double spender's is the same, and it's evicted and
//!   never registers again. The answers go to the registrar alone, once,
//!   and link the wallet to nothing else. The clerk takes no answers.

use crate::node::Node;
use pave_kernel::hash::{encode, Hash};
use pave_kernel::{verify_evidence, Credential, Evidence, Scheme, Sig};
use pave_protocol::{head, AccessKey};
use pave_scheme_briolette::{join_nonce, BrioletteV1, Issuer, JoinReply, JoinRequest, PendingKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// A device the registrar enrolled.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Device {
    /// The base transfer credential issued to it, as it now stands.
    pub transfer: Credential,
    pub class: String,
    /// Every access group it has been in.
    pub groups: Vec<Vec<u8>>,
    pub evicted: bool,
    /// The person it's bound to, by a registrar above's pseudonym here.
    #[serde(default)]
    pub user: Option<Vec<u8>>,
}

/// A proven challenge: a double spend's evidence, on the access group of the
/// class the double spender's ticket was asked for under.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Challenge {
    pub evidence: Evidence,
    #[serde(with = "serde_bytes")]
    pub group: Vec<u8>,
    pub at: u32,
}

impl Challenge {
    /// Whether the challenge is proven: its evidence verifies.
    pub fn is_proven<S: Scheme>(&self, scheme: &S) -> bool {
        verify_evidence(scheme, &self.evidence)
    }
}

/// A member's answer to each challenge: its signature under the challenge's
/// basename, as the holder of the transfer credential it was issued.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Answers {
    pub transfer: Credential,
    /// A proof of the transfer key: its signature over the request, with no
    /// basename, so the request is the device's however few challenges.
    pub proof: Sig,
    pub answers: Vec<(Hash, Sig)>,
}

/// A member's request for a credential in its class's new access group.
#[derive(Clone, Serialize, Deserialize)]
pub struct AccessRejoin {
    pub access: JoinRequest,
    pub answers: Answers,
}

fn answer_bytes(request: &JoinRequest) -> Vec<u8> {
    encode(&("pave/rejoin/answer/v1", &request.public_key, &request.nonce))
}

impl Node {
    /// Town: register an enrolling device, or refuse it: one registered
    /// before, or evicted.
    pub(crate) fn register_device(&mut self, id: Hash, transfer: Credential, class: &str, group: Vec<u8>) -> Result<(), String> {
        let op = self.operator.as_mut().ok_or("only the town's registrar registers devices")?;
        match op.devices.get(&id) {
            Some(d) if d.evicted => Err("an evicted device doesn't register again".into()),
            Some(_) => Err("that device is registered already".into()),
            None => {
                op.devices.insert(id, Device { transfer, class: class.into(), groups: vec![group], evicted: false, user: None });
                Ok(())
            }
        }
    }

    /// Town, at each roll: each new double spend becomes a proven challenge,
    /// and the access group it's on is replaced at once. Returns the ticket
    /// groups to revoke: the double spenders' linked batches.
    pub(crate) fn challenge_new(&mut self, at: u32) -> BTreeSet<u32> {
        let mut revoke = BTreeSet::new();
        let Some(op) = self.operator.as_ref() else { return revoke };
        let seen: BTreeSet<Hash> = op.challenges.iter().map(|c| c.evidence.basename).collect();
        let fresh: Vec<Evidence> = self.view.evidence().filter(|e| !seen.contains(&e.basename)).cloned().collect();
        let mut replace: BTreeSet<String> = BTreeSet::new();
        for ev in fresh {
            revoke.extend(self.cheat_groups(&ev.signer));
            let op = self.operator.as_mut().unwrap();
            let Some(class) = op.requested.get(&ev.signer).map(|(_, _, c)| c.clone()) else { continue };
            let group = self.town.classes[&class].group_public_key.clone();
            op.challenges.push(Challenge { evidence: ev, group, at });
            replace.insert(class);
        }
        // Batched: one replacement per class an epoch.
        for class in replace {
            let op = self.operator.as_mut().unwrap();
            let issuer = Issuer::new();
            let new = issuer.group_public_key.clone();
            op.access.insert(class.clone(), issuer);
            let old = std::mem::replace(&mut self.town.classes.get_mut(&class).unwrap().group_public_key, new);
            // Closed from this epoch: no grace for a challenged group.
            op.trust.old_access.push(AccessKey { class, group_public_key: old, until: at });
        }
        revoke
    }

    /// Registrar: the challenges a wallet that has been in `groups` must
    /// answer to rejoin.
    pub fn challenges_for(&self, groups: &[Vec<u8>]) -> Vec<Challenge> {
        self.operator.as_ref().map(|op| op.challenges.iter().filter(|c| groups.contains(&c.group)).cloned().collect()).unwrap_or_default()
    }

    /// Whether this wallet's access group was closed: it must rejoin.
    pub fn must_rejoin(&self) -> bool {
        let mine = &self.town.classes[&self.class].group_public_key;
        let now = head(&self.view, &self.town.sequence).map_or(0, |h| h.number);
        self.know.trust().is_some_and(|b| b.old_access.iter().any(|k| k.group_public_key == *mine && now >= k.until))
    }

    /// Member: answer `challenges`, binding the answers to `request`. Each
    /// must be proven, or the wallet won't answer: an operator could
    /// otherwise name the basename of any transfer it wanted to trace.
    pub(crate) fn answer(&self, challenges: &[Challenge], request: &JoinRequest) -> Result<Answers, String> {
        let s = self.view.scheme();
        let key = &self.key;
        let transfer = Credential(key.base_credential().to_vec());
        let msg = answer_bytes(request);
        let mut answers = vec![];
        for c in challenges {
            if !c.is_proven(s) {
                return Err("a challenge without evidence that verifies: not answered".into());
            }
            answers.push((c.evidence.basename, s.sign(key, &transfer, &msg, Some(c.evidence.basename.as_bytes()))));
        }
        let proof = s.sign(key, &transfer, &msg, None);
        Ok(Answers { transfer, proof, answers })
    }

    /// Registrar: check a device's answers to every challenge on the groups
    /// it has been in, bound to `request`. A device whose answer is a double
    /// spender's pseudonym is evicted. Returns the device's id.
    pub(crate) fn check_answers(&mut self, a: &Answers, request: &JoinRequest) -> Result<Hash, String> {
        let s = self.view.scheme().clone();
        let op = self.operator.as_ref().ok_or("only the town's registrar takes answers")?;
        let (id, device) = op.devices.iter().find(|(_, d)| d.transfer == a.transfer).map(|(i, d)| (*i, d.clone())).ok_or("not a device this registrar issued that credential to")?;
        if device.evicted {
            return Err("evicted".into());
        }
        let msg = answer_bytes(request);
        if !s.verify(&a.transfer, &msg, None, &a.proof) {
            return Err("not signed under the transfer credential issued".into());
        }
        let mut caught = false;
        for c in op.challenges.iter().filter(|c| device.groups.contains(&c.group)) {
            let Some((_, sig)) = a.answers.iter().find(|(b, _)| *b == c.evidence.basename) else {
                return Err("a challenge left unanswered".into());
            };
            if !s.verify(&a.transfer, &msg, Some(c.evidence.basename.as_bytes()), sig) {
                return Err("an answer that doesn't verify under the credential issued".into());
            }
            caught |= s.nym(sig).as_deref() == Some(c.evidence.nym.as_slice());
        }
        if caught {
            let op = self.operator.as_mut().unwrap();
            op.devices.get_mut(&id).unwrap().evicted = true;
            // Its person registers no other device here.
            if let Some(u) = device.user.as_ref().and_then(|u| op.users.get_mut(u)) {
                u.evicted = true;
            }
            self.save()?;
            return Err("evicted: this device double spent".into());
        }
        Ok(id)
    }

    /// Member: ask to rejoin its class's access group, answering every
    /// challenge on the groups it has been in.
    pub fn access_rejoin(&self, challenges: &[Challenge]) -> Result<(PendingKey, AccessRejoin), String> {
        let (pending, access) = PendingKey::generate(&join_nonce());
        let answers = self.answer(challenges, &access)?;
        Ok((pending, AccessRejoin { access, answers }))
    }

    /// Registrar: a credential in the device's class's current access group,
    /// once its answers clear it.
    pub fn answer_access_rejoin(&mut self, r: &AccessRejoin) -> Result<(JoinReply, Vec<u8>), String> {
        let id = self.check_answers(&r.answers, &r.access)?;
        let op = self.operator.as_mut().unwrap();
        let class = op.devices[&id].class.clone();
        let issuer = op.access.get(&class).ok_or("unknown class")?;
        let reply = issuer.issue(&r.access)?;
        let group = issuer.group_public_key.clone();
        op.devices.get_mut(&id).unwrap().groups.push(group.clone());
        self.save()?;
        Ok((reply, group))
    }

    /// Member: take the new access credential.
    pub fn finish_access_rejoin(&mut self, pending: PendingKey, reply: &JoinReply, group: &[u8]) -> Result<(), String> {
        self.access = pending.finish(&BrioletteV1::of(group.to_vec()), reply)?;
        self.town.classes.get_mut(&self.class).ok_or("unknown class")?.group_public_key = group.to_vec();
        self.save()
    }
}
