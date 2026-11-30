//! Registrars in layers, as Briolette proposes (#66): a town's registrar
//! may require each enrollment to carry a signature from a registrar above
//! it, an identity registrar that vets people, or a city's, a state's.
//! Every layer is the same: an issuer of an anonymous group credential.
//!
//! - **The signature.** The enrolling person signs its join request with
//!   the credential the registrar above issued it, under a basename of this
//!   registrar's own: its pseudonym here, the same however often it signs,
//!   and unrelated to its pseudonym at any other registrar. The registrar
//!   above never sees the device or the wallet.
//! - **The binding.** The town records that pseudonym as the device's user:
//!   it caps how many devices one person registers, and refuses a person
//!   whose device was evicted.

use crate::node::{Join, Node};
use pave_kernel::hash::{encode, hash_of, Hash};
use pave_kernel::{Credential, Genesis, Scheme, Sig};
use pave_scheme_briolette::{BrioletteV1, HolderKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// A signature from a registrar above, over a join request.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Upstream {
    /// The upstream registrar's group.
    #[serde(with = "serde_bytes")]
    pub group_public_key: Vec<u8>,
    pub credential: Credential,
    pub sig: Sig,
}

/// What a town asks of the registrars above it.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct UpstreamPolicy {
    /// The registrars above whose credentials count. None: enrollment
    /// needs no upstream signature.
    pub groups: Vec<Vec<u8>>,
    /// The most devices one person registers here.
    pub per_user: u32,
}

/// A person, as this registrar knows it: by its pseudonym here.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct User {
    pub devices: Vec<Hash>,
    pub evicted: bool,
}

/// The basename a town's registrar takes upstream signatures under: its
/// own, so a person's pseudonym differs from registrar to registrar.
pub fn registrar_basename(genesis: &Genesis) -> Vec<u8> {
    hash_of("pave/registrar/v1", &genesis.root_scope()).0.to_vec()
}

fn join_bytes(join: &Join) -> Vec<u8> {
    encode(&("pave/upstream/v1", &join.transfer.public_key, &join.transfer.nonce, &join.access.public_key, &join.access.nonce))
}

impl Upstream {
    /// Sign `join` for the registrar of `genesis`, with a credential the
    /// registrar above (`group`) issued `key`.
    pub fn sign(key: &HolderKey, group: &[u8], genesis: &Genesis, join: &Join) -> Upstream {
        let s = BrioletteV1::of(group.to_vec());
        let credential = s.credential(key);
        let sig = s.sign(key, &credential, &join_bytes(join), Some(&registrar_basename(genesis)));
        Upstream { group_public_key: group.to_vec(), credential, sig }
    }
}

impl Node {
    /// Operator: require enrollments to carry a signature from one of
    /// `groups`, at most `per_user` devices a person.
    pub fn require_upstream(&mut self, groups: Vec<Vec<u8>>, per_user: u32) -> Result<(), String> {
        let op = self.operator.as_mut().ok_or("only the town's registrar sets its policy")?;
        op.upstream = UpstreamPolicy { groups, per_user };
        self.save()
    }

    /// Registrar: check an enrollment's upstream signature, if the town asks
    /// for one, and return the person's pseudonym here.
    pub(crate) fn check_upstream(&self, join: &Join) -> Result<Option<Vec<u8>>, String> {
        let op = self.operator.as_ref().ok_or("only the town's registrar enrolls")?;
        if op.upstream.groups.is_empty() {
            return Ok(None);
        }
        let u = join.upstream.as_ref().ok_or("this town enrolls only with a registrar above's signature")?;
        if !op.upstream.groups.contains(&u.group_public_key) {
            return Err("not a registrar this town takes".into());
        }
        let s = BrioletteV1::of(u.group_public_key.clone());
        if !s.verify(&u.credential, &join_bytes(join), Some(&registrar_basename(&self.town.genesis)), &u.sig) {
            return Err("the upstream signature doesn't verify".into());
        }
        let nym = s.nym(&u.sig).ok_or("no pseudonym")?;
        match op.users.get(&nym) {
            Some(user) if user.evicted => Err("a person whose device was evicted doesn't register another".into()),
            Some(user) if user.devices.len() as u32 >= op.upstream.per_user.max(1) => Err("that person has registered as many devices as this town allows".into()),
            _ => Ok(Some(nym)),
        }
    }

    /// Registrar: bind a registered device to its person.
    pub(crate) fn bind_user(&mut self, nym: Vec<u8>, device: Hash) {
        if let Some(op) = self.operator.as_mut() {
            op.users.entry(nym.clone()).or_default().devices.push(device);
            if let Some(d) = op.devices.get_mut(&device) {
                d.user = Some(nym);
            }
        }
    }

    /// Registrar: the people this town has bound devices to.
    pub fn users(&self) -> BTreeMap<Vec<u8>, User> {
        self.operator.as_ref().map(|op| op.users.clone()).unwrap_or_default()
    }
}
