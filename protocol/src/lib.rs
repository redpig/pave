//! The pave protocol, built from the kernel's axioms. See `spec/protocol.md`.
//!
//! - [`epochs`]: epoch sequences as exclusive capabilities; rolling is spending
//! - [`tickets`]: holding credentials certified by a clerk, per sequence
//! - [`accept`]: a wallet's knowledge and its acceptance policy
//! - [`gossip`]: two-tier gossip, compressed hints and extended proofs

pub mod accept;
pub mod epochs;
pub mod gossip;
pub mod tickets;

pub use accept::{check, cheat_list, Knowledge, Policy, Refusal, Standing};
pub use epochs::{MAX_TIERS, epoch_schema, head, roll, take_epoch, EpochData, Head, AccessKey, ClassPolicy, ClerkKey, GroupKey, MintKey, RightKey, TrustBundle};
pub use gossip::{Hint, Proof, Want};
pub use tickets::{SignedTicket, Tag, Ticket};
