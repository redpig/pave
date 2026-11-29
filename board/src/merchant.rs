//! Certified merchants (spec/ramps.md; A7 in docs/threats.md): a business
//! licence bound to a stable pseudonym, and merchant tickets that carry it.
//!
//! - **Certification is identity.** A business asks with its access
//!   credential under one pseudonym for the town (`Linkage::Scope`), so its
//!   requests link, as a merchant's should. The registrar checks the
//!   licence it names, outside pave, and certifies that pseudonym: its
//!   respend limit and how many merchant tickets it may get each epoch,
//!   which the town sets by kind of business and any bond.
//! - **Merchant tickets** are tagged with the licence, so a payer's wallet
//!   can show whose invoice it's paying, and carry the respend limit, which
//!   every recipient checks across a coin's provenance
//!   (`pave_protocol::accept`). Small takings pass on, offline too; large
//!   ones go to the ramp or the town's swapper, which retire them.
//! - **Rationed per epoch** by that pseudonym, so what a merchant can move
//!   offline in a partition is at most its limit times the tickets it got
//!   before.

use crate::node::{Node, MAX_BATCH};
use crate::pay::Invoice;
use crate::request::{Linkage, Request, RequestSpec};
use pave_kernel::hash::{hash_of, Hash};
use pave_kernel::{Credential, Scheme};
use pave_protocol::epochs::head;
use pave_protocol::tickets::{SignedTicket, Tag};
use serde::{Deserialize, Serialize};

/// What the registrar certified a merchant for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Certificate {
    pub licence: String,
    /// The most a coin it holds may be worth when it passes it on.
    pub respend: u64,
    /// Merchant tickets it may get each epoch.
    pub per_epoch: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerchantBody {
    pub licence: String,
    pub creds: Vec<Credential>,
}

pub type MerchantRequest = Request<MerchantBody>;

impl Node {
    /// How merchant requests are formed: one pseudonym per holder for the town.
    pub fn merchant_spec(&self) -> RequestSpec {
        RequestSpec { domain: "pave/merchant/v1".into(), scope: self.town.sequence, linkage: Linkage::Scope, max_skew_ms: None }
    }

    /// What merchant tickets are tagged for.
    pub fn merchant_purpose(&self) -> Hash {
        hash_of("pave/merchant/v1", &self.town.sequence)
    }

    /// Business: ask for `count` merchant tickets under `licence`. The same
    /// request, shown to the registrar, is how it asks to be certified.
    pub fn merchant_request(&mut self, licence: &str, count: usize) -> Result<MerchantRequest, String> {
        let epoch = head(&self.view, &self.town.sequence).ok_or("no epoch")?.number;
        let s = self.view.scheme().clone();
        let creds = (0..count).map(|_| s.credential(&self.key)).collect();
        let group = self.town.classes[&self.class].group_public_key.clone();
        self.merchant_spec().sign(&self.access, &group, epoch as u64, 0, MerchantBody { licence: licence.into(), creds }, &[], &[], &[])
    }

    /// The class and pseudonym a merchant request shows.
    fn merchant_nym(&self, req: &MerchantRequest) -> Result<(String, Vec<u8>), String> {
        let groups = self.town.classes.iter().map(|(n, c)| (n, &c.group_public_key));
        let v = self.merchant_spec().verify(req, groups, &[], &[])?;
        Ok((v.group, v.nym))
    }

    /// Registrar: certify the business behind `req`, whose licence it has
    /// checked, with its respend limit and tickets per epoch.
    pub fn certify_merchant(&mut self, req: &MerchantRequest, respend: u64, per_epoch: u32) -> Result<(), String> {
        let (_, nym) = self.merchant_nym(req)?;
        let op = self.operator.as_mut().ok_or("only the town certifies merchants")?;
        op.merchants.insert(nym, Certificate { licence: req.body.licence.clone(), respend, per_epoch });
        self.save()
    }

    /// Town: issue a certified merchant tickets this epoch, tagged with its
    /// licence and carrying its respend limit, within its ration.
    pub fn answer_merchant(&mut self, req: &MerchantRequest) -> Result<Vec<SignedTicket>, String> {
        let epoch = head(&self.view, &self.town.sequence).ok_or("no epoch")?.number;
        if req.period != epoch as u64 {
            return Err(format!("stale request: the clerk is at epoch {epoch}"));
        }
        let n = req.body.creds.len();
        if n == 0 || n > MAX_BATCH {
            return Err(format!("ask for 1 to {MAX_BATCH} tickets"));
        }
        let (class, nym) = self.merchant_nym(req)?;
        let op = self.operator.as_mut().ok_or("only the town operator issues tickets")?;
        let cert = op.merchants.get(&nym).cloned().ok_or("not a certified merchant")?;
        if cert.licence != req.body.licence {
            return Err("certified under another licence".into());
        }
        let used = op.merchant_issued.get(&(nym.clone(), epoch)).copied().unwrap_or(0);
        if used + n as u32 > cert.per_epoch {
            return Err(format!("{} merchant tickets this epoch, and {} allowed", used + n as u32, cert.per_epoch));
        }
        op.merchant_issued.insert((nym, epoch), used + n as u32);
        let tag = Tag { purpose: self.merchant_purpose(), nym: cert.licence.into_bytes(), class: class.clone() };
        let (_, tickets) = self.issue_tickets_with(&req.body.creds, &class, Some(tag), Some(cert.respend))?;
        self.save()?;
        Ok(tickets)
    }

    /// Business: keep merchant tickets, to receive under.
    pub fn take_merchant_tickets(&mut self, tickets: Vec<SignedTicket>) -> usize {
        let s = self.view.scheme().clone();
        let mut n = 0;
        for t in tickets {
            let c = t.ticket.credential.clone();
            if self.know.add_ticket(&s, t) && self.mine.insert(c.clone()) {
                self.merchant_pool.push(c);
                n += 1;
            }
        }
        n
    }

    /// Business: an invoice under one of its merchant tickets, in `credit`
    /// (the town's cash if none).
    pub fn merchant_invoice(&mut self, credit: Option<Hash>, amount: u64, memo: Hash) -> Result<Invoice, String> {
        let to = self.merchant_pool.pop().ok_or("out of merchant tickets")?;
        let ticket = self.know.tickets.get(&to).cloned().ok_or("no ticket for a merchant credential")?;
        self.invoices.insert(to.clone(), (amount, memo));
        let credit = credit.filter(|c| *c != self.town.cash);
        if let Some(c) = credit {
            self.invoice_credit.insert(to.clone(), c);
        }
        self.save()?;
        Ok(Invoice { amount, memo, to, ticket, credit })
    }

    /// Payer: the licence of the certified merchant an invoice is from, if
    /// it's one: its ticket is a merchant ticket from this town's clerk.
    pub fn merchant_of(&self, inv: &Invoice) -> Option<String> {
        let t = &inv.ticket;
        let tag = t.ticket.tag.as_ref().filter(|g| g.purpose == self.merchant_purpose())?;
        (self.trusts_clerk(&t.clerk, t.ticket.epoch) && t.ticket.credential == inv.to && t.verify(self.view.scheme())).then(|| String::from_utf8(tag.nym.clone()).ok()).flatten()
    }

    /// Mark this wallet as one that retires what it takes, as a ramp does,
    /// so respend limits don't bind what it accepts.
    pub fn set_retires(&mut self, retires: bool) -> Result<(), String> {
        self.retires = retires;
        self.save()
    }
}
