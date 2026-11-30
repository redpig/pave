# Ramps: moving value in and out (design)

Pave's credit stays credit. A **ramp** is an accountable clerk at the edge of a town that exchanges it for something outside: bitcoin, ether, a stablecoin, or a bank transfer. The kernel doesn't change and doesn't learn what is on the other side. The design follows Briolette's bridge (`src/bridge` and `docs/design/bitcoin_l2.md` on the `goog-main` branch of [redpig/briolette](https://github.com/redpig/briolette/tree/goog-main)), whose `L1Client` already hides which chain is behind it.

## What a ramp needs from the outside system

Four things, as in Briolette:

1. **A pool** holding what backs the credit the ramp issued. On Bitcoin it's a Taproot address; on Ethereum, the bridge contract; on a bank, an account.
2. **Deposits** that name who should be credited.
3. **Withdrawals** paid out of the pool, after a challenge period.
4. **Anchors**: a 32-byte commitment per epoch, and the ramp's keys.

## In pave

**The ramp is a clerk with a budget.** The town issues the ramp an `IssueBudget` for a schema of its own, "Pine credit, backed by ramp R", so a ramp that fails hurts only its own credit, not the credit members earn by working. What the ramp issues is meant never to exceed its pool, and that is checked by audit, not enforced: detection, not prevention, as everywhere offline.

**The budget mints only to a float.** The key holding the budget signs nothing but refills of the ramp's float: a credential of the ramp's own, topped up by `float` at a time ([`board/src/float.rs`](../board/src/float.rs)). Deposits and swaps are paid from the float, its change staying there, so the online key that pays people can lose at most what the float holds. Float coins are known from the records alone: a mint's output, and the last part of a split of one back to the same credential. A float is retired after two epochs, since what it pays out dates its hard expiry from the refill. The town's own cash works the same way: enrollment credit, swaps and panels' pay all come from the town's float, never from its minter.

**Deposit:**

1. The depositor's wallet makes a fresh credential and computes its commitment: a hash of the ramp's schema, the credential and a nonce.
2. It sends the outside asset to the pool with the commitment attached: an `OP_RETURN` on Bitcoin, or a contract call's argument. It gives the ramp the credential and nonce, on the board or directly.
3. After the outside system's confirmations, the ramp pays the deposit from its float. The depositor's credential gets its share, the treasury gets the fee, and the rest stays in the float. The split's receipt is a hash of the deposit's id (txid and output) and the commitment.

Each deposit is credited once. A second credit naming the same deposit is visible to anyone reading the ramp's records, and is a ruling against the ramp.

**Withdrawal:**

1. The ramp invoices the holder in its own credit. The invoice's memo commits to the payout address, the amount and a nonce. The holder pays it like any invoice, so the coin can't also be paid away, and a double spend offline is caught when the records meet.
2. The ramp takes the payment with pave's acceptance check, against the evidence it holds and the town's ticks. Its wallet refuses a payment in any other credit.
3. After the challenge period, counted in blocks from when the ramp took the payment, the co-signers each check the withdrawal against their own view and sign the payout.

   The period should cover the town's detection window: how long until a double spend has met the ramp. That is the same window that sets ticket and epoch lifetimes.
4. Evidence of a double spend arriving in that window is the challenge:
   - **Bitcoin:** the co-signers refuse.
   - **Ethereum:** the fraud proof.
5. Once the payout is broadcast, the ramp settles the credit: the town's fee goes to the treasury, and the rest is retired. It retires the credit as the sats leave, never after, so what's outstanding stays within what the pool holds.

**The co-signers are the town's.** On Bitcoin a withdrawal needs the ramp and a threshold of co-signers. If the ramp disappears, the co-signers alone can move the pool after a long timelock, counted from when each output reached the pool. Briolette's design asks for independent, accountable co-signers. In a co-op that is the auditors or dispute panel the members elect ([elections.md](elections.md)). They each check the withdrawal's payment against their own records before signing, so a ramp can't pay out alone.

**Running on its own.** Someone in town for a day or a night shouldn't wait on a person at the ramp or at a co-signer's keyboard. So the ramp and its co-signers run as services, a round per block, and every check above is one a program makes:
- **On.** A deposit is credited once it has `min_conf` confirmations, three on the defaults, about half an hour.
- **Off.** Every withdrawal whose challenge period has passed goes out in one payout. Each pays the town's fee and an equal share of the miners' fee, which is the fee rate times the payout's size. A withdrawal pays at most what it would alone, and the ramp quotes that when it invoices. One the miners' fee would leave under dust waits for a lower fee.
- **Held.** A withdrawal a co-signer won't sign, such as one paid with a double-spent coin, is set aside, and the rest still go.
- **Followed.** A payout is written down before it's broadcast, followed until it confirms, and sent again if the chain drops it. Its credit is settled once, even if the ramp stopped in between.
- **The pool.** The ramp spends only final pool outputs, or the change of its own spends. Before any output gets near the recovery timelock, it folds them all back into one pool output, paying the miners from its own fee address, so the pool keeps every sat. If that address is empty, the ramp says so.
- **Restarts.** The ramp's keys and state are sealed to disk as a wallet's are. What it has credited is read back from its own records, so a restart doesn't credit a deposit again.
- **Once each.** Each co-signer keeps a sealed log of the payouts it signed. It won't sign a second payout of a withdrawal unless the two conflict, or the first can no longer confirm. The threshold must be a majority, so two payouts can't each find enough co-signers who haven't seen the other.

The Ethereum route differs. The contract verifies Briolette's fraud proofs on BN254. Pave's credentials are on BLS12-381, so an on-chain proof would go through a SNARK, as Briolette's decentralization notes describe. Until then the Bitcoin-style co-signing is the honest model on either chain.

**Anchors.** Each epoch the ramp posts a commitment to:
- the town's tick head;
- the boards' roots;
- its own ledger: issued, retired, outstanding.

That's 44 bytes in an `OP_RETURN` on Bitcoin, or a storage write on Ethereum. The pool's balance is public on the chain, so anyone can compare what's outstanding against it. The ramp's clerk key, the co-signers' keys and the pool's address are posted on the town board, and their hash is anchored.

## Paying for the town

A ramp charges a **fee at the edges**: a part of each deposit or withdrawal, minted or paid to the town's operations key. That pays for boards, clerks and dispute panels, and transfers inside the town stay free, which matters for small local payments. The rate is public on the board. Several ramps can serve one town; each is its own clerk with its own pool and schema, so none of them becomes the platform.

**The board sets budget policy.** The members elect a board ([elections.md](elections.md)), and the board adopts the ramp's terms by resolution, as a co-op's board authorizes its budget: the fees, the reserve and its target, the hold, and the refund period, together. A resolution is numbered and takes effect from a stated epoch. The ramp puts it in force only if a quorum of distinct board members signed it with their trade keys, it's newer than any before it, and it leaves alone the ramp's credit and the town's budget for it. Members can see every resolution, so the board answers to them for it.

The fees are separate terms in that policy:
- **an enrollment fee,** flat, once: on a card ramp, from a card's first top-up;
- **a top-up fee,** none by default. Loading credit is free, with no cap, and nothing tells a visitor to load or spend less. Stolen cards are the provider's screening and the chargeback path's to catch, not a cap's;
- **a cash-out fee,** paid by the businesses that take credit back out, as merchants pay to accept cards today.

**Overages go back.** The fees are set a little above what's needed, so costs that rise don't catch the town short. What isn't needed is returned:
- **The ramp's reserve** keeps a target: a share of the live credit, or what it paid out over the last few epochs, whichever is more. The board's policy sets the hold, and how long it's reckoned over.
- **Each refund period,** whatever the reserve has free beyond that target goes back to the businesses, each by the cash-out fees it paid in the period, and at most those fees: a patronage refund, as co-ops pay one, returning what they overpaid. Anything beyond (expired visitors' credit, say) stays in the reserve for the board to decide on, such as lower fees.
- **The treasury** follows the same rule as town policy: it holds the operating budget the board sets, and returns the rest the same way.

**Expired credit** goes back to the reserve. Credit past its hard expiry can never be spent, so what wasn't cashed out isn't owed. Its backing is the reserve's, and it flows out through the same refund. A wallet should show when its balance expires, and let it be given away first.

Whether a free top-up is sustainable depends on the provider's fee on each top-up, chargeback losses, the town's costs, and how much credit expires unspent. [`sim/ramp_cost_sim.py`](../sim/ramp_cost_sim.py) works out the cash-out fee that breaks even for a few kinds of town, with invented numbers, so read it relatively.
- **Little breakage:** in a town of residents, free card top-ups need a cash-out fee near 4%, above what merchants pay to take cards, because the provider charges on every top-up. A cheaper way in (a bank transfer, which also can't be charged back) or a small top-up fee closes the gap.
- **Real breakage:** in a town of visitors who leave credit behind, the fee can be far lower, and the rest goes back to the businesses.

The pool's yield is another possible source. It brings custody and regulatory questions, so it's out of scope here.

## The unit

- **A bitcoin ramp** backs credit in sats. Its value moves with bitcoin.
- **A town that prices in dollars** wants a dollar ramp: a stablecoin, or a bank account. The `L1Client` shape fits a bank as well as a chain: deposits are incoming transfers with a reference, withdrawals are payouts, and anchors go on the board alone.

Exchanging between a ramp's credit and the town's own is a swap at a posted rate, by whoever offers it.

## A card ramp

A town whose visitors pay by card has a ramp over a payment service provider instead of a chain. The design is the reloadable card's: a visitor tops up, spends in town, and what's left stays town credit. Visitors don't cash out. Businesses do, to their bank accounts.

- **The rails** are `Rails`, the bank-shaped side of Briolette's `L1Client`. They provide captured top-ups carrying the depositor's commitment as their reference, the issuers' chargebacks and the ramp's answers to them, payouts to a business's bank account, and the merchant balance that backs the credit.
- **Top-ups** are credited when captured. A share of each, the reserve, isn't minted, so the account holds more than the credit.
- **Cash-outs.** A business registers a payout account under its trade key, the stable pseudonym it's known by, and signs each cash-out with it. At the bank the business is named anyway, as with any card acquirer. Each epoch it may be paid the terms' allowance, or twice its average over the trailing epochs if that's more. Anything more waits. A new or changed payout account waits too, so a stolen key can't redirect a business's takings at once. A business whose wallet is lost or copied replaces its trade key with a new wallet's: a bank transfer from its payout account, naming the new key, puts it in force, and the old key speaks for no one. For `trailing` epochs after the account changes, only the account it had before can confirm, which restores that account, so a thief who changed the account can't. A successful business's ordinary day goes out at once, and a new shop suddenly taking in a lot waits.
- **Bonds.** A better-funded business can post a bond, by bank transfer from its own registered payout account. Anything else, such as a transfer from another account or one naming no business, goes back where it came from, so a stolen or kited account can't buy a business higher limits. A bond raises its cash-out allowance at once, as a record would, and it's the business's own first-loss cover. It comes back once no chargeback could still reach it. A business can start without one: certification is identity, not money.
- **Chargebacks follow the money, with no one filing anything.** A coin a business cashes out carries its history back to the mint, so the ramp can trace how much of it came from a charged-back top-up (`Node::traced`). Value is followed through transfers, shared pro rata through splits, and added up through merges. A lost chargeback is traced from the depositor's credit to the businesses it reached. Each business's share is paid, in order, by:
  1. its earned coverage: a share of what it cashed out over the trailing epochs (`coverage_bps`, 1% by default), which the reserve pays as far as it's free. A café's normal friendly-fraud noise stays inside it; a shop many visitors charge back blows through it.
  2. its bond;
  3. what it still has due, withheld; and after that, what it owes from later payouts.

  The chargeback is traced from the depositor's credit. The part of a top-up kept back as reserve, and the town's fee, were never the depositor's to spend, so the reserve pays those. Value still in circulation is collected when a business cashes it out; credit nobody cashes out is never paid. What a business owes doesn't count as held until it's netted: a shop that took a scam's money and left may never pay.
- **Counterclaims.** While a chargeback is open, a business can contest it under its trade key, and the ramp passes its evidence to the provider beside its own records. If the network finds for the cardholder anyway, that business can dispute its share ([disputes.md](disputes.md)). Ruled for it, the reserve takes the share on: what it owes is forgiven, and what it paid comes back as far as the reserve is free. The other way, a cardholder can name the payment it disputes (it must come from the charged-back top-up) and dispute it as a scam. Ruled so, that payment is its business's to pay, whatever its coverage. The ramp waits a few epochs (`dispute_window`) for the filing.

- **Top-ups at checkout.** A payer can also pay one purchase by card as it checks out, as app and game stores do. Its wallet commits the card payment's reference to the merchant's invoice (its credential, memo and amount), and the ramp pays that invoice straight from its float. The card is charged the purchase plus the reserve and a service fee for the card payment (`purchase_bps` and `purchase_fixed`, the provider's own rate by default); what's left beyond the purchase goes to the treasury. Nothing is credited to the payer. The purchase is read back from the ramp's records, so it's paid once across a restart, and a card payment too small to pay its invoice goes back. A chargeback of it names its purchase as it opens, so the dispute is about that purchase, at a pop-up or anywhere, with no tracing through change. The fixed part of the fee makes checkout costly for small purchases; a preloaded balance pays it once.
- **Funding the reserve.** What a top-up keeps back goes first to its own chargeback, so a young town's reserve has little free to cover anyone. The board lists accounts that may fund it (`funders`: the treasury's, an insurer's). A bank transfer from one, with the reserve's reference, is first-loss money: free to cover businesses, and never refunded to them as patronage, which refunds only what's beyond the target and the funding. A transfer from any other account goes back.
- **Credit paid on.** A payee's wallet sees how card credit has travelled since a float paid it out: kept by its depositor (the credit and its change), paid on once, or more (`Node::travelled`). What its payer was itself paid is the payee's exposure: a chargeback would follow it there. A business sets a cap on that per payment, which its wallet enforces, and registers the same cap with the ramp. A share of a chargeback that reached it through someone else's payment is covered by the reserve in good faith, after its earned coverage and as far as the reserve is free, up to that cap; above it, the share is the business's own. The ramp reports the records of the people in the middle, the payers who passed on what they'd been paid. The town holds each of them: the ticket groups of every ticket asked for in the same request as theirs are revoked from the next roll, as Briolette revokes a double spender's linked groups, until the town clears the hold, which restores the groups only that hold revoked. Chargebacks land late, so this finds whoever is still around rather than stopping anything live.
- **Double spends.** Two copies of a wallet can spend one coin offline at two businesses; the first to reach the ramp is paid, and the other holds a coin no one will take. That business claims for it, signed with its trade key and as the coin's holder. The ramp follows the coin back through the records it's given to the state spent twice, which it holds evidence of, finds whose card credit that was, and charges the card for the business, under the terms the cardholder accepted. The card is barred: its later top-ups aren't credited. If the charge is declined, the card owes the business, and its next top-up pays that, the rest going back to the card. A chargeback of the ramp's own charge is the reserve's.

The trust model is weaker than Bitcoin's. Co-signers can't co-sign a bank account: the provider and the ramp hold the money, and the auditors check payouts against the provider's statements. That's detection, not prevention.

**Swaps.** Ramp credit allows five offline hops, and every payment's change is one, so after a few payments a wallet's coin is too deep to pass on. A wallet swaps it with the ramp, online: it pays the coin to a swap invoice, and the ramp retires it and pays its worth fresh from its float. A chargeback's claim on the old coin moves to the new one, so a swap washes nothing off. A ramp, which retires what it takes, ignores the hop limit, so a business can always cash out. Neither a ramp nor the town's swapper will swap a coin a respend limit binds, or it would wash the limit off: a merchant's large takings go out by cash-out.

**Certified merchants.** Selling as more than a gig worker needs a business licence bound to a stable pseudonym ([`board/src/merchant.rs`](../board/src/merchant.rs); A7 in [threats.md](../docs/threats.md)). Certification is identity, not money: a business can start with no bond.
- **The pseudonym.** A business asks with its access credential under one pseudonym for the town, so its requests link, as a merchant's should. The registrar checks the licence outside pave and certifies that pseudonym, with a respend limit and a ration of merchant tickets per epoch. The town sets both by kind of business, and by any bond posted at a ramp.
- **Merchant tickets** are tagged with the licence, so a payer's wallet can show whose invoice it's paying. They also carry the respend limit.
- **The respend limit binds passing on, not receiving:** a coin held under a merchant ticket can be passed on only if it's worth at most the limit. Small takings flow on, offline too (a café paying the baker), and large ones wait for the network. A time hold would be simpler, but recipients judge time by the epochs they've heard, and epochs freeze in a partition, so held coins would never clear offline.
  - **Checked across the provenance.** A cap on one payment is beaten by splitting: five 1,000 coins sent to the merchant's own credentials each look fine at the next hop. So recipients check, from the records every payment carries, that nothing signed under a limited ticket spent more than its limit. The breach stays visible however many hops later, as revoked groups taint earlier hops.
  - **Large takings** go to a ramp or the town's swapper. Both retire what they take, so the limit doesn't bind them.
  - **Many small payments** are bounded by how many merchant tickets a shop holds, and those are rationed per epoch by its pseudonym. In a partition, what a shop can move offline is at most its limit times the tickets it got beforehand.

## Design: the treasury enforces the backing

*Built for the card ramp: mints go only to floats, the trust bundle names the keys that may mint, and the float is audited against the provider's attestations.*

The aim is a ramp whose minting is deterministic. It wouldn't need a fixed pool, as Bitcoin's is, and a mint compromise would stop being a worry. That takes no kernel change. A mint already issues only to a float (`board/src/float.rs`), so the treasury holding it is every coin's first hop. The treasury is where the backing is enforced, and the records are where it's audited.

**The chain: mint, then treasury, then backed payout.**
1. **The mint** signs only refills of the treasury's float. That's built.
2. **The treasury** pays only what an inflow backs, and each backing once:
   - for a deposit, the confirmed transaction or the provider's capture;
   - for a swap, the coin retired.

   Each payout's receipt names its backing: a deposit's receipt does today, and a ramp swap's names the retired state. The treasury keeps a sealed log, as a co-signer does, and reads its own records, so a backing is never paid twice across a restart.
3. **Wallets** take a ramp's credit only if its first hop is a treasury the town recognizes.

**Trusting the mint: the trust bundle.** As in Briolette, mints are trusted by key ([`docs/briolette.md`](../docs/briolette.md)). Each epoch's data commits by hash to the town's trust bundle, which travels with the epoch and names the keys trusted to mint each gated schema: the town's cash minter and each ramp's budget key. A wallet refuses a coin of a gated schema minted by a key the bundle doesn't trust for a mint that late, dated by the float's ticket (`Refusal::UntrustedMint`). That's built. So:
- **The budget key is the one to guard.** It signs only refills, rarely, so it can be kept cold.
- **Its refills are public.** A refill is a mint record anyone can see, so one that wasn't asked for, or whose float pays out without backings, shows up on audit.
- **The answer is to drop the key.** The town drops it from the bundle (`untrust_mint`), and from the next epoch every wallet that has the bundle refuses what it mints. Coins it minted before stay good.

**The audit.** Anyone holding the records can check four things:
- No backing was paid twice (`ramp_ledger`'s double credits, already).
- Every refill was either paid out against backings or retired.
- Each backing is genuine. The treasury posts its attestations on the board: an SPV proof for a Bitcoin deposit, or the provider's signed capture for a card. A checkout payout's receipt carries the merchant's invoice memo, so the attestations are also where each one's backing is named.
- A swap is one-for-one against its retire record. The record stays with the treasury and the auditors, so no history travels with the new coin, and swaps keep cutting it.

**What a compromise costs:**
- **The budget key:** what it mints until the town notices and drops it, which every refill makes visible.
  - A thief who stockpiled tickets before the drop can date mints within their soft expiry, which caps how far back.
  - After that, nothing new.
- **The treasury's key:** at most its float, paid against backings that don't check out. The records and the posted attestations prove it.

Compared with a nullifier on `Mint` in the kernel, a double payout here is an auditor's finding, with the records as proof, rather than kernel evidence that makes every wallet holding it refuse the key. The answer is the town's: dropping the key from its trust bundle, as Briolette drops a mint key. That fits an accountable role, and the kernel stays as it is.

**Built:**
- **The backing log** is the ramp's own records: a top-up or purchase is credited once, read back from them, as RP1 and RP13 already require.
- **Attestations:** the provider signs each capture (`Rails::attest`), and the ramp publishes one per capture it credited (`CardRamp::attestations`), with a checkout top-up's claim.
- **The audit:** `card::audit` checks every payment from the float, which must be either a top-up's credit or a purchase backed by a signed capture, or a swap backed by the retire of the coin it replaced, worth as much, or a recovery backed by the dead coins it names. Anything else is unbacked, such as a stolen key paying itself, as is an attestation the provider didn't sign.
- **Recovery:** a visitor who registered a binding and its holdings with the ramp, before losing the phone, has its delegate claim the credit for a new wallet once the coins are past hard expiry and the cooling-off (`CardRamp::recover`, after board/src/recovery.rs). The ramp pays it afresh from its float, so it's owed again, out of the reserve its expiry had freed. The payment's receipt commits to the coins it recovers and the ramp publishes them; the audit backs it only by coins still unspent, past hard expiry, and named by no other recovery.
- **The anchor** commits to the trust bundle's hash.

The auditor takes the reserve share an attestation states, so it checks that against the terms in force, which board resolutions make public. Posting attestations to a board, and the same audit for the Bitcoin ramp against SPV proofs, are still to build.

**Open questions:**
- **Headers for Bitcoin,** so an auditor or a swapper can check SPV proofs: checkpoints in the town's epoch data, or a node of its own.
- **Reorgs:** a reorg deeper than `min_conf` removes a backing after its credit is out, as today (RP2), but now provably.
- **The provider's signing key:** its rotation. A chargeback still reverses an attested capture through the existing reversal machinery.
- **Outflows:** whether every payout should cite the retire records it pays out. On Bitcoin the co-signers already check this.

## What's built and what isn't

- **In Briolette:**
  - the `L1Client` trait;
  - an Ethereum contract, with a client that runs;
  - a Bitcoin client that so far simulates deposits, with the Taproot scripts and the `OP_RETURN` formats.
- **In pave**, a Bitcoin ramp:
  - **The credit** ([`board/src/ramp.rs`](../board/src/ramp.rs)): the ramp's schema and budget; deposit claims and their commitments; crediting a deposit as a payment from the ramp's float (the depositor's share and the fee); withdrawal invoices whose memo commits to the payout; settling a payout; and `ramp_ledger`, the audit anyone can run from their records, which finds double credits.
  - **Invoices name their credit.** A town with a ramp has two credits, and a wallet refuses a payment in the wrong one.
  - **The pool** ([`ramp/src/pool.rs`](../ramp/src/pool.rs)): a Taproot output with an unspendable key path and two leaves. One needs the ramp and `k` of `n` co-signers; the other needs `k` co-signers alone once an output has been in the pool for the recovery timelock. Both take exactly `k`: they end `<k> NUMEQUAL`, so Bitcoin refuses more signatures as it does fewer. The timelock is relative (`CHECKSEQUENCEVERIFY`), 4,320 blocks unless the ramp's terms say otherwise; the tests use ten and twelve. It also has the sighashes and witnesses for spending it, the most a spend can weigh once signed (what fees are sized by), and the `OP_RETURN` formats: `PAV\x02` plus a 32-byte commitment for deposits, and `PAV\x01`, epoch and hash for anchors.
  - **The chain** ([`ramp/src/chain.rs`](../ramp/src/chain.rs)): an `L1` trait in the shape of Briolette's `L1Client`, and a chain with regtest's rules in memory behind it. It tracks confirmations, unspent outputs and where a sent transaction stands, and can drop its mempool as a restarted node does. It refuses an unconfirmed or spent input, more out than in, less than regtest's least relay fee, a pool spend that doesn't verify by the leaf it names, a key spend without its key, or an input still under its relative lock time (BIP 68).
  - **bitcoind** ([`ramp/src/bitcoind.rs`](../ramp/src/bitcoind.rs)): the same traits over bitcoind's JSON-RPC. A watch-only wallet follows the pool and the ramp's fee output, and a faucet wallet pays deposits and mines. The fee rate is the node's `estimatesmartfee`, when it has one. The end-to-end test runs on both chains. [`ramp/regtest.sh`](../ramp/regtest.sh) starts a throwaway regtest node and runs it, and it passes on Bitcoin Core v32.1: Bitcoin's own interpreter accepts the pool's co-signed spends and the anchors, and rejects a payout with too few co-signers or altered after signing. It also accepts the co-signers' sweep through the recovery leaf once the pool's outputs are past the timelock, and rejects one before then (`non-BIP68-final`), one with too few co-signers, and one whose inputs' sequence is under the timelock, which only the leaf's `CHECKSEQUENCEVERIFY` catches.
  - **The roles** ([`ramp/src/lib.rs`](../ramp/src/lib.rs)):
    - `Ramp`, opened with its `Terms` and sealed to disk:
      - scans for and credits deposits;
      - quotes, invoices and takes withdrawals;
      - builds batched payouts, sends them and follows them until they confirm;
      - refreshes the pool;
      - anchors epochs.

      It pays for refreshes and anchors from its own fee output.
    - `Cosigner` reviews a payout against its own view and chain before signing it, and keeps a sealed log of what it signed. For each withdrawal it checks:
      - the challenge period;
      - the memo's address and amount;
      - that the payment was in the ramp's credit;
      - for a double spend;
      - that it's in the payout once, and not in another payout this co-signer signed that this one doesn't conflict with;
      - that its output pays the recipient its share.

      For the payout as a whole it checks that every input is the pool's, that the change goes back to it, that the miners get exactly the withdrawals' shares, and that the fee rate is within its own cap. It signs a refresh only if the refresh puts back in the pool what it takes out. It signs a sweep through the recovery leaf only if every input is the pool's and every output pays where the town agreed the pool goes, such as a new ramp's pool.
    - `Sweep` is the co-signers moving the pool without the ramp: the pool's outputs past the timelock in, each with the timelock as its sequence, and one output out, less the miners' fee.
  - **Running on its own** ([`ramp/src/auto.rs`](../ramp/src/auto.rs)): `Ramp::tick` is a round. It credits deposits, follows what was sent, then refreshes the pool if that's due, or else pays out every ready withdrawal, setting aside any a co-signer holds. Its `Event`s say what it did, and what it couldn't do alone. A co-signer is a `Signer`; `AutoCosigner` runs one over its own pave wallet, synced from the ramp's records by the usual bundle.
  - **A card ramp** ([`ramp/src/card.rs`](../ramp/src/card.rs)), as above: `Rails` and `SimPsp`, an in-memory provider; top-ups with a reserve; registration and cash-outs under trade keys, with allowances; bonds from the payout account; chargebacks answered, traced and charged by coverage, bond and what's due; contests and both kinds of dispute; and netting what businesses owe. [`ramp/tests/card.rs`](../ramp/tests/card.rs) runs an evening of visitors through it:
    - friendly fraud traced to the café and paid by its coverage;
    - a scam the shop pays in full, coverage or not, while the café the same visitor paid is untouched, and the shop's debt netted from its later takings;
    - the café contesting a chargeback, losing at the network, and winning its dispute;
    - a chargeback the ramp wins;
    - forged registrations, cash-outs and contests;
    - a restart.

    Bonds from the right and wrong accounts, coverage and allowances, withholding at cash-out, a share refunded or forgiven, the enrollment fee and free top-ups, the board's resolutions, expired credit freeing the reserve, patronage refunds, and tracing through merges and splits have their own tests.
  - **Certified merchants and the respend limit** ([`board/src/merchant.rs`](../board/src/merchant.rs), and the respend check in `pave-protocol`'s acceptance check). [`board/tests/merchant.rs`](../board/tests/merchant.rs) covers:
    - certification and its ration, and another licence refused;
    - a payer's wallet seeing the licence;
    - small takings passed on with no epoch rolled;
    - large takings refused, whole and split;
    - a ramp taking them.
  - **Tests**:
    - [`ramp/tests/ramp.rs`](../ramp/tests/ramp.rs) runs sats in, credit around, and sats out end to end, then the audit, the anchor and each refusal. Along the way: a restart, a forged credit receipt, a second payout of one withdrawal, a refresh and its tampering, and three signatures where the leaf takes two. Last, the co-signers sweep the pool to a new ramp's pool after the timelock, but not before it, not with one co-signer and not with a short sequence.
    - A night of visitors runs with no one at a keyboard. Three visitors deposit, are credited, buy dinner and cash out in one payout, and one who double-spent is held. The ramp and a co-signer restart, the fee address is funded only once the ramp asks, and a dropped payout is sent again. No pool output reaches the recovery timelock.
    - A third test raises the fee rate until a withdrawal would be left under dust, and lowers it again; the withdrawal is paid exactly what it was quoted.

    All of these run in memory, and the first two on bitcoind too.     - [`ramp/tests/pool.rs`](../ramp/tests/pool.rs) covers the spending rules, including the recovery leaf's and BIP 68's at the block either side of the timelock, and coin selection.

    Each check has a mutation that the tests catch.

Not yet built:
- **Signet, testnet or mainnet.** The bitcoind client drives regtest only. Reading a chain it doesn't mine needs only `L1`, but the addresses are regtest's throughout.
- **Reorgs.** Payouts spend only final outputs, but nothing handles a reorg deeper than `min_conf`.
- **Bumping a payout's fee.** A payout stuck under a rising fee rate is sent again as it is; replacing it needs the co-signers to sign again.
- **Co-signers over the network.** `Signer` is the seam, and `AutoCosigner` runs in the ramp's process, as do the tests. A co-signer elsewhere would answer the same calls.
- **Releasing a hold.** A held withdrawal waits for a ruling, which isn't wired to the ramp.
- **Leftovers under dust.** Credit worth less than a payout's fees, at today's rate, can't leave as sats. A visitor can spend it in town or give it away.
- **Unclaimed deposits.** A deposit whose claim never reaches the ramp stays in the pool, beyond what's outstanding. There's no refund.
- **Faster deposits.** Three confirmations take about half an hour. Lightning is an open question below.
- **A ramp daemon.** The rounds run from tests; nothing runs them against a node on a timer yet.
- **For the card ramp:**
  - **A real provider.** Only `SimPsp` exists.
  - **The treasury's refund.** Only the ramp's reserve refunds today; the treasury's budget and its return are town policy, not yet code.
  - **The board from the election.** The town seats the board's trade keys and quorum by hand, as it gives a ramp its co-signers; re-seating it after an election isn't built, nor are resolutions for the Bitcoin ramp.
  - **The swapper for merchant takings.** It should reissue large takings as limited pieces at a rate set by the merchant's record, and carry any chargeback claim onto the new coins. Today it simply retires what it takes.
  - **Scaling a merchant's limits by its bond.** The registrar sets them by hand.
  - **Refusing reversed coins.** Today a reversal is collected only when a business cashes out. Wallets don't yet refuse a coin a reversal claims.
  - **A ruling against the cardholder.** Friendly fraud doesn't yet hold the visitor, revoking their request batch's ticket groups, as a chargeback's trace holds the people in the middle.
  - **Wallets paying with live coins.** A wallet pays from the first coin that covers the amount, even one the payee will refuse as expired.
- **The co-signers' keys from the town's election.** Today they are given to `Ramp::open`.
- **Posting the keys and the pool's address on the board.** The anchor commits to the tick head and the ledger, but not yet to the boards' roots.
- **An Ethereum or bank `L1`.**

Open questions, as in Briolette's note:
- how the co-signers' keys are made and rotated;
- managing the pool's UTXOs and fees;
- handling reorgs;
- when BitVM could replace the co-signers;
- whether Lightning could carry small deposits and withdrawals.
