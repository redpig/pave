# Pave and Briolette

Pave's credential scheme is Briolette's v1: ECDAA over BLS12-381, from upstream [Briolette/briolette](https://github.com/Briolette/briolette)'s `briolette-crypto`, pinned in `schemes/briolette/Cargo.toml` at `8c66409`. The v1 functions pave uses have the signatures they had in the redpig fork. What differs is how much of Briolette's protocol pave uses. This document maps that protocol, component by component, against pave.

Sources on the Briolette side:
- **Upstream, Briolette/briolette:** the crypto, the protocol (`src/proto/proto/*.proto`), token verification (`src/proto/src/briolette/token.rs`), the wallet, clerk, mint, swapper, tokenmap, validator and receiver, `docs/design/concepts.md` and `theory_of_operation.md`, and the formal models of the token lifecycle, transactions, fork detection and gossip.
- **The redpig fork's `goog-main` branch** (at `82a067c`, pave's earlier pin): the design docs `security_model.md`, `policy_guidance.md`, `recovery.md`, `bitcoin_l2.md` and `decentralization.md`, the bridge, the mobile app, x402 and agent payments, and formal models of revocation and recovery.
- **Upstream changes since,** landed or in review: a fixed group bitfield layout (#57); ticket lifetimes per network-credential group, with the clerk refusing unlisted groups (#56); double-spend challenges answered at ticket requests, linking only the double spender (#60); revocation of every ticket group linked to the double spender's pseudonym, and wallets refusing revoked payers and recipients (#59, #61); wallets choosing their ticket groups; split signing redone, the card signing its own shares (#58); and a rarely-changing trust bundle split out of the extended epoch data, with a tier table of ticket lifetimes wallets check (#63, #64).

## What pave uses of the code

From `briolette-crypto` v1, through [`schemes/briolette`](../schemes/briolette):

| Function | For |
|---|---|
| `generate_wallet_keypair`, `generate_issuer_keypair`, `issue_credential` | Joining a group |
| `randomize_credential` | A fresh unlinkable credential per holding and role |
| `sign`, `verify` | Every signature, with or without a basename |
| `credential_in_group` | Telling which group a credential belongs to |
| `deflate_signature`, `inflate_signature` | Storing signatures without the credential every record already carries: 98 bytes, not 291 |

Everything else pave takes from Briolette is design, not code, mapped below.

## How Briolette fits together

1. **One root of trust: the state signing key.**
   - It's installed on a wallet out of band, and it can stay air-gapped.
   - Each epoch it signs a small `EpochData`: the epoch, a bitfield of revoked ticket groups, and a hash of the `ExtendedEpochData`, the trust bundle.
   - The trust bundle holds:
     - the transfer-credential group keys;
     - the epoch, ticket and mint signing keys;
     - per-class ticket policies (lifetimes by network-credential group);
     - the epoch length;
     - the services' addresses.
   - Every key rotates in the field this way, and the epoch travels in every payment's handshake.
   - The fork's bridge also anchors the key registry on chain.
2. **Mints are trusted by key.**
   - A token's first entry, its base, is the mint's signature over the token's value and its first recipient.
   - A wallet accepts it only if the key is in the bundle's `mint_signing_keys`, so a compromised mint key drops out of the next epoch.
   - The operator can delegate minting, keyed per kind of token, and a wallet may also trust mints the operator doesn't, such as a merchant's loyalty points.
3. **The treasury model is the default.**
   - Everything is minted to a treasury on a long-lived ticket, then distributed.
   - Swappers and the recovery service are ordinary wallets with pools of tokens they withdrew, and never mint.
   - Re-minting online ("trimming") is discouraged, because it puts minting keys online.
4. **Tokens move between tickets.**
   - A ticket is a randomized transfer credential the clerk signed, with a group number, a lifetime and policy tags.
   - Each transfer is signed under the holder's ticket, with the previous signature as its basename, so signing a state twice links the two.
   - A split is a tag on a transfer; the change stays on the payer's ticket.
5. **Abuse is caught, and the abuser evicted:**
   - The tokenmap classifies each token it sees as known, an extension, a valid split, or a fork.
   - A fork yields revocation data, and the culprit's ticket group goes into the next epoch's bitfield.
   - The double spend becomes a proven challenge: it carries the evidence, which a wallet verifies before answering. The registrar keeps the challenges; they aren't published in the epoch. It replaces the challenged network-credential group in the same epoch, and each member answers once, when it rejoins, by signing the challenge's basename under its transfer credential. A device whose answer is the double spender's pseudonym is evicted and can't register again. The clerk takes no answers (#60).
   - The groups of every ticket the culprit asked for under the same request pseudonym are revoked (#59), and a wallet refuses a payer or payee whose ticket group is revoked (#67).
   - The security model bounds eviction at detection time, plus one epoch, plus the network's diameter, plus the ticket lifetime.
6. **Design principles** (#49):
   - no new cryptography where hashing and the ECDAA signatures suffice;
   - linkage scoped to a basename, and never a revealed secret key, which would make re-spent coins traceable;
   - revocation by the ticket-group bitfield and ticket lifetimes, with any list bounded by one ticket lifetime;
   - offline enforcement stops at the bitfield and expiry;
   - challenges are proven double spends, answered once at rejoin.
7. **Policy has a guide:** tiered ticket lifetimes, spending the shortest first, ticket refresh for persistent payment identities, recommended validation rates, and how partitions differ from outages.

## Component by component

| Area | Briolette | Pave | Status |
|---|---|---|---|
| **Root of trust** | The state signing key, installed out of band | The town's genesis and its `Town` record, handed over at enrollment; the epoch sequence's holder signs each epoch and its bundle; a wallet takes the current epoch on that signature, with no chain behind it | Same role. The clerk holding the sequence rotates through the bundle |
| **Trust bundle** | `ExtendedEpochData`, committed by hash in each signed epoch: group, epoch, ticket and mint keys, class policies, epoch length, services | `TrustBundle`, committed by hash in each epoch's data and carried by sync and gossip proofs: mint keys by schema, clerks with the epoch each was replaced, class ticket lifetimes, transfer groups, replaced access groups in their grace, service addresses | Built. A ramp's anchor commits to its hash |
| **Mint trust** | By key, in the bundle; revocable by dropping the key; a token's base needs nothing older | By key, in the bundle, for the gated schemas (cash, ramp credit), with their definitions; a wallet takes the mint on the key, without the budget chain, so provenance starts at the mint; a dropped key's later mints are refused. Mints issue only to floats (`board/src/float.rs`) | Same |
| **Treasury and pools** | Mint to a treasury on a long ticket; swappers and recovery hold pools | Floats: a mint issues only to its issuer's float, and everyone is paid from one | Same model, arrived at separately |
| **Token lifetime** | `valid_until`, set by the mint in the base; historical tickets' expiry not checked | Soft expiry on the last hop; hard expiry from the first ticket's epoch | Differs: pave dates a coin by its first holder's ticket, so a float holding coins must rotate (`FLOAT_LIFE`) |
| **Tickets** | Group, lifetime, created-on; clerk-signed; per-group lifetimes from a committed tier table, checked by wallets (#56, #63); the wallet chooses its ticket group, so the operator can't partition wallets; refresh keeps the credential | Group, epoch, `max_spend`, `respend`, tag, and a lifetime by class from the bundle; refresh keeps the credential and group | Same: lifetimes checked as upstream's tier table is (committed, at most `MAX_TIERS`, a wallet's own its class's), and each ticket's group the wallet's choice, refused by the clerk only out of range or revoked |
| **Ticket requests** | Signed by the network credential with an epoch basename, a few slots per epoch | Signed by the class's access credential, `REFILL_SLOTS` an epoch | Same |
| **Network access** | Network credential per vendor group; services rate-limit by pseudonym | Access credential per class (`board/src/nac.rs`) | Same |
| **Transfers** | Basename = previous signature | Basename = the state spent (kernel) | Same idea |
| **Splits and proof of means** | Split tag, change on the payer's ticket; zero-value splits prove possession | Kernel `Split`; change kept by its holder isn't a hop; zero-value splits prove possession | Same |
| **The payment protocol** | Initiate (epochs), Gossip, Transact (propose), Transfer, with mint keys per item | Invoice, offer, lacks, propose, judge, pay, ack | Same shape |
| **Gossip** | The epoch update, exchanged on every handshake | Two tiers: hints and proofs (`protocol/src/gossip.rs`); the trust bundle is a proof; a wallet behind takes the newest epoch on its clerk's signature | Pave's is richer |
| **Revocation** | Group bitfield, stopping a revoked payer or payee (#67); a double spender's proven challenge answered once at registrar rejoin, under a basename only it signed, and its challenged network-credential group replaced (#60); every ticket group linked to its request pseudonym revoked (#59); wallets refuse a revoked payer or payee (#67) | Revoked groups with their epoch and a window; a double spender's revocation reaches the groups of the tickets it asked for under one request pseudonym that epoch (`cheat_groups`), as upstream's tokenmap links them; a revocation lapses once every ticket issued in the group before it has expired; payer and recipient tickets both checked; a double spend becomes a proven challenge on its class's access group, which is replaced at once, and each member answers once at rejoin (`board/src/eviction.rs`); closing a class refuses its refills, and revokes no group, groups being every class's | Same |
| **Detection** | Tokenmap and validator, operator-run | A tokenmap is optional; any view makes evidence; a validator is a gap (V1) | Differs: pave detects at every meeting, not centrally |
| **Eviction bound** | Detection + epoch + diameter + ticket lifetime, tested | Detection, plus the evidence reaching the clerk, plus the roll after, plus the cheat's ticket life ([protocol.md](../spec/protocol.md), "The eviction bound") | Same: offline, a wallet holding the evidence refuses the double-spent credential at once, and the rest waits on the next roll or the ticket lifetime |
| **Merchant identity** | A fixed ticket certified with a tax id | Merchant tickets tagged with a licence, under a certified stable pseudonym (A7) | Same, plus a respend limit |
| **KYC tags** | Tickets tagged with an out-of-band assertion | A per-purpose pseudonym tag on tickets | Same idea |
| **Escrow** | An escrow tag, settled through the swapper | An escrow holder both parties choose (disputes) | Differs in mechanism |
| **Recovery** | Opt-in binding; after expiry; paid from a pool | Opt-in binding under a pseudonym of its own; holdings registered under it; a delegate's claim pays dead coins' worth from the float; the swapper then refuses the recovered coins, and no pseudonym is held (`board/src/recovery.rs`). Each issuer recovers its own: the town its cash, a ramp its credit, whose float's audit checks the coins each recovery names | Same, without a tokenmap: the holder registers its holdings |
| **Bridge** | Deposit to the depositor's ticket; federation co-signs; key registry anchored | Ramps: deposit to a fresh credential via the float; co-signers; the anchor commits to the ledger and the trust bundle's hash | Same aim, by hash rather than a key registry |
| **Attestation** | Registrar checks a hardware chain | `board/src/attest.rs`, stricter (below) | Built |
| **Decentralization** | Epoch contract, revocation registry, regional swaps with bonded pools | Activity-driven epochs; floats | Regional swaps missing |

## What pave has taken, and what's next

Taken:
1. **A trust bundle in epoch data:**
   - mint keys by gated schema, so a mint can be dropped;
   - clerks, so the clerk rotates;
   - class ticket lifetimes.

   See [protocol.md](../spec/protocol.md), "The trust bundle", and `board/tests/trust.rs`.
2. **Ticket refresh,** keeping a ticket's credential and group.
3. **The rest of the bundle:** the registrar's groups and classes' access keys rotate, service addresses are named, bundles travel in gossip proofs, and a ramp's anchor commits to the bundle.
4. **An eviction bound** ([protocol.md](../spec/protocol.md), "The eviction bound").
5. **Recovery** of town cash and of a card ramp's credit, each from its issuer's float; the ramp's audited against the dead coins it names.
6. **Retiring a rotated registrar's group.** Its credentials are ticketed only until a last epoch in the bundle, by which members rejoin the new group once each, and the town's own key moves at rotation (`board/src/rejoin.rs`).
7. **Mints trusted by key alone.** A coin's provenance starts at its mint, as a token's base does; the bundle carries the gated schemas' definitions with their keys.
8. **Epochs taken on the clerk's signature.** A new member starts from the epoch its enrollment hands over, and a wallet behind takes a later one from any peer: at epoch 30 a new member checks one roll, not thirty.
9. **The root offline.** A scope key and an issuer key the bundle names create the town's scopes and issue every budget after founding, on rights the root delegated once; a member takes what they do on their keys, so after the first bundle nothing it checks is the root's.
10. **A replaced registrar group dropped.** The town's role keys come from an issuer of their own, so a member-registrar rotation moves none; once what the old group's members signed for is dead, the bundle drops it (`drop_group`).

## Aligning with Briolette

Pave follows Briolette's design wherever Briolette lands. The list, in order; the first three are done:

1. **No standing.** Done. Pave's EPID non-revoked proof is gone from payments, refills, swaps, requests and rejoins, with the cheat list it proved against, which grew with every piece of evidence. Offline, a wallet refuses the credential a double spend was signed under, and otherwise checks the bitfield and expiry only.
2. **Eviction as #60 does it.** Done ([`board/src/eviction.rs`](../board/src/eviction.rs)). Pave's double-spend evidence is the proven challenge: a pave split is one record, so two records spending one state are never an honest split. The town's registrar registers each device once, keeps every challenge, unpublished, and replaces the challenged class's access group in the same epoch, with no grace. Each member answers once when it rejoins, signing each challenge's basename under the transfer credential it was issued, and a device whose answer is the double spender's pseudonym is evicted and never registers again. Rejoining a rotated registrar group answers the same challenges. The clerk takes no answers.
3. **No pseudonym holds.** Done. A chargeback's hold revokes the ticket groups of the held signer's request batch from the next roll (as `cheat_groups` links them), bounded by the tickets' lifetimes, and clearing it restores the groups only it revoked. A recovery holds nothing; the swapper refuses the recovered coins. A wallet answers only proven challenges.
4. **The trust bundle as #63 and #64 propose.** Done: a ticket's lifetime is checked against the bundle in force when it was made (`Knowledge::trust_at`), wallets keep their last few bundles (`KEPT_BUNDLES`), and a bundle travels only when it changes, named in each epoch request and in what a wallet has.
5. **A registrar hierarchy (#66).** Done for enrollment (`board/src/upstream.rs`): a join carries a signature from a registrar above, under a basename of this town's own; the town binds the device to that pseudonym, caps devices per person, and refuses a person whose device was evicted. A rejoin carrying one, and cross-registrar eviction, follow upstream as it settles.

Partition mode, non-double-spend proofs for honest tickets in revoked groups, and tickets as tokens (#68) wait for Briolette to settle them.

## What else the fork has (`goog-main`)

1. **Hardware attestation at enrollment.** Built in pave as [`board/src/attest.rs`](../board/src/attest.rs), after the fork's `src/registrar/src/attestation.rs`. Pave's checks:
   - every signature in the chain, RSA and P-384 included;
   - no roots configured means nothing is accepted;
   - every issuer is a CA, and every certificate is in date;
   - on Android, the boot is verified and locked, and the attestation is for a trusted app;
   - on Apple, the key id and credential, the counter and the environment.
2. **The mobile app.** `mobile/` is a Kotlin Multiplatform app: shared Compose screens, UniFFI bindings to the Rust wallet, a QR scanner, Android key attestation and persistence, and `build-rust.sh` for Android and iOS. Pave's [`mobile/`](../mobile) has a C interface and hand-written wrappers not yet built on a device; moving onto that shell, with one UniFFI function over `pave_call`, is the short path to a phone.
3. **Split signing with a card.** `v1::split` divides the signing key between the host and a smart card, whose share needs only G1 scalar arithmetic; upstream's redesign has the card sign its own shares (#58). It's the top tier of [phone-keys.md](phone-keys.md); in pave it would be a second `HolderKey` kind.
4. **Regional swap services with bonded pools,** for weeks offline (`docs/design/decentralization.md`).
5. **x402 and agent-to-agent payments** (`src/x402`, `src/a2a`), which pave's delegated agents would pay through.

## Where pave chooses differently

- **Decloaking.** The fork's registrar mapped a double spender's pseudonym back to the attested device. Briolette now evicts it by a proven challenge answered once at rejoin (#60), keeping only the device's registration, not a map from pseudonym to device. Pave does the same (`board/src/eviction.rs`); its own standing proofs, which made every sender prove it wasn't a cheat, are gone.
- **Epochs.** Briolette's epoch is the operator's logical clock, by default daily. Pave's is a kernel sequence, rolled by activity, so an issuer that rolls faster under load shortens its windows without retuning.
- **Formal models.** The fork has TLA+ for the token lifecycle, gossip convergence, fork detection, revocation and recovery. Pave's models (`CivicKernel`, `CivicGossip` and others) cover its own invariants; they overlap in gossip and revocation and would be worth cross-checking.
