# CivicRevocation TLA+ results (2026-11-30, TLC 1.8.0)

A cheat holds many coins, each under its own unlinkable credential, and evidence of a double spend names only one of them. This model checks how pave contains it the way Briolette does: offline, by refusing the named credential and revoked payers; at the clerk's next roll, by revoking the cheat's linked ticket groups and replacing its class's access group; and at rejoin, by evicting the cheat alone. It replaces CivicStanding, which modeled the standing proofs pave no longer has.

## What is modeled

- **Sites.** Two sites, each with its own view of every coin. A dishonest holder can sign one coin position at both.
- **Credentials.** Every holding is under a fresh credential `<<person, coin, hop>>`, in a ticket group its holder chose (groups aren't tied to classes), stamped with the epoch the site knows.
- **Evidence.** Evidence forms where both uses of a credential meet (`Detect`), spreads by gossip, and reaches the clerk (`Report`).
- **Revocation.** A revoked group stops the payer, the coin's last hop, and no earlier hop (Briolette #67).
- **The clerk's roll.** It may revoke any groups; for each double spend it holds evidence on, it revokes the linked groups (every ticket the cheat holds stamped with the same epoch: one request's batch, #59) and replaces the cheat's class's access group, so every member of that class must rejoin before it gets a ticket.
- **Rejoin.** A member answers the challenge under its own key: the cheat's answer is the challenge's pseudonym, so it alone is evicted and never gets a ticket again (#60).
- Expiry is left to CivicGossip.

## Properties

| Property | What it says |
|---|---|
| NoFalseFlag | Evidence, at any site or the clerk, only ever names a credential that signed one position twice. |
| KnownStopped | Honest recipients take nothing from a credential their site holds evidence on. |
| Contained | Honest recipients never take a coin whose payer's ticket group they know is revoked. |
| NoStranding | An honest holder whose own ticket isn't revoked can always pay another honest person at its site, whatever groups the coin passed through. |
| LinkedRevoked | For every double spend the clerk held evidence on at a roll, the cheat's ticket group is revoked. |
| NoFalseEviction | Only cheats are evicted. |
| CheatOut | A cheat the clerk challenged gets no ticket afterwards. |

## Runs

Constants: People {a, b, m}, Bad {m}; a is in class hw, b and m in class sw; Groups {1, 2}; m holds both coins; MaxHops 3, MaxEpoch 2; symmetry over sites and coins.

| Config | Result |
|---|---|
| Safe, MaxHops 2 (`Rev_Safe2`) | No error, 1,653,206 distinct states, depth 18 (exhaustive) |
| Safe, MaxHops 3 (`Rev_Safe`) | No error in 46 million distinct states to depth 13 in an hour, not exhausted; no error in 2.6 million states of random traces to depth 40 (`-simulate`) |
| Bug fakeevidence (a site keeps evidence on an honest credential) | NoFalseFlag violated |
| Bug nolasthop (the payer's own revoked ticket doesn't stop the coin) | Contained violated |
| Bug history (a revoked group anywhere in the history stops the coin) | NoStranding violated |
| Bug nolink (the roll doesn't revoke the cheat's linked groups) | LinkedRevoked violated |
| Bug noreplace (the roll doesn't replace the cheat's class's access group) | CheatOut violated |
| Bug anyevict (any member who rejoins is evicted) | NoFalseEviction violated |

Six injected faults, each caught by the invariant it targets.

## Findings

1. **Offline, only the named credential and revoked payers stop.** The cheat's other coins pass until the clerk's roll; that is Briolette's trade-off (#49), and KnownStopped and NoFalseFlag hold together without any proof beyond the evidence itself.
2. **Revocation must stop the payer, and only the payer.** Exempting the payer (nolasthop) lets a revoked group keep paying; checking the whole history (history) strands honest holders whose coins once passed through it.
3. **The roll does the containing.** Without the linked groups (nolink) the cheat's batch keeps paying; without replacing the class's access group (noreplace) the cheat keeps getting tickets.
4. **Eviction is by the answer, not the class.** Evicting by class membership (anyevict) evicts honest members; evicting by the answer's pseudonym evicts the cheat alone.
