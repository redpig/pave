--------------------------- MODULE CivicRevocation ---------------------------
(***************************************************************************)
(* Revocation and eviction, as Briolette does them (#49, #59, #60, #67).   *)
(*                                                                         *)
(* A cheat holds many coins, each under its own unlinkable credential.     *)
(* Evidence of a double spend names one credential. The questions:         *)
(*                                                                         *)
(*  - Offline: is the credential the evidence names stopped wherever the   *)
(*    evidence is, and nobody honest ever flagged?                         *)
(*  - Revocation: a revoked group stops the payer, not earlier hops. Is a  *)
(*    revoked payer stopped, while no honest coin is stranded by a group   *)
(*    it passed through?                                                   *)
(*  - The clerk's roll: once it holds the evidence, are the cheat's linked *)
(*    ticket groups revoked, and its class's access group replaced?        *)
(*  - Eviction: each member of a replaced class rejoins, answering the     *)
(*    challenge. Is the cheat, and only the cheat, evicted, and does it    *)
(*    get no ticket after?                                                 *)
(*                                                                         *)
(* Two sites, each with its own view of every coin; a dishonest holder can *)
(* sign one coin position at both. Evidence forms where both uses meet     *)
(* (Detect), spreads by gossip, and reaches the clerk (Report). Every      *)
(* holding is under a fresh credential <<person, coin, hop>>, in a ticket  *)
(* group its holder chose, stamped with the epoch its site knows. A        *)
(* cheat's linked tickets are those it holds stamped with the same epoch   *)
(* as the double-spent one: one request's batch. Expiry is checked in      *)
(* CivicGossip and left out here.                                          *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS Sites, People, Bad, Coins, Holder0, Class, Groups, MaxHops, MaxEpoch, Bug

ASSUME Bad \subseteq People
ASSUME Bug \in {"none", "fakeevidence", "nolasthop", "history", "nolink", "noreplace", "anyevict"}

Honest == People \ Bad
Person(cr) == cr[1]
Last(h) == h[Len(h)]
Sender(h) == Last(h).cred

VARIABLES
    own,      \* own[s][c]: the coin's history as site s sees it, a sequence of hops [cred, g, ep]
    ep,       \* the clerk's epoch
    rev,      \* rev[g]: the epoch group g was revoked in, 0 if not revoked
    kep,      \* kep[s]: the epoch site s knows
    krev,     \* krev[s]: the revocations site s knows
    ev,       \* ev[s]: credentials site s holds evidence on
    cev,      \* credentials the clerk holds evidence on
    rolled,   \* credentials the clerk held evidence on at a roll: challenged
    needs,    \* people whose class's access group was replaced: they rejoin first
    evicted,  \* people evicted at rejoin
    signed,   \* every transfer ever signed: [c, pos, from, to]
    broken    \* ghost: which guarantees were ever skipped

vars == <<own, ep, rev, kep, krev, ev, cev, rolled, needs, evicted, signed, broken>>

Init ==
    /\ own = [s \in Sites |-> [c \in Coins |->
                 << [cred |-> <<Holder0[c], c, 1>>, g |-> CHOOSE g \in Groups : TRUE, ep |-> 0] >>]]
    /\ ep = 0
    /\ rev = [g \in Groups |-> 0]
    /\ kep = [s \in Sites |-> 0]
    /\ krev = [s \in Sites |-> [g \in Groups |-> 0]]
    /\ ev = [s \in Sites |-> {}]
    /\ cev = {}
    /\ rolled = {}
    /\ needs = {}
    /\ evicted = {}
    /\ signed = {}
    /\ broken = {}

(* Credentials that signed two different transfers from one position. *)
Cheated == {t.from : t \in {t1 \in signed : \E t2 \in signed :
                t1 # t2 /\ t1.c = t2.c /\ t1.pos = t2.pos /\ t1.from = t2.from}}

(* Every hop holding credential cr, anywhere. *)
HopsOf(cr) == {x \in UNION {{own[s][c][i] : i \in 1..Len(own[s][c])} : s \in Sites, c \in Coins} : x.cred = cr}

(* A cheat credential's linked ticket groups: the groups of every ticket    *)
(* its person holds stamped with the same epoch: one request's batch.       *)
Linked(cr) ==
    LET mine == UNION {{own[s][c][i] : i \in 1..Len(own[s][c])} : s \in Sites, c \in Coins}
        eps == {x.ep : x \in HopsOf(cr)}
    IN {x.g : x \in {y \in mine : Person(y.cred) = Person(cr) /\ y.ep \in eps}}

(* Does a coin with history h stop at a recipient that knows revocations r? *)
(* The payer's own ticket only (#67); the history fault checks every hop.   *)
Stops(h, r) ==
    \/ r[Last(h).g] > 0 /\ Bug # "nolasthop"
    \/ Bug = "history" /\ \E i \in 1..Len(h) : r[h[i].g] > 0

(* The recipient's policy at site s, for a coin with history h. *)
Accepts(q, s, h) ==
    \/ q \in Bad
    \/ /\ Sender(h) \notin ev[s]
       /\ ~Stops(h, krev[s])

(* The holder of c at site s pays q, on a ticket in group g q chose. *)
Transfer(s, c, q, g) ==
    LET h == own[s][c]
        from == Sender(h)
        p == Person(from)
        to == <<q, c, Len(h) + 1>>
        t == [c |-> c, pos |-> Len(h), from |-> from, to |-> to]
    IN
    /\ Len(h) < MaxHops
    /\ p # q
    /\ rev[g] = 0                      \* the clerk never issues into a revoked group
    /\ q \notin needs                  \* no ticket until it rejoins
    /\ q \notin evicted                \* nor ever, once evicted
    /\ p \in Bad \/ ~\E t2 \in signed : t2.c = c /\ t2.pos = Len(h) /\ t2.from = from
    /\ Accepts(q, s, h)
    /\ own' = [own EXCEPT ![s][c] = Append(h, [cred |-> to, g |-> g, ep |-> kep[s]])]
    /\ signed' = signed \cup {t}
    /\ broken' = broken
         \cup (IF q \in Honest /\ from \in ev[s] THEN {"known"} ELSE {})
         \cup (IF q \in Honest /\ krev[s][Last(h).g] > 0 THEN {"payer"} ELSE {})
         \cup (IF q \in {Person(cr) : cr \in rolled} THEN {"cheatticket"} ELSE {})
    /\ UNCHANGED <<ep, rev, kep, krev, ev, cev, rolled, needs, evicted>>

(* The clerk rolls: any revocations it chooses, the linked groups of every   *)
(* double spend it holds evidence on, and each such cheat's class's access   *)
(* group replaced, so its members rejoin.                                    *)
Roll(gs) ==
    LET linked == IF Bug = "nolink" THEN {} ELSE UNION {Linked(cr) : cr \in cev}
        newly == gs \cup linked
        classes == {Class[Person(cr)] : cr \in cev \ rolled}
    IN
    /\ ep < MaxEpoch
    /\ ep' = ep + 1
    /\ rev' = [g \in Groups |-> IF rev[g] = 0 /\ g \in newly THEN ep + 1 ELSE rev[g]]
    /\ rolled' = rolled \cup cev
    /\ needs' = IF Bug = "noreplace" THEN needs
                ELSE needs \cup {p \in People : Class[p] \in classes /\ p \notin evicted}
    /\ UNCHANGED <<own, kep, krev, ev, cev, evicted, signed, broken>>

Sync(s) ==
    /\ kep[s] # ep
    /\ kep' = [kep EXCEPT ![s] = ep]
    /\ krev' = [krev EXCEPT ![s] = rev]
    /\ UNCHANGED <<own, ep, rev, ev, cev, rolled, needs, evicted, signed, broken>>

(* Both uses of a cheat's credential meet at s: evidence. *)
Detect(s, cr) ==
    /\ cr \in Cheated \/ (Bug = "fakeevidence" /\ cr[1] \in Honest)
    /\ cr \notin ev[s]
    /\ ev' = [ev EXCEPT ![s] = @ \cup {cr}]
    /\ UNCHANGED <<own, ep, rev, kep, krev, cev, rolled, needs, evicted, signed, broken>>

Gossip(s, t) ==
    /\ s # t
    /\ ~(ev[s] \subseteq ev[t])
    /\ ev' = [ev EXCEPT ![t] = @ \cup ev[s]]
    /\ UNCHANGED <<own, ep, rev, kep, krev, cev, rolled, needs, evicted, signed, broken>>

(* Evidence reaches the clerk. *)
Report(s) ==
    /\ ~(ev[s] \subseteq cev)
    /\ cev' = cev \cup ev[s]
    /\ UNCHANGED <<own, ep, rev, kep, krev, ev, rolled, needs, evicted, signed, broken>>

(* A member of a replaced class rejoins, answering each challenge under its *)
(* own key: the cheat's answer is the challenge's pseudonym, so it alone is *)
(* evicted.                                                                 *)
Rejoin(p) ==
    /\ p \in needs
    /\ needs' = needs \ {p}
    /\ evicted' = IF p \in {Person(cr) : cr \in rolled} \/ Bug = "anyevict" THEN evicted \cup {p} ELSE evicted
    /\ UNCHANGED <<own, ep, rev, kep, krev, ev, cev, rolled, signed, broken>>

AllCreds == {<<p, c, n>> : p \in People, c \in Coins, n \in 1..MaxHops}

Next ==
    \/ \E s \in Sites, c \in Coins, q \in People, g \in Groups : Transfer(s, c, q, g)
    \/ \E gs \in SUBSET Groups : Roll(gs)
    \/ \E s \in Sites : Sync(s)
    \/ \E s \in Sites, cr \in AllCreds : Detect(s, cr)
    \/ \E s, t \in Sites : Gossip(s, t)
    \/ \E s \in Sites : Report(s)
    \/ \E p \in People : Rejoin(p)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Evidence only ever names a credential that signed one position twice.   *)
NoFalseFlag == (\A s \in Sites : ev[s] \subseteq Cheated) /\ cev \subseteq Cheated

(* Offline: honest recipients take nothing from a credential their site    *)
(* holds evidence on.                                                      *)
KnownStopped == "known" \notin broken

(* Honest recipients never take a coin whose payer's ticket group they    *)
(* know is revoked.                                                        *)
Contained == "payer" \notin broken

(* No stranding: an honest holder whose own ticket isn't revoked can always *)
(* pay another honest person at its site, whatever groups the coin passed   *)
(* through before.                                                          *)
NoStranding ==
    \A s \in Sites, c \in Coins :
        LET h == own[s][c] IN
        (Person(Sender(h)) \in Honest /\ krev[s][Last(h).g] = 0 /\ Len(h) < MaxHops)
          => \A q \in Honest \ {Person(Sender(h))} : Accepts(q, s, h)

(* The clerk's roll revokes the cheat's own ticket group, at least, for     *)
(* every double spend it held evidence on.                                  *)
LinkedRevoked == \A cr \in rolled : \A x \in HopsOf(cr) : rev[x.g] > 0

(* Only cheats are evicted. *)
NoFalseEviction == evicted \subseteq Bad

(* A cheat the clerk challenged gets no ticket after. *)
CheatOut == "cheatticket" \notin broken

=============================================================================
