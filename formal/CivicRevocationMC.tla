------------------------- MODULE CivicRevocationMC -------------------------
(* Constants for CivicRevocation: two honest people, a in class hw and b in *)
(* class sw, and one cheat m in class sw holding both coins; two groups.   *)
EXTENDS CivicRevocation, TLC
CONSTANTS a, b, m, c1, c2
MCClass == [p \in People |-> IF p = a THEN "hw" ELSE "sw"]
MCHolder0 == [c \in Coins |-> m]
\* Sites are interchangeable, and so are the cheat's two coins.
MCSym == Permutations(Sites) \cup Permutations(Coins)
=============================================================================
