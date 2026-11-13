----------------------------- MODULE collective -----------------------------
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS Members, Threshold

VARIABLES proposed, approvals, active, authority
vars == <<proposed, approvals, active, authority>>

Init ==
    /\ proposed = FALSE
    /\ approvals = {}
    /\ active = FALSE
    /\ authority = FALSE

Propose ==
    /\ ~proposed
    /\ proposed' = TRUE
    /\ UNCHANGED <<approvals, active, authority>>

Approve(m) ==
    /\ proposed
    /\ ~active
    /\ m \in Members
    /\ m \notin approvals
    /\ approvals' = approvals \cup {m}
    /\ UNCHANGED <<proposed, active, authority>>

Activate ==
    /\ proposed
    /\ ~active
    /\ Cardinality(approvals) >= Threshold
    /\ active' = TRUE
    /\ authority' = TRUE
    /\ UNCHANGED <<proposed, approvals>>

Next ==
    \/ Propose
    \/ \E m \in Members : Approve(m)
    \/ Activate
    \/ UNCHANGED vars

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

Inv_ActiveThreshold ==
    active => Cardinality(approvals) >= Threshold

Inv_AuthorityMatchesActive ==
    authority = active

Inv_NoAuthorityBeforeProposal ==
    authority => proposed
=============================================================================
