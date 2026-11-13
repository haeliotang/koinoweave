----------------------------- MODULE federation ----------------------------
EXTENDS Naturals, TLC

CONSTANTS LocalAuthority, DelegatedAuthority

VARIABLES parent, local, delegated
vars == <<parent, local, delegated>>

Init ==
    /\ parent = "active"
    /\ local = {LocalAuthority}
    /\ delegated = {DelegatedAuthority}

Delegate ==
    /\ parent = "active"
    /\ delegated' = delegated \cup {DelegatedAuthority}
    /\ UNCHANGED <<parent, local>>

FailParent ==
    /\ parent = "active"
    /\ parent' = "failed"
    /\ delegated' = {}
    /\ UNCHANGED local

Next ==
    \/ Delegate
    \/ FailParent
    \/ UNCHANGED vars

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

Inv_FailedHasNoDelegated ==
    parent = "failed" => delegated = {}

Inv_LocalRetained ==
    [][FailParent => local' = local]_vars

Inv_LocalAlwaysPresent ==
    LocalAuthority \in local
=============================================================================
