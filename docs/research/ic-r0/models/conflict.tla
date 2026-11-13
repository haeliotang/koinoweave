----------------------------- MODULE conflict ------------------------------
EXTENDS Naturals, TLC

CONSTANTS Members, Decisions

VARIABLES status, decision, decider, rationale
vars == <<status, decision, decider, rationale>>

Init ==
    /\ status = "none"
    /\ decision = "none"
    /\ decider = "none"
    /\ rationale = ""

RecordConflict ==
    /\ status = "none"
    /\ status' = "open"
    /\ UNCHANGED <<decision, decider, rationale>>

Decide(m, d, r) ==
    /\ status = "open"
    /\ m \in Members
    /\ d \in Decisions
    /\ r # ""
    /\ status' = "resolved"
    /\ decision' = d
    /\ decider' = m
    /\ rationale' = r

Next ==
    \/ RecordConflict
    \/ \E m \in Members, d \in Decisions, r \in {"reason-a", "reason-b"} : Decide(m, d, r)
    \/ UNCHANGED vars

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

FairSpec ==
    Spec
    /\ WF_vars(RecordConflict)
    /\ WF_vars(\E m \in Members, d \in Decisions, r \in {"reason-a", "reason-b"} : Decide(m, d, r))

EventualResolution ==
    (status = "open") => (<> (status = "resolved"))

Inv_NoDecisionBeforeOpen ==
    status = "none" => decision = "none" /\ decider = "none"

Inv_ResolvedHasDecision ==
    status = "resolved" =>
        /\ decision \in Decisions
        /\ decider \in Members
        /\ rationale # ""

Inv_OpenHasNoDecision ==
    status = "open" => decision = "none" /\ decider = "none"
=============================================================================
