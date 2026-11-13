\* SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
\* SPDX-License-Identifier: CC-BY-4.0
\*
\* Draft IC-R0 TLA+ model. NOT MACHINE-CHECKED in this round; the executable
\* Python finite checker is the current evidence. This file is a design scaffold
\* for a later TLC run with explicit fairness and environment assumptions.
---- MODULE workshop ----
EXTENDS Naturals, FiniteSets, Sequences, TLC

CONSTANTS Members, Tools

VARIABLES lifecycle, active, authorities, borrowed, obligations, disputes, history

vars == <<lifecycle, active, authorities, borrowed, obligations, disputes, history>>

Init ==
    /\ lifecycle = "active"
    /\ active = Members
    /\ authorities = {}
    /\ borrowed = {}
    /\ obligations = {}
    /\ disputes = {}
    /\ history = <<>>

Grant(m, t) ==
    /\ lifecycle = "active"
    /\ m \in active
    /\ authorities' = authorities \cup {<<m, t>>}
    /\ UNCHANGED <<lifecycle, active, borrowed, obligations, disputes>>
    /\ history' = history \o <<"grant", m, t>>

Borrow(m, t) ==
    /\ lifecycle = "active"
    /\ m \in active
    /\ <<m, t>> \in authorities
    /\ t \notin borrowed
    /\ borrowed' = borrowed \cup {t}
    /\ obligations' = obligations \cup {<<m, t, "open">>}
    /\ history' = history \o <<"borrow", m, t>>
    /\ UNCHANGED <<lifecycle, active, authorities, disputes>>

Return(m, t) ==
    /\ <<m, t, "open">> \in obligations
    /\ obligations' = (obligations \ {<<m, t, "open">>}) \cup {<<m, t, "fulfilled">>}
    /\ borrowed' = borrowed \ {t}
    /\ history' = history \o <<"return", m, t>>
    /\ UNCHANGED <<lifecycle, active, authorities, disputes>>

Dispute(m, subject) ==
    /\ lifecycle = "active"
    /\ m \in active
    /\ disputes' = disputes \cup {<<m, subject, "open">>}
    /\ history' = history \o <<"dispute", m, subject>>
    /\ UNCHANGED <<lifecycle, active, authorities, borrowed, obligations>>

Resolve(m, subject) ==
    /\ m \in active
    /\ <<m, subject, "open">> \in disputes
    /\ disputes' = (disputes \ {<<m, subject, "open">>}) \cup {<<m, subject, "resolved">>}
    /\ history' = history \o <<"resolve", m, subject>>
    /\ UNCHANGED <<lifecycle, active, authorities, borrowed, obligations>>

Exit(m) ==
    /\ m \in active
    /\ active' = active \ {m}
    /\ authorities' = {a \in authorities : a[1] # m}
    /\ history' = history \o <<"exit", m>>
    /\ UNCHANGED <<lifecycle, borrowed, obligations, disputes>>

Dissolve ==
    /\ lifecycle = "active"
    /\ lifecycle' = "dissolved"
    /\ authorities' = {}
    /\ history' = history \o <<"dissolve">>
    /\ UNCHANGED <<active, borrowed, obligations, disputes>>

Next ==
    \/ \E m \in Members, t \in Tools : Grant(m, t)
    \/ \E m \in Members, t \in Tools : Borrow(m, t)
    \/ \E m \in Members, t \in Tools : Return(m, t)
    \/ \E m \in Members, s \in Tools : Dispute(m, s)
    \/ \E m \in Members, s \in Tools : Resolve(m, s)
    \/ \E m \in Members : Exit(m)
    \/ Dissolve

ExitAction == \E m \in Members : Exit(m)

Spec == Init /\ [][Next]_vars /\ WF_vars(ExitAction)

\* Safety drafts; these are the properties a later TLC run should check.
Inv_NoUnauthorizedTransfer ==
    \A o \in obligations : o[3] = "fulfilled" \/ o[2] \in borrowed

Inv_ActiveOpenObligationAuthorized ==
    \A o \in obligations :
        o[3] = "open" /\ o[1] \in active => <<o[1], o[2]>> \in authorities

Inv_DisputesRetained ==
    \A d \in disputes : d[3] \in {"open", "resolved"}

Inv_ExitPreservesObligations ==
    [][ExitAction => obligations' = obligations]_vars

Inv_DissolvedNoAuthorities ==
    lifecycle = "dissolved" => authorities = {}

Inv_DissolvePreservesObligations ==
    [][(lifecycle = "active" /\ lifecycle' = "dissolved") => obligations' = obligations]_vars

SomeExit == \E m \in Members : m \notin active

ExitLiveness == <>SomeExit

StateConstraint == Len(history) <= 5

\* NOTE: no liveness theorem is asserted here. Exit liveness needs explicit
\* fairness and participant-responsiveness assumptions in the later TLC model.
====
