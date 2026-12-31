// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Protocol 0.2 with real keys and signatures. One program, so that the identities, whose
//! recovery signatures take seconds to make, are made once.

#[path = "../support/mod.rs"]
mod support;

mod capability;
mod corpus;
mod identity;
mod pipeline;
mod receipt;
mod recovery;
mod statements;
