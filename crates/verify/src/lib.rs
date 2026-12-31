// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Verification of the images a node runs (D8, D11): the policy file, parsed into [`Policies`], the globs and identity
//! patterns it holds, the [`TrustRoot`] it checks against, and the [`Signatures`] check of each authority, with the
//! in-toto [`statement::Statement`]s its attestations sign and the SBOM it can require ([`sbom`]), and the [`Engine`]
//! that keeps a [`Verdict`] per image and policies (D20), whose reasons a [`Report`] gives part by part; [`cache`] saves
//! the verdicts and signature results across a restart (D31). It opens no connection: what it checks comes from the
//! artifact store, which discovery fills, and the TUF repository of a trust root is a transport the caller passes in.

pub mod cache;
pub mod engine;
pub mod glob;
mod identity;
pub mod legacy;
pub mod metrics;
pub mod pattern;
pub mod policy;
pub mod report;
pub mod sbom;
pub mod signature;
pub mod statement;
pub mod trust;

pub use engine::{Engine, Key, Lookup, Running, Verdict, Verdicts};
pub use glob::Glob;
pub use pattern::Pattern;
pub use policy::{MatchHash, Policies, Policy};
pub use report::Report;
pub use signature::Signatures;
pub use trust::{Absent, Held, RootHash, TrustRoot};
