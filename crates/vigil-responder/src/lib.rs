// SPDX-License-Identifier: Apache-2.0
//! Vigil responder: the only component that acts. It accepts typed actions
//! from core, records how to undo each one, and never decides anything.
pub mod addrs;
pub mod cgroup;
pub mod daemon;
pub mod nft;
pub mod pids;
pub mod quarantine;
pub mod undo;
pub mod vital;
