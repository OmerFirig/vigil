// SPDX-License-Identifier: Apache-2.0
//! Vigil core library: everything `vigil-core` decides with, kept free of
//! I/O where possible so it can be tested on the host.
pub mod case;
pub mod boot;
pub mod cgroups;
pub mod config;
pub mod daemon;
pub mod engine;
pub mod exceptions;
pub mod logins;
mod fetched;
pub mod module;
pub mod netuse;
pub mod ports;
pub mod protect;
pub mod recent;
pub mod rules;
pub mod tree;
