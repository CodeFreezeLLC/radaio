//! `radaio`: the endpoint daemon and CLI as a library, with a three-line binary over it.
//!
//! Daemon: `radaio run` (relay link + local control API). CLI: everything else talks to the running daemon through the
//! control API, except `init`, `register`, `cert`, `identity` and `status`, which work on the state directory.
//! `cli::main` is the whole public surface; the modules stay crate-private so the binary and the library are one
//! unit with one lint and test run.

mod api;
mod certs;
mod claude;
pub mod cli;
mod contacts;
mod errors;
mod hooks;
mod lan;
mod link;
mod local;
mod localnet;
mod mcp;
mod messages;
mod sent_invites;
mod service;
mod state;
mod store;
mod sync;
mod tls;
mod untrusted;
