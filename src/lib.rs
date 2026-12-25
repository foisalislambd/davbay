//! davbay — Memory-safe Rust CalDAV, CardDAV, and WebDAV server.

#![forbid(unsafe_code)]

pub mod config;
pub mod formats;
pub mod ical;
pub mod server;
pub mod store;
pub mod vcard;
pub mod xml;
