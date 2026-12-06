//! dexter: extract an apk's certificates and the private keys its code keeps
//! encrypted, from a description in a config rather than in code
//!
//! the library holds everything the tools do, and reaches for nothing outside
//! what it is handed, so the command line and the browser run the same search:
//! give it a config and the bytes of an apk, and it writes what it finds into a
//! store of yours. see [`engine`].

pub mod apk;
pub mod certs;
pub mod checksum;
pub mod cipher;
pub mod config;
pub mod der;
pub mod engine;
pub mod expr;
/// an apk of our own making, for the tests of any crate here that need one
pub mod fixture;
pub mod glob;
pub mod keys;
pub mod metadata;
pub mod mixer;
pub mod natural;
pub mod net;
pub mod patterns;
pub mod pem;
#[cfg(feature = "qrcode")]
pub mod qr;
pub mod scan;
pub mod share;

pub use crate::config::Config;
pub use crate::config::TEMPLATE;
pub use crate::engine::{Apk, Dump, Options, Written};
