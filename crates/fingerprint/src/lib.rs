//! What a TLS client is, read from the bytes it sent: ClientHello and ServerHello parsing,
//! JA3, JA4, the Akamai HTTP/2 fingerprint and the names of the numbers involved; and, in
//! [`quic`], the ClientHello a QUIC client sent in its Initial packets.
//!
//! Pure: no I/O, no async. Every input is bytes from a client nobody vouches for, so
//! nothing here panics or reads out of bounds on any input; what cannot be parsed is
//! [`Hello::Invalid`], what has not arrived yet is [`Hello::Incomplete`].

mod client_hello;
mod h2;
mod ja3;
mod ja4;
mod names;
pub mod quic;
mod record;
mod server_hello;
#[cfg(test)]
mod testutil;

pub use client_hello::{ClientHello, Extension, client_hello};
pub use h2::{H2Priority, akamai};
pub use ja3::Fingerprint;
pub use ja4::{Ja4, Transport};
pub use names::{cipher_name, extension_name, group_name, is_grease, sigalg_name, version_name};
pub use record::Hello;
pub use server_hello::{ServerHello, server_hello};
