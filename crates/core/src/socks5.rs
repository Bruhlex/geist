//! The SOCKS5 handshake (RFC 1928), as far as a proxy for TCP needs it: no authentication,
//! `CONNECT`, and the three address types. What the tunnel then carries is decided by
//! `tls::after_connect`, exactly as after an HTTP `CONNECT`.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const VERSION: u8 = 5;
const NO_AUTH: u8 = 0x00;
const NO_ACCEPTABLE_METHOD: u8 = 0xff;
const CONNECT: u8 = 0x01;
const SUCCEEDED: u8 = 0x00;
const COMMAND_NOT_SUPPORTED: u8 = 0x07;
const ADDRESS_TYPE_NOT_SUPPORTED: u8 = 0x08;

fn refused(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("socks5: {why}"))
}

/// A reply with a zero bind address.
fn reply(code: u8) -> [u8; 10] {
    [VERSION, code, 0, 1, 0, 0, 0, 0, 0, 0]
}

/// Reads the client's greeting and request, answers them, and returns the target:
/// a host name or an IP address (IPv6 without brackets), and the port. Anything this proxy
/// does not do gets the matching SOCKS reply and an error; a client that does not speak
/// version 5 gets no reply at all.
pub(crate) async fn handshake<IO: AsyncRead + AsyncWrite + Unpin>(io: &mut IO) -> io::Result<(String, u16)> {
    let mut greeting = [0u8; 2];
    io.read_exact(&mut greeting).await?;
    if greeting[0] != VERSION {
        return Err(refused(&format!("version {} is not supported", greeting[0])));
    }
    let mut methods = vec![0u8; usize::from(greeting[1])];
    io.read_exact(&mut methods).await?;
    if !methods.contains(&NO_AUTH) {
        io.write_all(&[VERSION, NO_ACCEPTABLE_METHOD]).await?;
        io.flush().await?;
        return Err(refused("the client offers no method without authentication"));
    }
    io.write_all(&[VERSION, NO_AUTH]).await?;
    io.flush().await?;

    let mut request = [0u8; 4];
    io.read_exact(&mut request).await?;
    let [version, command, _reserved, address_type] = request;
    if version != VERSION {
        return Err(refused("the request is not version 5"));
    }
    // The address is read whatever the command: the reply comes after the whole request.
    let host = match address_type {
        0x01 => {
            let mut ip = [0u8; 4];
            io.read_exact(&mut ip).await?;
            Some(Ipv4Addr::from(ip).to_string())
        }
        0x04 => {
            let mut ip = [0u8; 16];
            io.read_exact(&mut ip).await?;
            Some(Ipv6Addr::from(ip).to_string())
        }
        0x03 => {
            let mut name = vec![0u8; usize::from(io.read_u8().await?)];
            io.read_exact(&mut name).await?;
            String::from_utf8(name).ok().filter(|name| !name.is_empty())
        }
        _ => None,
    };
    let Some(host) = host else {
        io.write_all(&reply(ADDRESS_TYPE_NOT_SUPPORTED)).await?;
        io.flush().await?;
        return Err(refused("address type not supported"));
    };
    let port = io.read_u16().await?;
    if command != CONNECT {
        io.write_all(&reply(COMMAND_NOT_SUPPORTED)).await?;
        io.flush().await?;
        return Err(refused(&format!("command {command} is not supported, only CONNECT")));
    }
    io.write_all(&reply(SUCCEEDED)).await?;
    io.flush().await?;
    Ok((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs the handshake against `client_bytes` and returns its result with everything
    /// the proxy wrote.
    async fn run(client_bytes: &[u8]) -> (io::Result<(String, u16)>, Vec<u8>) {
        let (mut client, mut server) = tokio::io::duplex(1024);
        client.write_all(client_bytes).await.unwrap();
        // Nothing more will come: a handshake waiting for more must see the end.
        client.shutdown().await.unwrap();
        let result = handshake(&mut server).await;
        drop(server);
        let mut written = Vec::new();
        client.read_to_end(&mut written).await.unwrap();
        (result, written)
    }

    #[tokio::test]
    async fn socks5_ipv4_and_ipv6_targets_parse() {
        let (result, written) = run(&[5, 1, 0, 5, 1, 0, 1, 192, 0, 2, 7, 0x01, 0xbb]).await;
        assert_eq!(result.unwrap(), ("192.0.2.7".to_string(), 443));
        assert_eq!(written, [5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);

        let mut v6 = vec![5, 2, 2, 0, 5, 1, 0, 4];
        v6.extend_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        v6.extend_from_slice(&8443u16.to_be_bytes());
        let (result, _) = run(&v6).await;
        assert_eq!(result.unwrap(), ("2001:db8::1".to_string(), 8443));

        let mut domain = vec![5, 1, 0, 5, 1, 0, 3, 11];
        domain.extend_from_slice(b"example.com");
        domain.extend_from_slice(&80u16.to_be_bytes());
        let (result, _) = run(&domain).await;
        assert_eq!(result.unwrap(), ("example.com".to_string(), 80));
    }

    #[tokio::test]
    async fn refusals_carry_the_matching_reply() {
        // SOCKS4: nothing is written.
        let (result, written) = run(&[4, 1, 0, 80, 127, 0, 0, 1, 0]).await;
        assert!(result.is_err() && written.is_empty());
        // Only username/password offered.
        let (result, written) = run(&[5, 1, 2]).await;
        assert!(result.is_err());
        assert_eq!(written, [5, 0xff]);
        // BIND and UDP ASSOCIATE.
        for command in [2, 3] {
            let (result, written) = run(&[5, 1, 0, 5, command, 0, 1, 127, 0, 0, 1, 0, 80]).await;
            assert!(result.is_err());
            assert_eq!(written, [5, 0, 5, 7, 0, 1, 0, 0, 0, 0, 0, 0]);
        }
        // An address type that does not exist.
        let (result, written) = run(&[5, 1, 0, 5, 1, 0, 9, 1, 2, 3, 4, 0, 80]).await;
        assert!(result.is_err());
        assert_eq!(written, [5, 0, 5, 8, 0, 1, 0, 0, 0, 0, 0, 0]);
        // Cut off in the middle.
        let (result, _) = run(&[5, 1, 0, 5, 1]).await;
        assert!(result.is_err());
    }
}
