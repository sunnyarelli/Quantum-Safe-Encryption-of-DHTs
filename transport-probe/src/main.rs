//! Two local endpoints connect through a recording UDP relay. Every datagram is written to a
//! capture file, and `analyse.py` decrypts the QUIC Initial packets independently of rustls
//! to read the offered and selected key-exchange groups.
//!
//!     kx-probe <capture-file> [--fix]
//!
//! Without `--fix` the endpoints use the `Minimal` preset, which picks the TLS provider from
//! iroh's enabled features. With `--fix` they use an explicit aws-lc-rs provider whose
//! key-exchange groups are [X25519MLKEM768, X25519].
use std::net::SocketAddr;

use iroh::endpoint::{presets, Builder, Endpoint};
use iroh::{EndpointAddr, TransportAddr};
use tokio::io::AsyncWriteExt;
use tokio::net::UdpSocket;

const ALPN: &[u8] = b"kx-probe/0";

fn builder(fix: bool) -> Builder {
    let b = Endpoint::builder(presets::Minimal);
    if !fix {
        return b;
    }
    #[cfg(feature = "awslc")]
    {
        use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
        let mut provider = default_provider();
        provider.kx_groups = vec![kx_group::X25519MLKEM768, kx_group::X25519];
        return b.crypto_provider(std::sync::Arc::new(provider));
    }
    #[cfg(not(feature = "awslc"))]
    panic!("--fix needs the awslc feature")
}

/// Forward datagrams between one client and `server`, appending "C <hex>" or "S <hex>" lines.
async fn relay(server: SocketAddr, path: String) -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut out = tokio::fs::File::create(path).await.unwrap();
        let mut client: Option<SocketAddr> = None;
        let mut buf = vec![0u8; 65536];
        loop {
            let (n, from) = sock.recv_from(&mut buf).await.unwrap();
            let (tag, to) = if from == server {
                match client {
                    Some(c) => ("S", c),
                    None => continue,
                }
            } else {
                client = Some(from);
                ("C", server)
            };
            let hex: String = buf[..n].iter().map(|b| format!("{b:02x}")).collect();
            let _ = out.write_all(format!("{tag} {hex}\n").as_bytes()).await;
            let _ = out.flush().await;
            let _ = sock.send_to(&buf[..n], to).await;
        }
    });
    addr
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = args.get(1).cloned().expect("usage: kx-probe <capture-file> [--fix]");
    let fix = args.iter().any(|a| a == "--fix");

    let server = builder(fix)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0")
        .unwrap()
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await
        .unwrap();
    let server_sock = server.bound_sockets()[0];
    let via = relay(server_sock, path).await;

    let accept = tokio::spawn({
        let server = server.clone();
        async move {
            let conn = server.accept().await.unwrap().await.unwrap();
            let mut recv = conn.accept_uni().await.unwrap();
            let msg = recv.read_to_end(64).await.unwrap();
            conn.close(0u32.into(), b"done");
            msg
        }
    });

    let client = builder(fix)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0")
        .unwrap()
        .bind()
        .await
        .unwrap();
    let target = EndpointAddr::from_parts(server.id(), [TransportAddr::Ip(via)]);
    let conn = client.connect(target, ALPN).await.unwrap();
    let mut send = conn.open_uni().await.unwrap();
    send.write_all(b"ping").await.unwrap();
    send.finish().unwrap();
    let msg = accept.await.unwrap();
    conn.closed().await;
    println!(
        "providers: ring={} aws-lc-rs={} fix={} | handshake ok, server got {:?}",
        cfg!(feature = "ring"),
        cfg!(feature = "awslc"),
        fix,
        String::from_utf8_lossy(&msg)
    );
    client.close().await;
    server.close().await;
}
