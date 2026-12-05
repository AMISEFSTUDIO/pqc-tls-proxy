use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use pqc_tls_proxy::crypto::{AeadChannel, IdentityBundle};
use pqc_tls_proxy::proxy::{run_client_on_listener, run_server_on_listener, ClientConfig, ServerConfig};

#[tokio::test]
async fn end_to_end_pqc_tunnel_echo_and_pinning() {
    let server_id = Arc::new(IdentityBundle::generate().unwrap());
    let client_id = Arc::new(IdentityBundle::generate().unwrap());
    let server_fp = server_id.public.fingerprint().unwrap();
    let client_fp = client_id.public.fingerprint().unwrap();

    // 1. Upstream echo server
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = upstream_listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    let n = sock.read(&mut buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    sock.write_all(&buf[..n]).await.unwrap();
                }
            });
        }
    });

    // 2. PQC Tunnel Server
    let server_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_listener.local_addr().unwrap();
    tokio::spawn(run_server_on_listener(
        server_listener,
        ServerConfig {
            listen_addr: server_addr,
            upstream_addr,
            identity: server_id,
            trusted_client_fingerprint: Some(client_fp),
        },
    ));

    // 3. PQC Tunnel Client
    let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_addr = client_listener.local_addr().unwrap();
    tokio::spawn(run_client_on_listener(
        client_listener,
        ClientConfig {
            listen_addr: client_addr,
            remote_proxy_addr: server_addr,
            identity: client_id,
            trusted_server_fingerprint: Some(server_fp),
        },
    ));

    // 4. Plaintext app connects to client_addr and exchanges data through PQC tunnel
    let mut app = TcpStream::connect(client_addr).await.unwrap();
    let msg = b"GET /pqc-health HTTP/1.1\r\nHost: localhost\r\n\r\nPost-Quantum Payload!";
    app.write_all(msg).await.unwrap();

    let mut echoed = vec![0u8; msg.len()];
    app.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, msg);
}

#[test]
fn aead_channel_rejects_tampered_ciphertext() {
    let key = [7u8; 32];
    let iv = [1u8; 4];
    let mut tx = AeadChannel::new(&key, iv);
    let mut rx = AeadChannel::new(&key, iv);

    let mut ct = tx.encrypt_frame(b"sensitive network frame").unwrap();
    ct[0] ^= 0xFF;
    assert!(rx.decrypt_frame(&ct).is_err());
}
