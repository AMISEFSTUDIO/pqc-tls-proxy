use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::crypto::{
    random_nonce32, AeadChannel, EphemeralHybridKem, IdentityBundle,
};
use crate::wire::{
    compute_transcript_hash, read_encrypted_frame, read_json_frame, write_encrypted_frame,
    write_json_frame, ClientFinish, ClientHello, ServerHello, PROTOCOL_VERSION,
};

const CHUNK_SIZE: usize = 16 * 1024;

#[derive(Clone)]
pub struct ServerConfig {
    pub listen_addr: SocketAddr,
    pub upstream_addr: SocketAddr,
    pub identity: Arc<IdentityBundle>,
    pub trusted_client_fingerprint: Option<String>,
}

#[derive(Clone)]
pub struct ClientConfig {
    pub listen_addr: SocketAddr,
    pub remote_proxy_addr: SocketAddr,
    pub identity: Arc<IdentityBundle>,
    pub trusted_server_fingerprint: Option<String>,
}

pub async fn run_server(cfg: ServerConfig) -> Result<()> {
    let listener = TcpListener::bind(cfg.listen_addr)
        .await
        .with_context(|| format!("failed to bind server on {}", cfg.listen_addr))?;
    run_server_on_listener(listener, cfg).await
}

pub async fn run_server_on_listener(listener: TcpListener, cfg: ServerConfig) -> Result<()> {
    loop {
        let (stream, peer_addr) = listener.accept().await?;
        let cfg = cfg.clone();
        tokio::spawn(async move {
            if let Err(err) = handle_server_conn(stream, cfg).await {
                eprintln!("[pqc-server] connection {peer_addr} closed: {err:#}");
            }
        });
    }
}

async fn handle_server_conn(mut tunnel: TcpStream, cfg: ServerConfig) -> Result<()> {
    let ch: ClientHello = read_json_frame(&mut tunnel).await?;
    if ch.version != PROTOCOL_VERSION {
        return Err(anyhow!("unsupported protocol version {}", ch.version));
    }

    let client_fp = ch.client_identity.fingerprint()?;
    if let Some(expected) = &cfg.trusted_client_fingerprint {
        if &client_fp != expected {
            return Err(anyhow!(
                "untrusted client fingerprint {client_fp} (expected {expected})"
            ));
        }
    }

    let server_fp = cfg.identity.public.fingerprint()?;
    let client_mlkem_ek = B64.decode(&ch.client_mlkem_ek_b64)?;
    let server_nonce = random_nonce32();

    // Pre-compute transcript hash with placeholder? No: we need server_x25519_pk and mlkem_ct first.
    // encapsulate_hybrid only needs transcript_hash for HKDF info; we compute it in two clean steps
    // or pass transcript_hash after encapsulation. Let's encapsulate first? Wait: encapsulate_hybrid
    // returns keys using transcript_hash, so let's compute x25519+mlkem first or pass a closure/separate fn.
    // Actually, let's check: encapsulate_hybrid in crypto.rs takes transcript_hash.
    // Let's keep it clean: server_nonce, client_nonce, etc. are known; we can compute transcript_hash
    // inside a helper, or let's update crypto::encapsulate_hybrid? No, even simpler:
    // Let's make `server_handshake_kem` or just pass `transcript_hash`? We don't have `server_x25519_pk`
    // until `encapsulate_hybrid` runs. So let's split `encapsulate_hybrid` or add `derive_keys`?
    // Wait: `encapsulate_hybrid` is in our own `crypto.rs`! Let's check if we should split `encapsulate_only`
    // and `derive_session_keys`, or just have `encapsulate_raw` in `crypto.rs`.
    // Wait — let's check `crypto.rs`: `derive_session_keys` is private. Let's expose `derive_session_keys`
    // or make `encapsulate_hybrid` compute transcript_hash? Better yet, let's make `encapsulate_raw` in `crypto.rs`
    // or pass a builder. Let's edit `crypto.rs` cleanly after writing this? Actually let's use a 2-step in `crypto.rs`!
    let (server_x25519_pk, mlkem_ct, transcript_hash, keys) =
        crate::crypto::server_kex_and_derive(
            &ch.client_x25519_pk,
            &client_mlkem_ek,
            &ch.client_nonce,
            &server_nonce,
            &client_fp,
            &server_fp,
            PROTOCOL_VERSION,
        )?;

    let server_sig = cfg.identity.sign(&transcript_hash)?;
    let sh = ServerHello {
        version: PROTOCOL_VERSION,
        server_nonce,
        server_x25519_pk,
        mlkem_ct_b64: B64.encode(&mlkem_ct),
        server_identity: cfg.identity.public.clone(),
        signature: server_sig,
    };
    write_json_frame(&mut tunnel, &sh).await?;

    let cf: ClientFinish = read_json_frame(&mut tunnel).await?;
    if cf.transcript_hash != transcript_hash {
        return Err(anyhow!("client transcript hash mismatch"));
    }
    ch.client_identity.verify(&transcript_hash, &cf.signature)?;

    let upstream = TcpStream::connect(cfg.upstream_addr)
        .await
        .with_context(|| format!("failed to connect to upstream {}", cfg.upstream_addr))?;

    let rx_chan = AeadChannel::new(&keys.c2s_key, keys.c2s_iv);
    let tx_chan = AeadChannel::new(&keys.s2c_key, keys.s2c_iv);

    bridge_encrypted_to_plain(tunnel, upstream, rx_chan, tx_chan).await
}

pub async fn run_client(cfg: ClientConfig) -> Result<()> {
    let listener = TcpListener::bind(cfg.listen_addr)
        .await
        .with_context(|| format!("failed to bind client on {}", cfg.listen_addr))?;
    run_client_on_listener(listener, cfg).await
}

pub async fn run_client_on_listener(listener: TcpListener, cfg: ClientConfig) -> Result<()> {
    loop {
        let (local_stream, peer_addr) = listener.accept().await?;
        let cfg = cfg.clone();
        tokio::spawn(async move {
            if let Err(err) = handle_client_conn(local_stream, cfg).await {
                eprintln!("[pqc-client] local {peer_addr} closed: {err:#}");
            }
        });
    }
}

async fn handle_client_conn(local_stream: TcpStream, cfg: ClientConfig) -> Result<()> {
    let mut tunnel = TcpStream::connect(cfg.remote_proxy_addr)
        .await
        .with_context(|| format!("failed to connect to remote proxy {}", cfg.remote_proxy_addr))?;

    let kem = EphemeralHybridKem::generate()?;
    let client_nonce = random_nonce32();
    let client_fp = cfg.identity.public.fingerprint()?;

    let ch = ClientHello {
        version: PROTOCOL_VERSION,
        client_nonce,
        client_x25519_pk: kem.x25519_pk,
        client_mlkem_ek_b64: B64.encode(kem.mlkem_ek),
        client_identity: cfg.identity.public.clone(),
    };
    write_json_frame(&mut tunnel, &ch).await?;

    let sh: ServerHello = read_json_frame(&mut tunnel).await?;
    if sh.version != PROTOCOL_VERSION {
        return Err(anyhow!("unsupported server protocol version {}", sh.version));
    }

    let server_fp = sh.server_identity.fingerprint()?;
    if let Some(expected) = &cfg.trusted_server_fingerprint {
        if &server_fp != expected {
            return Err(anyhow!(
                "untrusted server fingerprint {server_fp} (expected {expected})"
            ));
        }
    }

    let mlkem_ct = B64.decode(&sh.mlkem_ct_b64)?;
    let transcript_hash = compute_transcript_hash(
        &client_nonce,
        &sh.server_nonce,
        &kem.x25519_pk,
        &sh.server_x25519_pk,
        &kem.mlkem_ek,
        &mlkem_ct,
        &client_fp,
        &server_fp,
    );

    sh.server_identity.verify(&transcript_hash, &sh.signature)?;

    let keys = kem.decapsulate(
        &sh.server_x25519_pk,
        &mlkem_ct,
        &client_nonce,
        &sh.server_nonce,
        &transcript_hash,
    )?;

    let client_sig = cfg.identity.sign(&transcript_hash)?;
    let cf = ClientFinish {
        transcript_hash,
        signature: client_sig,
    };
    write_json_frame(&mut tunnel, &cf).await?;

    let tx_chan = AeadChannel::new(&keys.c2s_key, keys.c2s_iv);
    let rx_chan = AeadChannel::new(&keys.s2c_key, keys.s2c_iv);

    bridge_encrypted_to_plain(tunnel, local_stream, rx_chan, tx_chan).await
}

async fn bridge_encrypted_to_plain(
    tunnel: TcpStream,
    plain: TcpStream,
    mut rx_chan: AeadChannel,
    mut tx_chan: AeadChannel,
) -> Result<()> {
    let (mut t_read, mut t_write) = tunnel.into_split();
    let (mut p_read, mut p_write) = plain.into_split();

    let t_to_p = tokio::spawn(async move {
        dec_loop(&mut t_read, &mut p_write, &mut rx_chan).await
    });
    let p_to_t = tokio::spawn(async move {
        enc_loop(&mut p_read, &mut t_write, &mut tx_chan).await
    });

    tokio::select! {
        r1 = t_to_p => { r1??; }
        r2 = p_to_t => { r2??; }
    }
    Ok(())
}

async fn dec_loop<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    t_read: &mut R,
    p_write: &mut W,
    rx_chan: &mut AeadChannel,
) -> Result<()> {
    while let Some(ct) = read_encrypted_frame(t_read).await? {
        let pt = rx_chan.decrypt_frame(&ct)?;
        p_write.write_all(&pt).await?;
        p_write.flush().await?;
    }
    let _ = p_write.shutdown().await;
    Ok(())
}

async fn enc_loop<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    p_read: &mut R,
    t_write: &mut W,
    tx_chan: &mut AeadChannel,
) -> Result<()> {
    let mut buf = vec![0u8; CHUNK_SIZE];
    loop {
        let n = p_read.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        let ct = tx_chan.encrypt_frame(&buf[..n])?;
        write_encrypted_frame(t_write, &ct).await?;
    }
    let _ = t_write.shutdown().await;
    Ok(())
}
