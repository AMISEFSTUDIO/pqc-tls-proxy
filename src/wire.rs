use anyhow::{anyhow, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::crypto::{HybridPublicIdentity, HybridSignature};

pub const PROTOCOL_VERSION: u16 = 1;
pub const MAX_HANDSHAKE_SIZE: usize = 256 * 1024;
pub const MAX_FRAME_SIZE: usize = 4 * 1024 * 1024;

#[derive(Serialize, Deserialize, Debug)]
pub struct ClientHello {
    pub version: u16,
    pub client_nonce: [u8; 32],
    pub client_x25519_pk: [u8; 32],
    pub client_mlkem_ek_b64: String,
    pub client_identity: HybridPublicIdentity,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct ServerHello {
    pub version: u16,
    pub server_nonce: [u8; 32],
    pub server_x25519_pk: [u8; 32],
    pub mlkem_ct_b64: String,
    pub server_identity: HybridPublicIdentity,
    pub signature: HybridSignature,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct ClientFinish {
    pub transcript_hash: [u8; 32],
    pub signature: HybridSignature,
}

pub fn compute_transcript_hash(
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    client_x25519_pk: &[u8; 32],
    server_x25519_pk: &[u8; 32],
    client_mlkem_ek: &[u8],
    mlkem_ct: &[u8],
    client_fp: &str,
    server_fp: &str,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"AMISEF-PQC-PROXY-TRANSCRIPT-V1");
    h.update(PROTOCOL_VERSION.to_be_bytes());
    h.update(client_nonce);
    h.update(server_nonce);
    h.update(client_x25519_pk);
    h.update(server_x25519_pk);
    h.update(client_mlkem_ek);
    h.update(mlkem_ct);
    h.update(client_fp.as_bytes());
    h.update(server_fp.as_bytes());
    h.finalize().into()
}

pub async fn write_json_frame<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    msg: &T,
) -> Result<()> {
    let bytes = serde_json::to_vec(msg)?;
    if bytes.len() > MAX_HANDSHAKE_SIZE {
        return Err(anyhow!("handshake message exceeds max size"));
    }
    writer.write_u32(bytes.len() as u32).await?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_json_frame<R: AsyncRead + Unpin, T: DeserializeOwned>(
    reader: &mut R,
) -> Result<T> {
    let len = reader.read_u32().await? as usize;
    if len == 0 || len > MAX_HANDSHAKE_SIZE {
        return Err(anyhow!("invalid handshake frame length: {len}"));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(serde_json::from_slice(&buf)?)
}

pub async fn write_encrypted_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    ciphertext: &[u8],
) -> Result<()> {
    if ciphertext.len() > MAX_FRAME_SIZE {
        return Err(anyhow!("encrypted frame exceeds max size"));
    }
    writer.write_u32(ciphertext.len() as u32).await?;
    writer.write_all(ciphertext).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_encrypted_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<Vec<u8>>> {
    let len = match reader.read_u32().await {
        Ok(l) => l as usize,
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if len == 0 || len > MAX_FRAME_SIZE {
        return Err(anyhow!("invalid encrypted frame length: {len}"));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(Some(buf))
}
