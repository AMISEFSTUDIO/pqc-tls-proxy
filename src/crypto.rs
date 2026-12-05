use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use ed25519_dalek::{Signature as EdSig, Signer as EdSigner, SigningKey, Verifier as EdVerifier, VerifyingKey};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as DsaKeyGen, SerDes as DsaSerDes, Signer as DsaSigner, Verifier as DsaVerifier};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};
use zeroize::{Zeroize, ZeroizeOnDrop};

const SIG_CONTEXT: &[u8] = b"AMISEF-PQC-TLS-PROXY-SIG-V1";
const HKDF_INFO_MASTER: &[u8] = b"AMISEF-PQC-TLS-PROXY-MASTER-V1";

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct HybridPublicIdentity {
    pub ed25519_pk_b64: String,
    pub mldsa65_pk_b64: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct HybridSecretIdentity {
    pub ed25519_sk_b64: String,
    pub mldsa65_sk_b64: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct IdentityBundle {
    pub public: HybridPublicIdentity,
    pub secret: HybridSecretIdentity,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct HybridSignature {
    pub ed25519_sig_b64: String,
    pub mldsa65_sig_b64: String,
}

impl HybridPublicIdentity {
    pub fn fingerprint(&self) -> Result<String> {
        let ed = B64.decode(&self.ed25519_pk_b64)?;
        let pq = B64.decode(&self.mldsa65_pk_b64)?;
        let mut hasher = Sha256::new();
        hasher.update(b"PQC-PROXY-ID-V1");
        hasher.update(&ed);
        hasher.update(&pq);
        Ok(hex::encode(&hasher.finalize()[..16]))
    }

    pub fn verify(&self, message: &[u8], sig: &HybridSignature) -> Result<()> {
        let ed_bytes: [u8; 32] = B64
            .decode(&self.ed25519_pk_b64)?
            .try_into()
            .map_err(|_| anyhow!("invalid Ed25519 public key length"))?;
        let ed_pk = VerifyingKey::from_bytes(&ed_bytes)
            .map_err(|e| anyhow!("invalid Ed25519 public key: {e}"))?;
        let ed_sig_bytes: [u8; 64] = B64
            .decode(&sig.ed25519_sig_b64)?
            .try_into()
            .map_err(|_| anyhow!("invalid Ed25519 signature length"))?;
        let ed_sig = EdSig::from_bytes(&ed_sig_bytes);
        ed_pk
            .verify(message, &ed_sig)
            .map_err(|_| anyhow!("Ed25519 signature verification failed"))?;

        let pq_bytes: [u8; ml_dsa_65::PK_LEN] = B64
            .decode(&self.mldsa65_pk_b64)?
            .try_into()
            .map_err(|_| anyhow!("invalid ML-DSA-65 public key length"))?;
        let pq_pk = ml_dsa_65::PublicKey::try_from_bytes(pq_bytes)
            .map_err(|e| anyhow!("invalid ML-DSA-65 public key: {e}"))?;
        let pq_sig: [u8; ml_dsa_65::SIG_LEN] = B64
            .decode(&sig.mldsa65_sig_b64)?
            .try_into()
            .map_err(|_| anyhow!("invalid ML-DSA-65 signature length"))?;
        if !pq_pk.verify(message, &pq_sig, SIG_CONTEXT) {
            return Err(anyhow!("ML-DSA-65 signature verification failed"));
        }

        Ok(())
    }
}

impl IdentityBundle {
    pub fn generate() -> Result<Self> {
        let ed_sk = SigningKey::generate(&mut OsRng);
        let ed_pk = ed_sk.verifying_key();

        let (pq_pk, pq_sk) = ml_dsa_65::KG::try_keygen()
            .map_err(|e| anyhow!("ML-DSA-65 keygen failed: {e}"))?;

        Ok(Self {
            public: HybridPublicIdentity {
                ed25519_pk_b64: B64.encode(ed_pk.to_bytes()),
                mldsa65_pk_b64: B64.encode(pq_pk.into_bytes()),
            },
            secret: HybridSecretIdentity {
                ed25519_sk_b64: B64.encode(ed_sk.to_bytes()),
                mldsa65_sk_b64: B64.encode(pq_sk.into_bytes()),
            },
        })
    }

    pub fn sign(&self, message: &[u8]) -> Result<HybridSignature> {
        let mut ed_bytes: [u8; 32] = B64
            .decode(&self.secret.ed25519_sk_b64)?
            .try_into()
            .map_err(|_| anyhow!("invalid Ed25519 secret key length"))?;
        let ed_sk = SigningKey::from_bytes(&ed_bytes);
        ed_bytes.zeroize();
        let ed_sig = ed_sk.sign(message);

        let mut pq_bytes: [u8; ml_dsa_65::SK_LEN] = B64
            .decode(&self.secret.mldsa65_sk_b64)?
            .try_into()
            .map_err(|_| anyhow!("invalid ML-DSA-65 secret key length"))?;
        let pq_sk = ml_dsa_65::PrivateKey::try_from_bytes(pq_bytes)
            .map_err(|e| anyhow!("invalid ML-DSA-65 secret key: {e}"))?;
        pq_bytes.zeroize();
        let pq_sig = pq_sk
            .try_sign(message, SIG_CONTEXT)
            .map_err(|e| anyhow!("ML-DSA-65 signing failed: {e}"))?;

        Ok(HybridSignature {
            ed25519_sig_b64: B64.encode(ed_sig.to_bytes()),
            mldsa65_sig_b64: B64.encode(pq_sig),
        })
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SessionKeys {
    pub c2s_key: [u8; 32],
    pub s2c_key: [u8; 32],
    pub c2s_iv: [u8; 4],
    pub s2c_iv: [u8; 4],
}

pub struct EphemeralHybridKem {
    pub x25519_sk: EphemeralSecret,
    pub x25519_pk: [u8; 32],
    pub mlkem_dk: ml_kem_768::DecapsKey,
    pub mlkem_ek: [u8; ml_kem_768::EK_LEN],
}

impl EphemeralHybridKem {
    pub fn generate() -> Result<Self> {
        let x_sk = EphemeralSecret::random_from_rng(OsRng);
        let x_pk = X25519PublicKey::from(&x_sk).to_bytes();
        let (ek, dk) = ml_kem_768::KG::try_keygen()
            .map_err(|e| anyhow!("ML-KEM-768 keygen failed: {e}"))?;
        Ok(Self {
            x25519_sk: x_sk,
            x25519_pk: x_pk,
            mlkem_dk: dk,
            mlkem_ek: ek.into_bytes(),
        })
    }

    pub fn decapsulate(
        self,
        peer_x25519_pk: &[u8; 32],
        mlkem_ct_bytes: &[u8],
        client_nonce: &[u8; 32],
        server_nonce: &[u8; 32],
        transcript_hash: &[u8; 32],
    ) -> Result<SessionKeys> {
        let peer_x = X25519PublicKey::from(*peer_x25519_pk);
        let x_ss = self.x25519_sk.diffie_hellman(&peer_x);

        let ct_arr: [u8; ml_kem_768::CT_LEN] = mlkem_ct_bytes
            .try_into()
            .map_err(|_| anyhow!("invalid ML-KEM-768 ciphertext length"))?;
        let ct = ml_kem_768::CipherText::try_from_bytes(ct_arr)
            .map_err(|e| anyhow!("invalid ML-KEM-768 ciphertext: {e}"))?;
        let pq_ss = self
            .mlkem_dk
            .try_decaps(&ct)
            .map_err(|e| anyhow!("ML-KEM-768 decapsulation failed: {e}"))?;

        derive_session_keys(
            x_ss.as_bytes(),
            &pq_ss.into_bytes(),
            client_nonce,
            server_nonce,
            transcript_hash,
        )
    }
}

pub fn server_kex_and_derive(
    client_x25519_pk: &[u8; 32],
    client_mlkem_ek_bytes: &[u8],
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    client_fp: &str,
    server_fp: &str,
    protocol_version: u16,
) -> Result<([u8; 32], Vec<u8>, [u8; 32], SessionKeys)> {
    let server_x_sk = EphemeralSecret::random_from_rng(OsRng);
    let server_x_pk = X25519PublicKey::from(&server_x_sk).to_bytes();
    let peer_x = X25519PublicKey::from(*client_x25519_pk);
    let x_ss = server_x_sk.diffie_hellman(&peer_x);

    let ek_arr: [u8; ml_kem_768::EK_LEN] = client_mlkem_ek_bytes
        .try_into()
        .map_err(|_| anyhow!("invalid ML-KEM-768 encapsulation key length"))?;
    let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr)
        .map_err(|e| anyhow!("invalid ML-KEM-768 encapsulation key: {e}"))?;
    let (pq_ss, ct) = ek
        .try_encaps()
        .map_err(|e| anyhow!("ML-KEM-768 encapsulation failed: {e}"))?;
    let mlkem_ct = ct.into_bytes().to_vec();

    let mut h = Sha256::new();
    h.update(b"AMISEF-PQC-PROXY-TRANSCRIPT-V1");
    h.update(protocol_version.to_be_bytes());
    h.update(client_nonce);
    h.update(server_nonce);
    h.update(client_x25519_pk);
    h.update(&server_x_pk);
    h.update(client_mlkem_ek_bytes);
    h.update(&mlkem_ct);
    h.update(client_fp.as_bytes());
    h.update(server_fp.as_bytes());
    let transcript_hash: [u8; 32] = h.finalize().into();

    let keys = derive_session_keys(
        x_ss.as_bytes(),
        &pq_ss.into_bytes(),
        client_nonce,
        server_nonce,
        &transcript_hash,
    )?;

    Ok((server_x_pk, mlkem_ct, transcript_hash, keys))
}

fn derive_session_keys(
    x25519_ss: &[u8; 32],
    mlkem_ss: &[u8; 32],
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    transcript_hash: &[u8; 32],
) -> Result<SessionKeys> {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(client_nonce);
    salt[32..].copy_from_slice(server_nonce);

    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(x25519_ss);
    ikm[32..].copy_from_slice(mlkem_ss);

    let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    ikm.zeroize();

    let mut info = Vec::with_capacity(HKDF_INFO_MASTER.len() + 32);
    info.extend_from_slice(HKDF_INFO_MASTER);
    info.extend_from_slice(transcript_hash);

    let mut okm = [0u8; 72];
    hk.expand(&info, &mut okm)
        .map_err(|_| anyhow!("HKDF expansion failed"))?;

    let mut c2s_key = [0u8; 32];
    let mut s2c_key = [0u8; 32];
    let mut c2s_iv = [0u8; 4];
    let mut s2c_iv = [0u8; 4];

    c2s_key.copy_from_slice(&okm[0..32]);
    s2c_key.copy_from_slice(&okm[32..64]);
    c2s_iv.copy_from_slice(&okm[64..68]);
    s2c_iv.copy_from_slice(&okm[68..72]);
    okm.zeroize();

    Ok(SessionKeys {
        c2s_key,
        s2c_key,
        c2s_iv,
        s2c_iv,
    })
}

pub fn random_nonce32() -> [u8; 32] {
    let mut buf = [0u8; 32];
    OsRng.fill_bytes(&mut buf);
    buf
}

pub struct AeadChannel {
    cipher: ChaCha20Poly1305,
    iv_prefix: [u8; 4],
    seq: u64,
}

impl AeadChannel {
    pub fn new(key: &[u8; 32], iv_prefix: [u8; 4]) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(key.into()),
            iv_prefix,
            seq: 0,
        }
    }

    pub fn encrypt_frame(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let seq = self.seq;
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| anyhow!("sequence number overflow; rekey required"))?;

        let nonce = build_nonce(&self.iv_prefix, seq);
        let aad = seq.to_be_bytes();
        self.cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow!("AEAD encryption failed"))
    }

    pub fn decrypt_frame(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let seq = self.seq;
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| anyhow!("sequence number overflow; rekey required"))?;

        let nonce = build_nonce(&self.iv_prefix, seq);
        let aad = seq.to_be_bytes();
        self.cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow!("AEAD decryption/authentication failed (tampering or desync)"))
    }
}

fn build_nonce(prefix: &[u8; 4], seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..4].copy_from_slice(prefix);
    nonce[4..].copy_from_slice(&seq.to_be_bytes());
    nonce
}
