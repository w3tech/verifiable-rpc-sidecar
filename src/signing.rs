// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Web3 Technologies, Inc.

//! Per-response signing pipeline.
//!
//! The pre-image layout is the canonical 104-byte fixed raw format:
//!
//! ```text
//! [0..32]   chain_id_hash   sha256(utf8(chain_id))
//! [32..64]  request_hash    sha256(request_body)
//! [64..96]  response_hash   sha256(response_body)
//! [96..104] timestamp_ms    u64, little-endian
//! ```
//!
//! The chain id is an opaque string — `"42161"`, `"0x89"`, TON's `"-239"`, and
//! Stellar's network id (a 64-char hex string) are all just strings, never
//! parsed numerically. Two
//! distinct strings hash to distinct 32-byte slots, so a signature produced
//! for chain A can never verify under chain B's id.
//!
//! Per-chain key separation (why key derivation stays UNCHANGED): the dstack
//! `get_key(key_path = "rpc-sign/v1", purpose)` call does not include the
//! chain id today and intentionally stays that way. Separation holds because
//! (a) each app has its own dstack KMS root, and (b) `sha256(utf8(chain_id))`
//! is bound into every pre-image, so cross-chain signature reuse is
//! cryptographically excluded. Including the chain id in the key path is a
//! deferred design question, not needed for this guarantee.
//!
//! `SigningState` holds the Ed25519 keypair derived from dstack-KMS at boot,
//! and an ML-DSA-87 (FIPS 204) keypair derived from the same 32-byte seed:
//! `xi = HKDF-SHA256(ikm = seed, salt = empty, info = MLDSA_KEY_INFO)`, then
//! `ML-DSA.KeyGen_internal(xi)`. Both keys sign the same 104-byte pre-image;
//! ML-DSA uses the deterministic variant with an empty context string.
//! `ZeroizeOnDrop` on the inner keys clears the secrets when the last `Arc`
//! reference drops (e.g. when the server exits graceful shutdown).
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey, SECRET_KEY_LENGTH};
use hkdf::Hkdf;
use ml_dsa::{MlDsa87, B32};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::envelope;
use crate::util::prefixed_hex;

pub const PRE_IMAGE_LEN: usize = 104;
pub const REQ_HASH_OFFSET: usize = 32;
pub const RESP_HASH_OFFSET: usize = 64;
pub const TIMESTAMP_OFFSET: usize = 96;

/// HKDF `info` that derives the ML-DSA-87 seed from the dstack seed.
pub const MLDSA_KEY_INFO: &[u8] = b"vRPC ML-DSA-87 signing key v1";
/// HKDF-SHA256 info deriving the X-Wing decapsulation key from the dstack seed.
pub const XWING_KEY_INFO: &[u8] = b"vRPC X-Wing decapsulation key v1";
/// FIPS 204 ML-DSA-87 sizes.
pub const MLDSA87_PUBKEY_LEN: usize = 2592;
pub const MLDSA87_SIGNATURE_LEN: usize = 4627;

/// Maximum byte length accepted for a chain id.
const CHAIN_ID_MAX_LEN: usize = 64;

/// Validate a chain id from CLI/env input.
///
/// Chain ids are opaque strings — no numeric parsing. They must be non-empty
/// after trimming, at most 64 bytes, and consist solely of printable ASCII
/// with no whitespace (`:`, `-`, `.`, `_`, `/` are all fine, covering ids like
/// TON's global id `-239`, Stellar's network id (sha256 of the passphrase, a
/// 64-char hex string), and numeric-looking ids like `42161` or `0x89`).
/// Violations abort boot with an error naming
/// the failed constraint.
pub fn validate_chain_id(s: &str) -> Result<String> {
    let s = s.trim();
    if s.is_empty() {
        return Err(anyhow!("chain_id must not be empty"));
    }
    if s.len() > CHAIN_ID_MAX_LEN {
        return Err(anyhow!(
            "chain_id {s:?} is {} bytes, exceeds the {CHAIN_ID_MAX_LEN}-byte limit",
            s.len()
        ));
    }
    if let Some(c) = s.chars().find(|c| !c.is_ascii_graphic()) {
        return Err(anyhow!(
            "chain_id {s:?} contains non-printable-ASCII or whitespace character {c:?}"
        ));
    }
    Ok(s.to_owned())
}

#[derive(Clone)]
pub struct SigningState {
    inner: Arc<SigningInner>,
}

struct SigningInner {
    signing_key: SigningKey,
    mldsa_key: ml_dsa::SigningKey<MlDsa87>,
    /// Encoded ML-DSA-87 public key, served by `/attestation`.
    mldsa_pubkey: Vec<u8>,
    /// `0x` + hex of `sha256(mldsa_pubkey)`, the `vRPC-Pubkey-MLDSA` value.
    mldsa_pubkey_hash_hex: String,
    kem_secret: Zeroizing<[u8; 32]>,
    xwing_key: envelope::XWingKey,
    /// Encoded X-Wing public key, served by `/attestation?v=2`.
    xwing_pubkey: Vec<u8>,
    chain_id: String,
    /// `sha256(utf8(chain_id))` resolved once at construction — the sign path
    /// does zero per-request chain-id hashing.
    chain_id_hash: [u8; 32],
    /// Pubkey hex is hot — every signed response renders it into the
    /// `vRPC-Pubkey` header. Pre-compute once at construction and lend out
    /// `&str` to all callers (proxy, attestation, startup logging).
    pubkey_hex: String,
}

#[derive(Debug, Clone)]
pub struct SignedResponse {
    pub signature: [u8; 64],
    /// ML-DSA-87 signature over the same pre-image, `MLDSA87_SIGNATURE_LEN` bytes.
    pub mldsa_signature: Vec<u8>,
    pub timestamp_ms: u64,
    pub pubkey: [u8; 32],
    /// Cached `0x`-prefixed pubkey hex string, populated by `SigningState::sign`
    /// from `SigningInner::pubkey_hex`. Lets the proxy emit `vRPC-Pubkey`
    /// without re-rendering 32 bytes on every signed response.
    pub pubkey_hex: String,
    /// Cached `vRPC-Pubkey-MLDSA` value: `0x` + hex of `sha256(mldsa_pubkey)`.
    pub mldsa_pubkey_hash_hex: String,
}

impl SignedResponse {
    pub fn signature_hex(&self) -> String {
        prefixed_hex(&self.signature)
    }

    /// Standard base64 with padding (RFC 4648 section 4) for the
    /// `vRPC-Signature-MLDSA` header: 6172 chars, a third smaller than hex.
    pub fn mldsa_signature_b64(&self) -> String {
        BASE64.encode(&self.mldsa_signature)
    }

    pub fn pubkey_hex(&self) -> &str {
        &self.pubkey_hex
    }

    pub fn mldsa_pubkey_hash_hex(&self) -> &str {
        &self.mldsa_pubkey_hash_hex
    }
}

impl SigningState {
    pub fn from_seed(
        mut seed: [u8; SECRET_KEY_LENGTH],
        chain_id: impl Into<String>,
    ) -> Result<Self> {
        let state = Self::from_seed_ref(&seed, chain_id.into());
        seed.zeroize();
        state
    }

    fn from_seed_ref(seed: &[u8; SECRET_KEY_LENGTH], chain_id: String) -> Result<Self> {
        let signing_key = SigningKey::from_bytes(seed);
        let mldsa_key = derive_mldsa_key(seed)?;
        let mldsa_pubkey = mldsa_key.as_ref().encode().to_vec();
        let kem_secret = derive_kem_secret(&signing_key);
        let xwing_key = derive_xwing_key(seed)?;
        let xwing_pubkey = xwing_key.public_key();
        check_kem_key(
            &kem_secret,
            &signing_key.verifying_key().to_montgomery().to_bytes(),
        )?;
        let pubkey_hex = prefixed_hex(signing_key.verifying_key().as_bytes());
        let mldsa_pubkey_hash_hex = prefixed_hex(&sha256(&mldsa_pubkey));
        let chain_id_hash = sha256(chain_id.as_bytes());
        Ok(Self {
            inner: Arc::new(SigningInner {
                signing_key,
                mldsa_key,
                mldsa_pubkey,
                mldsa_pubkey_hash_hex,
                kem_secret,
                xwing_key,
                xwing_pubkey,
                chain_id,
                chain_id_hash,
                pubkey_hex,
            }),
        })
    }

    pub fn from_dstack_bytes(bytes: &[u8], chain_id: impl Into<String>) -> Result<Self> {
        // Reject any length other than exactly 32 bytes — silently truncating
        // longer HKDF output would defeat the key-derivation-path guarantees
        // (two derivation paths sharing a 32-byte prefix could collide).
        if bytes.len() != SECRET_KEY_LENGTH {
            return Err(anyhow!(
                "dstack key was {} bytes, expected exactly {SECRET_KEY_LENGTH}",
                bytes.len()
            ));
        }
        let mut seed = Zeroizing::new([0u8; SECRET_KEY_LENGTH]);
        seed.copy_from_slice(bytes);
        Self::from_seed_ref(&seed, chain_id.into())
    }

    pub fn open_request(
        &self,
        body: &[u8],
    ) -> std::result::Result<(Vec<u8>, envelope::ResponseContext), envelope::EnvelopeError> {
        envelope::open_request(&self.inner.kem_secret, &self.inner.xwing_key, body)
    }

    pub fn pubkey_bytes(&self) -> [u8; 32] {
        self.inner.signing_key.verifying_key().to_bytes()
    }

    pub fn pubkey_hex(&self) -> &str {
        &self.inner.pubkey_hex
    }

    /// Encoded ML-DSA-87 public key (`MLDSA87_PUBKEY_LEN` bytes).
    pub fn mldsa_pubkey_bytes(&self) -> &[u8] {
        &self.inner.mldsa_pubkey
    }

    /// `0x` + hex of `sha256(mldsa_pubkey)`: names the ML-DSA key, proves nothing.
    pub fn mldsa_pubkey_hash_hex(&self) -> &str {
        &self.inner.mldsa_pubkey_hash_hex
    }

    /// Encoded X-Wing public key (`envelope::XWING_PUBKEY_LEN` bytes).
    pub fn xwing_pubkey_bytes(&self) -> &[u8] {
        &self.inner.xwing_pubkey
    }

    pub fn chain_id(&self) -> &str {
        &self.inner.chain_id
    }

    /// Sign a request/response pair. `timestamp_ms` is captured from the system
    /// clock — the server only emits the value; client-side replay-window
    /// enforcement lives in the verifier SDK.
    ///
    /// Returns `Err` if the system clock is unusable (before UNIX_EPOCH or past
    /// year 2554), or if ML-DSA signing fails (its rejection loop is bounded;
    /// failure is not expected in practice). Refusing to sign is preferred over emitting a signed
    /// `vRPC-Timestamp: 0` header that bypasses client-side replay windows.
    pub fn sign(&self, request_body: &[u8], response_body: &[u8]) -> Result<SignedResponse> {
        let ts_ms = now_ms()?;
        self.sign_with_timestamp(request_body, response_body, ts_ms)
    }

    pub fn sign_with_timestamp(
        &self,
        request_body: &[u8],
        response_body: &[u8],
        timestamp_ms: u64,
    ) -> Result<SignedResponse> {
        let req_hash = sha256(request_body);
        let resp_hash = sha256(response_body);
        let pre_image = build_pre_image(
            &self.inner.chain_id_hash,
            &req_hash,
            &resp_hash,
            timestamp_ms,
        );
        let signature = self.inner.signing_key.sign(&pre_image).to_bytes();
        let mldsa_signature = self
            .inner
            .mldsa_key
            .expanded_key()
            .sign_deterministic(&pre_image, &[])
            .map_err(|_| anyhow!("ML-DSA-87 signing failed"))?
            .encode()
            .to_vec();
        Ok(SignedResponse {
            signature,
            mldsa_signature,
            timestamp_ms,
            pubkey: self.pubkey_bytes(),
            pubkey_hex: self.inner.pubkey_hex.clone(),
            mldsa_pubkey_hash_hex: self.inner.mldsa_pubkey_hash_hex.clone(),
        })
    }
}

/// Build the canonical 104-byte pre-image.
///
/// Layout: `chain_id_hash` at `[0..32]`, `request_hash` at `[32..64]`,
/// `response_hash` at `[64..96]`, `timestamp_ms` u64 little-endian at
/// `[96..104]`. The caller passes `sha256(utf8(chain_id))` — the builder
/// does not hash.
pub fn build_pre_image(
    chain_id_hash: &[u8; 32],
    request_hash: &[u8; 32],
    response_hash: &[u8; 32],
    timestamp_ms: u64,
) -> [u8; PRE_IMAGE_LEN] {
    let mut buf = [0u8; PRE_IMAGE_LEN];
    buf[0..REQ_HASH_OFFSET].copy_from_slice(chain_id_hash);
    buf[REQ_HASH_OFFSET..RESP_HASH_OFFSET].copy_from_slice(request_hash);
    buf[RESP_HASH_OFFSET..TIMESTAMP_OFFSET].copy_from_slice(response_hash);
    buf[TIMESTAMP_OFFSET..PRE_IMAGE_LEN].copy_from_slice(&timestamp_ms.to_le_bytes());
    buf
}

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub(crate) fn now_ms() -> Result<u64> {
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock before UNIX epoch")?;
    u64::try_from(d.as_millis()).context("clock overflow > u64 ms")
}

fn derive_mldsa_key(seed: &[u8; SECRET_KEY_LENGTH]) -> Result<ml_dsa::SigningKey<MlDsa87>> {
    let mut xi = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, seed)
        .expand(MLDSA_KEY_INFO, xi.as_mut())
        .map_err(|_| anyhow!("HKDF expand for the ML-DSA seed failed"))?;
    let key = ml_dsa::SigningKey::<MlDsa87>::from_seed(&B32::from(*xi));
    if key.as_ref().encode().len() != MLDSA87_PUBKEY_LEN {
        return Err(anyhow!("ML-DSA-87 public key has an unexpected length"));
    }
    Ok(key)
}

fn derive_xwing_key(seed: &[u8; SECRET_KEY_LENGTH]) -> Result<envelope::XWingKey> {
    let mut xwing_seed = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, seed)
        .expand(XWING_KEY_INFO, xwing_seed.as_mut())
        .map_err(|_| anyhow!("HKDF expand for the X-Wing seed failed"))?;
    envelope::XWingKey::from_seed(&xwing_seed).map_err(|_| anyhow!("X-Wing key rejected"))
}

// skR = clamp(SHA-512(seed)[0:32]), as libsodium's crypto_sign_ed25519_sk_to_curve25519.
fn derive_kem_secret(signing_key: &SigningKey) -> Zeroizing<[u8; 32]> {
    let mut sk = Zeroizing::new(signing_key.to_scalar_bytes());
    sk[0] &= 248;
    sk[31] &= 127;
    sk[31] |= 64;
    sk
}

fn check_kem_key(kem_secret: &[u8; 32], expected_pk: &[u8; 32]) -> Result<()> {
    match envelope::public_key(kem_secret) {
        Ok(pk) if pk == *expected_pk => Ok(()),
        _ => Err(anyhow!(
            "X25519 key does not match the signing key's Montgomery form"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Verifier, VerifyingKey};

    /// Canonical seed used across tests so they exercise a deterministic key.
    const TEST_SEED: [u8; 32] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, //
        0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, //
        0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, //
        0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0,
    ];

    #[test]
    fn pre_image_layout_is_byte_exact() {
        let chain_hash: [u8; 32] = [0xcc; 32];
        let req_hash: [u8; 32] = [0xaa; 32];
        let resp_hash: [u8; 32] = [0xbb; 32];
        let timestamp_ms: u64 = 0x9988_7766_5544_3322;
        let pre = build_pre_image(&chain_hash, &req_hash, &resp_hash, timestamp_ms);

        assert_eq!(pre.len(), 104);
        // chain_id hash (32B)
        assert!(pre[0..32].iter().all(|&b| b == 0xcc));
        // request_hash (32B)
        assert!(pre[32..64].iter().all(|&b| b == 0xaa));
        // response_hash (32B)
        assert!(pre[64..96].iter().all(|&b| b == 0xbb));
        // timestamp_ms (8B LE)
        assert_eq!(
            &pre[96..104],
            &[0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99]
        );
    }

    fn mldsa_verifying_key(state: &SigningState) -> ml_dsa::VerifyingKey<MlDsa87> {
        let enc = ml_dsa::EncodedVerifyingKey::<MlDsa87>::try_from(state.mldsa_pubkey_bytes())
            .expect("2592-byte ML-DSA-87 public key");
        ml_dsa::VerifyingKey::<MlDsa87>::decode(&enc)
    }

    #[test]
    fn mldsa_signature_verifies_over_the_ed25519_pre_image() {
        let state = SigningState::from_seed(TEST_SEED, "1").unwrap();
        let (req, resp) = (b"{\"id\":1}".as_slice(), b"{\"result\":\"0x1\"}".as_slice());
        let signed = state.sign_with_timestamp(req, resp, 42).unwrap();
        assert_eq!(state.mldsa_pubkey_bytes().len(), MLDSA87_PUBKEY_LEN);
        assert_eq!(signed.mldsa_signature.len(), MLDSA87_SIGNATURE_LEN);
        assert_eq!(signed.mldsa_signature_b64().len(), 6172);

        let pre = build_pre_image(&sha256(b"1"), &sha256(req), &sha256(resp), 42);
        let sig = ml_dsa::Signature::<MlDsa87>::try_from(signed.mldsa_signature.as_slice())
            .expect("decodable signature");
        let vk = mldsa_verifying_key(&state);
        assert!(vk.verify_with_context(&pre, &[], &sig));

        let tampered = build_pre_image(&sha256(b"1"), &sha256(req), &sha256(b"{}"), 42);
        assert!(!vk.verify_with_context(&tampered, &[], &sig));
        assert!(!vk.verify_with_context(&pre, b"ctx", &sig));
    }

    #[test]
    fn mldsa_key_and_signature_are_deterministic() {
        let a = SigningState::from_seed(TEST_SEED, "1").unwrap();
        let b = SigningState::from_seed(TEST_SEED, "1").unwrap();
        assert_eq!(a.mldsa_pubkey_bytes(), b.mldsa_pubkey_bytes());
        assert_eq!(
            a.sign_with_timestamp(b"q", b"r", 7)
                .unwrap()
                .mldsa_signature,
            b.sign_with_timestamp(b"q", b"r", 7)
                .unwrap()
                .mldsa_signature
        );
        let mut other_seed = TEST_SEED;
        other_seed[0] ^= 1;
        let c = SigningState::from_seed(other_seed, "1").unwrap();
        assert_ne!(a.mldsa_pubkey_bytes(), c.mldsa_pubkey_bytes());
    }

    #[test]
    fn mldsa_key_derivation_is_pinned() {
        // Pins HKDF-SHA256(seed, info = MLDSA_KEY_INFO) -> ML-DSA-87 KeyGen_internal:
        // a change here re-keys every deployed node.
        let state = SigningState::from_seed(TEST_SEED, "1").unwrap();
        assert_eq!(
            hex::encode(sha256(state.mldsa_pubkey_bytes())),
            "972966a18c76f6fc7e00c8f351d32a2ee9ee2bb5121b80a1880f256e8f0c0942"
        );
    }

    #[test]
    fn mldsa_pubkey_hash_is_cached_on_signed_responses() {
        let state = SigningState::from_seed(TEST_SEED, "1").unwrap();
        let expected = "0x972966a18c76f6fc7e00c8f351d32a2ee9ee2bb5121b80a1880f256e8f0c0942";
        assert_eq!(state.mldsa_pubkey_hash_hex(), expected);
        assert_eq!(
            state.mldsa_pubkey_hash_hex(),
            prefixed_hex(&sha256(state.mldsa_pubkey_bytes()))
        );
        let signed = state.sign_with_timestamp(b"q", b"r", 7).unwrap();
        assert_eq!(signed.mldsa_pubkey_hash_hex(), expected);
    }

    #[test]
    fn mldsa_matches_noble_post_quantum() {
        // Generated with @noble/post-quantum 0.7.1 ml_dsa87: deterministic, empty context.
        const NOBLE_PUBKEY_SHA256: &str =
            "972966a18c76f6fc7e00c8f351d32a2ee9ee2bb5121b80a1880f256e8f0c0942";
        const NOBLE_SIGNATURE_SHA256: &str =
            "1f750f7eff4ffe7d7adeab6a2dea54fe14cb83c32414067231d1a4cef5e752db";
        const NOBLE_SIGNATURE_B64: &str = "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";

        let state = SigningState::from_seed(TEST_SEED, "1").unwrap();
        let (req, resp) = (b"{\"id\":1}".as_slice(), b"{\"result\":\"0x1\"}".as_slice());
        let signed = state.sign_with_timestamp(req, resp, 42).unwrap();
        assert_eq!(
            hex::encode(sha256(state.mldsa_pubkey_bytes())),
            NOBLE_PUBKEY_SHA256
        );
        assert_eq!(
            hex::encode(sha256(&signed.mldsa_signature)),
            NOBLE_SIGNATURE_SHA256
        );

        let noble_sig = BASE64.decode(NOBLE_SIGNATURE_B64).unwrap();
        assert_eq!(hex::encode(sha256(&noble_sig)), NOBLE_SIGNATURE_SHA256);
        let sig = ml_dsa::Signature::<MlDsa87>::try_from(noble_sig.as_slice()).unwrap();
        let pre = build_pre_image(&sha256(b"1"), &sha256(req), &sha256(resp), 42);
        assert!(mldsa_verifying_key(&state).verify_with_context(&pre, &[], &sig));
    }

    #[test]
    fn sha256_matches_known_value() {
        // sha256("") == e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
        let h = sha256(b"");
        assert_eq!(
            hex::encode(h),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn chain_id_hash_matches_known_answer() {
        // Known-answer vectors the verifier SDK mirror must reproduce.
        assert_eq!(
            hex::encode(sha256(b"-239")),
            "7d1a0b60d68a1efc2e01df13132034d669b2ce5b05c8bf6d4ae6322e810c5659"
        );
        assert_eq!(
            hex::encode(sha256(
                b"7ac33997544e3175d266bd022439b22cdb16508c01163f26e5cb2a3e1045a979"
            )),
            "dd4a5b7a84a301d6a8db49bff6877b3ef17b03d7afd19302fab324d1b7b4e1f7"
        );
        // Numeric-looking ids are hashed as strings too — never parsed.
        assert_eq!(
            hex::encode(sha256(b"42161")),
            "936a20303015aca26be61e6782c83b1de6b4b25f3dbdf555a97d85e0477a53a9"
        );
    }

    #[test]
    fn sign_verify_roundtrip_passes_for_intact_body() {
        let state = SigningState::from_seed(TEST_SEED, "1").unwrap();
        let req = br#"{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}"#;
        let resp = br#"{"jsonrpc":"2.0","result":"0x12345","id":1}"#;

        let signed = state
            .sign_with_timestamp(req, resp, 1_700_000_000_000)
            .unwrap();
        let pre = build_pre_image(
            &sha256(b"1"),
            &sha256(req),
            &sha256(resp),
            1_700_000_000_000,
        );

        let vk = VerifyingKey::from_bytes(&signed.pubkey).unwrap();
        vk.verify(&pre, &signed.signature.into())
            .expect("intact body must verify");
    }

    #[test]
    fn sign_verify_fails_when_response_body_is_tampered() {
        let state = SigningState::from_seed(TEST_SEED, "1").unwrap();
        let req = b"req";
        let resp = b"resp";
        let mut tampered = resp.to_vec();
        tampered[0] ^= 0x01;

        let signed = state.sign_with_timestamp(req, resp, 42).unwrap();
        let pre = build_pre_image(&sha256(b"1"), &sha256(req), &sha256(&tampered), 42);

        let vk = VerifyingKey::from_bytes(&signed.pubkey).unwrap();
        assert!(
            vk.verify(&pre, &signed.signature.into()).is_err(),
            "tampered response body must not verify"
        );
    }

    #[test]
    fn sign_with_caip2_style_chain_id_verifies() {
        let state = SigningState::from_seed(TEST_SEED, "-239").unwrap();
        let req = br#"{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}"#;
        let resp = br#"{"jsonrpc":"2.0","result":"0x12345","id":1}"#;

        let signed = state
            .sign_with_timestamp(req, resp, 1_700_000_000_000)
            .unwrap();
        let pre = build_pre_image(
            &sha256(b"-239"),
            &sha256(req),
            &sha256(resp),
            1_700_000_000_000,
        );

        let vk = VerifyingKey::from_bytes(&signed.pubkey).unwrap();
        vk.verify(&pre, &signed.signature.into())
            .expect("CAIP-2 style chain id must verify");
    }

    #[test]
    fn distinct_chain_ids_never_cross_verify() {
        // A signature produced under chain id "137" must NOT verify against a
        // pre-image built for a different chain id from the same inputs.
        let req = b"req";
        let resp = b"resp";
        let ts: u64 = 1_700_000_000_000;

        let state = SigningState::from_seed(TEST_SEED, "137").unwrap();
        let signed = state.sign_with_timestamp(req, resp, ts).unwrap();

        let other = build_pre_image(&sha256(b"0x89"), &sha256(req), &sha256(resp), ts);
        let vk = VerifyingKey::from_bytes(&signed.pubkey).unwrap();
        assert!(
            vk.verify(&other, &signed.signature.into()).is_err(),
            "signature must not verify under a different chain id string"
        );
    }

    #[test]
    fn sign_treats_batch_and_single_uniformly() {
        let state = SigningState::from_seed(TEST_SEED, "137").unwrap();
        let req =
            br#"[{"jsonrpc":"2.0","method":"a","id":1},{"jsonrpc":"2.0","method":"b","id":2}]"#;
        let resp = br#"[{"jsonrpc":"2.0","result":1,"id":1},{"jsonrpc":"2.0","result":2,"id":2}]"#;
        let signed = state.sign_with_timestamp(req, resp, 99).unwrap();
        let pre = build_pre_image(&sha256(b"137"), &sha256(req), &sha256(resp), 99);
        let vk = VerifyingKey::from_bytes(&signed.pubkey).unwrap();
        vk.verify(&pre, &signed.signature.into())
            .expect("batch JSON-RPC must sign and verify the same way as single calls");
    }

    #[test]
    fn pubkey_hex_is_0x_prefixed_lowercase_64_chars() {
        let state = SigningState::from_seed(TEST_SEED, "1").unwrap();
        let hex = state.pubkey_hex();
        assert!(hex.starts_with("0x"));
        assert_eq!(hex.len(), 2 + 64);
        assert!(hex[2..]
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    }

    #[test]
    fn pubkey_hex_is_cached_and_matches_pubkey_bytes() {
        // pubkey_hex lends from a string cached at construction;
        // verify two calls return identical strings and the hex actually
        // matches `pubkey_bytes()` (i.e. the cache is correct, not stale).
        let state = SigningState::from_seed(TEST_SEED, "1").unwrap();
        let a = state.pubkey_hex().to_owned();
        let b = state.pubkey_hex().to_owned();
        assert_eq!(a, b, "pubkey_hex must be stable across calls");
        let expected = format!("0x{}", hex::encode(state.pubkey_bytes()));
        assert_eq!(a, expected, "cached pubkey_hex must match pubkey_bytes");
    }

    #[test]
    fn signed_response_carries_cached_pubkey_hex() {
        // Every SignedResponse should already include the rendered hex
        // so the proxy can emit `vRPC-Pubkey` without re-allocating.
        let state = SigningState::from_seed(TEST_SEED, "1").unwrap();
        let signed = state.sign_with_timestamp(b"req", b"resp", 1).unwrap();
        assert_eq!(signed.pubkey_hex(), state.pubkey_hex());
    }

    #[test]
    fn signature_hex_is_0x_prefixed_64_byte_hex() {
        let state = SigningState::from_seed(TEST_SEED, "1").unwrap();
        let signed = state.sign_with_timestamp(b"req", b"resp", 1).unwrap();
        let hex = signed.signature_hex();
        assert!(hex.starts_with("0x"));
        assert_eq!(hex.len(), 2 + 128);
    }

    #[test]
    fn from_dstack_bytes_accepts_exact_32_bytes() {
        let s = SigningState::from_dstack_bytes(&TEST_SEED, "1").unwrap();
        assert_eq!(s.pubkey_bytes().len(), 32);
    }

    #[test]
    fn from_dstack_bytes_rejects_non_32_byte_input() {
        // Reject longer input — silent truncation would defeat the
        // key-derivation-path uniqueness guarantee.
        let mut long = TEST_SEED.to_vec();
        long.extend_from_slice(&[0xcc; 16]);
        assert!(SigningState::from_dstack_bytes(&long, "1").is_err());
        // Reject shorter input too (covered separately below, but assert here
        // for symmetry).
        assert!(SigningState::from_dstack_bytes(&TEST_SEED[..31], "1").is_err());
    }

    #[test]
    fn from_dstack_bytes_rejects_short_input() {
        assert!(SigningState::from_dstack_bytes(&[0u8; 16], "1").is_err());
    }

    #[test]
    fn now_ms_returns_plausible_unix_millis() {
        // now_ms must succeed on a working clock and return a value
        // within a sane bound (after 2020-01-01, before year 2554).
        let ts = now_ms().expect("system clock must be usable in tests");
        assert!(ts > 1_577_836_800_000, "now_ms = {ts} looks too old");
    }

    #[test]
    fn sign_returns_ok_when_clock_is_usable() {
        // sign returns Result; happy path must yield Ok.
        let state = SigningState::from_seed(TEST_SEED, "1").unwrap();
        let signed = state
            .sign(b"req", b"resp")
            .expect("sign must succeed with a usable clock");
        assert_eq!(signed.signature.len(), 64);
    }

    #[test]
    fn validate_chain_id_accepts_valid_ids() {
        assert_eq!(validate_chain_id("42161").unwrap(), "42161");
        assert_eq!(validate_chain_id("0x89").unwrap(), "0x89");
        assert_eq!(validate_chain_id("-239").unwrap(), "-239");
        // Stellar network id — 64-byte hex, exactly at the length limit.
        let stellar = "7ac33997544e3175d266bd022439b22cdb16508c01163f26e5cb2a3e1045a979";
        assert_eq!(validate_chain_id(stellar).unwrap(), stellar);
        // Surrounding whitespace is trimmed, not rejected.
        assert_eq!(validate_chain_id(" 137 ").unwrap(), "137");
        // 64-byte boundary is accepted.
        let max = "x".repeat(64);
        assert_eq!(validate_chain_id(&max).unwrap(), max);
    }

    #[test]
    fn validate_chain_id_rejects_invalid_ids() {
        // Empty (before or after trim) is rejected.
        assert!(validate_chain_id("").is_err());
        assert!(validate_chain_id(" ").is_err());
        // Internal whitespace is rejected.
        assert!(validate_chain_id("a b").is_err());
        assert!(validate_chain_id("a\tb").is_err());
        // 65 bytes exceeds the limit.
        assert!(validate_chain_id(&"x".repeat(65)).is_err());
        // Non-ASCII is rejected.
        assert!(validate_chain_id("cépas").is_err());
        // Non-printable control characters are rejected.
        assert!(validate_chain_id("a\u{7f}b").is_err());
    }

    fn vectors() -> serde_json::Value {
        serde_json::from_str(include_str!("../tests/vectors/confidential.json")).unwrap()
    }

    #[test]
    fn seed_derived_key_opens_go_vector_and_reseals_response() {
        let v = vectors();
        assert_eq!(hex::encode(TEST_SEED), v["key_conversion"][0]["seed"]);
        let e = &v["envelopes"][0];
        let s = |k: &str| hex::decode(e[k].as_str().unwrap()).unwrap();
        let state = SigningState::from_seed(TEST_SEED, "1").unwrap();
        let (pt, ctx) = state.open_request(&s("encapsulated_request")).unwrap();
        assert_eq!(pt, s("bhttp_request"));
        let nonce: [u8; envelope::RESPONSE_NONCE_LEN] = s("response_nonce").try_into().unwrap();
        assert_eq!(
            ctx.seal(&nonce, &s("bhttp_response")).ok(),
            Some(s("encapsulated_response"))
        );
    }

    #[test]
    fn kem_key_matches_vector_and_montgomery_form() {
        let v = vectors();
        let k = &v["key_conversion"][0];
        assert_eq!(hex::encode(TEST_SEED), k["seed"]);
        let state = SigningState::from_seed(TEST_SEED, "1").unwrap();
        assert_eq!(
            hex::encode(state.pubkey_bytes()),
            "9b58e5628f7632f23c7f6837196b2892cd217855ca961318e5950b8e849ba538"
        );
        let pk = envelope::public_key(&state.inner.kem_secret).unwrap();
        assert_eq!(hex::encode(pk), k["pkR"]);
        assert_eq!(
            hex::encode(
                SigningKey::from_bytes(&TEST_SEED)
                    .verifying_key()
                    .to_montgomery()
                    .to_bytes()
            ),
            "6ffa23f97ea11199a707e64f994c231f18bb61ee34f6fb05bbeabf4d140d0456"
        );
        assert_eq!(
            hex::encode(*state.inner.kem_secret),
            "683cd62939133d434f463c517cac2b5e22c1b77338d9367361100d4c82dcdc4c"
        );
        assert_eq!(hex::encode(*state.inner.kem_secret), k["skR"]);
        let raw = Zeroizing::new(SigningKey::from_bytes(&TEST_SEED).to_scalar_bytes());
        assert_ne!(raw[31] & 0x80, 0);
        assert_eq!(envelope::public_key(&raw).unwrap(), pk);
    }

    #[test]
    fn xwing_key_derivation_is_pinned() {
        // Pins HKDF-SHA256(seed, info = XWING_KEY_INFO) as the X-Wing private key:
        // a change here re-keys every deployed node.
        let state = SigningState::from_seed(TEST_SEED, "1").unwrap();
        assert_eq!(state.xwing_pubkey_bytes().len(), envelope::XWING_PUBKEY_LEN);
        assert_eq!(
            hex::encode(sha256(state.xwing_pubkey_bytes())),
            "4ee9b03b5cdd6d84c87bdb63bfb468245feb462485037a4d857f1de275bfcbaf"
        );
    }

    #[test]
    fn seed_derived_keys_match_go_vectors() {
        let v = vectors();
        let k = &v["xwing_key_derivation"][0];
        assert_eq!(hex::encode(TEST_SEED), k["seed"]);
        assert_eq!(k["info"].as_str().unwrap().as_bytes(), XWING_KEY_INFO);
        let state = SigningState::from_seed(TEST_SEED, "1").unwrap();
        assert_eq!(hex::encode(state.xwing_pubkey_bytes()), k["pkR"]);
        let r = &v["report_data_v2"][0];
        assert_eq!(hex::encode(TEST_SEED), r["seed"]);
        assert_eq!(hex::encode(state.mldsa_pubkey_bytes()), r["mldsa_pubkey"]);
        assert_eq!(hex::encode(state.xwing_pubkey_bytes()), r["xwing_pubkey"]);

        for e in v["xwing_envelopes"].as_array().unwrap() {
            let s = |k: &str| hex::decode(e[k].as_str().unwrap()).unwrap();
            let (pt, ctx) = state.open_request(&s("encapsulated_request")).unwrap();
            assert_eq!(ctx.kem(), envelope::KemKind::XWing);
            assert_eq!(pt, s("bhttp_request"));
            let nonce: [u8; envelope::RESPONSE_NONCE_LEN] = s("response_nonce").try_into().unwrap();
            assert_eq!(
                ctx.seal(&nonce, &s("bhttp_response")).ok(),
                Some(s("encapsulated_response"))
            );
        }
    }

    #[test]
    fn mismatched_kem_key_is_rejected() {
        let signing_key = SigningKey::from_bytes(&TEST_SEED);
        let sk = derive_kem_secret(&signing_key);
        let mut pk = signing_key.verifying_key().to_montgomery().to_bytes();
        assert!(check_kem_key(&sk, &pk).is_ok());
        pk[0] ^= 1;
        assert!(check_kem_key(&sk, &pk).is_err());
    }

    #[test]
    fn rfc8032_test1_key_and_signature() {
        let sk: [u8; 32] =
            hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .unwrap()
                .try_into()
                .unwrap();
        let key = SigningKey::from_bytes(&sk);
        assert_eq!(
            hex::encode(key.verifying_key().to_bytes()),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        assert_eq!(
            hex::encode(key.sign(b"").to_bytes()),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        );
    }
}
