// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Web3 Technologies, Inc.

//! `/attestation` endpoint — returns a fresh TDX quote bound to the
//! sidecar's signing pubkey and a caller-supplied 32-byte nonce.
//!
//! Every request triggers a `get_quote` round-trip to dstack — the quote
//! is produced on demand, bound to the verifier's challenge. There is no
//! cached quote: a TDX quote is not a thing the enclave "has", it is a
//! thing it produces against given REPORTDATA.
//!
//! REPORTDATA v1 (default, `?v=1` or no `v`) =
//! `signing_pubkey (32B) || user_nonce (32B)` — the Ed25519 signing pubkey is
//! always bound into the quote.
//!
//! REPORTDATA v2 (`?v=2`) =
//! `SHA-256("vRPC-REPORTDATA-v2" || mldsa_pubkey (2592B) || xwing_pubkey (1216B)) || user_nonce (32B)`
//! — binds the post-quantum keys: ML-DSA-87 for signatures, X-Wing for Ankr
//! Confidential RPC encryption. The Ed25519 key is attested by v1.
//! Any other `v` → `400 Bad Request`.
//!
//! The caller MUST supply a 32-byte nonce as `?nonce=<hex>`. Missing or
//! malformed nonce → `400 Bad Request`.
use std::sync::Arc;

use anyhow::{Context, Result};
use axum::extract::{Query, State};
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use bytes::Bytes;
use serde::{Deserialize, Serialize};

use dstack_sdk::dstack_client::{DstackClient, GetQuoteResponse};

use sha2::{Digest, Sha256};

use crate::server::AppState;
use crate::util::prefixed_hex;

pub const REPORT_DATA_LEN: usize = 64;
pub const REPORT_DATA_PUBKEY_OFFSET: usize = 0;
pub const REPORT_DATA_NONCE_OFFSET: usize = 32;
/// Domain tag hashed in front of the public keys in REPORTDATA v2.
pub const REPORT_DATA_V2_TAG: &[u8] = b"vRPC-REPORTDATA-v2";

/// Which REPORTDATA layout a quote is bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportDataVersion {
    V1,
    V2,
}

impl ReportDataVersion {
    pub fn as_u8(self) -> u8 {
        match self {
            Self::V1 => 1,
            Self::V2 => 2,
        }
    }
}

#[derive(Clone)]
pub struct AttestationState {
    inner: Arc<AttestationInner>,
}

struct AttestationInner {
    dstack: DstackClient,
    signing_pubkey: [u8; 32],
    mldsa_pubkey: Vec<u8>,
    mldsa_pubkey_hex: String,
    xwing_pubkey: Vec<u8>,
    xwing_pubkey_hex: String,
    compose_hash: String,
    app_compose: String,
    info_json: Bytes,
}

#[derive(Debug, Serialize)]
pub struct AttestationResponse {
    /// Raw dstack `GetQuote` response (nested verbatim). All hex strings are
    /// bare — no `0x` prefix — matching the dstack-guest-agent wire format.
    pub quote: GetQuoteResponse,
    /// Public key the quote binds, hex-encoded, `0x`-prefixed: the Ed25519
    /// key (32 B) for v1, the ML-DSA-87 key (2592 B) for v2.
    pub pubkey: String,
    /// v2 only: the X-Wing key (1216 B, `0x`-prefixed hex) Ankr Confidential
    /// RPC requests are encrypted to.
    #[serde(rename = "encryptionPubkey", skip_serializing_if = "Option::is_none")]
    pub encryption_pubkey: Option<String>,
    /// `app-compose.json` content hash from `dstack info`. Empty if unset by
    /// the simulator.
    #[serde(rename = "composeHash")]
    pub compose_hash: String,
    /// Raw `app-compose.json` text — the preimage of `composeHash`.
    pub app_compose: String,
    /// `Some(2)` for v2; `None` for v1, whose JSON keeps the 0.5.2 field set.
    #[serde(rename = "reportDataVersion", skip_serializing_if = "Option::is_none")]
    pub report_data_version: Option<u8>,
}

#[derive(Debug, Default, Deserialize)]
pub struct AttestationQuery {
    pub nonce: Option<String>,
    pub v: Option<String>,
}

impl AttestationState {
    /// Connect to dstack and cache the (stable) compose hash from `info`.
    /// No quote is fetched at startup — every quote is produced fresh per
    /// request, bound to the caller's nonce.
    ///
    /// If dstack reports no `compose_hash`, refuse to boot unless the
    /// operator explicitly opts out via `allow_empty_compose_hash` (the
    /// `--allow-empty-compose-hash` CLI flag). Serving `"composeHash": ""`
    /// silently is an operator footgun — clients can't distinguish "build is
    /// not bound to a compose" from "the field is missing."
    pub async fn bootstrap(
        dstack: DstackClient,
        signing_pubkey: [u8; 32],
        mldsa_pubkey: Vec<u8>,
        xwing_pubkey: Vec<u8>,
        allow_empty_compose_hash: bool,
    ) -> Result<Self> {
        let info = dstack.info().await.context("dstack info")?;
        let info_json = Bytes::from(serde_json::to_vec(&info).context("serialise dstack info")?);
        let app_compose = info.tcb_info.app_compose.clone();
        let compose_hash = resolve_compose_hash(info.compose_hash, allow_empty_compose_hash)?;
        Ok(Self {
            inner: Arc::new(AttestationInner {
                dstack,
                signing_pubkey,
                mldsa_pubkey_hex: prefixed_hex(&mldsa_pubkey),
                mldsa_pubkey,
                xwing_pubkey_hex: prefixed_hex(&xwing_pubkey),
                xwing_pubkey,
                compose_hash,
                app_compose,
                info_json,
            }),
        })
    }

    #[cfg(test)]
    pub(crate) fn for_test(signing_pubkey: [u8; 32]) -> Self {
        Self {
            inner: Arc::new(AttestationInner {
                dstack: DstackClient::new(Some("/nonexistent/dstack.sock")),
                signing_pubkey,
                mldsa_pubkey: Vec::new(),
                mldsa_pubkey_hex: String::new(),
                xwing_pubkey: Vec::new(),
                xwing_pubkey_hex: String::new(),
                compose_hash: String::new(),
                app_compose: String::new(),
                info_json: Bytes::from_static(b"{}"),
            }),
        }
    }

    pub fn compose_hash(&self) -> &str {
        &self.inner.compose_hash
    }

    pub fn info_json(&self) -> Bytes {
        self.inner.info_json.clone()
    }

    /// Fetch a TDX quote bound to the REPORTDATA layout `version` selects.
    /// Every call hits dstack — no caching.
    pub async fn get(
        &self,
        nonce: [u8; 32],
        version: ReportDataVersion,
    ) -> Result<AttestationResponse> {
        let (report_data, pubkey, encryption_pubkey, report_data_version) = match version {
            ReportDataVersion::V1 => (
                build_report_data(self.inner.signing_pubkey, nonce),
                prefixed_hex(&self.inner.signing_pubkey),
                None,
                None,
            ),
            ReportDataVersion::V2 => (
                build_report_data_v2(&self.inner.mldsa_pubkey, &self.inner.xwing_pubkey, nonce),
                self.inner.mldsa_pubkey_hex.clone(),
                Some(self.inner.xwing_pubkey_hex.clone()),
                Some(version.as_u8()),
            ),
        };
        let quote = self
            .inner
            .dstack
            .get_quote(report_data.to_vec())
            .await
            .context("dstack get_quote")?;
        Ok(AttestationResponse {
            quote,
            pubkey,
            encryption_pubkey,
            compose_hash: self.inner.compose_hash.clone(),
            app_compose: self.inner.app_compose.clone(),
            report_data_version,
        })
    }
}

/// Resolve the boot-time compose hash. `info_compose_hash` is the raw
/// top-level value from `InfoResponse`. Empty string is treated as "absent":
/// if `allow_empty` is false, refuse to boot.
pub fn resolve_compose_hash(info_compose_hash: String, allow_empty: bool) -> Result<String> {
    if !info_compose_hash.is_empty() {
        return Ok(info_compose_hash);
    }
    if allow_empty {
        tracing::warn!(
            "dstack info returned no compose_hash; \
             continuing because --allow-empty-compose-hash is set. \
             Production deployments must bind a compose hash."
        );
        return Ok(String::new());
    }
    anyhow::bail!(
        "dstack info returned no compose_hash; refuse to boot. \
         Pass --allow-empty-compose-hash to override (dev/test only)."
    )
}

/// Build the REPORTDATA: 32B signing pubkey concatenated with 32B
/// caller-supplied nonce. The pubkey is bound into the quote.
pub fn build_report_data(signing_pubkey: [u8; 32], user_nonce: [u8; 32]) -> [u8; REPORT_DATA_LEN] {
    let mut out = [0u8; REPORT_DATA_LEN];
    out[REPORT_DATA_PUBKEY_OFFSET..REPORT_DATA_NONCE_OFFSET].copy_from_slice(&signing_pubkey);
    out[REPORT_DATA_NONCE_OFFSET..REPORT_DATA_LEN].copy_from_slice(&user_nonce);
    out
}

/// Build REPORTDATA v2: `SHA-256(tag || mldsa_pubkey || xwing_pubkey)` followed
/// by the 32B caller-supplied nonce. Both keys have a fixed length, so no
/// length prefix is needed.
pub fn build_report_data_v2(
    mldsa_pubkey: &[u8],
    xwing_pubkey: &[u8],
    user_nonce: [u8; 32],
) -> [u8; REPORT_DATA_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(REPORT_DATA_V2_TAG);
    hasher.update(mldsa_pubkey);
    hasher.update(xwing_pubkey);
    let binding: [u8; 32] = hasher.finalize().into();
    build_report_data(binding, user_nonce)
}

pub async fn attestation_handler(
    State(state): State<AppState>,
    Query(query): Query<AttestationQuery>,
) -> Result<Json<AttestationResponse>, (StatusCode, String)> {
    let nonce = extract_nonce(&query).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let version = extract_version(&query).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    state
        .attestation
        .get(nonce, version)
        .await
        .map(Json)
        .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))
}

/// `GET /info` — returns the boot-cached `dstack info` response as JSON.
pub async fn info_handler(State(state): State<AppState>) -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "application/json")],
        state.attestation.info_json(),
    )
}

/// Reads the required nonce from `?nonce=<hex>`. Returns `Err` if absent.
pub fn extract_nonce(query: &AttestationQuery) -> Result<[u8; 32]> {
    let raw = query
        .nonce
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("missing required ?nonce=<32B hex>"))?;
    parse_user_nonce(raw)
}

/// Reads the optional REPORTDATA version from `?v=`: absent or `1` → v1,
/// `2` → v2, anything else is an error.
pub fn extract_version(query: &AttestationQuery) -> Result<ReportDataVersion> {
    match query.v.as_deref() {
        None | Some("1") => Ok(ReportDataVersion::V1),
        Some("2") => Ok(ReportDataVersion::V2),
        Some(other) => Err(anyhow::anyhow!("unsupported ?v={other:?}: expected 1 or 2")),
    }
}

/// Parse a hex-encoded 32-byte user nonce (with or without `0x` prefix).
///
/// **Freshness contract:** the sidecar does not police nonce freshness
/// — callers MUST sample a fresh CSPRNG-generated 32-byte nonce per request.
/// Reused nonces enable replay of captured quotes by a man-in-the-middle and
/// erase the freshness guarantee the nonce-binding is intended to provide.
pub fn parse_user_nonce(s: &str) -> Result<[u8; 32]> {
    let trimmed = s.trim().trim_start_matches("0x").trim_start_matches("0X");
    let bytes = hex::decode(trimmed).context("user_nonce must be hex")?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("user_nonce must be 32 bytes, got {}", bytes.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_data_layout_is_64_bytes_pubkey_nonce() {
        let pubkey: [u8; 32] = [0xaa; 32];
        let nonce: [u8; 32] = [0xbb; 32];
        let data = build_report_data(pubkey, nonce);
        assert_eq!(data.len(), 64);
        assert!(data[..32].iter().all(|&b| b == 0xaa));
        assert!(data[32..].iter().all(|&b| b == 0xbb));
    }

    #[test]
    fn attestation_response_nests_sdk_quote_and_renames_compose_hash() {
        let r = AttestationResponse {
            quote: GetQuoteResponse {
                quote: "dead".into(),
                event_log: "beef".into(),
                report_data: "cafe".into(),
                vm_config: String::new(),
            },
            pubkey: "0xabcd".into(),
            encryption_pubkey: Some("0xef01".into()),
            compose_hash: "feed".into(),
            app_compose: "{\"runner\":\"bash\"}".into(),
            report_data_version: Some(2),
        };
        let s = serde_json::to_string(&r).unwrap();
        // quote is the SDK object, nested, with bare-hex (no 0x prefix)
        assert!(
            s.contains("\"quote\":{"),
            "quote must be nested object, got: {s}"
        );
        assert!(s.contains("\"quote\":\"dead\""));
        assert!(s.contains("\"event_log\":\"beef\""));
        assert!(s.contains("\"report_data\":\"cafe\""));
        // pubkey keeps 0x and top-level shape
        assert!(s.contains("\"pubkey\":\"0xabcd\""));
        // composeHash renamed (camelCase)
        assert!(s.contains("\"composeHash\":\"feed\""));
        assert!(!s.contains("compose_hash\":"));
        // app_compose: raw text, snake_case key (parity with dstack /info,
        // NOT camelCased like composeHash) — it is the sha256 preimage.
        assert!(
            s.contains("\"app_compose\":\"{\\\"runner\\\":\\\"bash\\\"}\""),
            "app_compose must be present as raw snake_case field, got: {s}"
        );
        assert!(!s.contains("\"appCompose\""));
        // no leftover top-level eventLog
        assert!(!s.contains("\"eventLog\""));
        assert!(s.contains("\"reportDataVersion\":2"));
        assert!(s.contains("\"encryptionPubkey\":\"0xef01\""));
        assert!(!s.contains("mldsaPubkey"));
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "app_compose",
                "composeHash",
                "encryptionPubkey",
                "pubkey",
                "quote",
                "reportDataVersion"
            ]
        );
    }

    #[test]
    fn v1_attestation_response_keeps_the_0_5_2_field_set() {
        let r = AttestationResponse {
            quote: GetQuoteResponse {
                quote: "dead".into(),
                event_log: "beef".into(),
                report_data: "cafe".into(),
                vm_config: String::new(),
            },
            pubkey: "0xabcd".into(),
            encryption_pubkey: None,
            compose_hash: "feed".into(),
            app_compose: "{}".into(),
            report_data_version: None,
        };
        let v = serde_json::to_value(&r).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["app_compose", "composeHash", "pubkey", "quote"]);
    }

    #[test]
    fn report_data_v2_hashes_tag_and_both_keys_then_appends_nonce() {
        let ml = vec![0xcc; 2592];
        let xw = vec![0xdd; 1216];
        let nonce: [u8; 32] = [0xbb; 32];
        let data = build_report_data_v2(&ml, &xw, nonce);
        let mut h = Sha256::new();
        h.update(b"vRPC-REPORTDATA-v2");
        h.update(&ml);
        h.update(&xw);
        let expected: [u8; 32] = h.finalize().into();
        assert_eq!(&data[..32], &expected);
        assert!(data[32..].iter().all(|&b| b == 0xbb));

        let mut with_ed = Sha256::new();
        with_ed.update(b"vRPC-REPORTDATA-v2");
        with_ed.update([0xaa; 32]);
        with_ed.update(&ml);
        with_ed.update(&xw);
        let with_ed: [u8; 32] = with_ed.finalize().into();
        assert_ne!(
            &data[..32],
            &with_ed,
            "Ed25519 key must not be hashed into v2"
        );
    }

    #[test]
    fn report_data_v2_matches_go_vector() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/confidential.json")).unwrap();
        let r = &v["report_data_v2"][0];
        let h = |k: &str| hex::decode(r[k].as_str().unwrap()).unwrap();
        let nonce: [u8; 32] = h("user_nonce").try_into().unwrap();
        assert_eq!(
            build_report_data_v2(&h("mldsa_pubkey"), &h("xwing_pubkey"), nonce).to_vec(),
            h("report_data")
        );
    }

    #[test]
    fn extract_version_defaults_to_v1_and_rejects_unknown() {
        let q = |v: Option<&str>| AttestationQuery {
            nonce: None,
            v: v.map(str::to_owned),
        };
        assert_eq!(extract_version(&q(None)).unwrap(), ReportDataVersion::V1);
        assert_eq!(
            extract_version(&q(Some("1"))).unwrap(),
            ReportDataVersion::V1
        );
        assert_eq!(
            extract_version(&q(Some("2"))).unwrap(),
            ReportDataVersion::V2
        );
        for bad in ["0", "3", "", "v2", "2 "] {
            assert!(extract_version(&q(Some(bad))).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn parse_user_nonce_accepts_with_or_without_prefix() {
        let hex = "00".repeat(32);
        let a = parse_user_nonce(&hex).unwrap();
        let b = parse_user_nonce(&format!("0x{hex}")).unwrap();
        assert_eq!(a, b);
        assert_eq!(a, [0u8; 32]);
    }

    #[test]
    fn parse_user_nonce_rejects_wrong_length() {
        assert!(parse_user_nonce("0x00").is_err());
        assert!(parse_user_nonce(&"aa".repeat(33)).is_err());
    }

    #[test]
    fn extract_nonce_errors_when_absent() {
        let err = extract_nonce(&AttestationQuery::default()).unwrap_err();
        assert!(
            err.to_string().contains("missing required"),
            "expected missing-nonce error, got: {err}"
        );
    }

    #[test]
    fn extract_nonce_reads_query_parameter() {
        let nonce_hex = format!("0x{}", "ab".repeat(32));
        let parsed = extract_nonce(&AttestationQuery {
            nonce: Some(nonce_hex),
            v: None,
        })
        .unwrap();
        assert_eq!(parsed, [0xab; 32]);
    }

    #[test]
    fn extract_nonce_propagates_parse_error_for_bad_hex() {
        let err = extract_nonce(&AttestationQuery {
            nonce: Some("zz".repeat(32)),
            v: None,
        });
        assert!(err.is_err());
    }

    #[test]
    fn extract_nonce_propagates_parse_error_for_wrong_length() {
        let err = extract_nonce(&AttestationQuery {
            nonce: Some("0xab".into()),
            v: None,
        });
        assert!(err.is_err());
    }

    #[test]
    fn extract_nonce_rejects_empty_string_value() {
        // `?nonce=` parses to Some("") — must not be treated as "absent"
        // and must fail the length check (0 bytes != 32).
        let err = extract_nonce(&AttestationQuery {
            nonce: Some(String::new()),
            v: None,
        });
        assert!(err.is_err(), "empty nonce value must be rejected");
    }

    #[test]
    fn parse_user_nonce_accepts_uppercase_hex() {
        let lower = "ab".repeat(32);
        let upper = "AB".repeat(32);
        assert_eq!(parse_user_nonce(&lower).unwrap(), [0xab; 32]);
        assert_eq!(parse_user_nonce(&upper).unwrap(), [0xab; 32]);
    }

    #[test]
    fn parse_user_nonce_accepts_uppercase_0x_prefix() {
        let v = format!("0X{}", "cd".repeat(32));
        assert_eq!(parse_user_nonce(&v).unwrap(), [0xcd; 32]);
    }

    #[test]
    fn parse_user_nonce_rejects_odd_length_hex() {
        assert!(parse_user_nonce(&"a".repeat(63)).is_err());
        assert!(parse_user_nonce(&format!("0x{}", "a".repeat(63))).is_err());
    }

    #[test]
    fn parse_user_nonce_trims_surrounding_whitespace() {
        let raw = format!("  0x{}  ", "ee".repeat(32));
        assert_eq!(parse_user_nonce(&raw).unwrap(), [0xee; 32]);
    }

    // The handler accepts the query via axum's `Query<T>` extractor, which
    // delegates to `serde_urlencoded`. Exercise the same parse path to be
    // sure the URL-level shape lines up with the in-memory struct used by
    // the unit tests above.
    #[test]
    fn query_string_deserialises_into_attestation_query() {
        let q: AttestationQuery =
            serde_urlencoded::from_str(&format!("nonce=0x{}", "11".repeat(32))).unwrap();
        let parsed = extract_nonce(&q).unwrap();
        assert_eq!(parsed, [0x11; 32]);
    }

    #[test]
    fn query_string_with_no_nonce_key_yields_none() {
        let q: AttestationQuery = serde_urlencoded::from_str("other=value").unwrap();
        assert!(q.nonce.is_none());
        assert!(extract_nonce(&q).is_err());
    }

    #[test]
    fn query_string_with_empty_value_yields_some_empty() {
        // ?nonce= → Some("") — caught by the wrong-length check, not by
        // the "absent" branch.
        let q: AttestationQuery = serde_urlencoded::from_str("nonce=").unwrap();
        assert_eq!(q.nonce.as_deref(), Some(""));
        assert!(extract_nonce(&q).is_err());
    }

    #[test]
    fn resolve_compose_hash_returns_value_when_present() {
        // present hash is passed through regardless of the flag.
        let h = resolve_compose_hash("abcd".to_string(), false).unwrap();
        assert_eq!(h, "abcd");
        let h = resolve_compose_hash("abcd".to_string(), true).unwrap();
        assert_eq!(h, "abcd");
    }

    #[test]
    fn resolve_compose_hash_errors_when_empty_and_not_allowed() {
        // empty hash with no override is a hard boot error.
        let err = resolve_compose_hash(String::new(), false).unwrap_err();
        assert!(
            err.to_string().contains("no compose_hash"),
            "expected compose_hash error, got: {err}"
        );
    }

    #[test]
    fn resolve_compose_hash_returns_empty_when_explicitly_allowed() {
        // with --allow-empty-compose-hash, empty input maps to empty output.
        let h = resolve_compose_hash(String::new(), true).unwrap();
        assert_eq!(h, "");
    }

    #[test]
    fn query_string_with_duplicate_nonce_is_rejected() {
        // `serde_urlencoded` fails on duplicate scalar fields — so the
        // axum extractor will reject `?nonce=a&nonce=b` with 400 before
        // the handler ever runs. Verifying that behaviour here so a
        // future `serde_urlencoded` upgrade doesn't silently change it.
        let err = serde_urlencoded::from_str::<AttestationQuery>(&format!(
            "nonce=0x{}&nonce=0x{}",
            "11".repeat(32),
            "22".repeat(32)
        ))
        .unwrap_err();
        assert!(
            err.to_string().contains("duplicate"),
            "expected duplicate-field error, got: {err}"
        );
    }
}
