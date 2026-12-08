# rpc-attest-sidecar

> Cryptographic proof that an HTTP response came from an unmodified, approved upstream running inside an Intel TDX TEE.

`rpc-attest-sidecar` is a Rust service that sits in front of any HTTP upstream inside an Intel TDX confidential VM (via [Phala dstack](https://docs.phala.com/dstack/)) and signs every response with a hardware-attested key. Clients verify the signature against a TDX quote and gain a trust-minimised guarantee that the response came from a specific, approved upstream image — not a compromised or mis-routed one.

## Requirements

- Rust 1.91+ toolchain to build (latest stable recommended).
- Linux host with access to a dstack-guest-agent Unix socket:
  - **Production:** Intel TDX-capable hardware running [Phala dstack](https://github.com/Dstack-TEE/dstack).
  - **Local development:** the [Phala dstack simulator](https://docs.phala.com/dstack/local-development) exposing the same socket interface.
- One HTTP or HTTPS upstream reachable from the sidecar. The inbound listener is plain HTTP only — TLS terminates outside the enclave for incoming traffic.

## Pulling and verifying the image

Released images are published publicly on GHCR. Pick a release tag from the
[tags page](https://github.com/w3tech/verifiable-rpc-sidecar/tags):

```bash
IMAGE=ghcr.io/w3tech/verifiable-rpc-sidecar
TAG=<release tag>
docker pull "$IMAGE:$TAG"
```

Every image is signed with [cosign](https://github.com/sigstore/cosign) keyless
(Sigstore/Fulcio via GitHub OIDC) by this repository's `publish.yml` workflow —
no long-lived signing key. Verify provenance before running it:

```bash
# a specific release tag
cosign verify "$IMAGE:$TAG" \
  --certificate-identity "https://github.com/w3tech/verifiable-rpc-sidecar/.github/workflows/publish.yml@refs/tags/$TAG" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

```bash
# or accept any GA release tag (regexp identity); rc tags are signed too but not matched
cosign verify "$IMAGE:$TAG" \
  --certificate-identity-regexp '^https://github\.com/w3tech/verifiable-rpc-sidecar/\.github/workflows/publish\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

A successful verify confirms the image was built and signed by this repo's
release workflow. Images also carry SLSA build provenance and an SBOM:

```bash
docker buildx imagetools inspect "$IMAGE:$TAG" --format '{{json .Provenance}}'
docker buildx imagetools inspect "$IMAGE:$TAG" --format '{{json .SBOM}}'
```

For production, pin by immutable digest (tag is only a convenience label):

```yaml
image: ghcr.io/w3tech/verifiable-rpc-sidecar@sha256:<digest>
```

> Note: this verifies *who built the image*. The runtime trust guarantee —
> that a specific approved image is actually running inside the TEE — comes from
> the TDX quote returned by `/attestation`, which binds the signing pubkey and
> the compose measurement.

## Calling the upstream

The sidecar listens on `--listen-addr` (default `0.0.0.0:8545`). Send the same HTTP request you would send to the upstream directly — method, headers and body are forwarded byte-for-byte, and the request's path and query are appended to the configured `--upstream-url` base (e.g. base `http://127.0.0.1:43677` + inbound `GET /getConsensusBlock?limit=1` → `http://127.0.0.1:43677/getConsensusBlock?limit=1`). This makes path-based REST upstreams (TON HTTP API, Stellar Horizon) work through the sidecar, not just single-endpoint JSON-RPC. The sidecar appends three response headers (see below).

The upstream URL is the scheme and authority of `--upstream-url`, then its path without a trailing `/` (a prefix like `/api/v2` is kept), then the request's path and query; the query of `--upstream-url` is not used. Point it at the upstream's base origin, not at a full endpoint path.

The sidecar forces `Accept-Encoding: identity` on the upstream request, so the node returns an uncompressed (plaintext) body, and the `vRPC-Signature` covers that **content-decoded** body. The client-facing response is then re-encoded per **your** `Accept-Encoding`: a client that accepts gzip receives `Content-Encoding: gzip` and MUST decode the body before rebuilding the pre-image; everyone else (including brotli/zstd-only clients) receives identity (documented fallback — only gzip + identity are supported).

```bash
curl -sS \
  -X POST http://sidecar:8545/ \
  -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}' \
  -D headers.txt
```

`headers.txt` then contains the four `vRPC-*` headers along with whatever headers the upstream returned.

### Response headers

Every proxied response — any path other than `/attestation` and `/info`, which are always served locally by the sidecar and never forwarded upstream, and `/confidential`, which has its own format (see [Ankr Confidential RPC](#ankr-confidential-rpc-post-confidential)) — carries:

| Header | Meaning |
|--------|---------|
| `vRPC-Pubkey` | `0x`-prefixed 32-byte hex — the Ed25519 verifying key. Must match the `pubkey` in a v1 `/attestation`. |
| `vRPC-Timestamp` | Unix milliseconds (u64) when the sidecar signed this response. Clients enforce their own freshness window (e.g. 60 s). |
| `vRPC-Signature` | `0x`-prefixed 64-byte Ed25519 signature over the 104-byte canonical pre-image: `sha256(utf8(chain_id)) (32B) ‖ sha256(request_body) (32B) ‖ sha256(response_body) (32B) ‖ timestamp_ms (8B LE)`. The chain id is an opaque string — `42161`, `0x89`, TON's `-239` are all hashed as UTF-8 bytes, never parsed numerically. |
| `vRPC-Signature-MLDSA` | Standard base64 (RFC 4648 §4, with padding; 6172 chars) of a 4627-byte ML-DSA-87 (FIPS 204) signature over the **same** 104-byte pre-image: deterministic variant, empty context string. The parameter set is ML-DSA-87, fixed by the attested key length (2592 B); the header name carries no level. Its key is `pubkey` from a `?v=2` `/attestation`. Since v0.6.0. |
| `vRPC-Pubkey-MLDSA` | `0x`-prefixed 32-byte hex: SHA-256 of the ML-DSA-87 public key that signed this response (the 2592 bytes of `pubkey` in a `?v=2` `/attestation`). A key identifier, not a proof: it lets a client with several nodes behind one proxy pick the cached v2 attestation without receiving the key on every response; trust still comes only from that attestation. Since v0.6.0. |

The pre-image hashes the request body bytes the client sent (verbatim) and the **content-decoded** response body (the upstream's plaintext, before any client-facing compression). To verify:

1. Fetch and validate `/attestation` (v1 for the Ed25519 key, `?v=2` for the ML-DSA-87 key); extract `pubkey`.
2. For each response: if `Content-Encoding: gzip` is set, decode the body first. Rebuild the pre-image from the request body you sent, the **content-decoded** response body, the `vRPC-Timestamp` value, and `sha256(utf8(chain_id))` at `[0..32]`. The verifier learns the chain id string out-of-band (its own config); no new wire headers.
3. v1 verifiers: Ed25519-verify `vRPC-Signature` against the pre-image and `pubkey` from a v1 attestation.
4. Post-quantum verifiers: check that `vRPC-Pubkey-MLDSA` equals SHA-256 of `pubkey` from a `?v=2` attestation (see below), then ML-DSA-87-verify `vRPC-Signature-MLDSA` against the same pre-image and that `pubkey`, and reject the response unless both checks pass.

**Version gate (breaking change):** this contract replaces the previous 80-byte pre-image (`chain_id` u64 LE at `[0..8]`). There is no dual-accept — verifiers must build the matching 104-byte pre-image (SDK ≥ next minor). Deployed nodes keep the old image until their compose is updated; upgrade the node's sidecar image and the verifier SDK together.

Standard HTTP clients (`fetch`/browsers) auto-decode `Content-Encoding` before exposing the body, so they hash the decoded plaintext and verification just works. (Compression-oracle attacks like CRIME/BREACH are not a concern here: RPC responses are not secret and there is no attacker-controlled secret reflected into the body; the signed bytes are deterministic plaintext.)

`/attestation` does **not** emit these headers.

## Getting an attestation

`GET /attestation?nonce=<hex>` returns a TDX quote bound to `REPORTDATA = signing_pubkey || user_nonce`. The caller MUST supply a 32-byte nonce as a freshness challenge; the enclave produces a fresh quote against it on every call (no caching).

`GET /attestation?nonce=<hex>&v=2` (since v0.6.0) binds the post-quantum keys instead: `REPORTDATA = SHA-256("vRPC-REPORTDATA-v2" ‖ mldsa_pubkey (2592B) ‖ xwing_pubkey (1216B)) ‖ user_nonce`. `pubkey` is the ML-DSA-87 signing key and `encryptionPubkey` the X-Wing key of [Ankr Confidential RPC](#ankr-confidential-rpc-post-confidential); the Ed25519 key and the deprecated X25519 encryption key are attested by v1. The tag is the 18 ASCII bytes of `vRPC-REPORTDATA-v2`; neither the tag nor the fixed-length keys carry a length prefix. A verifier recomputes the hash from `pubkey` and `encryptionPubkey` in the response and compares it with `REPORTDATA[0..32]`. `v=1` or no `v` keeps the original layout and the 0.5.2 response. A v2 client must check `reportDataVersion == 2`, a 2592-byte `pubkey` and a 1216-byte `encryptionPubkey`: a proxy that drops the `v` parameter gets a v1 response.

Missing or malformed nonce, or a `v` other than `1` or `2`, returns `400 Bad Request`.

The Intel TDX quote itself is signed with ECDSA P-256 under Intel's PCK chain; that is Intel's format and the sidecar cannot change it. A client checks it once per signing key; after that each response is checked against the attested keys.

**Nonce freshness (security-critical):** callers MUST sample a fresh CSPRNG-generated 32-byte nonce per request; reused nonces enable replay of captured quotes. The sidecar does not police this — it honours whatever nonce the caller sends and returns a fresh quote bound to it. If you reuse a static nonce, a man-in-the-middle who captured a `(quote, pubkey, nonce)` tuple from an earlier session can replay it against you.

```bash
curl -sS "http://sidecar:8545/attestation?nonce=0x$(openssl rand -hex 32)"
```

Nonce format: 32 raw bytes, hex-encoded, with or without the `0x` prefix.

Response:

```json
{
  "quote": {
    "quote":       "…",
    "event_log":   "…",
    "report_data": "…",
    "vm_config":   ""
  },
  "pubkey":      "0x…",
  "composeHash": "…",
  "app_compose": "{…}"
}
```

| Field | Meaning |
|-------|---------|
| `quote` | Raw `GetQuote` response from `dstack-guest-agent`, nested verbatim. See sub-fields below. |
| `quote.quote` | Hex-encoded TDX quote (bare hex, no `0x` prefix). Validate against Intel's PCK chain to verify the enclave identity and that REPORTDATA contains the sidecar's signing pubkey and the nonce you supplied. |
| `quote.event_log` | Hex-encoded RTMR event log (bare hex). Reconstructs the launch measurement that the quote attests over. |
| `quote.report_data` | Echo of REPORTDATA bound into the quote (bare hex). |
| `quote.vm_config` | Hex-encoded VM configuration. Empty unless the agent supplies it. |
| `pubkey` | The key the quote binds, `0x`-prefixed hex. v1: the Ed25519 signing pubkey (32 B), identical to `vRPC-Pubkey` on every signed response. v2: the ML-DSA-87 signing pubkey (2592 B), verifies `vRPC-Signature-MLDSA`. |
| `encryptionPubkey` | v2 only: the X-Wing (MLKEM768-X25519) public key, 1216 B, `0x`-prefixed hex, that Ankr Confidential RPC requests are encrypted to. Since v0.6.0. |
| `reportDataVersion` | `2`; present only on a v2 response. A v1 response has no such field. Since v0.6.0. |
| `composeHash` | `app-compose.json` hash reported by the dstack-guest-agent. Anchors the deployed image to a known, auditable compose file. |
| `app_compose` | Raw `app-compose.json` text, verbatim from `dstack info` (`tcb_info.app_compose`) — the **preimage** of `composeHash`: `sha256(utf8(app_compose)) == composeHash`, with **no canonicalization** (dstack hashes the raw bytes). Lets a verifier recompute the compose hash and replay it into RTMR3 from a single `/attestation` fetch, without a separate `/info` call. Empty when no compose is bound (e.g. the simulator with `--allow-empty-compose-hash`). |

The inner `quote.*` fields are bare hex matching the dstack-guest-agent wire format. Add the `0x` prefix yourself if your hex parser requires it.

`/attestation` itself is **not signed** — verification happens against the TDX quote.

## Ankr Confidential RPC (POST /confidential)

Ankr Confidential RPC keeps the request and the response readable only by the client and the enclave. The client encrypts an HTTP request to the node's attested key and posts it to `/confidential`; the sidecar decrypts it inside the enclave, sends exactly the inner request to the upstream and returns the upstream's answer encrypted to the client and signed. The outer path, query and headers never reach the upstream.

### Formats

- HPKE base mode ([RFC 9180](https://www.rfc-editor.org/rfc/rfc9180)) with two suites, picked by the request header. Both use KDF `0x0001` HKDF-SHA256 and AEAD `0x0002` AES-256-GCM:

  | Suite | `key_id` | KEM | `enc` | Key |
  |-------|----------|-----|-------|-----|
  | X-Wing, since v0.6.0 | `1` | `0x647a` MLKEM768-X25519 ([draft-ietf-hpke-pq](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/), [X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)) | 1120 B | `encryptionPubkey` from `/attestation?v=2` |
  | X25519, deprecated since v0.6.0 | `0` | `0x0020` DHKEM(X25519, HKDF-SHA256) | 32 B | X25519 form of the v1 `pubkey` |

- Request and response encapsulation as in [RFC 9458](https://www.rfc-editor.org/rfc/rfc9458) §4.3 and §4.4 (byte formats only).
- Inner request and response in known-length Binary HTTP ([RFC 9292](https://www.rfc-editor.org/rfc/rfc9292)).
- X-Wing key: the 32-byte X-Wing private key is HKDF-SHA256(salt = none, ikm = signing seed, info = `vRPC X-Wing decapsulation key v1`), so it is stable across restarts and the v2 quote binds its public key. A ciphertext whose X25519 part gives an all-zero shared secret is rejected.
- X25519 key: the X25519 (Montgomery) form of the Ed25519 `pubkey` returned by a v1 `/attestation` (libsodium `crypto_sign_ed25519_pk_to_curve25519`). The private key is derived from the same signing seed, so the v1 quote binds the encryption key too. Kept for existing clients only: traffic recorded today under X25519 alone can be decrypted once a quantum computer breaks X25519, so new clients use X-Wing.

Request:

```
POST /confidential
Content-Type: message/ohttp-req        (ignored by the sidecar)

body = hdr ‖ enc ‖ ct
hdr  = key_id 0x01 ‖ 0x647a ‖ 0x0001 ‖ 0x0002    X-Wing, enc 1120 B
       key_id 0x00 ‖ 0x0020 ‖ 0x0001 ‖ 0x0002    X25519, enc 32 B
ct   = HPKE SealBase(pkR, info = "message/bhttp request" ‖ 0x00 ‖ hdr, aad = "", pt = BHTTP request)
```

Response:

```
status = inner status; inner 204, 205 and 304 become 200
Content-Type: message/ohttp-res

body   = response_nonce (32 B) ‖ ct
secret = Export("message/bhttp response", 32);  prk = Extract(salt = enc ‖ response_nonce, secret)
key    = Expand(prk, "key", 32);  nonce = Expand(prk, "nonce", 12)
ct     = AES-256-GCM(key, nonce, aad = "", pt = BHTTP response)
```

Every encrypted response carries:

| Header | Meaning |
|--------|---------|
| `vRPC-Signature`, `vRPC-Signature-MLDSA`, `vRPC-Timestamp`, `vRPC-Pubkey`, `vRPC-Pubkey-MLDSA` | As on proxied responses, with the same 104-byte pre-image computed over the outer request body (the encapsulated request) and the outer response body (the encapsulated response). |
| `vRPC-Batch-Size` | Number of calls counted in the inner body (see [Batches](#batches)). Not covered by the signature. |

Encrypted responses are never compressed, so the signature covers the bytes on the wire.

### Inner request

- Known-length Binary HTTP only, with the framing indicator encoded as the single byte `0x00`.
- Method: any valid token except `CONNECT`.
- Path: path and query in origin form, starting with `/` (not `//`, no fragment). The upstream URL is the scheme and authority of `--upstream-url`, then its path without a trailing `/`, then this path and query; the query of `--upstream-url` is not used.
- `:scheme`, `:authority` and padding are ignored.
- Forwarded fields: `content-type` (required when there is a body, one value only) and `accept` (every value, in order), plus `Accept-Encoding: identity` set by the sidecar. A value with bytes not allowed in an HTTP header is a 400.
- The inner header section and trailer section are each at most 65536 bytes (64 KiB).
- Every other field and all trailers are dropped. Outer headers never reach the upstream, so the upstream must not require auth headers.
- The upstream's answer is returned as its status, every `content-type` value in order, and its body. The upstream must answer with identity content encoding.

### Batches

The sidecar counts calls the way go-ethereum reads them. If the first byte after whitespace (`0x20`, `0x09`, `0x0A`, `0x0D`) is `[`, N is the number of elements of the first JSON value and any bytes after it are ignored; `[]` and a first value that does not parse count as 1, and any other body counts as 1. There is no depth limit: an element nested 10 000 or more levels deep is counted normally, while go-ethereum answers the whole body with one parse error. The count does not materialise the elements.

If N is above `--confidential-max-batch-size`, the answer is an encrypted 413 and the upstream is not called. Otherwise the body reaches the upstream unchanged, as one request. `vRPC-Batch-Size` carries N (1 for an error raised before counting).

### Differences from RFC 9458

- No key configuration resource: the keys come from `/attestation`, there are two fixed suites (`key_id` 1 X-Wing, `key_id` 0 X25519), and the keys are derived from the signing seed.
- The outer status mirrors the inner status (inner 204, 205 and 304 become 200).
- Errors after decryption are encrypted and signed responses.
- The request `Content-Type` is not checked.
- The inner request rules above: the single-byte framing indicator, 400 on invalid bytes in `content-type` or `accept`, every `accept` value forwarded and every upstream `content-type` value returned, and the 64 KiB limit per field section.

### Errors

After decryption, errors are encrypted and signed like any answer, carry `vRPC-Batch-Size`, and the outer status equals the inner one. The inner response has `Content-Type: application/problem+json` and body `{"type":"<type>","title":"<title>"}`. Errors from the upstream itself are relayed as the upstream sent them.

| Status | `type` | `title` | Cause | Upstream called |
|--------|--------|---------|-------|-----------------|
| 400 | `urn:vrpc:error:bad-request` | `Bad request` | Malformed Binary HTTP, framing other than `0x00`, invalid method token, pseudo-field, `CONNECT`, path not in origin form, repeated `content-type`, invalid bytes in `content-type` or `accept`, field section over 64 KiB | no |
| 415 | `urn:vrpc:error:unsupported-media-type` | `Unsupported media type` | Body without `content-type` | no |
| 413 | `urn:vrpc:error:batch-too-large` | `Batch too large` | Batch over `--confidential-max-batch-size` | no |
| 502 | `urn:vrpc:error:upstream` | `Upstream error` | Upstream transport failure, response over `--confidential-max-response-bytes`, upstream status 1xx or ≥ 600, `Content-Encoding` other than identity | maybe |
| 504 | `urn:vrpc:error:upstream-timeout` | `Upstream timeout` | No complete answer within `--confidential-upstream-timeout-secs` (connect, headers and body) | maybe |
| 500 | `urn:vrpc:error:internal` | `Internal error` | Other internal failure that can still be sealed | depends |

For 502 and 504, a failure to connect or a timeout while connecting never reaches the upstream; a failure after the request was sent may come after the upstream executed it.

Before decryption, errors are plaintext and unsigned, carry no `vRPC-*` header, and the upstream is not called:

| Status | Body | Cause |
|--------|------|-------|
| 400 | `Content-Type: application/problem+json`, exactly `{"type":"https://iana.org/assignments/http-problem-types#ohttp-key","title":"Oblivious HTTP key configuration not acceptable"}` | Wrong `key_id` or suite, short body, decapsulation or decryption failure (one answer for all of them) |
| 413 | empty | Outer body over `--confidential-max-body-bytes` |
| 400 | empty | Outer body that could not be read (for example, the client aborted the upload) |
| 405 | empty | Method other than `POST` |

One exception after decryption: if the response cannot be sealed or signed (random number generator or clock failure), the answer is a plaintext, unsigned `500` with an empty body.

### Operator notes

- The upstream node logs failed calls with their method and error data. Keep container log export off in the CVM: no diagnostic log export, `public_logs: false` in the app compose.
- The sidecar logs one `confidential call` line per `/confidential` call with the outcome class, the KEM (`kem`: `x-wing`, `x25519`, or `none` before decapsulation; shows when the deprecated X25519 suite is no longer used), outer and inner status, batch size, byte counts and durations; it never logs content. A call whose client disconnects before the answer is logged with outcome `cancelled` and status 0; an outer body that fails to arrive for a reason other than the cap gets an empty 400 and is logged as `request-read-failed`.
- Memory per call is about twice the node response (about 260 MiB at the 128 MiB default cap) plus up to about four times the request (about 32 MiB at the 8 MiB default). There is no concurrency limit, so concurrent large calls add up. Details in [DEPENDENCIES.md](DEPENDENCIES.md#memory-hygiene).

## Configuration

| Flag / env | Default | What it sets |
|------------|---------|--------------|
| `--listen-addr` / `SIDECAR_LISTEN_ADDR` | `0.0.0.0:8545` | Plain-HTTP listener |
| `--upstream-url` / `SIDECAR_UPSTREAM_URL` | _required_ | Upstream **base** URL — `http://` or `https://` (Mozilla webpki roots). The inbound request's path+query is appended to its path; its query is not used |
| `--chain-id` / `SIDECAR_CHAIN_ID` | _required_ | Chain id bound into the signing pre-image as `sha256(utf8(chain_id))`. Opaque string, never parsed numerically: non-empty, ≤ 64 bytes, printable ASCII, no whitespace (e.g. TON's global id `-239`, Stellar's network id = sha256 of the passphrase (64-char hex); numeric-looking ids like `42161` are fine too) |
| `--dstack-endpoint` / `DSTACK_SIMULATOR_ENDPOINT` | `/var/run/dstack.sock` | dstack-guest-agent Unix socket |
| `--key-path` / `SIDECAR_KEY_PATH` | `rpc-sign/v1` | Key derivation path (the `/v1` segment prevents key reuse across versions/chains) |
| `--key-purpose` / `SIDECAR_KEY_PURPOSE` | _unset_ | Optional `purpose` argument to `get_key` |
| `--max-body-bytes` / `SIDECAR_MAX_BODY_BYTES` | _unset_ (unbounded) | Passthrough routes only (not `/confidential`): per-request body byte cap applied to both inbound request and upstream response. Unset → no cap (large `eth_getLogs` / `debug_traceTransaction` allowed through). Recommended explicit value: `8388608` (8 MiB) when the upstream is not fully trusted — removing the cap removes one of the two memory-exhaustion guards on the CVM. |
| `--confidential-max-body-bytes` / `SIDECAR_CONFIDENTIAL_MAX_BODY_BYTES` | `8388608` | Maximum outer request body of `/confidential` in bytes (8 MiB); a larger body is a plaintext 413 |
| `--confidential-max-batch-size` / `SIDECAR_CONFIDENTIAL_MAX_BATCH_SIZE` | `1000` | Maximum number of calls in one `/confidential` batch; allowed 1 to 1000, any other value stops the sidecar at startup. A larger batch is an encrypted 413 |
| `--confidential-upstream-timeout-secs` / `SIDECAR_CONFIDENTIAL_UPSTREAM_TIMEOUT_SECS` | `25` | Timeout in seconds (at least 1) for the upstream call of `/confidential`: connect, headers and body. Keep it below the timeout of whatever calls the sidecar, so the client receives a signed 504 |
| `--confidential-max-response-bytes` / `SIDECAR_CONFIDENTIAL_MAX_RESPONSE_BYTES` | `134217728` | Maximum upstream response body of `/confidential` in bytes (128 MiB); a larger body is an encrypted 502. Keep it below the response cap of whatever calls the sidecar |
| `--allow-empty-compose-hash` / `SIDECAR_ALLOW_EMPTY_COMPOSE_HASH` | `false` | Allow boot to continue when `dstack info` reports no compose hash. Dev/simulator only — production deployments MUST bind a real compose hash so `/attestation` returns a non-empty `composeHash` to verifiers. |

## Local development

### 1. Start the dstack simulator

```bash
git clone https://github.com/Dstack-TEE/dstack.git
cd dstack/sdk/simulator
./build.sh
./dstack-simulator
```

`build.sh` requires a Rust toolchain. The simulator creates `dstack.sock` in its working directory; leave the process running.

### 2. Run the sidecar against the simulator

In another shell, point the sidecar at the simulator's socket and at any HTTP upstream you want to wrap:

```bash
export DSTACK_SIMULATOR_ENDPOINT=/absolute/path/to/dstack/sdk/simulator/dstack.sock

cargo run -- \
  --upstream-url http://127.0.0.1:8546 \
  --chain-id 1
```

The sidecar will log `signing_pubkey = 0x…` on startup once the simulator answers `get_key`. Then `curl` it as in the [Calling the upstream](#calling-the-upstream) and [Getting an attestation](#getting-an-attestation) sections.

dstack simulator docs: <https://docs.phala.com/dstack/local-development>.

## Running integration tests

The integration suite (`tests/integration_harness.rs`, `tests/integration_blackbox.rs` and `tests/integration_confidential.rs`, with shared helpers in `tests/common/mod.rs`) spawns the actual sidecar binary against a fresh dstack simulator and a tiny in-process mock upstream, then drives end-to-end checks: byte-identical body forwarding, signature verification over the canonical pre-image, attestation freshness, batch JSON-RPC, HTTPS upstream, optional live upstream node call, and Ankr Confidential RPC end to end with the key taken from `/attestation`.

### Prerequisites

1. Build the dstack simulator (only once):

   ```bash
   git clone https://github.com/Dstack-TEE/dstack.git
   cd dstack/sdk/simulator
   ./build.sh
   ```

2. Export the simulator binary path and fixtures directory:

   ```bash
   export DSTACK_SIMULATOR_BIN=/abs/path/to/dstack/sdk/simulator/dstack-simulator
   export DSTACK_SIMULATOR_FIXTURES_DIR=/abs/path/to/dstack/sdk/simulator
   ```

3. (Optional) For the live upstream node test, also export:

   ```bash
   export NODE_RPC_URL=https://your-node/eth   # full URL to an upstream chain endpoint
   export NODE_API_KEY=<your-api-key>           # forwarded as `x-api-key` to upstream
   ```

   When either is missing the live-upstream test skips cleanly (no failure).

### Run

Four test binaries:

```bash
# 14 tests — spawn sidecar + simulator + mock upstream per test
cargo test --test integration_harness -- --test-threads=1

# 10 black-box tests — run against any sidecar (local spawn by default,
# or an externally-deployed sidecar via SIDECAR_URL — see below)
cargo test --test integration_blackbox -- --test-threads=1

# 2 tests — dstack SDK baseline
cargo test --test dstack_baseline -- --test-threads=1

# 9 tests — Ankr Confidential RPC end to end
cargo test --test integration_confidential -- --test-threads=1
```

Each harness test gets its own simulator (own temp dir) and own sidecar on an ephemeral port. Tests are `#[serial]` so they don't fight over resources.

### Testing a deployed sidecar (black-box only)

To point the black-box suite at an already-running sidecar (e.g. a real TDX CVM deploy or a shared dev box), set:

```bash
export SIDECAR_URL=https://verified.example.com   # base URL of the running sidecar
export SIDECAR_CHAIN_ID=1                          # string matching the sidecar's --chain-id

# Optional: forwarded as an upstream-auth header on the method-POST tests
export SIDECAR_AUTH_HEADER_KEY=x-api-key
export SIDECAR_AUTH_HEADER_VAL=$NODE_API_KEY      # or hard-coded

# Optional: body to POST `/` (default = eth_blockNumber JSON-RPC)
# export SIDECAR_TEST_BODY='{"jsonrpc":"2.0","method":"eth_chainId","params":[],"id":1}'

cargo test --test integration_blackbox -- --test-threads=1
```

The harness bootstraps the signing pubkey from `/attestation` once at startup, then verifies every method response's `vRPC-Signature` against it. No simulator is spawned in this mode — `DSTACK_SIMULATOR_*` env vars are ignored.

The harness suite (`integration_harness`) always spawns locally and is not affected by `SIDECAR_URL`.

## License

Copyright (c) 2026 Web3 Technologies, Inc.

`rpc-attest-sidecar` is free software licensed under the **GNU Affero General
Public License v3.0 only** (`AGPL-3.0-only`). See [`LICENSE`](LICENSE) for the
full text. Every source file carries an `SPDX-License-Identifier: AGPL-3.0-only`
header.

Because this is AGPL-3.0 software, if you run a modified version of the sidecar
and make it available to users over a network, AGPL section 13 (Remote Network
Interaction) requires you to offer those users the corresponding source of your
modified version. The complete corresponding source of this program is published
at <https://github.com/w3tech/verifiable-rpc-sidecar>.

Dependency licenses are verified for AGPL compatibility in CI via
`cargo deny check licenses` (see [`deny.toml`](deny.toml)).

