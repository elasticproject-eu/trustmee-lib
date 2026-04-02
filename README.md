# wasm-verification-component

TrustMee attestation verifier host for Wasm verifier components.

Normative format documents:
- `TRUSTMEE_EAT_PROFILE.md`
- `TRUSTMEE_CMW_COLLECTION_TYPE.md`

The primary input is now a CMW Collection that contains:
- exactly one TrustMee-profile EAT Evidence item
- zero or more Endorsements
- optionally a stapled Wasm verifier component as an Endorsement

The TrustMee EAT payload carries:
- `component_id`
- `evidence`
- `evidence_type`

If the matching Wasm verifier is not stapled into the CMW, the host resolves it from:
- default OCI base: `oci://registry.example.com/trustmee/verifier-components`
- optional override: `--component-repository-hint`

Legacy `--component` + `--evidence` usage is still supported as a compatibility path.

## CLI usage

```bash
# CMW-first path
cargo run -p wasm-verification-component -- \
  --input <path-to-cmw-file> \
  --component-repository-hint <oci-base> \
  --cache-dir <cache-dir> \
  --compact

# Legacy compatibility path
cargo run -p wasm-verification-component -- \
  --component <path-to-component.wasm> \
  --evidence <path-to-evidence-file> \
  --cache-dir <cache-dir> \
  --compact
```

## TrustMee CMW shape

JSON CMW records are encoded as:

```json
{
  "__cmwc_t": "https://trustmee.invalid/cmw/verification-input",
  "evidence": [
    "application/eat-ucs+json; eat_profile=\"https://trustmee.invalid/eat/component-evidence\"",
    "<base64url(EAT JSON payload)>",
    4
  ],
  "verifier": [
    "application/wasm",
    "<base64url(wasm bytes)>",
    2
  ],
  "snp-collateral": [
    "application/vnd.trustmee.snp-collateral+cbor",
    "<base64url(CBOR collateral)>",
    2
  ]
}
```

The inner JSON EAT payload uses:

```json
{
  "eat_profile": "https://trustmee.invalid/eat/component-evidence",
  "component_id": "component-<sha256-of-wasm-bytes>",
  "evidence_type": "application/octet-stream",
  "evidence": "<base64url(raw evidence bytes)>"
}
```

CBOR CMW input is accepted too. The integration tests generate both JSON and CBOR variants.

## Build verifier components

Build your TDX and SNP Wasm components or use the sample artifacts at:

- `test_data/tdx_verifier_component.wasm`
- `test_data/snp_verifier_component.wasm`
- `test_data/snp_verifier_host_crypto_component.wasm`

The checked-in sample Wasm artifacts are refreshed from:
- `wasm-verification-components/target/wasm32-wasip2/release/tdx_verifier_component.wasm`
- `wasm-verification-components/target/wasm32-wasip2/release/snp_verifier_component.wasm`
- `wasm-verification-components/target/wasm32-wasip2/release/snp_verifier_host_crypto_component.wasm`

## Test the sample inputs

```bash
# 1) Legacy TDX quote path (needs Intel PCS connectivity or warm cache)
cargo run -p wasm-verification-component -- \
  --component test_data/tdx_verifier_component.wasm \
  --evidence test_data/tdx_quote.bin \
  --cache-dir .wasm-verification-component-tdx-cache \
  --compact

# 2) Legacy SNP JSON path
cargo run -p wasm-verification-component -- \
  --component test_data/snp_verifier_component.wasm \
  --evidence test_data/snp_evidence.json \
  --cache-dir .wasm-verification-component-snp-cache \
  --compact

# 3) Legacy SNP JSON path with host-side certificate verification
cargo run -p wasm-verification-component -- \
  --component test_data/snp_verifier_host_crypto_component.wasm \
  --evidence test_data/snp_evidence.json \
  --cache-dir .wasm-verification-component-snp-host-crypto-cache \
  --compact
```

## Tests

```bash
# Legacy sample usage
cargo test -p wasm-verification-component --test sample_library_usage -- --nocapture

# CMW/EAT integration coverage
cargo test -p wasm-verification-component --test cmw_input -- --nocapture
```
