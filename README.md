# TrustMee Verification Library

`wasm-verification-component` is the TrustMee verifier host for Wasm verification components. It reads a TrustMee CMW input, extracts the TrustMee-profile EAT evidence, loads a stapled verification component when present, or resolves the matching component from an OCI repository and caches Wasm verification components locally.

Normative format documents:
- `TRUSTMEE_EAT_PROFILE.md`
- `TRUSTMEE_CMW_COLLECTION_TYPE.md`

## Related projects

- [TrustMee mainline](https://github.com/elasticproject-eu/trustmee/tree/mainline) is a modified Trustee implementation that integrates TrustMee as a verifier driver and uses this repository as its verification library.
- [wasm-verification-components](https://github.com/elasticproject-eu/wasm-verification-components) contains the Wasm verification components that this verifier host can execute.

## Input model

The primary input is a CMW Collection that contains:
- exactly one TrustMee-profile EAT Evidence item
- zero or more endorsements
- optionally a stapled Wasm verification component as an endorsement

The TrustMee EAT payload carries:
- `component_id`
- `evidence`
- `evidence_type`

If the matching Wasm verification component is not stapled into the CMW, the host resolves it from:
- default OCI base: `oci://registry.example.com/trustmee/verifier-components`
- optional override: `--component-repository-hint`

## CLI usage

```bash
cargo run -p wasm-verification-component -- \
  --input <path-to-cmw-file> \
  --component-repository-hint <oci-base> \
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

CBOR CMW input is accepted too. The integration tests cover both JSON and CBOR variants.

## Sample artifacts

The `test_data/` directory includes sample verification components and evidence files for local testing:

- `test_data/tdx_verifier_component.wasm`
- `test_data/snp_verifier_component.wasm`
- `test_data/snp_verifier_host_crypto_component.wasm`
- `test_data/tdx_quote.bin`
- `test_data/snp_evidence.json`

## Tests

```bash
cargo test -p wasm-verification-component --test sample_library_usage -- --nocapture
cargo test -p wasm-verification-component --test cmw_input -- --nocapture
```
