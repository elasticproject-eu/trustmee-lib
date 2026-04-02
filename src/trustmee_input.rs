use crate::VerifyOptions;
use ::cmw::{
    collection::Label as ExternalCmwLabel, Indicator as ExternalCmwIndicator, CMW as ExternalCmw,
};
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::URL_SAFE, engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ciborium::value::{Integer, Value as CborValue};
use serde::Deserialize;
use serde_json::Value as JsonValue;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs, io::ErrorKind, path::PathBuf};

pub const TRUSTMEE_COLLECTION_TYPE: &str = "https://trustmee.invalid/cmw/verification-input";
pub const TRUSTMEE_EAT_PROFILE: &str = "https://trustmee.invalid/eat/component-evidence";
pub const DEFAULT_COMPONENT_OCI_BASE: &str =
    "oci://registry.example.com/trustmee/verifier-components";
pub const WASM_MEDIA_TYPE: &str = "application/wasm";
pub const SNP_COLLATERAL_MEDIA_TYPE: &str = "application/vnd.trustmee.snp-collateral+cbor";

const EAT_MEDIA_TYPE_CBOR: &str = "application/eat-ucs+cbor";
const EAT_MEDIA_TYPE_JSON: &str = "application/eat-ucs+json";
const COMPONENT_ID_PREFIX: &str = "component-";
const TRUSTMEE_CBOR_KEY_EAT_PROFILE: u64 = 265;
const TRUSTMEE_CBOR_KEY_COMPONENT_ID: u64 = 65537;
const TRUSTMEE_CBOR_KEY_EVIDENCE_TYPE: u64 = 65538;
const TRUSTMEE_CBOR_KEY_EVIDENCE: u64 = 65539;
const COMPONENT_CACHE_SUBDIR: &str = "components";

fn cache_trace_enabled() -> bool {
    std::env::var("TRUSTMEE_CACHE_TRACE")
        .map(|value| {
            value == "1" || value.eq_ignore_ascii_case("true") || value.eq_ignore_ascii_case("yes")
        })
        .unwrap_or(false)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ComponentEndorsement {
    pub(crate) label: String,
    pub(crate) media_type: String,
    pub(crate) payload: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ComponentVerifierInput {
    pub(crate) evidence: Vec<u8>,
    pub(crate) evidence_media_type: String,
    pub(crate) endorsements: Vec<ComponentEndorsement>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParsedCmwInput {
    pub(crate) component_id: String,
    pub(crate) stapled_component_records: Vec<StapledComponentRecord>,
    pub(crate) verifier_input: ComponentVerifierInput,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StapledComponentRecord {
    pub(crate) label: String,
    pub(crate) payload: Vec<u8>,
}

#[derive(Clone, Debug)]
struct CmwCollection {
    collection_type: String,
    records: Vec<CmwRecord>,
}

#[derive(Clone, Debug)]
struct CmwRecord {
    label: String,
    media_type: String,
    payload: Vec<u8>,
    indicator: u64,
}

#[derive(Clone, Debug)]
struct TrustMeeEat {
    component_id: String,
    evidence: Vec<u8>,
    evidence_media_type: String,
}

#[derive(Clone, Debug)]
struct ParsedMediaType {
    base: String,
    params: BTreeMap<String, String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecordRole {
    Evidence,
    Endorsement,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OciScheme {
    File,
    Http,
    Https,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct OciReference {
    scheme: OciScheme,
    registry: String,
    repository: String,
    reference: String,
}

#[derive(Debug, Deserialize)]
struct OciDescriptor {
    digest: String,
}

#[derive(Debug, Deserialize)]
struct OciManifest {
    #[serde(default)]
    layers: Vec<OciDescriptor>,
    #[serde(default)]
    blobs: Vec<OciDescriptor>,
}

pub(crate) fn parse_cmw_input(bytes: &[u8]) -> Result<ParsedCmwInput> {
    let collection = parse_cmw_collection(bytes).context("parse CMW collection")?;
    if collection.collection_type != TRUSTMEE_COLLECTION_TYPE {
        bail!(
            "unsupported CMW collection type `{}`; expected `{}`",
            collection.collection_type,
            TRUSTMEE_COLLECTION_TYPE
        );
    }

    let mut evidence_record: Option<CmwRecord> = None;
    let mut endorsement_records = Vec::new();
    for record in collection.records {
        match classify_indicator(record.indicator)
            .with_context(|| format!("invalid indicator for CMW entry `{}`", record.label))?
        {
            RecordRole::Evidence => {
                if evidence_record.replace(record).is_some() {
                    bail!("CMW collection must contain exactly one Evidence entry");
                }
            }
            RecordRole::Endorsement => endorsement_records.push(record),
        }
    }

    let evidence_record = evidence_record
        .ok_or_else(|| anyhow!("CMW collection must contain exactly one Evidence entry"))?;
    let eat = parse_trustmee_eat(&evidence_record).context("parse TrustMee EAT")?;
    let (stapled_component_records, endorsements) =
        split_component_endorsements(endorsement_records)
            .context("parse verifier component endorsements")?;

    Ok(ParsedCmwInput {
        component_id: eat.component_id,
        stapled_component_records,
        verifier_input: ComponentVerifierInput {
            evidence: eat.evidence,
            evidence_media_type: eat.evidence_media_type,
            endorsements,
        },
    })
}

pub(crate) fn component_id_for_bytes(bytes: &[u8]) -> String {
    format!(
        "{COMPONENT_ID_PREFIX}{}",
        hex::encode(Sha256::digest(bytes))
    )
}

pub(crate) fn component_hash_for_id(component_id: &str) -> Result<[u8; 32]> {
    validate_component_id(component_id)?;

    let digest = component_id
        .strip_prefix(COMPONENT_ID_PREFIX)
        .ok_or_else(|| anyhow!("component_id must start with `{COMPONENT_ID_PREFIX}`"))?;
    let mut component_hash = [0u8; 32];
    hex::decode_to_slice(digest, &mut component_hash).context("decode component_id digest")?;
    Ok(component_hash)
}

pub(crate) fn component_reference_for_id(component_id: &str, hint: Option<&str>) -> String {
    let base = hint
        .unwrap_or(DEFAULT_COMPONENT_OCI_BASE)
        .trim_end_matches('/');
    format!("{base}:{component_id}")
}

fn parse_cmw_collection(bytes: &[u8]) -> Result<CmwCollection> {
    if looks_like_json(bytes) {
        // Keep the existing TrustMee JSON collection parser as-is.
        parse_json_cmw_collection(bytes)
    } else {
        // Use rust-cmw for the generic CBOR wrapper layer.
        parse_cbor_cmw_collection(bytes)
    }
}

fn looks_like_json(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .copied()
        .find(|byte| !byte.is_ascii_whitespace())
        .map(|byte| byte == b'{' || byte == b'[')
        .unwrap_or(false)
}

fn parse_json_cmw_collection(bytes: &[u8]) -> Result<CmwCollection> {
    let value: JsonValue = serde_json::from_slice(bytes).context("parse JSON CMW collection")?;
    let object = value
        .as_object()
        .ok_or_else(|| anyhow!("JSON CMW collection must be a JSON object"))?;

    let collection_type = object
        .get("__cmwc_t")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| anyhow!("JSON CMW collection must include string `__cmwc_t`"))?
        .to_string();

    let mut records = Vec::new();
    for (label, value) in object {
        if label == "__cmwc_t" {
            continue;
        }
        records.push(parse_json_record(label, value)?);
    }

    if records.is_empty() {
        bail!("CMW collection must contain at least one entry");
    }

    Ok(CmwCollection {
        collection_type,
        records,
    })
}

fn parse_json_record(label: &str, value: &JsonValue) -> Result<CmwRecord> {
    let items = value
        .as_array()
        .ok_or_else(|| anyhow!("JSON CMW entry `{label}` must be an array"))?;
    if !(items.len() == 2 || items.len() == 3) {
        bail!("JSON CMW entry `{label}` must have 2 or 3 items");
    }

    let media_type = items[0]
        .as_str()
        .ok_or_else(|| anyhow!("JSON CMW entry `{label}` media type must be a string"))?
        .to_string();
    let payload_b64 = items[1]
        .as_str()
        .ok_or_else(|| anyhow!("JSON CMW entry `{label}` payload must be a base64url string"))?;
    let payload = decode_base64url(payload_b64)
        .with_context(|| format!("decode JSON CMW payload for `{label}`"))?;
    let indicator = parse_indicator_json(label, items.get(2))?;

    Ok(CmwRecord {
        label: label.to_string(),
        media_type,
        payload,
        indicator,
    })
}

fn parse_indicator_json(label: &str, value: Option<&JsonValue>) -> Result<u64> {
    let value =
        value.ok_or_else(|| anyhow!("JSON CMW entry `{label}` must include an indicator"))?;
    value
        .as_u64()
        .ok_or_else(|| anyhow!("JSON CMW entry `{label}` indicator must be an unsigned integer"))
}

fn parse_cbor_cmw_collection(bytes: &[u8]) -> Result<CmwCollection> {
    let cmw = ExternalCmw::unmarshal_cbor(bytes).context("parse CBOR CMW collection")?;
    let collection = match cmw {
        ExternalCmw::Collection(collection) => collection,
        ExternalCmw::Monad(_) => bail!("CBOR CMW collection must be a map"),
    };

    let collection_type = collection
        .get_type()
        .map(ToString::to_string)
        .ok_or_else(|| anyhow!("CBOR CMW collection must include `__cmwc_t`"))?;

    let mut records = Vec::new();
    for meta in collection.get_meta() {
        let label = external_cmw_label_to_string(&meta.key);
        let record = collection
            .get_item(&meta.key)
            .ok_or_else(|| anyhow!("CBOR CMW entry `{label}` is missing"))?;
        records.push(parse_external_cmw_record(&label, record)?);
    }

    if records.is_empty() {
        bail!("CMW collection must contain at least one entry");
    }

    Ok(CmwCollection {
        collection_type,
        records,
    })
}

fn external_cmw_label_to_string(label: &ExternalCmwLabel) -> String {
    match label {
        ExternalCmwLabel::Str(text) => text.clone(),
        ExternalCmwLabel::Uint(value) => value.to_string(),
    }
}

fn parse_external_cmw_record(label: &str, record: &ExternalCmw) -> Result<CmwRecord> {
    let monad = match record {
        ExternalCmw::Monad(monad) => monad,
        ExternalCmw::Collection(_) => {
            bail!("CBOR CMW entry `{label}` must be a monad record");
        }
    };

    let indicator = monad
        .indicator()
        .map(|value| u64::from(value.bits()))
        .ok_or_else(|| anyhow!("CBOR CMW entry `{label}` must include an indicator"))?;

    Ok(CmwRecord {
        label: label.to_string(),
        media_type: monad.type_(),
        payload: monad.value(),
        indicator,
    })
}

fn classify_indicator(indicator: u64) -> Result<RecordRole> {
    let evidence_indicator = u64::from(ExternalCmwIndicator::EVIDENCE.bits());
    let endorsement_indicator = u64::from(ExternalCmwIndicator::ENDORSEMENTS.bits());

    match indicator {
        value if value == evidence_indicator => Ok(RecordRole::Evidence),
        value if value == endorsement_indicator => Ok(RecordRole::Endorsement),
        _ => bail!(
            "unsupported CMW indicator `{indicator}`; expected Evidence ({evidence_indicator}) or Endorsement ({endorsement_indicator})"
        ),
    }
}

fn parse_trustmee_eat(record: &CmwRecord) -> Result<TrustMeeEat> {
    let media_type = parse_media_type(&record.media_type)
        .with_context(|| format!("parse media type for `{}`", record.label))?;
    let eat_profile = media_type
        .params
        .get("eat_profile")
        .ok_or_else(|| anyhow!("TrustMee EAT media type must include `eat_profile` parameter"))?;
    if eat_profile != TRUSTMEE_EAT_PROFILE {
        bail!("unsupported EAT profile `{eat_profile}`; expected `{TRUSTMEE_EAT_PROFILE}`");
    }

    match media_type.base.as_str() {
        EAT_MEDIA_TYPE_JSON => parse_json_trustmee_eat(&record.payload),
        EAT_MEDIA_TYPE_CBOR => parse_cbor_trustmee_eat(&record.payload),
        other => bail!(
            "unsupported Evidence media type `{other}`; expected `{EAT_MEDIA_TYPE_JSON}` or `{EAT_MEDIA_TYPE_CBOR}`"
        ),
    }
}

fn parse_json_trustmee_eat(bytes: &[u8]) -> Result<TrustMeeEat> {
    let value: JsonValue = serde_json::from_slice(bytes).context("parse JSON EAT payload")?;
    let object = value
        .as_object()
        .ok_or_else(|| anyhow!("JSON EAT payload must be a JSON object"))?;

    let eat_profile = json_required_str(object, "eat_profile")?;
    if eat_profile != TRUSTMEE_EAT_PROFILE {
        bail!("unsupported EAT payload profile `{eat_profile}`; expected `{TRUSTMEE_EAT_PROFILE}`");
    }

    let component_id = json_required_str(object, "component_id")?.to_string();
    validate_component_id(&component_id)?;

    let evidence_media_type = json_required_str(object, "evidence_type")?.to_string();
    let evidence = decode_base64url(json_required_str(object, "evidence")?)
        .context("decode TrustMee EAT evidence bytes")?;

    Ok(TrustMeeEat {
        component_id,
        evidence,
        evidence_media_type,
    })
}

fn json_required_str<'a>(
    object: &'a serde_json::Map<String, JsonValue>,
    key: &str,
) -> Result<&'a str> {
    object
        .get(key)
        .and_then(JsonValue::as_str)
        .ok_or_else(|| anyhow!("JSON EAT payload must include string `{key}`"))
}

fn parse_cbor_trustmee_eat(bytes: &[u8]) -> Result<TrustMeeEat> {
    let value: CborValue = ciborium::from_reader(bytes).context("parse CBOR EAT payload")?;
    let claims = value
        .as_map()
        .ok_or_else(|| anyhow!("CBOR EAT payload must be a map"))?;

    let mut eat_profile = None;
    let mut component_id = None;
    let mut evidence = None;
    let mut evidence_type = None;

    for (key, value) in claims {
        match parse_cbor_eat_claim_key(key)? {
            Some(TrustMeeEatClaimKey::EatProfile) => {
                eat_profile = Some(cbor_required_text_value("eat_profile", value)?)
            }
            Some(TrustMeeEatClaimKey::ComponentId) => {
                component_id = Some(cbor_required_text_value("component_id", value)?)
            }
            Some(TrustMeeEatClaimKey::EvidenceType) => {
                evidence_type = Some(cbor_required_text_value("evidence_type", value)?)
            }
            Some(TrustMeeEatClaimKey::Evidence) => {
                evidence = Some(cbor_required_bytes_value("evidence", value)?)
            }
            None => {}
        }
    }

    let eat_profile =
        eat_profile.ok_or_else(|| anyhow!("CBOR EAT payload must include `eat_profile`"))?;
    if eat_profile != TRUSTMEE_EAT_PROFILE {
        bail!(
            "unsupported EAT payload profile `{}`; expected `{}`",
            eat_profile,
            TRUSTMEE_EAT_PROFILE
        );
    }
    let component_id =
        component_id.ok_or_else(|| anyhow!("CBOR EAT payload must include `component_id`"))?;
    validate_component_id(&component_id)?;
    let evidence_type =
        evidence_type.ok_or_else(|| anyhow!("CBOR EAT payload must include `evidence_type`"))?;
    let evidence = evidence.ok_or_else(|| anyhow!("CBOR EAT payload must include `evidence`"))?;

    Ok(TrustMeeEat {
        component_id,
        evidence,
        evidence_media_type: evidence_type,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TrustMeeEatClaimKey {
    EatProfile,
    ComponentId,
    EvidenceType,
    Evidence,
}

fn parse_cbor_eat_claim_key(value: &CborValue) -> Result<Option<TrustMeeEatClaimKey>> {
    match value {
        CborValue::Text(text) => Ok(match text.as_str() {
            "eat_profile" => Some(TrustMeeEatClaimKey::EatProfile),
            "component_id" => Some(TrustMeeEatClaimKey::ComponentId),
            "evidence_type" => Some(TrustMeeEatClaimKey::EvidenceType),
            "evidence" => Some(TrustMeeEatClaimKey::Evidence),
            _ => None,
        }),
        CborValue::Integer(value) => Ok(match integer_to_u64(*value)? {
            TRUSTMEE_CBOR_KEY_EAT_PROFILE => Some(TrustMeeEatClaimKey::EatProfile),
            TRUSTMEE_CBOR_KEY_COMPONENT_ID => Some(TrustMeeEatClaimKey::ComponentId),
            TRUSTMEE_CBOR_KEY_EVIDENCE_TYPE => Some(TrustMeeEatClaimKey::EvidenceType),
            TRUSTMEE_CBOR_KEY_EVIDENCE => Some(TrustMeeEatClaimKey::Evidence),
            _ => None,
        }),
        _ => bail!("CBOR EAT claim keys must be text or non-negative integers"),
    }
}

fn cbor_required_text_value(label: &str, value: &CborValue) -> Result<String> {
    value
        .as_text()
        .map(ToString::to_string)
        .ok_or_else(|| anyhow!("CBOR EAT claim `{label}` must be a text string"))
}

fn cbor_required_bytes_value(label: &str, value: &CborValue) -> Result<Vec<u8>> {
    if let Some(bytes) = value.as_bytes() {
        return Ok(bytes.to_vec());
    }

    if let Some(values) = value.as_array() {
        let mut bytes = Vec::with_capacity(values.len());
        for item in values {
            let integer = item.as_integer().ok_or_else(|| {
                anyhow!("CBOR EAT claim `{label}` byte array entries must be integers")
            })?;
            let value = integer_to_u64(integer)?;
            let value = u8::try_from(value).map_err(|_| {
                anyhow!("CBOR EAT claim `{label}` byte array entries must fit in u8")
            })?;
            bytes.push(value);
        }
        return Ok(bytes);
    }

    bail!("CBOR EAT claim `{label}` must be a byte string")
}

fn integer_to_u64(value: Integer) -> Result<u64> {
    value
        .try_into()
        .map_err(|_| anyhow!("expected a non-negative integer value"))
}

fn validate_component_id(component_id: &str) -> Result<()> {
    let digest = component_id
        .strip_prefix(COMPONENT_ID_PREFIX)
        .ok_or_else(|| anyhow!("component_id must start with `{COMPONENT_ID_PREFIX}`"))?;
    if digest.len() != 64
        || !digest
            .chars()
            .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase())
    {
        bail!("component_id must contain a lowercase SHA-256 digest");
    }
    Ok(())
}

fn split_component_endorsements(
    endorsement_records: Vec<CmwRecord>,
) -> Result<(Vec<StapledComponentRecord>, Vec<ComponentEndorsement>)> {
    let mut stapled_component_records = Vec::new();
    let mut endorsements = Vec::new();

    for record in endorsement_records {
        let parsed_media_type = parse_media_type(&record.media_type)
            .with_context(|| format!("parse endorsement media type for `{}`", record.label))?;

        if parsed_media_type.base == WASM_MEDIA_TYPE {
            stapled_component_records.push(StapledComponentRecord {
                label: record.label,
                payload: record.payload,
            });
            continue;
        }

        endorsements.push(ComponentEndorsement {
            label: record.label,
            media_type: record.media_type,
            payload: record.payload,
        });
    }

    Ok((stapled_component_records, endorsements))
}

pub(crate) fn resolve_component_bytes(
    component_id: &str,
    stapled_component_records: Vec<StapledComponentRecord>,
    options: &VerifyOptions,
) -> Result<Vec<u8>> {
    if let Some(component_bytes) =
        resolve_stapled_component(component_id, stapled_component_records)?
    {
        if cache_trace_enabled() {
            eprintln!("CMW component source: STAPLED component for `{component_id}`");
        }
        cache_component_bytes(component_id, &component_bytes, options)?;
        return Ok(component_bytes);
    }

    if let Some(component_bytes) = load_component_from_cache(component_id, options)? {
        return Ok(component_bytes);
    }

    let component_bytes = fetch_component_from_oci(component_id, options.component_repository_hint.as_deref())
        .with_context(|| {
            format!(
                "missing wasm component for `{component_id}`: no matching local cache entry and no stapled `application/wasm` endorsement"
            )
        })?;
    if cache_trace_enabled() {
        eprintln!("CMW component source: OCI fetch for `{component_id}`");
    }
    cache_component_bytes(component_id, &component_bytes, options)?;
    Ok(component_bytes)
}

fn resolve_stapled_component(
    component_id: &str,
    stapled_component_records: Vec<StapledComponentRecord>,
) -> Result<Option<Vec<u8>>> {
    let mut stapled_component = None;

    for record in stapled_component_records {
        let record_component_id = component_id_for_bytes(&record.payload);
        if record_component_id != component_id {
            bail!(
                "stapled Wasm component `{}` has component_id `{record_component_id}`, expected `{component_id}`",
                record.label
            );
        }
        if stapled_component.replace(record.payload).is_some() {
            bail!("CMW collection must not include more than one matching stapled Wasm component");
        }
    }

    Ok(stapled_component)
}

fn component_cache_dir(options: &VerifyOptions) -> PathBuf {
    options.cache_dir.join(COMPONENT_CACHE_SUBDIR)
}

fn component_cache_path(component_id: &str, options: &VerifyOptions) -> PathBuf {
    component_cache_dir(options).join(format!("{component_id}.wasm"))
}

fn load_component_from_cache(
    component_id: &str,
    options: &VerifyOptions,
) -> Result<Option<Vec<u8>>> {
    let path = component_cache_path(component_id, options);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if cache_trace_enabled() {
                eprintln!(
                    "CMW component cache: DISK MISS for `{component_id}` at `{}`",
                    path.display()
                );
            }
            return Ok(None);
        }
        Err(err) => return Err(err).with_context(|| format!("read {}", path.display())),
    };

    let cached_component_id = component_id_for_bytes(&bytes);
    if cached_component_id != component_id {
        bail!(
            "cached Wasm component digest mismatch at `{}`: expected `{component_id}`, got `{cached_component_id}`",
            path.display()
        );
    }

    if cache_trace_enabled() {
        eprintln!(
            "CMW component cache: DISK HIT for `{component_id}` at `{}`",
            path.display()
        );
    }

    Ok(Some(bytes))
}

fn cache_component_bytes(component_id: &str, bytes: &[u8], options: &VerifyOptions) -> Result<()> {
    let resolved_component_id = component_id_for_bytes(bytes);
    if resolved_component_id != component_id {
        bail!(
            "cannot cache Wasm component: digest mismatch for `{component_id}`, got `{resolved_component_id}`"
        );
    }

    let path = component_cache_path(component_id, options);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    fs::write(&path, bytes).with_context(|| format!("write {}", path.display()))?;
    if cache_trace_enabled() {
        eprintln!(
            "CMW component cache: STORED `{component_id}` at `{}`",
            path.display()
        );
    }
    Ok(())
}

fn fetch_component_from_oci(component_id: &str, hint: Option<&str>) -> Result<Vec<u8>> {
    let reference = component_reference_for_id(component_id, hint);
    let parsed = parse_oci_reference(&reference)?;
    let client = reqwest::blocking::Client::builder()
        .build()
        .context("create OCI HTTP client")?;

    let manifest_bytes = match parsed.scheme {
        OciScheme::File => {
            let manifest_path = format!("{}/manifests/{}", parsed.repository, parsed.reference);
            fs::read(&manifest_path)
                .with_context(|| format!("read OCI manifest `{manifest_path}`"))?
        }
        _ => {
            let manifest_url = format!(
                "{}://{}/v2/{}/manifests/{}",
                parsed.scheme.as_str(),
                parsed.registry,
                parsed.repository,
                parsed.reference
            );
            client
                .get(&manifest_url)
                .header(
                    reqwest::header::ACCEPT,
                    "application/vnd.oci.image.manifest.v1+json, application/vnd.oci.artifact.manifest.v1+json, application/json",
                )
                .send()
                .with_context(|| format!("request OCI manifest `{manifest_url}`"))?
                .error_for_status()
                .with_context(|| format!("fetch OCI manifest `{manifest_url}`"))?
                .bytes()
                .with_context(|| format!("read OCI manifest `{manifest_url}`"))?
                .to_vec()
        }
    };
    let manifest: OciManifest =
        serde_json::from_slice(manifest_bytes.as_ref()).context("parse OCI manifest")?;

    let descriptor = manifest
        .layers
        .first()
        .or_else(|| manifest.blobs.first())
        .ok_or_else(|| anyhow!("OCI manifest `{reference}` does not contain a blob descriptor"))?;

    let bytes = match parsed.scheme {
        OciScheme::File => {
            let blob_path = format!("{}/blobs/{}", parsed.repository, descriptor.digest);
            fs::read(&blob_path).with_context(|| format!("read OCI blob `{blob_path}`"))?
        }
        _ => {
            let blob_url = format!(
                "{}://{}/v2/{}/blobs/{}",
                parsed.scheme.as_str(),
                parsed.registry,
                parsed.repository,
                descriptor.digest
            );
            client
                .get(&blob_url)
                .send()
                .with_context(|| format!("request OCI blob `{blob_url}`"))?
                .error_for_status()
                .with_context(|| format!("fetch OCI blob `{blob_url}`"))?
                .bytes()
                .with_context(|| format!("read OCI blob `{blob_url}`"))?
                .to_vec()
        }
    };

    let fetched_component_id = component_id_for_bytes(&bytes);
    if fetched_component_id != component_id {
        bail!(
            "fetched OCI component digest mismatch: expected `{component_id}`, got `{fetched_component_id}`"
        );
    }

    Ok(bytes)
}

fn parse_oci_reference(reference: &str) -> Result<OciReference> {
    let (scheme, rest) = if let Some(rest) = reference.strip_prefix("file://") {
        (OciScheme::File, rest)
    } else if let Some(rest) = reference.strip_prefix("oci+file://") {
        (OciScheme::File, rest)
    } else if let Some(rest) = reference.strip_prefix("oci://") {
        (OciScheme::Https, rest)
    } else if let Some(rest) = reference.strip_prefix("oci+http://") {
        (OciScheme::Http, rest)
    } else if let Some(rest) = reference.strip_prefix("http://") {
        (OciScheme::Http, rest)
    } else if let Some(rest) = reference.strip_prefix("https://") {
        (OciScheme::Https, rest)
    } else {
        bail!("OCI reference must start with `oci://` or `oci+http://`");
    };

    if scheme == OciScheme::File {
        let tag_index = rest
            .rfind(':')
            .ok_or_else(|| anyhow!("file OCI reference must include a tag"))?;
        let repository = &rest[..tag_index];
        let reference = &rest[tag_index + 1..];
        if repository.is_empty() || reference.is_empty() {
            bail!("file OCI reference must include a repository path and tag");
        }

        return Ok(OciReference {
            scheme,
            registry: String::new(),
            repository: repository.to_string(),
            reference: reference.to_string(),
        });
    }

    let (registry, remainder) = rest
        .split_once('/')
        .ok_or_else(|| anyhow!("OCI reference must include a registry and repository path"))?;
    let last_slash = remainder.rfind('/').unwrap_or(0);
    let tag_index = remainder[last_slash..]
        .rfind(':')
        .map(|offset| last_slash + offset)
        .ok_or_else(|| anyhow!("OCI reference must include a tag or reference suffix"))?;
    let repository = &remainder[..tag_index];
    let reference = &remainder[tag_index + 1..];
    if repository.is_empty() || reference.is_empty() {
        bail!("OCI reference must include a repository and tag");
    }

    Ok(OciReference {
        scheme,
        registry: registry.to_string(),
        repository: repository.to_string(),
        reference: reference.to_string(),
    })
}

fn parse_media_type(raw: &str) -> Result<ParsedMediaType> {
    let mut parts = raw.split(';');
    let base = parts
        .next()
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .ok_or_else(|| anyhow!("media type is empty"))?
        .to_ascii_lowercase();

    let mut params = BTreeMap::new();
    for part in parts {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (key, value) = part
            .split_once('=')
            .ok_or_else(|| anyhow!("invalid media type parameter `{part}`"))?;
        let mut value = value.trim().to_string();
        if value.starts_with('"') && value.ends_with('"') && value.len() >= 2 {
            value = value[1..value.len() - 1].to_string();
        }
        params.insert(key.trim().to_ascii_lowercase(), value);
    }

    Ok(ParsedMediaType { base, params })
}

fn decode_base64url(input: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(input)
        .or_else(|_| URL_SAFE.decode(input))
        .map_err(|err| anyhow!("invalid base64url data: {err}"))
}

impl OciScheme {
    fn as_str(self) -> &'static str {
        match self {
            OciScheme::File => "file",
            OciScheme::Http => "http",
            OciScheme::Https => "https",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        classify_indicator, component_id_for_bytes, component_reference_for_id,
        parse_cbor_trustmee_eat, parse_media_type, parse_oci_reference, CborValue,
        ExternalCmwIndicator, Integer, RecordRole, DEFAULT_COMPONENT_OCI_BASE,
        TRUSTMEE_CBOR_KEY_COMPONENT_ID, TRUSTMEE_CBOR_KEY_EAT_PROFILE, TRUSTMEE_CBOR_KEY_EVIDENCE,
        TRUSTMEE_CBOR_KEY_EVIDENCE_TYPE, TRUSTMEE_EAT_PROFILE,
    };

    #[test]
    fn classify_indicator_accepts_supported_values() {
        assert_eq!(
            classify_indicator(u64::from(ExternalCmwIndicator::EVIDENCE.bits()))
                .expect("classify evidence"),
            RecordRole::Evidence
        );
        assert_eq!(
            classify_indicator(u64::from(ExternalCmwIndicator::ENDORSEMENTS.bits()))
                .expect("classify endorsement"),
            RecordRole::Endorsement
        );
    }

    #[test]
    fn component_id_is_digest_based() {
        let component_id = component_id_for_bytes(b"wasm bytes");
        assert!(component_id.starts_with("component-"));
        assert_eq!(component_id.len(), "component-".len() + 64);
    }

    #[test]
    fn component_reference_defaults_to_placeholder_registry() {
        let reference = component_reference_for_id("component-abc", None);
        assert_eq!(
            reference,
            format!("{DEFAULT_COMPONENT_OCI_BASE}:component-abc")
        );
    }

    #[test]
    fn parse_media_type_preserves_params() {
        let parsed = parse_media_type(
            "application/eat-ucs+json; eat_profile=\"https://trustmee.invalid/eat/component-evidence\"",
        )
        .expect("parse media type");
        assert_eq!(parsed.base, "application/eat-ucs+json");
        assert_eq!(
            parsed.params.get("eat_profile").map(String::as_str),
            Some("https://trustmee.invalid/eat/component-evidence")
        );
    }

    #[test]
    fn parse_oci_reference_supports_http_override() {
        let parsed =
            parse_oci_reference("oci+http://127.0.0.1:5000/trustmee/components:component-abc")
                .expect("parse oci reference");
        assert_eq!(parsed.registry, "127.0.0.1:5000");
        assert_eq!(parsed.repository, "trustmee/components");
        assert_eq!(parsed.reference, "component-abc");
        assert_eq!(parsed.scheme.as_str(), "http");
    }

    #[test]
    fn parse_oci_reference_supports_file_override() {
        let parsed = parse_oci_reference("file:///tmp/trustmee/components:component-abc")
            .expect("parse file oci reference");
        assert_eq!(parsed.repository, "/tmp/trustmee/components");
        assert_eq!(parsed.reference, "component-abc");
        assert_eq!(parsed.scheme.as_str(), "file");
    }

    #[test]
    fn parse_cbor_trustmee_eat_accepts_integer_claim_keys() {
        let claims = CborValue::Map(vec![
            (
                CborValue::Integer(Integer::from(TRUSTMEE_CBOR_KEY_EAT_PROFILE)),
                CborValue::Text(TRUSTMEE_EAT_PROFILE.to_string()),
            ),
            (
                CborValue::Integer(Integer::from(TRUSTMEE_CBOR_KEY_COMPONENT_ID)),
                CborValue::Text(
                    "component-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                        .to_string(),
                ),
            ),
            (
                CborValue::Integer(Integer::from(TRUSTMEE_CBOR_KEY_EVIDENCE_TYPE)),
                CborValue::Text("application/octet-stream".to_string()),
            ),
            (
                CborValue::Integer(Integer::from(TRUSTMEE_CBOR_KEY_EVIDENCE)),
                CborValue::Bytes(vec![0xde, 0xad, 0xbe, 0xef]),
            ),
        ]);

        let mut bytes = Vec::new();
        ciborium::into_writer(&claims, &mut bytes).expect("serialize CBOR EAT");

        let parsed = parse_cbor_trustmee_eat(&bytes).expect("parse CBOR EAT");
        assert_eq!(
            parsed.component_id,
            "component-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        );
        assert_eq!(parsed.evidence_media_type, "application/octet-stream");
        assert_eq!(parsed.evidence, vec![0xde, 0xad, 0xbe, 0xef]);
    }
}
