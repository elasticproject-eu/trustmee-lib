use anyhow::{anyhow, Context, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
};
use wasmtime::component::{Component, HasSelf, Linker, ResourceTable};
use wasmtime::{Config, Engine, Store};
use wasmtime_wasi::WasiCtxView;

mod host_crypto;

pub use host_crypto::{
    verify_snp_crypto_host, HostProcessorGeneration, HostVekKind, HostVerifiedVekMeta,
};

wasmtime::component::bindgen!({
    path: "wit",
    world: "verifier",
});

const DEFAULT_CACHE_DIR: &str = ".wasm-verification-component-cache";
const DEFAULT_COMPILED_COMPONENT_CACHE_SUBDIR: &str = "wasmtime-compiled-components";
const DEFAULT_COMPILED_COMPONENT_CACHE_CONFIG: &str = "wasmtime-cache-config.toml";

#[derive(Clone, Debug)]
pub struct VerifyOptions {
    pub cache_dir: PathBuf,
    pub pccs_url: Option<String>,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self {
            cache_dir: default_cache_dir(),
            pccs_url: None,
        }
    }
}

pub struct WasmVerificationComponent {
    engine: Engine,
    loaded_components: RwLock<HashMap<[u8; 32], LoadedWasmComponent>>,
}

#[derive(Clone)]
pub struct LoadedWasmComponent {
    inner: Arc<LoadedWasmComponentInner>,
}

struct LoadedWasmComponentInner {
    pre: VerifierPre<HostState>,
}

impl WasmVerificationComponent {
    pub fn new() -> Result<Self> {
        let mut config = Config::new();
        config.wasm_component_model(true);
        let cache = wasmtime::Cache::from_file(Some(&ensure_default_compile_cache_config()?))
            .context("load wasmtime compiled component cache configuration")?;
        config.cache(Some(cache));

        let engine = Engine::new(&config).context("create wasmtime engine")?;
        Ok(Self {
            engine,
            loaded_components: RwLock::new(HashMap::new()),
        })
    }

    pub fn verify_bytes(
        &self,
        component_bytes: &[u8],
        evidence_bytes: &[u8],
        expected_report_data: Option<&[u8]>,
        expected_init_data_hash: Option<&[u8]>,
        options: &VerifyOptions,
    ) -> Result<Value> {
        std::fs::create_dir_all(&options.cache_dir)
            .with_context(|| format!("create {}", options.cache_dir.display()))?;

        let component = self
            .load_component(component_bytes)
            .context("load wasm verifier component")?;

        self.verify_loaded_component(
            &component,
            evidence_bytes,
            expected_report_data,
            expected_init_data_hash,
            options,
        )
    }

    pub fn load_component(&self, component_bytes: &[u8]) -> Result<LoadedWasmComponent> {
        let component_hash = hash_component(component_bytes);
        if let Some(component) = self.get_cached_component(&component_hash)? {
            return Ok(component);
        }

        let component = Component::from_binary(&self.engine, component_bytes)
            .context("compile wasm verifier component")?;
        let pre = create_preloaded_bindings(&self.engine, &component)?;
        let loaded = LoadedWasmComponent {
            inner: Arc::new(LoadedWasmComponentInner { pre }),
        };

        let mut cached_components = self
            .loaded_components
            .write()
            .map_err(|_| anyhow!("component cache lock poisoned"))?;

        Ok(cached_components
            .entry(component_hash)
            .or_insert_with(|| loaded.clone())
            .clone())
    }

    pub fn verify_loaded_component(
        &self,
        component: &LoadedWasmComponent,
        evidence_bytes: &[u8],
        expected_report_data: Option<&[u8]>,
        expected_init_data_hash: Option<&[u8]>,
        options: &VerifyOptions,
    ) -> Result<Value> {
        std::fs::create_dir_all(&options.cache_dir)
            .with_context(|| format!("create {}", options.cache_dir.display()))?;

        let state = HostState::new(&options.cache_dir)?;
        let mut store = Store::new(&self.engine, state);

        let bindings = component
            .inner
            .pre
            .instantiate(&mut store)
            .context("instantiate preloaded verifier component")?;
        let verifier_iface = bindings.trustee_verifier_verifier_interface();
        let verifier = verifier_iface.verifier();
        let verifier_resource = verifier
            .call_constructor(&mut store)
            .context("construct verifier resource")?;

        let expected_report_data = match expected_report_data {
            Some(data) => {
                exports::trustee::verifier::verifier_interface::OptionalData::Value(data.to_vec())
            }
            None => exports::trustee::verifier::verifier_interface::OptionalData::NotProvided,
        };
        let expected_init_data_hash = match expected_init_data_hash {
            Some(data) => {
                exports::trustee::verifier::verifier_interface::OptionalData::Value(data.to_vec())
            }
            None => exports::trustee::verifier::verifier_interface::OptionalData::NotProvided,
        };

        let evidence_bytes = add_pccs_url_to_evidence(evidence_bytes, options.pccs_url.as_deref())
            .context("attach optional pccs_url to evidence")?;

        let out = verifier
            .call_evaluate(
                &mut store,
                verifier_resource,
                &evidence_bytes,
                &expected_report_data,
                &expected_init_data_hash,
            )
            .context("run attestation verification")?;

        let value: Value =
            serde_json::from_str(&out).context("component returned non-JSON output")?;
        if let Some(err) = value.get("error") {
            return Err(anyhow!("attestation verification failed: {err}"));
        }

        Ok(value)
    }

    pub fn verify_paths(
        &self,
        component_path: impl AsRef<Path>,
        evidence_path: impl AsRef<Path>,
        expected_report_data: Option<&[u8]>,
        expected_init_data_hash: Option<&[u8]>,
        options: &VerifyOptions,
    ) -> Result<Value> {
        let component_path = component_path.as_ref();
        let evidence_path = evidence_path.as_ref();

        let component_bytes = std::fs::read(component_path)
            .with_context(|| format!("read {}", component_path.display()))?;
        let evidence_bytes = std::fs::read(evidence_path)
            .with_context(|| format!("read {}", evidence_path.display()))?;

        self.verify_bytes(
            &component_bytes,
            &evidence_bytes,
            expected_report_data,
            expected_init_data_hash,
            options,
        )
    }

    fn get_cached_component(
        &self,
        component_hash: &[u8; 32],
    ) -> Result<Option<LoadedWasmComponent>> {
        let cached_components = self
            .loaded_components
            .read()
            .map_err(|_| anyhow!("component cache lock poisoned"))?;
        Ok(cached_components.get(component_hash).cloned())
    }
}

fn default_cache_dir() -> PathBuf {
    PathBuf::from(DEFAULT_CACHE_DIR)
}

fn default_compile_cache_dir() -> Result<PathBuf> {
    let current_dir = std::env::current_dir().context("get current working directory")?;
    Ok(current_dir
        .join(DEFAULT_CACHE_DIR)
        .join(DEFAULT_COMPILED_COMPONENT_CACHE_SUBDIR))
}

fn default_compile_cache_config_path() -> Result<PathBuf> {
    let current_dir = std::env::current_dir().context("get current working directory")?;
    Ok(current_dir
        .join(DEFAULT_CACHE_DIR)
        .join(DEFAULT_COMPILED_COMPONENT_CACHE_CONFIG))
}

fn ensure_default_compile_cache_config() -> Result<PathBuf> {
    let cache_dir = default_compile_cache_dir()?;
    std::fs::create_dir_all(&cache_dir)
        .with_context(|| format!("create {}", cache_dir.display()))?;

    let config_path = default_compile_cache_config_path()?;
    let config_contents = format!("[cache]\ndirectory = \"{}\"\n", cache_dir.display());

    let needs_write = match std::fs::read_to_string(&config_path) {
        Ok(existing) => existing != config_contents,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
        Err(err) => return Err(err).with_context(|| format!("read {}", config_path.display())),
    };

    if needs_write {
        std::fs::write(&config_path, config_contents)
            .with_context(|| format!("write {}", config_path.display()))?;
    }

    Ok(config_path)
}

fn create_preloaded_bindings(
    engine: &Engine,
    component: &Component,
) -> Result<VerifierPre<HostState>> {
    let mut linker = Linker::<HostState>::new(engine);
    trustee::verifier::snp_host_crypto_interface::add_to_linker::<_, HasSelf<_>>(
        &mut linker,
        |state| state,
    )
    .context("link SNP host crypto interface")?;
    wasmtime_wasi::p2::add_to_linker_sync(&mut linker).context("link wasi")?;
    wasmtime_wasi_http::add_only_http_to_linker_sync(&mut linker).context("link wasi-http")?;

    let instance_pre = linker
        .instantiate_pre(component)
        .context("create instance pre for verifier component")?;
    VerifierPre::new(instance_pre).context("create typed verifier pre bindings")
}

fn hash_component(component_bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(component_bytes).into()
}

fn add_pccs_url_to_evidence(evidence_bytes: &[u8], pccs_url: Option<&str>) -> Result<Vec<u8>> {
    let Some(pccs_url) = pccs_url else {
        return Ok(evidence_bytes.to_vec());
    };

    let mut value: Value = serde_json::from_slice(evidence_bytes)
        .context("evidence must be valid JSON when `pccs_url` is provided")?;

    match value {
        Value::Object(ref mut map) => {
            map.insert("pccs_url".to_string(), Value::String(pccs_url.to_string()));
            serde_json::to_vec(&value).context("serialize evidence with pccs_url")
        }
        _ => Err(anyhow!(
            "evidence must be a JSON object when `pccs_url` is provided"
        )),
    }
}

pub fn verify_evidence(
    component_bytes: &[u8],
    evidence_bytes: &[u8],
    expected_report_data: Option<&[u8]>,
    expected_init_data_hash: Option<&[u8]>,
) -> Result<Value> {
    let verifier = WasmVerificationComponent::new()?;
    verifier.verify_bytes(
        component_bytes,
        evidence_bytes,
        expected_report_data,
        expected_init_data_hash,
        &VerifyOptions::default(),
    )
}

struct HostState {
    table: ResourceTable,
    wasi: wasmtime_wasi::WasiCtx,
    http: wasmtime_wasi_http::WasiHttpCtx,
}

impl HostState {
    fn new(cache_dir: &Path) -> Result<Self> {
        let mut wasi = wasmtime_wasi::WasiCtxBuilder::new();
        wasi.inherit_stdio();

        use wasmtime_wasi::{DirPerms, FilePerms};
        wasi.preopened_dir(cache_dir, "cache", DirPerms::all(), FilePerms::all())
            .with_context(|| format!("preopen {}", cache_dir.display()))?;

        Ok(Self {
            table: ResourceTable::new(),
            wasi: wasi.build(),
            http: wasmtime_wasi_http::WasiHttpCtx::new(),
        })
    }
}

impl wasmtime_wasi::WasiView for HostState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

impl wasmtime_wasi_http::WasiHttpView for HostState {
    fn table(&mut self) -> &mut ResourceTable {
        &mut self.table
    }

    fn ctx(&mut self) -> &mut wasmtime_wasi_http::WasiHttpCtx {
        &mut self.http
    }
}

impl trustee::verifier::snp_host_crypto_interface::Host for HostState {
    fn verify_snp_crypto(
        &mut self,
        evidence: Vec<u8>,
        processor: trustee::verifier::snp_host_crypto_interface::ProcessorGeneration,
        vendor_ark_der: Vec<u8>,
        vendor_ask_der: Vec<u8>,
        vendor_asvk_der: Vec<u8>,
        fetched_vcek_der: trustee::verifier::snp_host_crypto_interface::OptionalBytes,
    ) -> std::result::Result<trustee::verifier::snp_host_crypto_interface::VerifiedVekMeta, String>
    {
        let processor = match processor {
            trustee::verifier::snp_host_crypto_interface::ProcessorGeneration::Milan => {
                HostProcessorGeneration::Milan
            }
            trustee::verifier::snp_host_crypto_interface::ProcessorGeneration::Genoa => {
                HostProcessorGeneration::Genoa
            }
            trustee::verifier::snp_host_crypto_interface::ProcessorGeneration::Turin => {
                HostProcessorGeneration::Turin
            }
        };

        let fetched_vcek_der = match fetched_vcek_der {
            trustee::verifier::snp_host_crypto_interface::OptionalBytes::Value(bytes) => {
                Some(bytes)
            }
            trustee::verifier::snp_host_crypto_interface::OptionalBytes::NotProvided => None,
        };

        verify_snp_crypto_host(
            &evidence,
            processor,
            &vendor_ark_der,
            &vendor_ask_der,
            &vendor_asvk_der,
            fetched_vcek_der.as_deref(),
        )
        .map(
            |meta| trustee::verifier::snp_host_crypto_interface::VerifiedVekMeta {
                vek_kind: match meta.vek_kind {
                    HostVekKind::Vcek => {
                        trustee::verifier::snp_host_crypto_interface::VekKind::Vcek
                    }
                    HostVekKind::Vlek => {
                        trustee::verifier::snp_host_crypto_interface::VekKind::Vlek
                    }
                },
                hw_id: match meta.hw_id {
                    Some(bytes) => {
                        trustee::verifier::snp_host_crypto_interface::OptionalBytes::Value(bytes)
                    }
                    None => {
                        trustee::verifier::snp_host_crypto_interface::OptionalBytes::NotProvided
                    }
                },
                bootloader_spl: meta.bootloader_spl,
                tee_spl: meta.tee_spl,
                snp_spl: meta.snp_spl,
                microcode_spl: meta.microcode_spl,
                fmc_spl: meta.fmc_spl,
            },
        )
        .map_err(|err| format!("{err:#}"))
    }
}

#[cfg(test)]
mod tests {
    use super::{default_compile_cache_dir, WasmVerificationComponent};
    use std::{path::PathBuf, sync::Arc};

    fn project_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    }

    #[test]
    fn test_default_compile_cache_dir_is_absolute() {
        let dir = default_compile_cache_dir().expect("resolve compile cache dir");
        assert!(dir.is_absolute());
    }

    #[test]
    fn test_load_component_reuses_cached_instance_pre() {
        let verifier = WasmVerificationComponent::new().expect("create verifier");
        let component_path = project_root().join("test_data/snp_verifier_component.wasm");
        let component_bytes = std::fs::read(&component_path)
            .unwrap_or_else(|e| panic!("read {}: {e}", component_path.display()));

        let first = verifier
            .load_component(&component_bytes)
            .expect("load component first time");
        let second = verifier
            .load_component(&component_bytes)
            .expect("load component second time");

        assert!(Arc::ptr_eq(&first.inner, &second.inner));
    }

    #[test]
    fn test_load_component_accepts_snp_host_crypto_component() {
        let verifier = WasmVerificationComponent::new().expect("create verifier");
        let component_path =
            project_root().join("test_data/snp_verifier_host_crypto_component.wasm");
        let component_bytes = std::fs::read(&component_path)
            .unwrap_or_else(|e| panic!("read {}: {e}", component_path.display()));

        verifier
            .load_component(&component_bytes)
            .expect("load host crypto SNP component");
    }
}
