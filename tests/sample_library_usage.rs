use std::path::PathBuf;
use wasm_verification_component::{VerifyOptions, WasmVerificationComponent};

fn project_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn sample_library_usage_with_snp_json_evidence() -> Result<(), Box<dyn std::error::Error>> {
    let project_root = project_root();

    let component_path = project_root.join("test_data/snp_verifier_component.wasm");
    let evidence_path = project_root.join("test_data/snp_evidence.json");

    assert!(
        component_path.exists(),
        "sample test requires verifier component at {}",
        component_path.display()
    );
    assert!(
        evidence_path.exists(),
        "sample test requires evidence file at {}",
        evidence_path.display()
    );

    let verifier = WasmVerificationComponent::new()?;
    let options = VerifyOptions {
        cache_dir: project_root.join(".wasm-verification-component-sample-test-cache"),
        pccs_url: None,
    };

    let result = verifier.verify_paths(component_path, evidence_path, None, None, &options)?;

    assert_eq!(result["reported_tcb_snp"], 23);
    assert_eq!(result["reported_tcb_bootloader"], 10);
    assert!(
        result
            .get("measurement")
            .and_then(|v| v.as_str())
            .map(|v| !v.is_empty())
            .unwrap_or(false),
        "measurement claim must be present"
    );

    Ok(())
}

#[test]
fn sample_library_usage_with_snp_json_evidence_and_host_crypto_component(
) -> Result<(), Box<dyn std::error::Error>> {
    let project_root = project_root();

    let component_path = project_root.join("test_data/snp_verifier_host_crypto_component.wasm");
    let evidence_path = project_root.join("test_data/snp_evidence.json");

    assert!(
        component_path.exists(),
        "sample test requires verifier component at {}",
        component_path.display()
    );
    assert!(
        evidence_path.exists(),
        "sample test requires evidence file at {}",
        evidence_path.display()
    );

    let verifier = WasmVerificationComponent::new()?;
    let options = VerifyOptions {
        cache_dir: project_root.join(".wasm-verification-component-sample-host-crypto-cache"),
        pccs_url: None,
    };

    let result = verifier.verify_paths(component_path, evidence_path, None, None, &options)?;

    assert_eq!(result["reported_tcb_snp"], 23);
    assert_eq!(result["reported_tcb_bootloader"], 10);
    assert!(
        result
            .get("measurement")
            .and_then(|v| v.as_str())
            .map(|v| !v.is_empty())
            .unwrap_or(false),
        "measurement claim must be present"
    );

    Ok(())
}

#[test]
fn sample_library_usage_with_tdx_quote() -> Result<(), Box<dyn std::error::Error>> {
    let project_root = project_root();
    let component_path = project_root.join("test_data/tdx_verifier_component.wasm");
    let evidence_path = project_root.join("test_data/tdx_quote.bin");

    assert!(
        component_path.exists(),
        "sample test requires verifier component at {}",
        component_path.display()
    );
    assert!(
        evidence_path.exists(),
        "sample test requires evidence file at {}",
        evidence_path.display()
    );

    let verifier = WasmVerificationComponent::new()?;
    let options = VerifyOptions {
        cache_dir: project_root.join(".wasm-verification-component-sample-tdx-cache"),
        pccs_url: std::env::var("WASM_VERIFICATION_COMPONENT_PCCS_URL").ok(),
    };

    let result = verifier.verify_paths(component_path, evidence_path, None, None, &options)?;

    assert!(result.get("quote").is_some(), "quote claim must be present");
    assert!(
        result
            .get("tcb_status")
            .and_then(|v| v.as_str())
            .map(|v| !v.is_empty())
            .unwrap_or(false),
        "tcb_status claim must be present"
    );

    Ok(())
}
