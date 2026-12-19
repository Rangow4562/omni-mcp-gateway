//! Automated CI Drift Guards for OmniMCP v7.5.0:
//! 1. OpenAPI 3.1.0 `/api/v1/*` routes documented in `README.md`
//! 2. REA Claim Audit cited source/test files exist in the repository
//! 3. Static `skills.sh` safety linter over `skills/**/*.{md,ts}`
//! 4. Cloud-agnostic Kubernetes Helm chart & Any-IdP overlay validation
//! 5. Atomic 12-file version lockstep (`7.5.0`)

use omni_mcp::config::OmniConfig;
use omni_mcp::json::JsonValue;
use omni_mcp::server::ProductionGatewayContext;
use std::collections::HashMap;
use std::fs;
use std::path::Path;

#[test]
fn drift_guard_openapi_v1_routes_documented_in_readme() {
    let cfg = OmniConfig::from_env();
    let ctx = ProductionGatewayContext::new(Some(cfg));
    let (status, _, _, body) = ctx.handle_http("GET", "/openapi.json", &HashMap::new(), b"");
    assert_eq!(status, 200);
    let oa = JsonValue::parse(&String::from_utf8_lossy(&body)).unwrap();
    assert_eq!(oa.get("openapi").and_then(|v| v.as_str()), Some("3.1.0"));

    let readme = fs::read_to_string("README.md").expect("README.md must exist");
    let paths = oa.get("paths").and_then(|p| p.as_object()).unwrap();
    for (route, _) in paths {
        if route.starts_with("/api/v1/") {
            // Normalize `{param}` -> base prefix check
            let base = route.split('{').next().unwrap_or(route);
            assert!(
                readme.contains(base),
                "OpenAPI route '{}' (base '{}') is missing from README.md",
                route,
                base
            );
        }
    }
}

#[test]
fn drift_guard_rea_claim_audit_cited_files_exist() {
    let readme = fs::read_to_string("README.md").expect("README.md must exist");
    let expected_files = [
        "src/control_plane/crawler.rs",
        "src/control_plane/registry.rs",
        "src/data_plane/projection.rs",
        "src/data_plane/security.rs",
        "src/data_plane/gateway.rs",
        "src/data_plane/codemode/tests.rs",
        "src/storage/audit_log.rs",
        "crates/omni-process-guard/src/lib.rs",
        "tests/v7_0_0_major_upgrade_tests.rs",
    ];
    for f in expected_files {
        assert!(
            Path::new(f).exists(),
            "REA Claim Audit cited file '{}' does not exist",
            f
        );
    }
    assert!(
        !readme.contains("autocrawler.rs"),
        "README.md still references stale autocrawler.rs"
    );
    assert!(
        !readme.contains("response_projection.rs"),
        "README.md still references stale response_projection.rs"
    );
}

#[test]
fn drift_guard_skills_sh_static_safety_linter() {
    fn collect_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    collect_files(&p, out);
                } else if matches!(
                    p.extension().and_then(|e| e.to_str()),
                    Some("md") | Some("ts")
                ) {
                    out.push(p);
                }
            }
        }
    }

    let mut files = Vec::new();
    collect_files(Path::new("skills"), &mut files);
    assert!(!files.is_empty(), "Expected skill files under skills/");

    let forbidden = [
        "npx -y",
        "curl ",
        "| sh",
        "--database-url \"$",
        "sk-live-",
        "ghp_",
        "AKIA",
    ];
    for f in files {
        let content = fs::read_to_string(&f).unwrap();
        for pat in forbidden {
            assert!(
                !content.contains(pat),
                "skills.sh safety linter violation in {:?}: forbidden pattern '{}'",
                f,
                pat
            );
        }
    }
}

#[test]
fn drift_guard_helm_chart_and_k8s_overlays_structure() {
    let required_files = [
        "deploy/helm/omni-mcp/Chart.yaml",
        "deploy/helm/omni-mcp/values.yaml",
        "deploy/helm/omni-mcp/values-aws-eks.yaml",
        "deploy/helm/omni-mcp/values-gcp-gke.yaml",
        "deploy/helm/omni-mcp/values-azure-aks.yaml",
        "deploy/helm/omni-mcp/values-self-hosted.yaml",
        "deploy/helm/omni-mcp/templates/deployment.yaml",
        "deploy/helm/omni-mcp/templates/serviceaccount.yaml",
        "deploy/helm/omni-mcp/templates/service.yaml",
        "deploy/helm/omni-mcp/templates/ingress.yaml",
        "deploy/helm/omni-mcp/templates/hpa.yaml",
        "deploy/helm/omni-mcp/templates/pdb.yaml",
        "deploy/helm/omni-mcp/templates/secret.yaml",
        "deploy/k8s/overlays/keycloak/kustomization.yaml",
        "deploy/k8s/overlays/workos-authkit/kustomization.yaml",
        "deploy/k8s/overlays/okta-auth0/kustomization.yaml",
        "deploy/k8s/overlays/builtin-oauth-as/kustomization.yaml",
    ];
    for f in required_files {
        assert!(Path::new(f).exists(), "Missing Kubernetes artifact '{}'", f);
    }

    let chart = fs::read_to_string("deploy/helm/omni-mcp/Chart.yaml").unwrap();
    assert!(chart.contains("version: 7.5.0"));
    assert!(chart.contains("appVersion: \"7.5.0\""));

    let deploy_tpl = fs::read_to_string("deploy/helm/omni-mcp/templates/deployment.yaml").unwrap();
    for probe in [
        "/healthz",
        "/readyz",
        "/metrics",
        "OMNI_REQUIRE_MCP_AUTH",
        "OMNI_S3_ACCESS_KEY_ID",
        "OMNI_S3_SECRET_ACCESS_KEY",
        "OMNI_GCS_TOKEN",
        "OMNI_AZURE_SHARED_KEY",
        "OMNI_AZURE_SAS_TOKEN",
        "OMNI_HTTP_BLOB_AUTH",
        "OMNI_JWT_SECRET",
        "OMNI_OTLP_ENDPOINT",
    ] {
        assert!(
            deploy_tpl.contains(probe),
            "Helm deployment.yaml missing '{}'",
            probe
        );
    }
}

#[test]
fn drift_guard_atomic_12_file_version_lockstep() {
    let version = env!("CARGO_PKG_VERSION");
    assert_eq!(version, "7.5.0");

    let json_manifests = [
        "package.json",
        "ui/package.json",
        "ui/package-lock.json",
        ".claude-plugin/plugin.json",
        ".claude-plugin/marketplace.json",
        "gemini-extension.json",
        "plugins/antigravity/plugin.json",
        "plugins/enterprise/plugin.json",
        "plugins/enterprise/.claude-plugin/plugin.json",
    ];
    for f in json_manifests {
        let raw = fs::read_to_string(f).unwrap_or_else(|_| panic!("Missing manifest {}", f));
        let parsed = JsonValue::parse(&raw).unwrap_or_else(|e| panic!("Invalid JSON {}: {}", f, e));
        assert_eq!(
            parsed.get("version").and_then(|v| v.as_str()),
            Some(version),
            "Version drift in {}",
            f
        );
        if f == ".claude-plugin/marketplace.json" {
            assert_eq!(
                parsed
                    .get("metadata")
                    .and_then(|m| m.get("version"))
                    .and_then(|v| v.as_str()),
                Some(version),
                "Version drift in marketplace.json metadata.version"
            );
            let plugins = parsed
                .get("plugins")
                .and_then(|p| p.as_array())
                .expect("marketplace.json plugins array");
            for p in plugins {
                assert_eq!(
                    p.get("version").and_then(|v| v.as_str()),
                    Some(version),
                    "Version drift in marketplace.json plugin entry"
                );
            }
        }
    }

    let cargo_lock = fs::read_to_string("Cargo.lock").expect("Cargo.lock must exist");
    assert!(
        cargo_lock.contains("name = \"omni-mcp\"\nversion = \"7.5.0\"")
            || cargo_lock.contains("name = \"omni-mcp\"\r\nversion = \"7.5.0\""),
        "Cargo.lock version drift for omni-mcp"
    );

    let dockerfile = fs::read_to_string("Dockerfile").unwrap();
    assert!(dockerfile.contains(&format!("org.opencontainers.image.version=\"{}\"", version)));
}
