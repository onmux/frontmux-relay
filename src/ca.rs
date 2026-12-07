use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
use std::process::{Command, Stdio};
use std::sync::Arc;
use tokio::sync::RwLock;

pub const CA_COMMON_NAME: &str = "frontmux-relay Root CA";

/// Resolves the CA storage directory.
/// When configured as default `"ca"` or `"auto"`, uses a persistent per-user directory
/// so upgrading or moving the executable to a new folder keeps the same trusted Root CA.
pub fn resolve_ca_dir(configured: &str) -> PathBuf {
    let trimmed = configured.trim();
    if trimmed.is_empty() || trimmed == "ca" || trimmed.eq_ignore_ascii_case("auto") {
        #[cfg(target_os = "windows")]
        {
            if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
                if !local_app_data.trim().is_empty() {
                    return PathBuf::from(local_app_data).join("frontmux-relay").join("ca");
                }
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            if let Ok(home) = std::env::var("HOME") {
                if !home.trim().is_empty() {
                    return PathBuf::from(home).join(".local").join("share").join("frontmux-relay").join("ca");
                }
            }
        }
    }
    PathBuf::from(if trimmed.is_empty() { "ca" } else { trimmed })
}

/// Manages a single local Root CA shared across all HTTP/MITM relay backends.
pub struct CertAuthority {
    ca_cert: Certificate,
    ca_key: KeyPair,
    crt_path: PathBuf,
    cache: RwLock<HashMap<String, Arc<ServerConfig>>>,
}

fn build_ca_params() -> CertificateParams {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(DnType::CommonName, CA_COMMON_NAME);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params
}

impl CertAuthority {
    /// Loads an existing CA from the resolved directory, or creates a new device-only CA.
    pub fn load_or_create<P: AsRef<Path>>(
        dir: P,
    ) -> Result<Arc<Self>, Box<dyn std::error::Error + Send + Sync>> {
        let dir_str = dir.as_ref().to_string_lossy();
        let resolved = resolve_ca_dir(&dir_str);
        fs::create_dir_all(&resolved)?;
        let crt_path = resolved.join("ca.crt");
        let key_path = resolved.join("ca.key");

        let (ca_cert, ca_key) = if crt_path.exists() && key_path.exists() {
            let key_pem = fs::read_to_string(&key_path)?;
            let key_pair = KeyPair::from_pem(&key_pem)?;
            let cert = build_ca_params().self_signed(&key_pair)?;
            (cert, key_pair)
        } else {
            let key_pair = KeyPair::generate()?;
            let cert = build_ca_params().self_signed(&key_pair)?;
            fs::write(&crt_path, cert.pem())?;
            fs::write(&key_path, key_pair.serialize_pem())?;
            (cert, key_pair)
        };

        Ok(Arc::new(Self {
            ca_cert,
            ca_key,
            crt_path,
            cache: RwLock::new(HashMap::new()),
        }))
    }

    /// Returns the path to the public CA certificate file (ca.crt).
    pub fn crt_path(&self) -> &Path {
        &self.crt_path
    }

    /// Computes the SHA-1 thumbprint of `ca.crt` on Windows using `certutil -hashfile`.
    #[cfg(target_os = "windows")]
    fn local_sha1_thumbprint(&self) -> Option<String> {
        let out = Command::new("certutil")
            .args(["-hashfile"])
            .arg(&self.crt_path)
            .arg("SHA1")
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let cleaned: String = line.chars().filter(|c| c.is_ascii_hexdigit()).collect();
            if cleaned.len() == 40 {
                return Some(cleaned.to_lowercase());
            }
        }
        None
    }

    /// Checks whether THIS EXACT Root CA (matching SHA-1 thumbprint) is trusted in the OS store.
    pub fn is_trusted_by_os(&self) -> bool {
        #[cfg(target_os = "windows")]
        {
            let Some(expected_hash) = self.local_sha1_thumbprint() else {
                return false;
            };
            let out = Command::new("certutil")
                .args(["-user", "-store", "Root", CA_COMMON_NAME])
                .output();
            let Ok(output) = out else { return false };
            if !output.status.success() {
                return false;
            }
            let store_hex: String = String::from_utf8_lossy(&output.stdout)
                .chars()
                .filter(|c| c.is_ascii_hexdigit())
                .collect::<String>()
                .to_lowercase();
            store_hex.contains(&expected_hash)
        }
        #[cfg(not(target_os = "windows"))]
        {
            false
        }
    }

    /// Removes any stale frontmux-relay Root CA entries and installs the current CA into the OS store.
    pub fn install_to_os_store(&self) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
        #[cfg(target_os = "windows")]
        {
            // Remove older/stale entries with the same Common Name to prevent thumbprint mismatches
            let _ = Command::new("certutil")
                .args(["-user", "-delstore", "Root", CA_COMMON_NAME])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();

            let status = Command::new("certutil")
                .args(["-user", "-addstore", "Root"])
                .arg(&self.crt_path)
                .status()?;
            return Ok(status.success());
        }

        #[cfg(target_os = "macos")]
        {
            let home = std::env::var("HOME").unwrap_or_default();
            let keychain = format!("{home}/Library/Keychains/login.keychain-db");
            let status = Command::new("security")
                .args(["add-trusted-cert", "-d", "-r", "trustRoot", "-k", &keychain])
                .arg(&self.crt_path)
                .status()?;
            return Ok(status.success());
        }

        #[cfg(target_os = "linux")]
        {
            println!(
                "On Linux, trust the CA manually with:\n  sudo cp {} /usr/local/share/ca-certificates/frontmux-relay.crt && sudo update-ca-certificates",
                self.crt_path.display()
            );
            Ok(false)
        }

        #[cfg(target_os = "android")]
        {
            Ok(false)
        }
    }

    /// Returns a cached TLS ServerConfig for the given host, or signs a new leaf cert.
    pub async fn server_config_for_host(
        &self,
        host: &str,
    ) -> Result<Arc<ServerConfig>, Box<dyn std::error::Error + Send + Sync>> {
        {
            let guard = self.cache.read().await;
            if let Some(cfg) = guard.get(host) {
                return Ok(cfg.clone());
            }
        }

        let mut params = CertificateParams::new(vec![host.to_string()])?;
        params.distinguished_name.push(DnType::CommonName, host);

        let leaf_key = KeyPair::generate()?;
        let leaf_cert = params.signed_by(&leaf_key, &self.ca_cert, &self.ca_key)?;

        let cert_der = CertificateDer::from(leaf_cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

        let mut server_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)?;
        server_config.alpn_protocols = vec![b"http/1.1".to_vec()];

        let arc_cfg = Arc::new(server_config);
        let mut guard = self.cache.write().await;
        guard.insert(host.to_string(), arc_cfg.clone());
        Ok(arc_cfg)
    }
}
