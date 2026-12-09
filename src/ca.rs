use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use rcgen::{
    date_time_ymd, BasicConstraints, Certificate, CertificateParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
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
                    return PathBuf::from(home)
                        .join(".local")
                        .join("share")
                        .join("frontmux-relay")
                        .join("ca");
                }
            }
        }
    }
    PathBuf::from(if trimmed.is_empty() { "ca" } else { trimmed })
}

/// Converts days since Unix epoch (1970-01-01) to (year, month, day).
fn days_to_ymd(days_since_epoch: i64) -> (i32, u8, u8) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + if m <= 2 { 1 } else { 0 }) as i32;
    (year, m as u8, d as u8)
}

fn set_validity_days(params: &mut CertificateParams, before_offset: i64, after_offset: i64) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(1_735_689_600); // 2025-01-01 fallback
    let base_days = secs.div_euclid(86_400);
    let (by, bm, bd) = days_to_ymd(base_days + before_offset);
    let (ay, am, ad) = days_to_ymd(base_days + after_offset);
    params.not_before = date_time_ymd(by, bm, bd);
    params.not_after = date_time_ymd(ay, am, ad);
}

fn decode_pem_cert_der(pem: &str) -> Option<CertificateDer<'static>> {
    let mut b64 = String::new();
    let mut in_body = false;
    for line in pem.lines() {
        let t = line.trim();
        if t.starts_with("-----BEGIN CERTIFICATE-----") {
            in_body = true;
            continue;
        }
        if t.starts_with("-----END CERTIFICATE-----") {
            break;
        }
        if in_body {
            b64.push_str(t);
        }
    }
    if b64.is_empty() {
        return None;
    }
    BASE64.decode(b64).ok().map(CertificateDer::from)
}

/// Manages a single local Root CA shared across all HTTP/MITM relay backends.
pub struct CertAuthority {
    ca_cert: Certificate,
    ca_key: KeyPair,
    ca_der: CertificateDer<'static>,
    crt_path: PathBuf,
    cache: RwLock<HashMap<String, Arc<ServerConfig>>>,
}

fn build_ca_params() -> CertificateParams {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    set_validity_days(&mut params, -1, 3650);
    params
        .distinguished_name
        .push(DnType::CommonName, CA_COMMON_NAME);
    params
        .distinguished_name
        .push(DnType::OrganizationName, CA_COMMON_NAME);
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
    ];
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

        let legacy_ca = if crt_path.exists() {
            fs::read_to_string(&crt_path)
                .ok()
                .and_then(|pem| decode_pem_cert_der(&pem))
                .map(|der| der.as_ref().windows(8).any(|w| w == b"40960101"))
                .unwrap_or(false)
        } else {
            false
        };

        let (ca_cert, ca_key, ca_der) = if crt_path.exists() && key_path.exists() && !legacy_ca {
            let key_pem = fs::read_to_string(&key_path)?;
            let crt_pem = fs::read_to_string(&crt_path)?;
            let key_pair = KeyPair::from_pem(&key_pem)?;
            let cert = build_ca_params().self_signed(&key_pair)?;
            let der = decode_pem_cert_der(&crt_pem)
                .unwrap_or_else(|| CertificateDer::from(cert.der().to_vec()));
            (cert, key_pair, der)
        } else {
            if legacy_ca {
                println!("  [INFO] Upgrading legacy Root CA validity; please reinstall CA.");
            }
            let key_pair = KeyPair::generate()?;
            let cert = build_ca_params().self_signed(&key_pair)?;
            let der = CertificateDer::from(cert.der().to_vec());
            fs::write(&crt_path, cert.pem())?;
            fs::write(&key_path, key_pair.serialize_pem())?;
            (cert, key_pair, der)
        };

        Ok(Arc::new(Self {
            ca_cert,
            ca_key,
            ca_der,
            crt_path,
            cache: RwLock::new(HashMap::new()),
        }))
    }

    /// Returns the path to the public CA certificate file (ca.crt).
    pub fn crt_path(&self) -> &Path {
        &self.crt_path
    }

    /// Attempts to copy `ca.crt` to Android Downloads for manual installation.
    pub fn try_export_android_ca(&self) -> Result<PathBuf, std::io::Error> {
        let mut candidates = vec![PathBuf::from("/sdcard/Download/frontmux-relay.crt")];
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                candidates.push(
                    PathBuf::from(home)
                        .join("storage")
                        .join("downloads")
                        .join("frontmux-relay.crt"),
                );
            }
        }
        let mut last_err = std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "No writable Download folder found",
        );
        for dest in candidates {
            if let Some(parent) = dest.parent() {
                if parent.exists() {
                    match fs::copy(&self.crt_path, &dest) {
                        Ok(_) => return Ok(dest),
                        Err(e) => last_err = e,
                    }
                }
            }
        }
        Err(last_err)
    }

    /// Prints clear Android/Termux CA storage and manual installation steps.
    pub fn print_android_ca_guide(&self, exported_path: Option<&Path>, export_err: Option<&str>) {
        println!();
        println!("  ----------------------------------------------");
        println!("  Android / Termux CA Certificate Guide");
        println!("  ----------------------------------------------");
        println!("  CA File: {}", self.crt_path.display());
        if let Some(dest) = exported_path {
            println!("  [OK] Copied to: {}", dest.display());
        } else if let Some(err) = export_err {
            println!("  [!] Could not auto-copy to Downloads: {err}");
            println!("  If Termux lacks storage permission, press");
            println!("  Ctrl+C (or exit) and run these commands:");
            println!("    termux-setup-storage");
            println!("    cp \"{}\" ~/storage/downloads/frontmux-relay.crt", self.crt_path.display());
        }
        println!();
        println!("  Install on Android (non-root):");
        println!("    1. Open Settings -> Security (or Biometrics)");
        println!("    2. Encryption & credentials -> Install a cert");
        println!("    3. Tap 'CA certificate' -> 'Install anyway'");
        println!("    4. Pick frontmux-relay.crt from Downloads");
        println!();
        println!("  Note (Android 7+):");
        println!("    User CAs work in Chrome/Edge/Firefox, while");
        println!("    some native apps ignore User CAs unless you");
        println!("    use a Zero-CA WebSocket engine (CF/Render).");
        println!("  ----------------------------------------------");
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
        #[cfg(target_os = "macos")]
        {
            Command::new("security")
                .args(["find-certificate", "-c", CA_COMMON_NAME])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        }
        #[cfg(target_os = "linux")]
        {
            let sys_crt = Path::new("/usr/local/share/ca-certificates/frontmux-relay.crt");
            if let (Ok(a), Ok(b)) = (fs::read(sys_crt), fs::read(&self.crt_path)) {
                return String::from_utf8_lossy(&a).trim() == String::from_utf8_lossy(&b).trim();
            }
            false
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            false
        }
    }

    pub fn is_exported_to_downloads(&self) -> bool {
        if let Ok(home) = std::env::var("HOME") {
            let p1 = PathBuf::from(&home).join("storage/downloads/frontmux-relay.crt");
            let p2 = PathBuf::from(&home).join("storage/downloads/frontmux-relay-ca.crt");
            if p1.exists() || p2.exists() {
                return true;
            }
        }
        let p3 = Path::new("/sdcard/Download/frontmux-relay.crt");
        let p4 = Path::new("/sdcard/Download/frontmux-relay-ca.crt");
        p3.exists() || p4.exists()
    }

    /// Removes any stale frontmux-relay Root CA entries and installs the current CA into the OS store.
    pub fn install_to_os_store(&self) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
        #[cfg(target_os = "windows")]
        {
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
                "  On Linux, trust the CA manually with:\n  sudo cp {} /usr/local/share/ca-certificates/frontmux-relay.crt && sudo update-ca-certificates",
                self.crt_path.display()
            );
            Ok(false)
        }

        #[cfg(target_os = "android")]
        {
            Ok(false)
        }

        #[cfg(not(any(
            target_os = "windows",
            target_os = "macos",
            target_os = "linux",
            target_os = "android"
        )))]
        {
            println!("  Install CA manually from: {}", self.crt_path.display());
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
        params.is_ca = IsCa::NoCa;
        // 365 days satisfies Windows, macOS, Linux, Android, and Apple iOS (398-day max)
        set_validity_days(&mut params, -1, 365);
        params.distinguished_name.push(DnType::CommonName, host);
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;

        let leaf_key = KeyPair::generate()?;
        let leaf_cert = params.signed_by(&leaf_key, &self.ca_cert, &self.ca_key)?;

        let cert_der = CertificateDer::from(leaf_cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

        let mut server_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der, self.ca_der.clone()], key_der)?;
        server_config.alpn_protocols = vec![b"http/1.1".to_vec()];

        let arc_cfg = Arc::new(server_config);
        let mut guard = self.cache.write().await;
        guard.insert(host.to_string(), arc_cfg.clone());
        Ok(arc_cfg)
    }
}
