//! Hardware-first master key manager (TPM 2.0, Apple SEP, Secret Service,
//! Linux kernel `@u` keyring, and `0600` keyfile fallback).
//!
//! Wire-format compatible with Sank6's `iCloud-Keychain-for-Linux` (`master.key.tpm2`,
//! `master.key.sep`, Secret Service attributes, kernel keyring description, and
//! raw 32-byte `master.key`), while speaking raw TCG TPM 2.0 directly over
//! `/dev/tpmrm0` and direct Linux `keyctl` syscalls without spawning subprocesses
//! on the hot path.
//!
//! # Zero-Orphan Guarantee
//! If any encrypted vault/session/passkeys file already exists on disk and no
//! configured backend holds a key, this module refuses to generate a fresh key
//! (returning [`VaultError::OrphanedEncryptedData`]) so existing data is never
//! silently orphaned.

use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::hardening::{LockedKey32, secure_wipe_file, write_private_atomic};
use crate::paths::IcpPaths;
use crate::{Result, VaultError};

// ── TCG TPM 2.0 protocol constants ──────────────────────────────────────────

const TPM_ST_NO_SESSIONS: u16 = 0x8001;
const TPM_ST_SESSIONS: u16 = 0x8002;

const TPM_CC_CREATE_PRIMARY: u32 = 0x0000_0131;
const TPM_CC_CREATE: u32 = 0x0000_0153;
const TPM_CC_LOAD: u32 = 0x0000_0157;
const TPM_CC_UNSEAL: u32 = 0x0000_015E;
const TPM_CC_FLUSH_CONTEXT: u32 = 0x0000_0165;

const TPM_RH_OWNER: u32 = 0x4000_0001;
const TPM_RS_PW: u32 = 0x4000_0009;

const TPM_ALG_RSA: u16 = 0x0001;
const TPM_ALG_AES: u16 = 0x0006;
const TPM_ALG_KEYEDHASH: u16 = 0x0008;
const TPM_ALG_SHA256: u16 = 0x000B;
const TPM_ALG_NULL: u16 = 0x0010;
const TPM_ALG_ECC: u16 = 0x0023;
const TPM_ALG_CFB: u16 = 0x0043;
const TPM_ECC_NIST_P256: u16 = 0x0003;

/// `fixedTPM | fixedParent | sensitiveDataOrigin | userWithAuth | noDA | restricted | decrypt`
const SRK_OBJECT_ATTRS: u32 = 0x0003_0472;
/// `fixedTPM | fixedParent | userWithAuth | noDA` (sealed keyedhash data object)
const SEAL_OBJECT_ATTRS: u32 = 0x0000_0452;

const TPM_DEVICE_PATHS: [&str; 2] = ["/dev/tpmrm0", "/dev/tpm0"];
const SEP_DEVICE_PATHS: [&str; 3] = ["/dev/apple-sep0", "/dev/apple-sep", "/dev/sep0"];
const SEP_FRAME_MAGIC: &[u8; 4] = b"SEPS";
const SEP_OP_SEAL: u32 = 1;
const SEP_OP_UNSEAL: u32 = 2;

const SUBPROCESS_TIMEOUT: Duration = Duration::from_secs(10);

// ── Public types ────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendKind {
    Tpm2,
    AppleSep,
    SecretService,
    Keyctl,
    Keyfile,
}

impl BackendKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tpm2 => "tpm2",
            Self::AppleSep => "apple_sep",
            Self::SecretService => "secret_service",
            Self::Keyctl => "keyctl",
            Self::Keyfile => "keyfile",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Tpm2 => "TPM 2.0 hardware-sealed",
            Self::AppleSep => "Apple Secure Enclave (SEP)",
            Self::SecretService => "OS Secret Service keyring",
            Self::Keyctl => "Linux kernel keyring (@u)",
            Self::Keyfile => "Local 0600 keyfile",
        }
    }

    pub fn is_hardware(self) -> bool {
        matches!(self, Self::Tpm2 | Self::AppleSep)
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "tpm2" | "tpm" => Some(Self::Tpm2),
            "apple_sep" | "sep" => Some(Self::AppleSep),
            "secret_service" | "keyring" => Some(Self::SecretService),
            "keyctl" | "kernel" => Some(Self::Keyctl),
            "keyfile" | "file" => Some(Self::Keyfile),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityInfo {
    pub security_backend: String,
    pub security_label: String,
    pub hardware_backed: bool,
    pub tpm_available: bool,
    pub sep_available: bool,
    pub secret_service_available: bool,
    pub keyctl_available: bool,
    pub upgrade_available: Option<String>,
    pub mlock_active: bool,
}

// ── On-disk JSON envelopes (exact match with Python hw_security.py) ─────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "method")]
enum TpmEnvelope {
    #[serde(rename = "tpm2_raw")]
    Tpm2Raw {
        version: u32,
        srk: String,
        private_b64: String,
        public_b64: String,
    },
    #[serde(rename = "systemd_creds")]
    SystemdCreds {
        version: u32,
        user_scope: bool,
        blob_b64: String,
    },
    #[serde(rename = "tpm2_tools")]
    Tpm2Tools {
        version: u32,
        srk: String,
        private_b64: String,
        public_b64: String,
    },
    #[serde(rename = "kernel_trusted")]
    KernelTrusted {
        version: u32,
        source: String,
        desc: String,
        blob_hex: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "method")]
enum SepEnvelope {
    #[serde(rename = "sep_device")]
    SepDevice {
        version: u32,
        device: String,
        blob_b64: String,
    },
    #[serde(rename = "sep_tool")]
    SepTool {
        version: u32,
        tool: String,
        blob_b64: String,
    },
    #[serde(rename = "kernel_trusted")]
    KernelTrusted {
        version: u32,
        source: String,
        desc: String,
        blob_hex: String,
    },
}

// ── Raw TCG TPM 2.0 transport and protocol ──────────────────────────────────

/// Transport abstraction for raw TCG TPM 2.0 command/response buffers.
/// Implemented by [`FileTpmTransport`] (`/dev/tpmrm0`) and mock transports in tests.
pub trait TpmTransport {
    fn transact(&mut self, command: &[u8]) -> Result<Vec<u8>>;
}

pub struct FileTpmTransport {
    file: File,
    timeout_ms: i32,
}

impl FileTpmTransport {
    pub fn open(path: &Path) -> Result<Self> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        Ok(Self {
            file,
            timeout_ms: 10_000,
        })
    }

    pub fn open_default() -> Result<Self> {
        let mut last_err = None;
        for candidate in TPM_DEVICE_PATHS {
            let path = Path::new(candidate);
            if path.exists() {
                match Self::open(path) {
                    Ok(t) => return Ok(t),
                    Err(e) => last_err = Some(e),
                }
            }
        }
        Err(last_err.unwrap_or_else(|| VaultError::Hardware {
            backend: "tpm2",
            message: "no accessible /dev/tpmrm0 or /dev/tpm0 device".into(),
        }))
    }
}

impl TpmTransport for FileTpmTransport {
    fn transact(&mut self, command: &[u8]) -> Result<Vec<u8>> {
        self.file.write_all(command)?;
        self.file.flush()?;

        let mut pfd = libc::pollfd {
            fd: self.file.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut pfd, 1, self.timeout_ms) };
        if ready <= 0 {
            return Err(VaultError::Hardware {
                backend: "tpm2",
                message: "TPM device read timed out".into(),
            });
        }

        let mut buf = vec![0u8; 4096];
        let n = self.file.read(&mut buf)?;
        if n < 10 {
            return Err(VaultError::Hardware {
                backend: "tpm2",
                message: format!("short TPM response ({n} bytes)"),
            });
        }
        buf.truncate(n);
        let expected = u32::from_be_bytes([buf[2], buf[3], buf[4], buf[5]]) as usize;
        if expected > buf.len() && expected <= 16_384 {
            let mut rem = vec![0u8; expected - buf.len()];
            self.file.read_exact(&mut rem)?;
            buf.extend_from_slice(&rem);
        }
        Ok(buf)
    }
}

/// Pure-Rust TCG TPM 2.0 sealing client (zero external libraries/tools).
pub struct Tpm2RawClient<T: TpmTransport> {
    transport: T,
}

impl<T: TpmTransport> Tpm2RawClient<T> {
    pub fn new(transport: T) -> Self {
        Self { transport }
    }

    fn cmd(
        &mut self,
        tag: u16,
        code: u32,
        body: &[u8],
    ) -> Result<Vec<u8>> {
        let total_len = (10 + body.len()) as u32;
        let mut buf = Vec::with_capacity(total_len as usize);
        buf.extend_from_slice(&tag.to_be_bytes());
        buf.extend_from_slice(&total_len.to_be_bytes());
        buf.extend_from_slice(&code.to_be_bytes());
        buf.extend_from_slice(body);

        let resp = self.transport.transact(&buf)?;
        if resp.len() < 10 {
            return Err(VaultError::Hardware {
                backend: "tpm2",
                message: "truncated TPM response header".into(),
            });
        }
        let rc = u32::from_be_bytes([resp[6], resp[7], resp[8], resp[9]]);
        if rc != 0 {
            return Err(VaultError::Hardware {
                backend: "tpm2",
                message: format!("TPM command 0x{code:08x} failed with RC 0x{rc:08x}"),
            });
        }
        Ok(resp[10..].to_vec())
    }

    fn flush_context(&mut self, handle: u32) {
        let _ = self.cmd(TPM_ST_NO_SESSIONS, TPM_CC_FLUSH_CONTEXT, &handle.to_be_bytes());
    }

    fn create_primary_srk(&mut self, srk_kind: &str) -> Result<u32> {
        let in_public = match srk_kind {
            "ecc_p256" => build_ecc_srk_public(),
            "rsa2048" => build_rsa_srk_public(),
            other => {
                return Err(VaultError::Hardware {
                    backend: "tpm2",
                    message: format!("unsupported SRK type {other}"),
                });
            }
        };

        let mut body = Vec::with_capacity(128 + in_public.len());
        body.extend_from_slice(&TPM_RH_OWNER.to_be_bytes());
        body.extend_from_slice(&pw_session_area());
        // inSensitive: TPM2B_SENSITIVE_CREATE { userAuth(0), data(0) }
        write_tpm2b(&mut body, &[0, 0, 0, 0]);
        // inPublic
        write_tpm2b(&mut body, &in_public);
        // outsideInfo (empty)
        write_tpm2b(&mut body, &[]);
        // creationPCR (count = 0)
        body.extend_from_slice(&0u32.to_be_bytes());

        let payload = self.cmd(TPM_ST_SESSIONS, TPM_CC_CREATE_PRIMARY, &body)?;
        if payload.len() < 4 {
            return Err(VaultError::Hardware {
                backend: "tpm2",
                message: "short CreatePrimary response".into(),
            });
        }
        Ok(u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]))
    }

    /// Seal `secret` under a deterministic owner SRK (trying ECC P-256 first, then RSA-2048).
    /// Returns `(srk_kind, out_private, out_public)`.
    pub fn seal(&mut self, secret: &[u8]) -> Result<(String, Vec<u8>, Vec<u8>)> {
        let (srk_kind, parent_handle) = match self.create_primary_srk("ecc_p256") {
            Ok(h) => ("ecc_p256".to_string(), h),
            Err(_) => {
                let h = self.create_primary_srk("rsa2048")?;
                ("rsa2048".to_string(), h)
            }
        };

        let res = (|| -> Result<(Vec<u8>, Vec<u8>)> {
            // TPMS_SENSITIVE_CREATE { userAuth: empty, data: secret }
            let mut sens = Vec::with_capacity(4 + secret.len());
            write_tpm2b(&mut sens, &[]);
            write_tpm2b(&mut sens, secret);

            let in_public = build_sealed_data_public();

            let mut body = Vec::with_capacity(64 + sens.len() + in_public.len());
            body.extend_from_slice(&parent_handle.to_be_bytes());
            body.extend_from_slice(&pw_session_area());
            write_tpm2b(&mut body, &sens);
            write_tpm2b(&mut body, &in_public);
            write_tpm2b(&mut body, &[]); // outsideInfo
            body.extend_from_slice(&0u32.to_be_bytes()); // creationPCR count = 0

            let payload = self.cmd(TPM_ST_SESSIONS, TPM_CC_CREATE, &body)?;
            // Response with sessions begins with u32 parameterSize
            if payload.len() < 4 {
                return Err(VaultError::Hardware {
                    backend: "tpm2",
                    message: "short Create response".into(),
                });
            }
            let param_size =
                u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
            let params = payload
                .get(4..4 + param_size)
                .ok_or_else(|| VaultError::Hardware {
                    backend: "tpm2",
                    message: "Create parameterSize out of bounds".into(),
                })?;

            let (out_private, rest) = read_tpm2b(params)?;
            let (out_public, _) = read_tpm2b(rest)?;
            Ok((out_private.to_vec(), out_public.to_vec()))
        })();

        self.flush_context(parent_handle);
        let (priv_blob, pub_blob) = res?;
        Ok((srk_kind, priv_blob, pub_blob))
    }

    /// Unseal `(out_private, out_public)` under the given `srk_kind`.
    pub fn unseal(&mut self, srk_kind: &str, out_private: &[u8], out_public: &[u8]) -> Result<Vec<u8>> {
        let parent_handle = self.create_primary_srk(srk_kind)?;
        let res = (|| -> Result<Vec<u8>> {
            // TPM2_Load
            let mut load_body = Vec::with_capacity(32 + out_private.len() + out_public.len());
            load_body.extend_from_slice(&parent_handle.to_be_bytes());
            load_body.extend_from_slice(&pw_session_area());
            write_tpm2b(&mut load_body, out_private);
            write_tpm2b(&mut load_body, out_public);

            let load_resp = self.cmd(TPM_ST_SESSIONS, TPM_CC_LOAD, &load_body)?;
            if load_resp.len() < 4 {
                return Err(VaultError::Hardware {
                    backend: "tpm2",
                    message: "short Load response".into(),
                });
            }
            let obj_handle =
                u32::from_be_bytes([load_resp[0], load_resp[1], load_resp[2], load_resp[3]]);

            let unseal_res = (|| -> Result<Vec<u8>> {
                let mut unseal_body = Vec::with_capacity(20);
                unseal_body.extend_from_slice(&obj_handle.to_be_bytes());
                unseal_body.extend_from_slice(&pw_session_area());

                let unseal_resp = self.cmd(TPM_ST_SESSIONS, TPM_CC_UNSEAL, &unseal_body)?;
                if unseal_resp.len() < 4 {
                    return Err(VaultError::Hardware {
                        backend: "tpm2",
                        message: "short Unseal response".into(),
                    });
                }
                let param_size = u32::from_be_bytes([
                    unseal_resp[0],
                    unseal_resp[1],
                    unseal_resp[2],
                    unseal_resp[3],
                ]) as usize;
                let params =
                    unseal_resp
                        .get(4..4 + param_size)
                        .ok_or_else(|| VaultError::Hardware {
                            backend: "tpm2",
                            message: "Unseal parameterSize out of bounds".into(),
                        })?;
                let (secret, _) = read_tpm2b(params)?;
                Ok(secret.to_vec())
            })();

            self.flush_context(obj_handle);
            unseal_res
        })();

        self.flush_context(parent_handle);
        res
    }
}

fn pw_session_area() -> [u8; 13] {
    // authorizationSize (u32 = 9) + sessionHandle(TPM_RS_PW) + nonce(0) + attrs(0) + hmac(0)
    let mut out = [0u8; 13];
    out[0..4].copy_from_slice(&9u32.to_be_bytes());
    out[4..8].copy_from_slice(&TPM_RS_PW.to_be_bytes());
    // nonce size = 0 (2 bytes), sessionAttributes = 0 (1 byte), hmac size = 0 (2 bytes)
    out
}

fn write_tpm2b(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

fn read_tpm2b(buf: &[u8]) -> Result<(&[u8], &[u8])> {
    if buf.len() < 2 {
        return Err(VaultError::Hardware {
            backend: "tpm2",
            message: "truncated TPM2B length".into(),
        });
    }
    let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    if buf.len() < 2 + len {
        return Err(VaultError::Hardware {
            backend: "tpm2",
            message: "truncated TPM2B payload".into(),
        });
    }
    Ok((&buf[2..2 + len], &buf[2 + len..]))
}

fn build_ecc_srk_public() -> Vec<u8> {
    let mut p = Vec::with_capacity(64);
    p.extend_from_slice(&TPM_ALG_ECC.to_be_bytes());
    p.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    p.extend_from_slice(&SRK_OBJECT_ATTRS.to_be_bytes());
    write_tpm2b(&mut p, &[]); // authPolicy
    // symmetric: AES-128-CFB
    p.extend_from_slice(&TPM_ALG_AES.to_be_bytes());
    p.extend_from_slice(&128u16.to_be_bytes());
    p.extend_from_slice(&TPM_ALG_CFB.to_be_bytes());
    // scheme: NULL
    p.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
    // curveID: NIST_P256
    p.extend_from_slice(&TPM_ECC_NIST_P256.to_be_bytes());
    // kdf: NULL
    p.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
    // unique: x = 0, y = 0
    write_tpm2b(&mut p, &[]);
    write_tpm2b(&mut p, &[]);
    p
}

fn build_rsa_srk_public() -> Vec<u8> {
    let mut p = Vec::with_capacity(64);
    p.extend_from_slice(&TPM_ALG_RSA.to_be_bytes());
    p.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    p.extend_from_slice(&SRK_OBJECT_ATTRS.to_be_bytes());
    write_tpm2b(&mut p, &[]); // authPolicy
    // symmetric: AES-128-CFB
    p.extend_from_slice(&TPM_ALG_AES.to_be_bytes());
    p.extend_from_slice(&128u16.to_be_bytes());
    p.extend_from_slice(&TPM_ALG_CFB.to_be_bytes());
    // scheme: NULL
    p.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
    // keyBits = 2048, exponent = 0 (default 65537)
    p.extend_from_slice(&2048u16.to_be_bytes());
    p.extend_from_slice(&0u32.to_be_bytes());
    // unique: empty
    write_tpm2b(&mut p, &[]);
    p
}

fn build_sealed_data_public() -> Vec<u8> {
    let mut p = Vec::with_capacity(32);
    p.extend_from_slice(&TPM_ALG_KEYEDHASH.to_be_bytes());
    p.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    p.extend_from_slice(&SEAL_OBJECT_ATTRS.to_be_bytes());
    write_tpm2b(&mut p, &[]); // authPolicy
    p.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // scheme
    write_tpm2b(&mut p, &[]); // unique
    p
}

// ── KeyManager ──────────────────────────────────────────────────────────────

pub struct KeyManager {
    paths: IcpPaths,
    backend_override: Option<BackendKind>,
    cached: Mutex<Option<(LockedKey32, BackendKind)>>,
}

impl KeyManager {
    pub fn new(paths: IcpPaths) -> Self {
        let backend_override = std::env::var("ICP_KEY_BACKEND")
            .ok()
            .filter(|v| !v.eq_ignore_ascii_case("auto") && !v.trim().is_empty())
            .and_then(|v| BackendKind::parse(&v));
        Self {
            paths,
            backend_override,
            cached: Mutex::new(None),
        }
    }

    pub fn with_backend(paths: IcpPaths, backend: BackendKind) -> Self {
        Self {
            paths,
            backend_override: Some(backend),
            cached: Mutex::new(None),
        }
    }

    pub fn paths(&self) -> &IcpPaths {
        &self.paths
    }

    /// Drop the cached mlocked key (zeroizing it in RAM).
    pub fn clear_cache(&self) {
        if let Ok(mut guard) = self.cached.lock() {
            *guard = None;
        }
    }

    /// Resolve (or create, if `create == true` and no encrypted files exist)
    /// the 32-byte vault master key.
    pub fn resolve_master_key(&self, create: bool) -> Result<(LockedKey32, BackendKind)> {
        if let Ok(guard) = self.cached.lock() {
            if let Some((key, backend)) = guard.as_ref() {
                return Ok((key.clone(), *backend));
            }
        }

        let order = self.backend_order();

        // 1. Try reading an existing key across the priority order.
        for &backend in &order {
            match self.read_from_backend(backend) {
                Ok(Some(key)) => {
                    if let Ok(mut guard) = self.cached.lock() {
                        *guard = Some((key.clone(), backend));
                    }
                    return Ok((key, backend));
                }
                Ok(None) => continue,
                Err(e) => {
                    // If the user explicitly forced a single backend, surface the error.
                    if self.backend_override.is_some() {
                        return Err(e);
                    }
                }
            }
        }

        // 2. Zero-orphan guarantee: never mint a new key if encrypted stores exist.
        let existing: Vec<String> = self
            .paths
            .encrypted_store_files()
            .iter()
            .filter(|p| p.exists())
            .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .collect();
        if !existing.is_empty() {
            return Err(VaultError::OrphanedEncryptedData(existing.join(", ")));
        }

        if !create {
            return Err(VaultError::KeyUnavailable(
                "no master key found in any configured backend".into(),
            ));
        }

        // 3. Mint a fresh CSPRNG 32-byte key and store it in the highest-priority writable backend.
        let mut raw = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut raw);
        let key = LockedKey32::new(raw);
        raw.zeroize();

        let mut last_err = None;
        for &backend in &order {
            match self.write_to_backend(backend, key.as_bytes()) {
                Ok(()) => {
                    if let Ok(mut guard) = self.cached.lock() {
                        *guard = Some((key.clone(), backend));
                    }
                    return Ok((key, backend));
                }
                Err(e) => last_err = Some(e),
            }
        }

        Err(last_err.unwrap_or_else(|| {
            VaultError::KeyUnavailable("no writable key backend available".into())
        }))
    }

    /// Upgrade an existing software-backed master key to TPM 2.0 or Apple SEP
    /// without re-encrypting the vault. Verifies hardware round-trip unseal
    /// before cleaning up any plaintext `master.key`.
    pub fn upgrade_to_hardware_key(&self) -> Result<BackendKind> {
        let (key, current) = self.resolve_master_key(false)?;
        if current.is_hardware() {
            return Ok(current);
        }

        let target = if tpm2_seal_available() {
            BackendKind::Tpm2
        } else if sep_seal_available() {
            BackendKind::AppleSep
        } else {
            return Err(VaultError::Hardware {
                backend: "tpm2",
                message: "no accessible TPM 2.0 (/dev/tpmrm0, systemd-creds, tpm2-tools) or Apple SEP available (check `tss` group membership)".into(),
            });
        };

        self.write_to_backend(target, key.as_bytes())?;

        // Mandatory round-trip unseal check before touching any previous store.
        let verified = self.read_from_backend(target)?.ok_or_else(|| VaultError::Hardware {
            backend: target.as_str(),
            message: "round-trip hardware unseal returned None".into(),
        })?;
        if verified.as_bytes() != key.as_bytes() {
            return Err(VaultError::Hardware {
                backend: target.as_str(),
                message: "round-trip hardware unseal key mismatch".into(),
            });
        }

        // Only wipe plaintext `master.key` if that was the previous backend.
        if current == BackendKind::Keyfile && self.paths.key_file().exists() {
            let _ = secure_wipe_file(&self.paths.key_file());
        }

        if let Ok(mut guard) = self.cached.lock() {
            *guard = Some((key, target));
        }
        Ok(target)
    }

    /// Inspect hardware and OS security capabilities without modifying any files.
    pub fn get_security_info(&self) -> SecurityInfo {
        let tpm_avail = tpm2_device_present() || tpm2_seal_available();
        let sep_avail = sep_seal_available();
        let ss_avail = secret_service_available();
        let kc_avail = keyctl_available();

        let (active_backend, mlock_active) = match self.resolve_master_key(false) {
            Ok((k, b)) => (Some(b), k.is_mlocked()),
            Err(_) => (self.detect_existing_backend(), false),
        };

        let upgrade_available = match active_backend {
            Some(b) if b.is_hardware() => None,
            _ => {
                if tpm2_seal_available() {
                    Some("tpm2".into())
                } else if sep_seal_available() {
                    Some("apple_sep".into())
                } else {
                    None
                }
            }
        };

        let (backend_str, label, hw) = match active_backend {
            Some(b) => (b.as_str().to_string(), b.label().to_string(), b.is_hardware()),
            None => ("none".to_string(), "Not initialized".to_string(), false),
        };

        SecurityInfo {
            security_backend: backend_str,
            security_label: label,
            hardware_backed: hw,
            tpm_available: tpm_avail,
            sep_available: sep_avail,
            secret_service_available: ss_avail,
            keyctl_available: kc_avail,
            upgrade_available,
            mlock_active,
        }
    }

    fn backend_order(&self) -> Vec<BackendKind> {
        if let Some(forced) = self.backend_override {
            return vec![forced];
        }
        vec![
            BackendKind::Tpm2,
            BackendKind::AppleSep,
            BackendKind::SecretService,
            BackendKind::Keyctl,
            BackendKind::Keyfile,
        ]
    }

    fn detect_existing_backend(&self) -> Option<BackendKind> {
        if self.paths.tpm_key_file().exists() {
            return Some(BackendKind::Tpm2);
        }
        if self.paths.sep_key_file().exists() {
            return Some(BackendKind::AppleSep);
        }
        if self.paths.key_file().exists() {
            return Some(BackendKind::Keyfile);
        }
        None
    }

    fn read_from_backend(&self, backend: BackendKind) -> Result<Option<LockedKey32>> {
        match backend {
            BackendKind::Tpm2 => self.read_tpm2(),
            BackendKind::AppleSep => self.read_sep(),
            BackendKind::SecretService => self.read_secret_service(),
            BackendKind::Keyctl => self.read_keyctl(),
            BackendKind::Keyfile => self.read_keyfile(),
        }
    }

    fn write_to_backend(&self, backend: BackendKind, key: &[u8; 32]) -> Result<()> {
        match backend {
            BackendKind::Tpm2 => self.write_tpm2(key),
            BackendKind::AppleSep => self.write_sep(key),
            BackendKind::SecretService => self.write_secret_service(key),
            BackendKind::Keyctl => self.write_keyctl(key),
            BackendKind::Keyfile => self.write_keyfile(key),
        }
    }

    // ── TPM 2.0 backend ─────────────────────────────────────────────────────

    fn read_tpm2(&self) -> Result<Option<LockedKey32>> {
        let path = self.paths.tpm_key_file();
        if !path.exists() {
            return Ok(None);
        }
        let text = fs::read_to_string(&path)?;
        let env: TpmEnvelope = serde_json::from_str(&text)?;
        let mut raw = match env {
            TpmEnvelope::Tpm2Raw {
                srk,
                private_b64,
                public_b64,
                ..
            } => {
                let priv_blob = B64.decode(&private_b64).map_err(|e| {
                    VaultError::InvalidData(format!("invalid tpm2_raw private_b64: {e}"))
                })?;
                let pub_blob = B64.decode(&public_b64).map_err(|e| {
                    VaultError::InvalidData(format!("invalid tpm2_raw public_b64: {e}"))
                })?;
                let transport = FileTpmTransport::open_default()?;
                let mut client = Tpm2RawClient::new(transport);
                client.unseal(&srk, &priv_blob, &pub_blob)?
            }
            TpmEnvelope::SystemdCreds {
                user_scope,
                blob_b64,
                ..
            } => {
                let blob = B64.decode(&blob_b64).map_err(|e| {
                    VaultError::InvalidData(format!("invalid systemd_creds blob_b64: {e}"))
                })?;
                systemd_creds_decrypt(&blob, user_scope)?
            }
            TpmEnvelope::Tpm2Tools {
                srk,
                private_b64,
                public_b64,
                ..
            } => {
                let priv_blob = B64.decode(&private_b64).map_err(|e| {
                    VaultError::InvalidData(format!("invalid tpm2_tools private_b64: {e}"))
                })?;
                let pub_blob = B64.decode(&public_b64).map_err(|e| {
                    VaultError::InvalidData(format!("invalid tpm2_tools public_b64: {e}"))
                })?;
                tpm2_tools_unseal(&srk, &priv_blob, &pub_blob)?
            }
            TpmEnvelope::KernelTrusted { desc, blob_hex, .. } => {
                kernel_trusted_unseal(&desc, &blob_hex)?
            }
        };

        let locked = parse_key_bytes(&raw).ok_or_else(|| VaultError::Hardware {
            backend: "tpm2",
            message: format!("unsealed TPM key had invalid length ({})", raw.len()),
        })?;
        raw.zeroize();
        Ok(Some(locked))
    }

    fn write_tpm2(&self, key: &[u8; 32]) -> Result<()> {
        // 1. Native raw /dev/tpmrm0 protocol (zero external tools!)
        if let Ok(transport) = FileTpmTransport::open_default() {
            let mut client = Tpm2RawClient::new(transport);
            if let Ok((srk, priv_blob, pub_blob)) = client.seal(key) {
                let env = TpmEnvelope::Tpm2Raw {
                    version: 1,
                    srk,
                    private_b64: B64.encode(&priv_blob),
                    public_b64: B64.encode(&pub_blob),
                };
                let json = serde_json::to_vec_pretty(&env)?;
                write_private_atomic(&self.paths.tpm_key_file(), &json)?;
                return Ok(());
            }
        }

        // 2. systemd-creds, TPM2-bound (user scope)
        if let Ok((blob, user_scope)) = systemd_creds_encrypt_tpm2(key) {
            let env = TpmEnvelope::SystemdCreds {
                version: 1,
                user_scope,
                blob_b64: B64.encode(&blob),
            };
            let json = serde_json::to_vec_pretty(&env)?;
            write_private_atomic(&self.paths.tpm_key_file(), &json)?;
            return Ok(());
        }

        // 3. tpm2-tools CLI
        if let Ok((srk, priv_blob, pub_blob)) = tpm2_tools_seal(key) {
            let env = TpmEnvelope::Tpm2Tools {
                version: 1,
                srk,
                private_b64: B64.encode(&priv_blob),
                public_b64: B64.encode(&pub_blob),
            };
            let json = serde_json::to_vec_pretty(&env)?;
            write_private_atomic(&self.paths.tpm_key_file(), &json)?;
            return Ok(());
        }

        Err(VaultError::Hardware {
            backend: "tpm2",
            message: "TPM 2.0 sealing unavailable (check /dev/tpmrm0 permissions / `tss` group)"
                .into(),
        })
    }

    // ── Apple SEP backend ───────────────────────────────────────────────────

    fn read_sep(&self) -> Result<Option<LockedKey32>> {
        let path = self.paths.sep_key_file();
        if !path.exists() {
            return Ok(None);
        }
        let text = fs::read_to_string(&path)?;
        let env: SepEnvelope = serde_json::from_str(&text)?;
        let mut raw = match env {
            SepEnvelope::SepDevice {
                device, blob_b64, ..
            } => {
                let blob = B64.decode(&blob_b64).map_err(|e| {
                    VaultError::InvalidData(format!("invalid sep_device blob_b64: {e}"))
                })?;
                sep_device_transact(Path::new(&device), SEP_OP_UNSEAL, &blob)?
            }
            SepEnvelope::SepTool { tool, blob_b64, .. } => {
                let blob = B64.decode(&blob_b64).map_err(|e| {
                    VaultError::InvalidData(format!("invalid sep_tool blob_b64: {e}"))
                })?;
                run_cmd_with_stdin(&tool, &["unseal"], &blob)?
            }
            SepEnvelope::KernelTrusted { desc, blob_hex, .. } => {
                kernel_trusted_unseal(&desc, &blob_hex)?
            }
        };

        let locked = parse_key_bytes(&raw).ok_or_else(|| VaultError::Hardware {
            backend: "apple_sep",
            message: format!("unsealed SEP key had invalid length ({})", raw.len()),
        })?;
        raw.zeroize();
        Ok(Some(locked))
    }

    fn write_sep(&self, key: &[u8; 32]) -> Result<()> {
        // 1. Direct /dev/apple-sep* device
        for candidate in SEP_DEVICE_PATHS {
            let p = Path::new(candidate);
            if p.exists() {
                if let Ok(blob) = sep_device_transact(p, SEP_OP_SEAL, key) {
                    let env = SepEnvelope::SepDevice {
                        version: 1,
                        device: candidate.to_string(),
                        blob_b64: B64.encode(&blob),
                    };
                    let json = serde_json::to_vec_pretty(&env)?;
                    write_private_atomic(&self.paths.sep_key_file(), &json)?;
                    return Ok(());
                }
            }
        }

        // 2. Helper tool (ICP_SEP_HELPER or apple-sep-tool)
        if let Some(tool) = find_sep_helper() {
            if let Ok(blob) = run_cmd_with_stdin(&tool, &["seal"], key) {
                let env = SepEnvelope::SepTool {
                    version: 1,
                    tool,
                    blob_b64: B64.encode(&blob),
                };
                let json = serde_json::to_vec_pretty(&env)?;
                write_private_atomic(&self.paths.sep_key_file(), &json)?;
                return Ok(());
            }
        }

        Err(VaultError::Hardware {
            backend: "apple_sep",
            message: "Apple Secure Enclave (SEP) not available on this host".into(),
        })
    }

    // ── Freedesktop Secret Service backend ──────────────────────────────────

    fn read_secret_service(&self) -> Result<Option<LockedKey32>> {
        if !command_exists("secret-tool") {
            return Ok(None);
        }
        let mut out = match run_cmd_capture(
            "secret-tool",
            &["lookup", "application", "icp", "type", "master-key"],
        ) {
            Ok(bytes) => bytes,
            Err(_) => return Ok(None),
        };
        if out.is_empty() {
            return Ok(None);
        }
        let key = parse_key_bytes(&out);
        out.zeroize();
        Ok(key)
    }

    fn write_secret_service(&self, key: &[u8; 32]) -> Result<()> {
        if !command_exists("secret-tool") {
            return Err(VaultError::Hardware {
                backend: "secret_service",
                message: "secret-tool not installed".into(),
            });
        }
        let mut encoded = B64.encode(key).into_bytes();
        let res = run_cmd_with_stdin(
            "secret-tool",
            &[
                "store",
                "--label=ApplePasswords-Linux master key",
                "application",
                "icp",
                "type",
                "master-key",
            ],
            &encoded,
        );
        encoded.zeroize();
        res.map(|_| ()).map_err(|e| VaultError::Hardware {
            backend: "secret_service",
            message: format!("secret-tool store failed: {e}"),
        })
    }

    // ── Linux kernel user keyring (@u) backend (direct syscalls!) ───────────

    fn keyring_desc(&self) -> String {
        let canonical = fs::canonicalize(self.paths.config_dir())
            .unwrap_or_else(|_| self.paths.config_dir().to_path_buf());
        let digest = Sha256::digest(canonical.to_string_lossy().as_bytes());
        format!("icp:master-key:{}", hex::encode(&digest[..8]))
    }

    fn read_keyctl(&self) -> Result<Option<LockedKey32>> {
        let desc = self.keyring_desc();
        if let Some(mut bytes) = linux_keyring_read(&desc) {
            let key = parse_key_bytes(&bytes);
            bytes.zeroize();
            if key.is_some() {
                return Ok(key);
            }
        }
        Ok(None)
    }

    fn write_keyctl(&self, key: &[u8; 32]) -> Result<()> {
        let desc = self.keyring_desc();
        linux_keyring_write(&desc, key).map_err(|e| VaultError::Hardware {
            backend: "keyctl",
            message: e,
        })
    }

    // ── 0600 keyfile fallback ───────────────────────────────────────────────

    fn read_keyfile(&self) -> Result<Option<LockedKey32>> {
        let path = self.paths.key_file();
        if !path.exists() {
            return Ok(None);
        }
        let mut raw = fs::read(&path)?;
        let key = parse_key_bytes(&raw);
        raw.zeroize();
        match key {
            Some(k) => Ok(Some(k)),
            None => Err(VaultError::InvalidData(format!(
                "invalid master key format in {}",
                path.display()
            ))),
        }
    }

    fn write_keyfile(&self, key: &[u8; 32]) -> Result<()> {
        write_private_atomic(&self.paths.key_file(), key)
    }
}

// ── Key parsing helper ──────────────────────────────────────────────────────

/// Parse a 32-byte key from raw bytes, base64 (44 chars), or hex (64 chars).
pub fn parse_key_bytes(raw: &[u8]) -> Option<LockedKey32> {
    if raw.len() == 32 {
        return LockedKey32::from_slice(raw);
    }
    let text = std::str::from_utf8(raw).ok()?.trim();
    if let Ok(mut decoded) = B64.decode(text) {
        if decoded.len() == 32 {
            let k = LockedKey32::from_slice(&decoded);
            decoded.zeroize();
            return k;
        }
        decoded.zeroize();
    }
    if text.len() == 64 {
        if let Ok(mut decoded) = hex::decode(text) {
            if decoded.len() == 32 {
                let k = LockedKey32::from_slice(&decoded);
                decoded.zeroize();
                return k;
            }
            decoded.zeroize();
        }
    }
    None
}

// ── Capability probes ───────────────────────────────────────────────────────

pub fn tpm2_device_present() -> bool {
    TPM_DEVICE_PATHS.iter().any(|p| Path::new(p).exists())
}

pub fn tpm2_seal_available() -> bool {
    if FileTpmTransport::open_default().is_ok() {
        return true;
    }
    if command_exists("systemd-creds") {
        // Require a TPM2-bound key (never silently accept a host-only key).
        if run_cmd_with_stdin(
            "systemd-creds",
            &[
                "--no-ask-password",
                "--user",
                "encrypt",
                "--with-key=host+tpm2",
                "--name=icp-probe",
                "-",
                "-",
            ],
            b"probe",
        )
        .is_ok()
        {
            return true;
        }
    }
    command_exists("tpm2_createprimary")
        && command_exists("tpm2_create")
        && command_exists("tpm2_load")
        && command_exists("tpm2_unseal")
}

pub fn sep_seal_available() -> bool {
    SEP_DEVICE_PATHS
        .iter()
        .any(|p| OpenOptions::new().read(true).write(true).open(p).is_ok())
        || find_sep_helper().is_some()
}

pub fn secret_service_available() -> bool {
    command_exists("secret-tool") && std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some()
}

pub fn keyctl_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        // Query user keyring serial with KEYCTL_GET_KEYRING_ID (-4 = KEY_SPEC_USER_KEYRING).
        const KEYCTL_GET_KEYRING_ID: libc::c_long = 0;
        const KEY_SPEC_USER_KEYRING: libc::c_long = -4;
        let rc = unsafe {
            libc::syscall(libc::SYS_keyctl, KEYCTL_GET_KEYRING_ID, KEY_SPEC_USER_KEYRING, 0)
        };
        rc >= 0
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

// ── Linux direct kernel keyring syscalls ────────────────────────────────────

#[cfg(target_os = "linux")]
fn linux_keyring_read(desc: &str) -> Option<Vec<u8>> {
    const KEYCTL_READ: libc::c_long = 11;
    const KEY_SPEC_USER_KEYRING: libc::c_long = -4;

    let key_type = CString::new("user").ok()?;
    let c_desc = CString::new(desc).ok()?;
    let serial = unsafe {
        libc::syscall(
            libc::SYS_request_key,
            key_type.as_ptr(),
            c_desc.as_ptr(),
            std::ptr::null::<libc::c_char>(),
            KEY_SPEC_USER_KEYRING,
        )
    };
    if serial < 0 {
        return None;
    }

    let len = unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            KEYCTL_READ,
            serial,
            std::ptr::null_mut::<libc::c_char>(),
            0usize,
        )
    };
    if len <= 0 || len > 4096 {
        return None;
    }

    let mut buf = vec![0u8; len as usize];
    let got = unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            KEYCTL_READ,
            serial,
            buf.as_mut_ptr(),
            buf.len(),
        )
    };
    if got != len {
        buf.zeroize();
        return None;
    }
    Some(buf)
}

#[cfg(not(target_os = "linux"))]
fn linux_keyring_read(_desc: &str) -> Option<Vec<u8>> {
    None
}

#[cfg(target_os = "linux")]
fn linux_keyring_write(desc: &str, data: &[u8]) -> std::result::Result<(), String> {
    const KEY_SPEC_USER_KEYRING: libc::c_long = -4;
    let key_type = CString::new("user").map_err(|e| e.to_string())?;
    let c_desc = CString::new(desc).map_err(|e| e.to_string())?;
    let rc = unsafe {
        libc::syscall(
            libc::SYS_add_key,
            key_type.as_ptr(),
            c_desc.as_ptr(),
            data.as_ptr(),
            data.len(),
            KEY_SPEC_USER_KEYRING,
        )
    };
    if rc < 0 {
        return Err(format!(
            "add_key failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn linux_keyring_write(_desc: &str, _data: &[u8]) -> std::result::Result<(), String> {
    Err("Linux kernel keyring is only supported on Linux".into())
}

// ── External helper runners (systemd-creds, tpm2-tools, SEP, kernel trusted) ─

fn systemd_creds_encrypt_tpm2(key: &[u8]) -> Result<(Vec<u8>, bool)> {
    if !command_exists("systemd-creds") {
        return Err(VaultError::Hardware {
            backend: "tpm2",
            message: "systemd-creds not installed".into(),
        });
    }
    // User scope only: the system scope needs a polkit authentication, which a
    // background service cannot answer (each attempt counts as a failed login).
    // User-scoped credentials do not accept `tpm2` alone, hence `host+tpm2`.
    let blob = run_cmd_with_stdin(
        "systemd-creds",
        &[
            "--no-ask-password",
            "--user",
            "encrypt",
            "--with-key=host+tpm2",
            "--name=icp-master-key",
            "-",
            "-",
        ],
        key,
    )?;
    Ok((blob, true))
}

fn systemd_creds_decrypt(blob: &[u8], user_scope: bool) -> Result<Vec<u8>> {
    let mut args = vec!["--no-ask-password"];
    if user_scope {
        args.push("--user");
    }
    args.extend(["decrypt", "--name=icp-master-key", "-", "-"]);
    run_cmd_with_stdin("systemd-creds", &args, blob)
}

fn tpm2_tools_seal(key: &[u8]) -> Result<(String, Vec<u8>, Vec<u8>)> {
    if !command_exists("tpm2_createprimary") {
        return Err(VaultError::Hardware {
            backend: "tpm2",
            message: "tpm2-tools not installed".into(),
        });
    }
    let dir = make_temp_dir("icp-tpm2-seal")?;
    let ctx = dir.join("srk.ctx");
    let pub_f = dir.join("seal.pub");
    let priv_f = dir.join("seal.priv");

    let res = (|| -> Result<(String, Vec<u8>, Vec<u8>)> {
        let srk = if run_cmd_capture(
            "tpm2_createprimary",
            &["-C", "o", "-G", "ecc", "-c", ctx.to_str().unwrap_or("")],
        )
        .is_ok()
        {
            "ecc".to_string()
        } else {
            run_cmd_capture(
                "tpm2_createprimary",
                &["-C", "o", "-G", "rsa", "-c", ctx.to_str().unwrap_or("")],
            )?;
            "rsa".to_string()
        };

        run_cmd_with_stdin(
            "tpm2_create",
            &[
                "-C",
                ctx.to_str().unwrap_or(""),
                "-i",
                "-",
                "-u",
                pub_f.to_str().unwrap_or(""),
                "-r",
                priv_f.to_str().unwrap_or(""),
            ],
            key,
        )?;
        Ok((srk, fs::read(&priv_f)?, fs::read(&pub_f)?))
    })();

    let _ = fs::remove_dir_all(&dir);
    res
}

fn tpm2_tools_unseal(srk: &str, priv_blob: &[u8], pub_blob: &[u8]) -> Result<Vec<u8>> {
    let dir = make_temp_dir("icp-tpm2-unseal")?;
    let ctx = dir.join("srk.ctx");
    let obj = dir.join("obj.ctx");
    let pub_f = dir.join("seal.pub");
    let priv_f = dir.join("seal.priv");

    let res = (|| -> Result<Vec<u8>> {
        write_private_atomic(&pub_f, pub_blob)?;
        write_private_atomic(&priv_f, priv_blob)?;

        let alg = if srk.starts_with("rsa") { "rsa" } else { "ecc" };
        run_cmd_capture(
            "tpm2_createprimary",
            &["-C", "o", "-G", alg, "-c", ctx.to_str().unwrap_or("")],
        )?;
        run_cmd_capture(
            "tpm2_load",
            &[
                "-C",
                ctx.to_str().unwrap_or(""),
                "-u",
                pub_f.to_str().unwrap_or(""),
                "-r",
                priv_f.to_str().unwrap_or(""),
                "-c",
                obj.to_str().unwrap_or(""),
            ],
        )?;
        run_cmd_capture("tpm2_unseal", &["-c", obj.to_str().unwrap_or("")])
    })();

    let _ = fs::remove_dir_all(&dir);
    res
}

fn kernel_trusted_unseal(desc: &str, blob_hex: &str) -> Result<Vec<u8>> {
    let load_cmd = format!("load {blob_hex}");
    let out = run_cmd_capture("keyctl", &["add", "trusted", desc, &load_cmd, "@u"])?;
    let id = String::from_utf8_lossy(&out).trim().to_string();
    let mut pipe = run_cmd_capture("keyctl", &["pipe", &id])?;
    let _ = run_cmd_capture("keyctl", &["unlink", &id, "@u"]);
    if pipe.len() >= 32 {
        Ok(pipe[..32].to_vec())
    } else {
        pipe.zeroize();
        Err(VaultError::Hardware {
            backend: "tpm2",
            message: "kernel trusted key returned short payload".into(),
        })
    }
}

fn sep_device_transact(dev_path: &Path, op: u32, payload: &[u8]) -> Result<Vec<u8>> {
    let mut file = OpenOptions::new().read(true).write(true).open(dev_path)?;
    let mut req = Vec::with_capacity(12 + payload.len());
    req.extend_from_slice(SEP_FRAME_MAGIC);
    req.extend_from_slice(&op.to_be_bytes());
    req.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    req.extend_from_slice(payload);
    file.write_all(&req)?;
    file.flush()?;

    let mut hdr = [0u8; 12];
    file.read_exact(&mut hdr)?;
    if &hdr[0..4] != SEP_FRAME_MAGIC {
        return Err(VaultError::Hardware {
            backend: "apple_sep",
            message: "invalid SEP frame magic".into(),
        });
    }
    let status = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    let resp_len = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
    if status != 0 || resp_len > 65_536 {
        return Err(VaultError::Hardware {
            backend: "apple_sep",
            message: format!("SEP returned status {status} (len {resp_len})"),
        });
    }
    let mut resp = vec![0u8; resp_len];
    file.read_exact(&mut resp)?;
    Ok(resp)
}

fn find_sep_helper() -> Option<String> {
    if let Ok(helper) = std::env::var("ICP_SEP_HELPER") {
        if !helper.trim().is_empty() && Path::new(&helper).exists() {
            return Some(helper);
        }
    }
    if command_exists("apple-sep-tool") {
        return Some("apple-sep-tool".into());
    }
    None
}

fn command_exists(name: &str) -> bool {
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return true;
        }
    }
    false
}

fn run_cmd_capture(program: &str, args: &[&str]) -> Result<Vec<u8>> {
    run_cmd_with_stdin(program, args, &[])
}

fn run_cmd_with_stdin(program: &str, args: &[&str], stdin_data: &[u8]) -> Result<Vec<u8>> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(if stdin_data.is_empty() {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    if !stdin_data.is_empty() {
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(stdin_data)?;
        }
    }

    let deadline = Instant::now() + SUBPROCESS_TIMEOUT;
    loop {
        if let Some(status) = child.try_wait()? {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            if let Some(mut out) = child.stdout.take() {
                let _ = out.read_to_end(&mut stdout);
            }
            if let Some(mut err) = child.stderr.take() {
                let _ = err.read_to_end(&mut stderr);
            }
            if status.success() {
                return Ok(stdout);
            }
            return Err(VaultError::Hardware {
                backend: "subprocess",
                message: format!(
                    "{program} exited with {}: {}",
                    status,
                    String::from_utf8_lossy(&stderr).trim()
                ),
            });
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(VaultError::Hardware {
                backend: "subprocess",
                message: format!("{program} timed out"),
            });
        }
        std::thread::sleep(Duration::from_millis(15));
    }
}

fn make_temp_dir(prefix: &str) -> Result<PathBuf> {
    let mut suffix = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut suffix);
    let dir = std::env::temp_dir().join(format!("{prefix}-{}", hex::encode(suffix)));
    crate::hardening::ensure_private_dir(&dir)?;
    Ok(dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// In-memory mock TCG TPM 2.0 device that implements CreatePrimary, Create,
    /// Load, Unseal, and FlushContext on the real binary wire format!
    struct MockTpmDevice {
        next_handle: u32,
        live_handles: HashMap<u32, Vec<u8>>,
        flushed: Vec<u32>,
    }

    impl MockTpmDevice {
        fn new() -> Self {
            Self {
                next_handle: 0x8000_0001,
                live_handles: HashMap::new(),
                flushed: Vec::new(),
            }
        }
    }

    impl TpmTransport for MockTpmDevice {
        fn transact(&mut self, cmd: &[u8]) -> Result<Vec<u8>> {
            assert!(cmd.len() >= 10);
            let _tag = u16::from_be_bytes([cmd[0], cmd[1]]);
            let cc = u32::from_be_bytes([cmd[6], cmd[7], cmd[8], cmd[9]]);
            let body = &cmd[10..];

            let mut resp_body = Vec::new();
            match cc {
                TPM_CC_CREATE_PRIMARY => {
                    let h = self.next_handle;
                    self.next_handle += 1;
                    self.live_handles.insert(h, Vec::new());
                    resp_body.extend_from_slice(&h.to_be_bytes());
                }
                TPM_CC_CREATE => {
                    // parent(4) + authSize(4) + auth(9) = 17 bytes before inSensitive
                    let (sens, _rest) = read_tpm2b(&body[17..])?;
                    let (_user_auth, rest) = read_tpm2b(sens)?;
                    let (secret, _) = read_tpm2b(rest)?;
                    // Wrap secret in a fake sealed blob (XOR with 0xA5)
                    let sealed: Vec<u8> = secret.iter().map(|b| b ^ 0xA5).collect();
                    let pub_blob = b"MOCK_PUB".to_vec();
                    let mut params = Vec::new();
                    write_tpm2b(&mut params, &sealed);
                    write_tpm2b(&mut params, &pub_blob);
                    resp_body.extend_from_slice(&(params.len() as u32).to_be_bytes());
                    resp_body.extend_from_slice(&params);
                }
                TPM_CC_LOAD => {
                    let (sealed, _rest) = read_tpm2b(&body[17..])?;
                    let h = self.next_handle;
                    self.next_handle += 1;
                    self.live_handles.insert(h, sealed.to_vec());
                    resp_body.extend_from_slice(&h.to_be_bytes());
                }
                TPM_CC_UNSEAL => {
                    let obj_h = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                    let sealed = self.live_handles.get(&obj_h).expect("loaded handle");
                    let plain: Vec<u8> = sealed.iter().map(|b| b ^ 0xA5).collect();
                    let mut params = Vec::new();
                    write_tpm2b(&mut params, &plain);
                    resp_body.extend_from_slice(&(params.len() as u32).to_be_bytes());
                    resp_body.extend_from_slice(&params);
                }
                TPM_CC_FLUSH_CONTEXT => {
                    let h = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                    self.live_handles.remove(&h);
                    self.flushed.push(h);
                }
                other => panic!("unexpected TPM CC 0x{other:08x}"),
            }

            let total = (10 + resp_body.len()) as u32;
            let mut resp = Vec::with_capacity(total as usize);
            resp.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
            resp.extend_from_slice(&total.to_be_bytes());
            resp.extend_from_slice(&0u32.to_be_bytes()); // TPM_RC_SUCCESS
            resp.extend_from_slice(&resp_body);
            Ok(resp)
        }
    }

    #[test]
    fn raw_tpm2_seal_unseal_roundtrip_and_flushes_all_handles() {
        let mock = MockTpmDevice::new();
        let mut client = Tpm2RawClient::new(mock);

        let secret = [0x42u8; 32];
        let (srk, priv_blob, pub_blob) = client.seal(&secret).unwrap();
        assert_eq!(srk, "ecc_p256");
        assert!(client.transport.live_handles.is_empty(), "SRK handle leaked");

        let recovered = client.unseal(&srk, &priv_blob, &pub_blob).unwrap();
        assert_eq!(recovered, secret);
        assert!(
            client.transport.live_handles.is_empty(),
            "SRK or sealed handle leaked"
        );
        assert_eq!(client.transport.flushed.len(), 3);
    }

    #[test]
    fn keyfile_roundtrip_and_zero_orphan_guard() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = IcpPaths::from_dir(tmp.path());
        let km = KeyManager::with_backend(paths.clone(), BackendKind::Keyfile);

        // Fresh directory -> creates 32-byte keyfile with 0600 perms.
        let (k1, b1) = km.resolve_master_key(true).unwrap();
        assert_eq!(b1, BackendKind::Keyfile);
        assert!(paths.key_file().exists());

        // Reload after clearing cache -> exact same key.
        km.clear_cache();
        let (k2, b2) = km.resolve_master_key(false).unwrap();
        assert_eq!(b2, BackendKind::Keyfile);
        assert_eq!(k1.as_bytes(), k2.as_bytes());

        // Zero-orphan guard: if key is gone while vault.enc exists, refuse to create a new key!
        fs::remove_file(paths.key_file()).unwrap();
        fs::write(paths.vault_file(), b"encrypted-bytes").unwrap();
        km.clear_cache();
        let err = km.resolve_master_key(true).unwrap_err();
        assert!(
            matches!(err, VaultError::OrphanedEncryptedData(_)),
            "expected OrphanedEncryptedData, got {err:?}"
        );
    }
}
