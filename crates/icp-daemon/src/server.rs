//! Async Tokio Unix-socket RPC server (`icp-orion.sock` / `icp-keychain.sock`)
//! with `SO_PEERCRED` UID verification, exclusive `flock` single-instance guard,
//! idle memory locking, periodic background sync, and full Passwords + Cirrus parity.

mod ecosystem;

use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use icp_client::anisette::AnisetteClient;
use icp_client::gsa::{GsaClient, PetInfo, extract_pet};
use icp_client::icloud::{
    MobileMeLogin, extract_webservices, fetch_account_settings, login_mobileme, plist_to_json,
};
use icp_client::octagon::{OctagonClient, RecoverableBottle, ensure_peer_identity};
use icp_client::ClientError;
use icp_vault::hardening::ensure_private_dir;
use icp_vault::hw_security::KeyManager;
use icp_vault::paths::IcpPaths;
use icp_vault::store::{
    Credential, CredentialStore, DaemonConfig, Passkey, PasskeyStore, Session, VaultIo,
    decode_b64url_flexible, is_wifi_password, now_unix,
};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Mutex;
use zeroize::Zeroize;

use crate::auth::{self, AuthMethod};
use crate::fido2;

const MAX_REQUEST_BYTES: usize = 512 * 1024;

// ── Pending interactive login state (zeroized on Drop) ──────────────────────

struct PendingLogin {
    apple_id: String,
    password: String,
    stage: String, // "needs_2fa" | "needs_passcode"
    factor: String,
    dsid: String,
    idms_token: String,
    pet: String,
    escrow_host: String,
    bottles: Vec<RecoverableBottle>,
    session: Option<Session>,
}

impl Drop for PendingLogin {
    fn drop(&mut self) {
        self.password.zeroize();
        self.idms_token.zeroize();
        self.pet.zeroize();
    }
}

#[derive(Default, Clone, Copy)]
struct VaultCounts {
    passwords: usize,
    totp: usize,
    passkeys: usize,
    wifi: usize,
}

// ── Shared Daemon State ─────────────────────────────────────────────────────

pub struct DaemonState {
    hub: ecosystem::Publisher,
    keys: KeyManager,
    config: DaemonConfig,
    vault: Option<CredentialStore>,
    passkeys: Option<PasskeyStore>,
    counts: VaultCounts,
    unlocked: bool,
    last_activity: Instant,
    syncing: bool,
    last_error: String,
    pending_login: Option<PendingLogin>,
}

impl DaemonState {
    pub fn new(paths: IcpPaths) -> Self {
        let keys = KeyManager::new(paths);
        let io = VaultIo::new(&keys);
        let config = io.load_daemon_config();
        let unlocked = !config.require_auth_on_reveal;

        let mut state = Self {
            keys,
            config,
            vault: None,
            passkeys: None,
            counts: VaultCounts::default(),
            unlocked,
            last_activity: Instant::now(),
            syncing: false,
            last_error: String::new(),
            pending_login: None,
            hub: Default::default(),
        };
        // Prime counts (and in-memory cache if unlocked) on startup without mutating anything.
        state.refresh_counts_from_disk();
        state
    }

    #[cfg(test)]
    pub fn new_with_backend(paths: IcpPaths, backend: icp_vault::hw_security::BackendKind) -> Self {
        let keys = KeyManager::with_backend(paths, backend);
        let io = VaultIo::new(&keys);
        let config = io.load_daemon_config();
        let unlocked = !config.require_auth_on_reveal;

        let mut state = Self {
            keys,
            config,
            vault: None,
            passkeys: None,
            counts: VaultCounts::default(),
            unlocked,
            last_activity: Instant::now(),
            syncing: false,
            last_error: String::new(),
            pending_login: None,
            hub: Default::default(),
        };
        state.refresh_counts_from_disk();
        state
    }

    fn io(&self) -> VaultIo<'_> {
        VaultIo::new(&self.keys)
    }

    fn touch(&mut self) {
        self.last_activity = Instant::now();
    }

    fn refresh_counts_from_disk(&mut self) {
        let io = VaultIo::new(&self.keys);
        if let Ok(v) = io.load_vault() {
            let wifi = v.all().iter().filter(|c| c.is_wifi()).count();
            let passwords = v.len().saturating_sub(wifi);
            let totp = v.all().iter().filter(|c| !c.totp.is_empty()).count();
            self.counts.passwords = passwords;
            self.counts.wifi = wifi;
            self.counts.totp = totp;
            if self.unlocked {
                self.vault = Some(v);
            }
        }
        if let Ok(p) = io.load_passkeys() {
            self.counts.passkeys = p.len();
            if self.unlocked {
                self.passkeys = Some(p);
            }
        }
    }

    fn update_counts_from_stores(&mut self, v: &CredentialStore, p: &PasskeyStore) {
        let wifi = v.all().iter().filter(|c| c.is_wifi()).count();
        self.counts = VaultCounts {
            passwords: v.len().saturating_sub(wifi),
            totp: v.all().iter().filter(|c| !c.totp.is_empty()).count(),
            passkeys: p.len(),
            wifi,
        };
    }

    fn ensure_loaded(&mut self) -> Result<(), String> {
        if self.vault.is_none() {
            let v = self
                .io()
                .load_vault()
                .map_err(|e| format!("failed to load vault: {e}"))?;
            self.vault = Some(v);
        }
        if self.passkeys.is_none() {
            let p = self
                .io()
                .load_passkeys()
                .map_err(|e| format!("failed to load passkeys: {e}"))?;
            self.passkeys = Some(p);
        }
        if let (Some(v), Some(p)) = (self.vault.as_ref(), self.passkeys.as_ref()) {
            let wifi = v.all().iter().filter(|c| c.is_wifi()).count();
            self.counts = VaultCounts {
                passwords: v.len().saturating_sub(wifi),
                totp: v.all().iter().filter(|c| !c.totp.is_empty()).count(),
                passkeys: p.len(),
                wifi,
            };
            self.publish_vault();
        }
        Ok(())
    }

    fn lock_memory(&mut self) {
        self.vault = None;
        self.passkeys = None;
        self.unlocked = !self.config.require_auth_on_reveal;
        if self.config.require_auth_on_reveal {
            self.keys.clear_cache();
        }
        self.publish_vault();
    }

    fn maybe_idle_lock(&mut self) {
        if self.config.require_auth_on_reveal
            && self.unlocked
            && self.config.idle_lock_minutes > 0
            && self.last_activity.elapsed()
                >= Duration::from_secs(u64::from(self.config.idle_lock_minutes) * 60)
        {
            tracing::info!("idle lock timeout reached; clearing decrypted vault from memory");
            self.lock_memory();
        }
    }

    fn status_json(&self) -> Value {
        let io = VaultIo::new(&self.keys);
        let session = io.load_session().ok().flatten();
        let rl = io.load_rate_limit();
        let sec = self.keys.get_security_info();

        let (logged_in, account, joined) = match session.as_ref() {
            Some(s) => (
                s.is_logged_in(),
                s.account_label().to_string(),
                s.is_joined(),
            ),
            None => (false, String::new(), false),
        };

        let login_state = match self.pending_login.as_ref() {
            Some(p) => p.stage.clone(),
            None if logged_in && joined => "ready".to_string(),
            None if logged_in => "needs_join".to_string(),
            None => "idle".to_string(),
        };

        let last_error = if !self.last_error.is_empty() {
            self.last_error.clone()
        } else {
            rl.last_error.clone()
        };

        let caps = auth::probe_capabilities();
        let security_keys: Vec<Value> = self
            .config
            .security_keys
            .iter()
            .map(|k| {
                json!({
                    "id": k.id,
                    "label": k.label,
                    "product_name": k.product_name,
                    "aaguid": k.aaguid,
                    "added_at": k.added_at,
                    "last_used_at": k.last_used_at,
                    "requires_uv": k.requires_uv,
                })
            })
            .collect();
        let fido2_devices: Vec<Value> = caps
            .fido2_devices
            .iter()
            .map(|d| {
                json!({
                    "path": d.path,
                    "name": d.name,
                    "accessible": d.accessible,
                })
            })
            .collect();

        json!({
            "ok": true,
            "version": env!("CARGO_PKG_VERSION"),
            "logged_in": logged_in,
            "account": account,
            "has_saved_password": session.as_ref().is_some_and(|s| s.password.is_some()),
            "joined": joined,
            "syncing": self.syncing,
            "last_sync_ts": rl.last_success as i64,
            "last_error": last_error,
            "password_count": self.counts.passwords,
            "totp_count": self.counts.totp,
            "passkey_count": self.counts.passkeys,
            "wifi_count": self.counts.wifi,
            "locked": self.config.require_auth_on_reveal && !self.unlocked,
            "require_auth": self.config.require_auth_on_reveal,
            "auto_sync_minutes": self.config.auto_sync_minutes,
            "idle_lock_minutes": self.config.idle_lock_minutes,
            "login_state": login_state,
            "security_backend": sec.security_backend,
            "hardware_backed": sec.hardware_backed,
            "tpm_available": sec.tpm_available,
            "sep_available": sec.sep_available,
            "security_detail": sec.security_label,
            "mlock_active": sec.mlock_active,
            "upgrade_available": sec.upgrade_available,
            "touch_id_available": caps.touch_id.available,
            "touch_id_enrolled": caps.touch_id.enrolled,
            "touch_id_detail": caps.touch_id.detail,
            "touch_id_enabled": self.config.touch_id_enabled,
            "security_key_enabled": self.config.security_key_enabled,
            "allow_password_fallback": self.config.allow_password_fallback,
            "security_keys": security_keys,
            "fido2_devices": fido2_devices,
        })
    }
}

// ── Public server entry point ───────────────────────────────────────────────

pub async fn run_server(paths: IcpPaths, custom_socket: Option<PathBuf>) -> Result<(), String> {
    ensure_private_dir(paths.runtime_dir()).map_err(|e| format!("runtime dir: {e}"))?;
    let _ = ensure_private_dir(paths.config_dir());

    // Single-instance guard via exclusive non-blocking flock.
    let lock_path = paths.daemon_lock_file();
    let _lock_file = acquire_single_instance_lock(&lock_path)?;

    let sock_path = custom_socket.unwrap_or_else(|| paths.socket_path());
    if sock_path.exists() {
        let _ = fs::remove_file(&sock_path);
    }

    let listener = UnixListener::bind(&sock_path)
        .map_err(|e| format!("failed to bind {}: {e}", sock_path.display()))?;
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod 0600 on socket: {e}"))?;

    // Maintain secondary symlink `icp-keychain.sock -> icp-orion.sock` when using default path.
    let symlink_path = paths.keychain_socket_path();
    let created_symlink = if sock_path == paths.socket_path() && symlink_path != sock_path {
        let _ = fs::remove_file(&symlink_path);
        std::os::unix::fs::symlink(&sock_path, &symlink_path).is_ok()
    } else {
        false
    };

    let mut daemon = DaemonState::new(paths.clone());
    daemon.start_publishing();
    let state = Arc::new(Mutex::new(daemon));
    tracing::info!(
        "icp-keychaind listening on {} (uid={})",
        sock_path.display(),
        unsafe { libc::geteuid() }
    );

    // Background idle-lock + periodic auto-sync supervisor.
    let bg_state = Arc::clone(&state);
    let bg_handle = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            let should_sync = {
                let mut st = bg_state.lock().await;
                st.maybe_idle_lock();
                if st.syncing || st.config.auto_sync_minutes == 0 {
                    false
                } else {
                    let rl = st.io().load_rate_limit();
                    let due = now_unix() - rl.last_success
                        >= f64::from(st.config.auto_sync_minutes) * 60.0;
                    due && rl.may_sync(false, true, now_unix()).is_ok()
                }
            };
            if should_sync {
                let _ = perform_sync(&bg_state, false, true).await;
            }
        }
    });

    // Main accept loop with graceful SIGTERM/SIGINT shutdown.
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .map_err(|e| format!("sigterm handler: {e}"))?;
    let mut sigint =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
            .map_err(|e| format!("sigint handler: {e}"))?;

    loop {
        tokio::select! {
            _ = sigterm.recv() => {
                tracing::info!("received SIGTERM; shutting down cleanly");
                break;
            }
            _ = sigint.recv() => {
                tracing::info!("received SIGINT; shutting down cleanly");
                break;
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _)) => {
                        let st = Arc::clone(&state);
                        tokio::spawn(async move {
                            handle_connection(stream, st).await;
                        });
                    }
                    Err(e) => {
                        tracing::warn!("accept error: {e}");
                    }
                }
            }
        }
    }

    bg_handle.abort();
    {
        let mut st = state.lock().await;
        st.stop_publishing();
        st.lock_memory();
        st.pending_login = None;
    }
    let _ = fs::remove_file(&sock_path);
    if created_symlink {
        let _ = fs::remove_file(&symlink_path);
    }
    Ok(())
}

fn acquire_single_instance_lock(path: &Path) -> Result<File, String> {
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| format!("cannot open daemon lock {}: {e}", path.display()))?;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        return Err(format!(
            "another icp-keychaind instance already holds {}",
            path.display()
        ));
    }
    Ok(file)
}

async fn handle_connection(stream: UnixStream, state: Arc<Mutex<DaemonState>>) {
    // Strict SO_PEERCRED UID verification before reading any input.
    let expected_uid = unsafe { libc::geteuid() };
    match stream.peer_cred() {
        Ok(cred) if cred.uid() == expected_uid => {}
        Ok(cred) => {
            tracing::warn!(
                "rejected Unix socket peer uid={} (expected {})",
                cred.uid(),
                expected_uid
            );
            return;
        }
        Err(e) => {
            tracing::warn!("failed to inspect SO_PEERCRED: {e}");
            return;
        }
    }

    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();

    loop {
        line.clear();
        let n = match reader.read_line(&mut line).await {
            Ok(n) => n,
            Err(_) => return,
        };
        if n == 0 {
            return;
        }
        if line.len() > MAX_REQUEST_BYTES {
            let _ = write_json(&mut write_half, &err_json("request too large")).await;
            return;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Value>(trimmed) {
            Ok(req) => dispatch(req, &state).await,
            Err(e) => err_json(&format!("invalid JSON request: {e}")),
        };
        if write_json(&mut write_half, &resp).await.is_err() {
            return;
        }
    }
}

async fn write_json(
    w: &mut tokio::net::unix::OwnedWriteHalf,
    val: &Value,
) -> std::io::Result<()> {
    let mut bytes = serde_json::to_vec(val).unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
    bytes.push(b'\n');
    w.write_all(&bytes).await?;
    w.flush().await
}

// ── RPC Dispatcher ──────────────────────────────────────────────────────────

pub async fn dispatch(req: Value, state: &Arc<Mutex<DaemonState>>) -> Value {
    let op = req.get("op").and_then(|v| v.as_str()).unwrap_or("");
    match op {
        "status" => {
            let mut st = state.lock().await;
            st.maybe_idle_lock();
            st.status_json()
        }
        "query" => handle_query(&req, state).await,
        "list_all" => handle_list_all(state).await,
        "list_vault" => handle_list_vault(state).await,
        "totp_codes" => handle_totp_codes(state).await,
        "auth_check" => handle_auth_check(&req, state).await,
        "lock_now" => {
            let mut st = state.lock().await;
            st.lock_memory();
            st.status_json()
        }
        "set_config" => handle_set_config(&req, state).await,
        "sync_now" => {
            let async_mode = req.get("async").and_then(|v| v.as_bool()).unwrap_or(false);
            if async_mode {
                let st_clone = Arc::clone(state);
                tokio::spawn(async move {
                    let _ = perform_sync(&st_clone, true, false).await;
                });
                let st = state.lock().await;
                st.status_json()
            } else {
                match perform_sync(state, true, false).await {
                    Ok(()) => state.lock().await.status_json(),
                    Err(e) => {
                        let mut st = state.lock().await;
                        st.last_error = e.clone();
                        let mut status = st.status_json();
                        if let Some(obj) = status.as_object_mut() {
                            obj.insert("ok".into(), Value::Bool(false));
                            obj.insert("error".into(), Value::String(e));
                        }
                        status
                    }
                }
            }
        }
        "login_start" => handle_login_start(&req, state).await,
        "login_2fa" => handle_login_2fa(&req, state).await,
        "login_passcode" => handle_login_passcode(&req, state).await,
        "login_cancel" => {
            let mut st = state.lock().await;
            st.pending_login = None;
            json!({ "ok": true, "state": "idle" })
        }
        "logout" => handle_logout(state).await,
        "create_password" => handle_create_password(&req, state).await,
        "update_password" => handle_update_password(&req, state).await,
        "delete_password" => handle_delete_password(&req, state).await,
        "create_passkey" => handle_create_passkey(&req, state).await,
        "delete_passkey" => handle_delete_passkey(&req, state).await,
        "passkey_list" => handle_passkey_list(&req, state).await,
        "passkey_sign" => handle_passkey_sign(&req, state).await,
        "upgrade_hw_key" => handle_upgrade_hw_key(state).await,
        "fido2_enroll" => handle_fido2_enroll(&req, state).await,
        "fido2_remove" => handle_fido2_remove(&req, state).await,
        other => err_json(&format!("unknown op {other:?}")),
    }
}

/// App lock: refuses the operation while the vault is locked, whatever the client sends.
async fn locked_response(state: &Arc<Mutex<DaemonState>>) -> Option<Value> {
    let mut st = state.lock().await;
    st.maybe_idle_lock();
    (st.config.require_auth_on_reveal && !st.unlocked).then(auth_required_json)
}

async fn handle_query(req: &Value, state: &Arc<Mutex<DaemonState>>) -> Value {
    if let Some(locked) = locked_response(state).await {
        return locked;
    }
    let domain = req
        .get("domain")
        .or_else(|| req.get("url"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if domain.is_empty() {
        return err_json("missing domain");
    }
    let mut st = state.lock().await;
    st.touch();
    if let Err(e) = st.ensure_loaded() {
        return err_json(&e);
    }
    let creds: Vec<Value> = st
        .vault
        .as_ref()
        .map(|v| {
            v.match_domain(domain)
                .into_iter()
                .map(credential_to_app_json)
                .collect()
        })
        .unwrap_or_default();
    json!({ "ok": true, "credentials": creds })
}

async fn handle_list_all(state: &Arc<Mutex<DaemonState>>) -> Value {
    let mut st = state.lock().await;
    st.maybe_idle_lock();
    if st.config.require_auth_on_reveal && !st.unlocked {
        return auth_required_json();
    }
    st.touch();
    if let Err(e) = st.ensure_loaded() {
        return err_json(&e);
    }
    let creds: Vec<Value> = st
        .vault
        .as_ref()
        .map(|v| {
            v.all()
                .iter()
                .filter(|c| !c.is_wifi())
                .map(credential_to_app_json)
                .collect()
        })
        .unwrap_or_default();
    json!({ "ok": true, "credentials": creds })
}

async fn handle_list_vault(state: &Arc<Mutex<DaemonState>>) -> Value {
    let mut st = state.lock().await;
    st.maybe_idle_lock();
    if st.config.require_auth_on_reveal && !st.unlocked {
        return auth_required_json();
    }
    st.touch();
    if let Err(e) = st.ensure_loaded() {
        return err_json(&e);
    }

    let mut credentials = Vec::new();
    let mut wifi = Vec::new();
    if let Some(v) = st.vault.as_ref() {
        for c in v.all() {
            if is_wifi_password(&c.domain) {
                wifi.push(json!({
                    "ssid": if !c.username.is_empty() { &c.username } else { &c.title },
                    "title": c.title,
                    "password": c.password,
                    "notes": c.notes,
                    "mdat": c.mdat,
                    "group": c.group,
                }));
            } else {
                credentials.push(credential_to_app_json(c));
            }
        }
    }

    let passkeys: Vec<Value> = st
        .passkeys
        .as_ref()
        .map(|pk| pk.all().iter().map(passkey_to_app_json).collect())
        .unwrap_or_default();

    json!({
        "ok": true,
        "credentials": credentials,
        "wifi": wifi,
        "passkeys": passkeys,
    })
}

async fn handle_totp_codes(state: &Arc<Mutex<DaemonState>>) -> Value {
    let mut st = state.lock().await;
    st.maybe_idle_lock();
    if st.config.require_auth_on_reveal && !st.unlocked {
        return auth_required_json();
    }
    st.touch();
    if let Err(e) = st.ensure_loaded() {
        return err_json(&e);
    }
    let mut codes = Vec::new();
    if let Some(v) = st.vault.as_ref() {
        for c in v.all() {
            if let Some(code) = c.generate_totp(None) {
                codes.push(json!({
                    "domain": c.domain,
                    "username": c.username,
                    "verification_code": code.code,
                    "totp_expires": code.expires as i64,
                    "totp_period": code.period as i64,
                }));
            }
        }
    }
    json!({ "ok": true, "codes": codes })
}

async fn handle_auth_check(req: &Value, state: &Arc<Mutex<DaemonState>>) -> Value {
    let reason = req
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or("Unlock iCloud Passwords")
        .to_string();
    let method = AuthMethod::parse(req.get("method").and_then(|v| v.as_str()));
    let mut pin = req
        .get("pin")
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);

    let cfg = {
        let st = state.lock().await;
        st.config.clone()
    };

    if !cfg.require_auth_on_reveal && method == AuthMethod::Auto {
        if let Some(p) = pin.as_mut() {
            p.zeroize();
        }
        let mut st = state.lock().await;
        st.unlocked = true;
        st.publish_vault();
        st.touch();
        return json!({ "ok": true, "authenticated": true, "method_used": "none" });
    }

    let res = tokio::task::spawn_blocking(move || {
        let out = auth::authenticate(method, &reason, &cfg, pin.as_deref());
        if let Some(mut p) = pin {
            p.zeroize();
        }
        out
    })
    .await
    .unwrap_or_else(|e| {
        Err(auth::AuthFailure {
            message: format!("auth task error: {e}"),
            pin_required: false,
        })
    });

    match res {
        Ok(ok) => {
            let mut st = state.lock().await;
            st.unlocked = true;
            st.publish_vault();
            st.touch();
            if let Some(ref key_id) = ok.key_id {
                let now = now_unix() as i64;
                if let Some(entry) = st.config.security_keys.iter_mut().find(|k| &k.id == key_id) {
                    if let Some(sc) = ok.new_sign_count {
                        if sc > entry.sign_count {
                            entry.sign_count = sc;
                        }
                    }
                    entry.last_used_at = now;
                    let _ = st.io().save_daemon_config(&st.config);
                }
            }
            json!({
                "ok": true,
                "authenticated": true,
                "method_used": ok.method_used,
                "key_label": ok.key_label,
            })
        }
        Err(e) => json!({
            "ok": false,
            "authenticated": false,
            "pin_required": e.pin_required,
            "error": e.message,
        }),
    }
}

async fn handle_set_config(req: &Value, state: &Arc<Mutex<DaemonState>>) -> Value {
    let mut st = state.lock().await;
    if st.config.require_auth_on_reveal && !st.unlocked {
        return auth_required_json();
    }
    if let Some(v) = req.get("require_auth").and_then(|v| v.as_bool()) {
        st.config.require_auth_on_reveal = v;
        if !v {
            st.unlocked = true;
            st.publish_vault();
        }
    }
    if let Some(v) = req.get("auto_sync_minutes").and_then(|v| v.as_u64()) {
        st.config.auto_sync_minutes = v as u32;
    }
    if let Some(v) = req.get("idle_lock_minutes").and_then(|v| v.as_u64()) {
        st.config.idle_lock_minutes = v as u32;
    }
    if let Some(v) = req.get("touch_id_enabled").and_then(|v| v.as_bool()) {
        st.config.touch_id_enabled = v;
    }
    if let Some(v) = req.get("security_key_enabled").and_then(|v| v.as_bool()) {
        st.config.security_key_enabled = v;
    }
    if let Some(v) = req.get("allow_password_fallback").and_then(|v| v.as_bool()) {
        st.config.allow_password_fallback = v;
    }
    if let Err(e) = st.io().save_daemon_config(&st.config) {
        return err_json(&format!("failed to save daemon config: {e}"));
    }
    st.status_json()
}

async fn handle_fido2_enroll(req: &Value, state: &Arc<Mutex<DaemonState>>) -> Value {
    {
        let mut st = state.lock().await;
        st.maybe_idle_lock();
        if st.config.require_auth_on_reveal && !st.unlocked {
            return auth_required_json();
        }
    }

    let label = req
        .get("label")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let pin = req
        .get("pin")
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);
    let require_uv = req
        .get("require_uv")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let username = auth::current_username();

    let res = tokio::task::spawn_blocking(move || {
        let out = fido2::enroll_security_key(label.as_deref(), pin.as_deref(), require_uv, &username);
        if let Some(mut p) = pin {
            p.zeroize();
        }
        out
    })
    .await
    .unwrap_or_else(|e| {
        Err(fido2::Fido2Error {
            message: format!("enroll task error: {e}"),
            pin_required: false,
            ctap_status: None,
        })
    });

    match res {
        Ok(key) => {
            let mut st = state.lock().await;
            st.config.security_keys.retain(|k| k.id != key.id);
            st.config.security_keys.push(key.clone());
            st.config.security_key_enabled = true;
            if let Err(e) = st.io().save_daemon_config(&st.config) {
                return err_json(&format!("failed to save enrolled Security Key: {e}"));
            }
            let mut status = st.status_json();
            if let Some(obj) = status.as_object_mut() {
                obj.insert(
                    "enrolled_key".into(),
                    json!({
                        "id": key.id,
                        "label": key.label,
                        "product_name": key.product_name,
                        "requires_uv": key.requires_uv,
                    }),
                );
            }
            status
        }
        Err(e) => json!({
            "ok": false,
            "pin_required": e.pin_required,
            "error": e.message,
        }),
    }
}

async fn handle_fido2_remove(req: &Value, state: &Arc<Mutex<DaemonState>>) -> Value {
    let mut st = state.lock().await;
    st.maybe_idle_lock();
    if st.config.require_auth_on_reveal && !st.unlocked {
        return auth_required_json();
    }
    let id = req
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if id.is_empty() {
        return err_json("missing security key id");
    }
    let before = st.config.security_keys.len();
    st.config.security_keys.retain(|k| k.id != id);
    if st.config.security_keys.len() == before {
        return err_json("security key not found");
    }
    // Safety guard: never leave the user with zero enabled unlock methods.
    if st.config.security_keys.is_empty() && !auth::probe_capabilities().touch_id.enrolled {
        st.config.allow_password_fallback = true;
    }
    if let Err(e) = st.io().save_daemon_config(&st.config) {
        return err_json(&format!("failed to save daemon config: {e}"));
    }
    st.status_json()
}

// ── Sync orchestration ──────────────────────────────────────────────────────

async fn sync_once(
    session: &mut Session,
    device: &icp_vault::store::DeviceIdentity,
    paths: &IcpPaths,
) -> Result<(CredentialStore, PasskeyStore), ClientError> {
    let anisette = AnisetteClient::from_env()?;
    // Refresh account settings / cloudKitToken first if needed.
    if let Ok(settings) = fetch_account_settings(session, device, &anisette).await {
        let ws = extract_webservices(&settings);
        if !ws.is_empty() {
            session.webservices = ws;
        }
        if let Some(tokens) = settings.get("tokens").and_then(|v| v.as_dictionary()) {
            let mut mme_obj = session
                .mme
                .as_ref()
                .and_then(|v| v.as_object())
                .cloned()
                .unwrap_or_default();
            mme_obj.insert("tokens".into(), plist_to_json(&plist::Value::Dictionary(tokens.clone())));
            session.mme = Some(Value::Object(mme_obj));
        }
    }

    let oct = OctagonClient::connect(&mut *session, device, &anisette).await?;
    let km = KeyManager::new(paths.clone());
    let io = VaultIo::new(&km);
    let outcome = oct.sync_and_decrypt(session, &io, true).await?;
    let _ = io.save_session(session);
    Ok((outcome.credentials, outcome.passkeys))
}

pub async fn perform_sync(
    state: &Arc<Mutex<DaemonState>>,
    force: bool,
    background: bool,
) -> Result<(), String> {
    let (paths, mut session, device) = {
        let mut st = state.lock().await;
        if st.syncing {
            return Err("sync already in progress".into());
        }
        let io = st.io();
        let mut rl = io.load_rate_limit();
        if let Err(reason) = rl.may_sync(force, background, now_unix()) {
            return Err(reason);
        }
        let session = io
            .load_session()
            .map_err(|e| format!("failed to load session: {e}"))?
            .ok_or_else(|| "not signed in to iCloud".to_string())?;
        if !session.is_joined() {
            return Err("device has not joined Octagon yet".into());
        }
        let device = io
            .load_or_create_device()
            .map_err(|e| format!("failed to load device: {e}"))?;

        rl.record_attempt(now_unix());
        let _ = io.save_rate_limit(&rl);
        st.syncing = true;
        st.last_error.clear();
        (st.keys.paths().clone(), session, device)
    };

    let sync_result: Result<(Session, CredentialStore, PasskeyStore), ClientError> = async {
        let mut result = sync_once(&mut session, &device, &paths).await;
        if let Err(e) = &result
            && e.is_auth_error()
            && renew_tokens(&mut session, &device, &paths).await
        {
            result = sync_once(&mut session, &device, &paths).await;
        }
        let (credentials, passkeys) = result?;
        Ok((session, credentials, passkeys))
    }
    .await;

    let mut st = state.lock().await;
    st.syncing = false;
    let mut rl = st.io().load_rate_limit();
    match sync_result {
        Ok((session, creds, pkeys)) => {
            rl.record_success(now_unix());
            let _ = st.io().save_rate_limit(&rl);
            st.update_counts_from_stores(&creds, &pkeys);
            st.publish_account(Some(&session), rl.last_success);
            if st.unlocked {
                st.vault = Some(creds);
                st.passkeys = Some(pkeys);
            }
            st.last_error.clear();
            Ok(())
        }
        Err(e) => {
            let msg = e.to_string();
            rl.record_failure(&msg, e.is_auth_error(), e.retry_after(), now_unix());
            let _ = st.io().save_rate_limit(&rl);
            st.last_error = msg.clone();
            Err(msg)
        }
    }
}

// ── Interactive Login / 2FA / Escrow Join / Logout ──────────────────────────

/// True when Apple refused the credentials themselves, not a network or service fault.
fn is_password_rejection(e: &ClientError) -> bool {
    matches!(e, ClientError::Gsa(m) if m.contains("complete failed"))
}

async fn forget_saved_password(state: &Arc<Mutex<DaemonState>>) {
    let st = state.lock().await;
    let io = st.io();
    if let Ok(Some(mut session)) = io.load_session() {
        session.password = None;
        let _ = io.save_session(&session);
    }
}

async fn handle_login_start(req: &Value, state: &Arc<Mutex<DaemonState>>) -> Value {
    let mut apple_id = req
        .get("apple_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let mut password = req
        .get("password")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut used_saved = false;
    if password.is_empty() {
        let session = state.lock().await.io().load_session().ok().flatten();
        if let Some(s) = session
            && let Some(saved) = s.password
            && (apple_id.is_empty() || apple_id.eq_ignore_ascii_case(&s.username))
        {
            apple_id = s.username;
            password = saved;
            used_saved = true;
        }
    }
    if apple_id.is_empty() || password.is_empty() {
        return json!({ "ok": false, "state": "error", "error": "Apple ID and password are required" });
    }

    let (paths, device) = {
        let st = state.lock().await;
        match st.io().load_or_create_device() {
            Ok(d) => (st.keys.paths().clone(), d),
            Err(e) => return json!({ "ok": false, "state": "error", "error": e.to_string() }),
        }
    };

    let anisette = match AnisetteClient::from_env() {
        Ok(a) => a,
        Err(e) => return json!({ "ok": false, "state": "error", "error": e.to_string() }),
    };
    let gsa = GsaClient::new(&device, &anisette);

    match gsa.authenticate_or_2fa(&apple_id, &password).await {
        Err(ClientError::TwoFactorRequired {
            factor,
            dsid,
            idms_token,
            code_already_sent,
        }) => {
            if !code_already_sent {
                let trig = if factor == "sms" {
                    gsa.trigger_sms_factor(&dsid, &idms_token, 1).await
                } else {
                    gsa.trigger_trusted_factor(&dsid, &idms_token).await
                };
                if let Err(e) = trig {
                    return json!({ "ok": false, "state": "error", "error": e.to_string() });
                }
            }
            let mut st = state.lock().await;
            st.pending_login = Some(PendingLogin {
                apple_id,
                password,
                stage: "needs_2fa".into(),
                factor: factor.clone(),
                dsid,
                idms_token,
                pet: String::new(),
                escrow_host: String::new(),
                bottles: Vec::new(),
                session: None,
            });
            json!({
                "ok": true,
                "state": "needs_2fa",
                "factor": factor,
                "message": "Enter the 6-digit verification code sent to your Apple devices.",
            })
        }
        Ok(res) => finish_post_gsa(&apple_id, &password, &res.spd, &paths, &device, &anisette, state).await,
        Err(e) => {
            // Never replay a password Apple refused: repeated failures lock the account.
            if used_saved && is_password_rejection(&e) {
                forget_saved_password(state).await;
            }
            json!({ "ok": false, "state": "error", "error": e.to_string() })
        }
    }
}

async fn handle_login_2fa(req: &Value, state: &Arc<Mutex<DaemonState>>) -> Value {
    let code = req
        .get("code")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if code.is_empty() {
        return json!({ "ok": false, "state": "needs_2fa", "error": "Enter the 6-digit code" });
    }

    let (paths, device, apple_id, password, factor, dsid, idms_token) = {
        let st = state.lock().await;
        let Some(p) = st.pending_login.as_ref() else {
            return json!({ "ok": false, "state": "error", "error": "No sign-in in progress" });
        };
        let device = match st.io().load_or_create_device() {
            Ok(d) => d,
            Err(e) => return json!({ "ok": false, "state": "error", "error": e.to_string() }),
        };
        (
            st.keys.paths().clone(),
            device,
            p.apple_id.clone(),
            p.password.clone(),
            p.factor.clone(),
            p.dsid.clone(),
            p.idms_token.clone(),
        )
    };

    let anisette = match AnisetteClient::from_env() {
        Ok(a) => a,
        Err(e) => return json!({ "ok": false, "state": "error", "error": e.to_string() }),
    };
    let gsa = GsaClient::new(&device, &anisette);

    let submit_res = if factor == "sms" {
        gsa.submit_sms_factor(&code, &dsid, &idms_token, 1).await
    } else {
        gsa.submit_trusted_factor(&code, &dsid, &idms_token).await
    };
    if let Err(e) = submit_res {
        return json!({ "ok": false, "state": "needs_2fa", "error": e.to_string() });
    }

    match gsa.authenticate(&apple_id, &password, "re-auth after 2FA").await {
        Ok(res) => finish_post_gsa(&apple_id, &password, &res.spd, &paths, &device, &anisette, state).await,
        Err(e) => json!({ "ok": false, "state": "error", "error": e.to_string() }),
    }
}

fn apply_tokens(session: &mut Session, pet_info: &PetInfo, mm: &MobileMeLogin) {
    session.dsid = pet_info.dsid.clone();
    session.dsid_numeric = Some(Value::String(mm.dsid.clone()));
    session.pet = pet_info.pet.clone();
    session.pet_expiry = pet_info.expiry_ms.map(|m| m as f64);
    session.logged_in_at = Some(now_unix());

    let mut mme_map = Map::new();
    mme_map.insert("dsid".into(), Value::String(mm.dsid.clone()));
    mme_map.insert("mmeAuthToken".into(), Value::String(mm.mme_auth_token.clone()));
    if let Some(tokens) = mm.service_data.get("tokens") {
        mme_map.insert("tokens".into(), plist_to_json(tokens));
    }
    session.mme = Some(Value::Object(mme_map));
}

/// Renew expired tokens with the stored password. Returns false when the user has to act.
async fn renew_tokens(
    session: &mut Session,
    device: &icp_vault::store::DeviceIdentity,
    paths: &IcpPaths,
) -> bool {
    let Some(password) = session.password.clone() else {
        return false;
    };
    let Ok(anisette) = AnisetteClient::from_env() else {
        return false;
    };
    let gsa = GsaClient::new(device, &anisette);
    let res = match gsa.authenticate_or_2fa(&session.username, &password).await {
        Ok(res) => res,
        Err(e) => {
            if is_password_rejection(&e) {
                session.password = None;
                let _ = VaultIo::new(&KeyManager::new(paths.clone())).save_session(session);
            }
            tracing::warn!("automatic sign-in failed: {e}");
            return false;
        }
    };
    let Ok(pet_info) = extract_pet(&res.spd) else {
        return false;
    };
    let Ok(mm) = login_mobileme(
        &session.username,
        &pet_info.pet,
        &pet_info.dsid,
        &device.device_id,
        device,
        &anisette,
    )
    .await
    else {
        return false;
    };
    apply_tokens(session, &pet_info, &mm);
    VaultIo::new(&KeyManager::new(paths.clone()))
        .save_session(session)
        .is_ok()
}

async fn finish_post_gsa(
    apple_id: &str,
    password: &str,
    spd: &plist::Dictionary,
    paths: &IcpPaths,
    device: &icp_vault::store::DeviceIdentity,
    anisette: &AnisetteClient,
    state: &Arc<Mutex<DaemonState>>,
) -> Value {
    let pet_info = match extract_pet(spd) {
        Ok(p) => p,
        Err(e) => return json!({ "ok": false, "state": "error", "error": e.to_string() }),
    };
    let mm = match login_mobileme(
        apple_id,
        &pet_info.pet,
        &pet_info.dsid,
        &device.device_id,
        device,
        anisette,
    )
    .await
    {
        Ok(m) => m,
        Err(e) => return json!({ "ok": false, "state": "error", "error": e.to_string() }),
    };

    let km = KeyManager::new(paths.clone());
    let io = VaultIo::new(&km);
    let mut session = io.load_session().ok().flatten().unwrap_or_default();
    session.username = apple_id.to_string();
    session.password = Some(password.to_string());
    apply_tokens(&mut session, &pet_info, &mm);

    if let Ok(settings) = fetch_account_settings(&session, device, anisette).await {
        session.webservices = extract_webservices(&settings);
    }
    if let Err(e) = ensure_peer_identity(&mut session, device) {
        return json!({ "ok": false, "state": "error", "error": e.to_string() });
    }
    let _ = io.save_session(&session);
    let mut rl = io.load_rate_limit();
    rl.clear_login_block();
    let _ = io.save_rate_limit(&rl);

    state
        .lock()
        .await
        .publish_account(Some(&session), rl.last_success);
    if session.is_joined() {
        let mut st = state.lock().await;
        st.pending_login = None;
        drop(st);
        let _ = perform_sync(state, true, false).await;
        let st = state.lock().await;
        return json!({
            "ok": true,
            "state": "done",
            "password_count": st.counts.passwords,
            "message": "Signed in to iCloud Keychain.",
        });
    }

    // List recoverable escrow bottles so user can pick device & enter passcode.
    let escrow_host = session
        .webservices
        .get("escrowproxy")
        .or_else(|| session.webservices.get("keychainsync"))
        .and_then(|v| v.get("escrowProxyUrl").or_else(|| v.get("url")))
        .and_then(|v| v.as_str())
        .unwrap_or("https://escrowproxy.icloud.com")
        .to_string();

    let oct = match OctagonClient::connect(&mut session, device, anisette).await {
        Ok(o) => o,
        Err(e) => return json!({ "ok": false, "state": "error", "error": e.to_string() }),
    };
    let _ = io.save_session(&session);

    let bottles = match oct
        .list_recoverable_bottles(&escrow_host, apple_id, &pet_info.pet)
        .await
    {
        Ok(b) => b,
        Err(e) => return json!({ "ok": false, "state": "error", "error": e.to_string() }),
    };

    let bottle_list: Vec<Value> = bottles
        .iter()
        .enumerate()
        .map(|(i, b)| {
            let label = b
                .meta
                .get("ClientMetadata")
                .and_then(|v| v.as_dictionary())
                .and_then(|d| d.get("device_name").or_else(|| d.get("device_model")))
                .and_then(|v| v.as_string())
                .or_else(|| b.meta.get("serial").and_then(|v| v.as_string()))
                .unwrap_or(&b.id);
            json!({ "index": i, "label": label })
        })
        .collect();

    let mut st = state.lock().await;
    st.pending_login = Some(PendingLogin {
        apple_id: apple_id.to_string(),
        password: password.to_string(),
        stage: "needs_passcode".into(),
        factor: String::new(),
        dsid: pet_info.dsid,
        idms_token: String::new(),
        pet: pet_info.pet,
        escrow_host,
        bottles,
        session: Some(session),
    });

    json!({
        "ok": true,
        "state": "needs_passcode",
        "bottles": bottle_list,
        "message": "Enter the device passcode for a trusted Apple device (uses 1 of 10 escrow attempts).",
    })
}

/// Turn the raw escrow failure into something a person can act on.
fn describe_join_error(detail: &str) -> String {
    if !detail.contains("escrowproxy/recover HTTP") {
        return detail.to_string();
    }
    let code = detail
        .split_once("\"status\": String(\"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(code, _)| format!(" (code {code})"))
        .unwrap_or_default();
    format!(
        "Apple refused the recovery{code}. The passcode may be wrong, or Apple's service failed. \
         Do not retry repeatedly: the device record is destroyed after 10 failed attempts."
    )
}

async fn handle_login_passcode(req: &Value, state: &Arc<Mutex<DaemonState>>) -> Value {
    let passcode = req
        .get("passcode")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let bottle_index = req
        .get("bottle_index")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;
    let confirm = req
        .get("confirm_irreversible")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    if passcode.is_empty() {
        return json!({ "ok": false, "state": "needs_passcode", "error": "Passcode is required" });
    }
    if !confirm {
        return json!({
            "ok": false,
            "state": "needs_passcode",
            "error": "confirm_irreversible=true is required before spending an escrow attempt",
        });
    }

    let (paths, device, apple_id, password, mut pet, escrow_host, chosen, mut session) = {
        let st = state.lock().await;
        let Some(p) = st.pending_login.as_ref() else {
            return json!({ "ok": false, "state": "error", "error": "No pending escrow join" });
        };
        let device = match st.io().load_or_create_device() {
            Ok(d) => d,
            Err(e) => return json!({ "ok": false, "state": "error", "error": e.to_string() }),
        };
        let chosen = p
            .bottles
            .get(bottle_index)
            .map(|b| (b.id.clone(), b.otbottle.clone()));
        let sess = match p.session.clone() {
            Some(s) => s,
            None => return json!({ "ok": false, "state": "error", "error": "Missing pending session" }),
        };
        (
            st.keys.paths().clone(),
            device,
            p.apple_id.clone(),
            p.password.clone(),
            p.pet.clone(),
            p.escrow_host.clone(),
            chosen,
            sess,
        )
    };

    let anisette = match AnisetteClient::from_env() {
        Ok(a) => a,
        Err(e) => return json!({ "ok": false, "state": "error", "error": e.to_string() }),
    };

    // Mint a fresh GSA PET right before the irreversible escrow call so it cannot
    // expire while the user is picking a device and entering its passcode.
    if !password.is_empty() {
        let gsa = GsaClient::new(&device, &anisette);
        if let Ok(res) = gsa.authenticate(&apple_id, &password, "escrow re-auth").await
            && let Ok(fresh_pet) = extract_pet(&res.spd)
        {
            pet = fresh_pet.pet;
        }
    }

    let oct = match OctagonClient::connect(&mut session, &device, &anisette).await {
        Ok(o) => o,
        Err(e) => return json!({ "ok": false, "state": "error", "error": e.to_string() }),
    };

    let join_res = oct
        .join_via_escrow(
            &mut session,
            &escrow_host,
            &apple_id,
            &pet,
            passcode.as_bytes(),
            chosen,
            true,
        )
        .await;
    if let Err(e) = join_res {
        let detail = e.to_string();
        tracing::warn!("keychain join failed: {detail}");
        return json!({ "ok": false, "state": "needs_passcode", "error": describe_join_error(&detail) });
    }

    let km = KeyManager::new(paths.clone());
    let io = VaultIo::new(&km);
    if let Err(e) = io.save_session(&session) {
        return json!({ "ok": false, "state": "error", "error": e.to_string() });
    }
    state.lock().await.publish_account(Some(&session), 0.0);
    let outcome = oct.sync_and_decrypt(&mut session, &io, true).await;
    let _ = io.save_session(&session);

    let mut st = state.lock().await;
    st.pending_login = None;
    match outcome {
        Ok(out) => {
            st.update_counts_from_stores(&out.credentials, &out.passkeys);
            st.publish_account(Some(&session), now_unix());
            if st.unlocked {
                st.vault = Some(out.credentials);
                st.passkeys = Some(out.passkeys);
            }
            json!({
                "ok": true,
                "state": "done",
                "password_count": st.counts.passwords,
                "message": "Joined iCloud Keychain and synced vault.",
            })
        }
        Err(e) => json!({ "ok": false, "state": "error", "error": e.to_string() }),
    }
}

async fn handle_logout(state: &Arc<Mutex<DaemonState>>) -> Value {
    let mut st = state.lock().await;
    let _ = st.io().clear_session();
    let _ = st.io().clear_vault();
    let _ = st.io().clear_passkeys();
    st.vault = None;
    st.passkeys = None;
    st.counts = VaultCounts::default();
    st.publish_account(None, 0.0);
    st.pending_login = None;
    st.last_error.clear();
    st.status_json()
}

// ── Guarded iCloud Write Operations ─────────────────────────────────────────

async fn handle_create_password(req: &Value, state: &Arc<Mutex<DaemonState>>) -> Value {
    if let Some(locked) = locked_response(state).await {
        return locked;
    }
    let domain = req.get("domain").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let username = req.get("username").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let password = req.get("password").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let title = req
        .get("title")
        .or_else(|| req.get("label"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let comment = req
        .get("notes")
        .or_else(|| req.get("comment"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    if domain.is_empty() || password.is_empty() {
        return err_json("domain and password are required");
    }

    if req
        .get("require_unlocked")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        let mut st = state.lock().await;
        st.maybe_idle_lock();
        if st.config.require_auth_on_reveal && !st.unlocked {
            return auth_required_json();
        }
    }

    let (paths, mut session, device) = match load_write_context(state).await {
        Ok(ctx) => ctx,
        Err(e) => return err_json(&e),
    };

    let anisette = match AnisetteClient::from_env() {
        Ok(a) => a,
        Err(e) => return err_json(&e.to_string()),
    };
    let oct = match OctagonClient::connect(&mut session, &device, &anisette).await {
        Ok(o) => o,
        Err(e) => return err_json(&e.to_string()),
    };
    let saved = match oct
        .create_password_item(
            &session,
            &domain,
            &username,
            &password,
            title.as_deref(),
            &comment,
            "Passwords",
        )
        .await
    {
        Ok(s) => s,
        Err(e) => return err_json(&e.to_string()),
    };

    let new_cred = Credential {
        domain: saved.domain.clone(),
        username: saved.username.clone(),
        password,
        title: saved.title.clone(),
        mdat: saved.mdat,
        notes: comment,
        last_used: saved.mdat,
        totp: String::new(),
        group: String::new(),
        record_uuid: saved.uuid.clone(),
        etag: saved.etag.clone(),
    };

    let km = KeyManager::new(paths);
    let io = VaultIo::new(&km);
    if let Ok(mut store) = io.load_vault() {
        store.upsert_by_uuid(new_cred.clone());
        let _ = io.save_vault(&store);
        let mut st = state.lock().await;
        let pk_store = st.passkeys.clone().unwrap_or_default();
        st.update_counts_from_stores(&store, &pk_store);
        st.publish_vault();
        if st.unlocked {
            st.vault = Some(store);
        }
    }

    json!({
        "ok": true,
        "uuid": saved.uuid,
        "etag": saved.etag,
        "credential": credential_to_app_json(&new_cred),
    })
}

async fn handle_update_password(req: &Value, state: &Arc<Mutex<DaemonState>>) -> Value {
    if let Some(locked) = locked_response(state).await {
        return locked;
    }
    let uuid = req.get("uuid").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let expected_etag = req
        .get("expected_etag")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if uuid.is_empty() || expected_etag.is_empty() {
        return err_json("uuid and expected_etag are required");
    }

    let domain = req.get("domain").and_then(|v| v.as_str()).map(str::to_string);
    let username = req.get("username").and_then(|v| v.as_str()).map(str::to_string);
    let password = req.get("password").and_then(|v| v.as_str()).map(str::to_string);
    let title = req
        .get("title")
        .or_else(|| req.get("label"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let comment = req
        .get("notes")
        .or_else(|| req.get("comment"))
        .and_then(|v| v.as_str())
        .map(str::to_string);

    if req
        .get("require_unlocked")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        let mut st = state.lock().await;
        st.maybe_idle_lock();
        if st.config.require_auth_on_reveal && !st.unlocked {
            return auth_required_json();
        }
    }

    let (paths, mut session, device) = match load_write_context(state).await {
        Ok(ctx) => ctx,
        Err(e) => return err_json(&e),
    };
    let anisette = match AnisetteClient::from_env() {
        Ok(a) => a,
        Err(e) => return err_json(&e.to_string()),
    };
    let oct = match OctagonClient::connect(&mut session, &device, &anisette).await {
        Ok(o) => o,
        Err(e) => return err_json(&e.to_string()),
    };

    let saved = match oct
        .update_password_item(
            &session,
            &uuid,
            &expected_etag,
            domain.as_deref(),
            username.as_deref(),
            password.as_deref(),
            title.as_deref(),
            comment.as_deref(),
            "Passwords",
        )
        .await
    {
        Ok(s) => s,
        Err(e) => return err_json(&e.to_string()),
    };

    let km = KeyManager::new(paths);
    let io = VaultIo::new(&km);
    let mut updated_cred = Credential {
        domain: saved.domain.clone(),
        username: saved.username.clone(),
        password: password.clone().unwrap_or_default(),
        title: saved.title.clone(),
        mdat: saved.mdat,
        notes: comment.clone().unwrap_or_default(),
        last_used: saved.mdat,
        totp: String::new(),
        group: String::new(),
        record_uuid: saved.uuid.clone(),
        etag: saved.etag.clone(),
    };

    if let Ok(mut store) = io.load_vault() {
        if let Some(prev) = store.all().iter().find(|c| c.record_uuid == uuid) {
            if password.is_none() {
                updated_cred.password = prev.password.clone();
            }
            if comment.is_none() {
                updated_cred.notes = prev.notes.clone();
            }
            updated_cred.totp = prev.totp.clone();
            updated_cred.group = prev.group.clone();
        }
        store.upsert_by_uuid(updated_cred.clone());
        let _ = io.save_vault(&store);
        let mut st = state.lock().await;
        let pk_store = st.passkeys.clone().unwrap_or_default();
        st.update_counts_from_stores(&store, &pk_store);
        st.publish_vault();
        if st.unlocked {
            st.vault = Some(store);
        }
    }

    json!({
        "ok": true,
        "uuid": saved.uuid,
        "etag": saved.etag,
        "credential": credential_to_app_json(&updated_cred),
    })
}

async fn handle_delete_password(req: &Value, state: &Arc<Mutex<DaemonState>>) -> Value {
    if let Some(locked) = locked_response(state).await {
        return locked;
    }
    let uuid = req.get("uuid").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let expected_domain = req
        .get("expected_domain")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if uuid.is_empty() {
        return err_json("uuid is required");
    }

    let (paths, mut session, device) = match load_write_context(state).await {
        Ok(ctx) => ctx,
        Err(e) => return err_json(&e),
    };
    let anisette = match AnisetteClient::from_env() {
        Ok(a) => a,
        Err(e) => return err_json(&e.to_string()),
    };
    let oct = match OctagonClient::connect(&mut session, &device, &anisette).await {
        Ok(o) => o,
        Err(e) => return err_json(&e.to_string()),
    };

    if let Err(e) = oct
        .delete_password_item(&session, &uuid, expected_domain.as_deref(), "Passwords")
        .await
    {
        return err_json(&e.to_string());
    }

    let km = KeyManager::new(paths);
    let io = VaultIo::new(&km);
    if let Ok(mut store) = io.load_vault() {
        store.remove_by_uuid(&uuid);
        let _ = io.save_vault(&store);
        let mut st = state.lock().await;
        let pk_store = st.passkeys.clone().unwrap_or_default();
        st.update_counts_from_stores(&store, &pk_store);
        st.publish_vault();
        if st.unlocked {
            st.vault = Some(store);
        }
    }
    json!({ "ok": true, "uuid": uuid })
}

async fn handle_create_passkey(req: &Value, state: &Arc<Mutex<DaemonState>>) -> Value {
    if let Some(locked) = locked_response(state).await {
        return locked;
    }
    let rp_id = req
        .get("rp_id")
        .or_else(|| req.get("rpId"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let user_handle_b64 = req
        .get("user_handle")
        .or_else(|| req.get("userHandle"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let user_name = req
        .get("user_name")
        .or_else(|| req.get("userName"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let display_name = req
        .get("display_name")
        .or_else(|| req.get("displayName"))
        .and_then(|v| v.as_str())
        .map(str::to_string);

    let user_handle = match decode_b64url_flexible(user_handle_b64) {
        Ok(b) if !b.is_empty() && b.len() <= 64 => b,
        _ => return err_json("valid base64url user_handle (1..=64 bytes) is required"),
    };
    if rp_id.is_empty() {
        return err_json("rp_id is required");
    }

    if req
        .get("require_unlocked")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        let mut st = state.lock().await;
        st.maybe_idle_lock();
        if st.config.require_auth_on_reveal && !st.unlocked {
            return auth_required_json();
        }
    }

    let (paths, mut session, device) = match load_write_context(state).await {
        Ok(ctx) => ctx,
        Err(e) => return err_json(&e),
    };
    let anisette = match AnisetteClient::from_env() {
        Ok(a) => a,
        Err(e) => return err_json(&e.to_string()),
    };
    let oct = match OctagonClient::connect(&mut session, &device, &anisette).await {
        Ok(o) => o,
        Err(e) => return err_json(&e.to_string()),
    };

    let saved = match oct
        .create_passkey_item(
            &session,
            &rp_id,
            &user_handle,
            &user_name,
            display_name.as_deref(),
            "Passwords",
        )
        .await
    {
        Ok(s) => s,
        Err(e) => return err_json(&e.to_string()),
    };

    let km = KeyManager::new(paths);
    let io = VaultIo::new(&km);
    if let Ok(mut pks) = io.load_passkeys() {
        pks.upsert(saved.passkey.clone());
        let _ = io.save_passkeys(&pks);
        let mut st = state.lock().await;
        st.counts.passkeys = pks.len();
        st.publish_vault();
        if st.unlocked {
            st.passkeys = Some(pks);
        }
    }

    json!({
        "ok": true,
        "uuid": saved.uuid,
        "etag": saved.etag,
        "passkey": passkey_to_app_json(&saved.passkey),
        "registration": saved.registration,
    })
}

async fn handle_delete_passkey(req: &Value, state: &Arc<Mutex<DaemonState>>) -> Value {
    if let Some(locked) = locked_response(state).await {
        return locked;
    }
    let uuid = req.get("uuid").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let expected_rp_id = req
        .get("expected_rp_id")
        .or_else(|| req.get("expectedRpId"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if uuid.is_empty() {
        return err_json("uuid is required");
    }

    let (paths, mut session, device) = match load_write_context(state).await {
        Ok(ctx) => ctx,
        Err(e) => return err_json(&e),
    };
    let anisette = match AnisetteClient::from_env() {
        Ok(a) => a,
        Err(e) => return err_json(&e.to_string()),
    };
    let oct = match OctagonClient::connect(&mut session, &device, &anisette).await {
        Ok(o) => o,
        Err(e) => return err_json(&e.to_string()),
    };

    if let Err(e) = oct
        .delete_passkey_item(&session, &uuid, expected_rp_id.as_deref(), "Passwords")
        .await
    {
        return err_json(&e.to_string());
    }

    let km = KeyManager::new(paths);
    let io = VaultIo::new(&km);
    if let Ok(mut pks) = io.load_passkeys() {
        pks.remove_by_uuid(&uuid);
        let _ = io.save_passkeys(&pks);
        let mut st = state.lock().await;
        st.counts.passkeys = pks.len();
        st.publish_vault();
        if st.unlocked {
            st.passkeys = Some(pks);
        }
    }
    json!({ "ok": true, "uuid": uuid })
}

// ── Native Passkey RPCs & Hardware Key Upgrade ──────────────────────────────

async fn handle_passkey_list(req: &Value, state: &Arc<Mutex<DaemonState>>) -> Value {
    if let Some(locked) = locked_response(state).await {
        return locked;
    }
    let mut st = state.lock().await;
    st.maybe_idle_lock();
    if req
        .get("require_unlocked")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        && st.config.require_auth_on_reveal
        && !st.unlocked
    {
        return auth_required_json();
    }
    st.touch();
    if let Err(e) = st.ensure_loaded() {
        return err_json(&e);
    }
    let rp_id = req
        .get("rp_id")
        .or_else(|| req.get("rpId"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let list: Vec<Value> = match st.passkeys.as_ref() {
        Some(store) if !rp_id.is_empty() => store
            .match_rp_id(rp_id)
            .into_iter()
            .map(Passkey::public_dict)
            .collect(),
        Some(store) => store.all().iter().map(Passkey::public_dict).collect(),
        None => Vec::new(),
    };
    json!({ "ok": true, "passkeys": list })
}

async fn handle_passkey_sign(req: &Value, state: &Arc<Mutex<DaemonState>>) -> Value {
    if let Some(locked) = locked_response(state).await {
        return locked;
    }
    let rp_id = req
        .get("rp_id")
        .or_else(|| req.get("rpId"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let cred_b64 = req
        .get("credential_id")
        .or_else(|| req.get("credentialId"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let client_data_bytes = if let Some(b64) = req
        .get("client_data_b64")
        .or_else(|| req.get("clientDataJsonB64"))
        .and_then(|v| v.as_str())
    {
        match decode_b64url_flexible(b64) {
            Ok(b) => b,
            Err(e) => return err_json(&e.to_string()),
        }
    } else if let Some(raw) = req
        .get("client_data_json")
        .or_else(|| req.get("clientDataJSON"))
        .and_then(|v| v.as_str())
    {
        raw.as_bytes().to_vec()
    } else {
        return err_json("client_data_json or client_data_b64 is required");
    };

    let cred_id = match decode_b64url_flexible(cred_b64) {
        Ok(b) if !b.is_empty() => b,
        _ => return err_json("valid credential_id is required"),
    };

    // Validate clientDataJSON is UTF-8 JSON with type == "webauthn.get".
    let cd_val: Value = match serde_json::from_slice(&client_data_bytes) {
        Ok(v) => v,
        Err(_) => return err_json("clientDataJSON must be valid UTF-8 JSON"),
    };
    if cd_val.get("type").and_then(|v| v.as_str()) != Some("webauthn.get") {
        return err_json("clientDataJSON type must be webauthn.get");
    }

    let mut st = state.lock().await;
    st.maybe_idle_lock();
    if req
        .get("require_unlocked")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        && st.config.require_auth_on_reveal
        && !st.unlocked
    {
        return auth_required_json();
    }
    st.touch();
    if let Err(e) = st.ensure_loaded() {
        return err_json(&e);
    }
    let Some(pk) = st.passkeys.as_ref().and_then(|s| s.get(rp_id, &cred_id)) else {
        return err_json("passkey not found for rpId");
    };
    match pk.sign_assertion(&client_data_bytes) {
        Ok(assertion) => json!({ "ok": true, "assertion": assertion }),
        Err(e) => err_json(&e.to_string()),
    }
}

async fn handle_upgrade_hw_key(state: &Arc<Mutex<DaemonState>>) -> Value {
    let st = state.lock().await;
    match st.keys.upgrade_to_hardware_key() {
        Ok(backend) => json!({
            "ok": true,
            "security_backend": backend.as_str(),
            "security_detail": backend.label(),
            "hardware_backed": backend.is_hardware(),
        }),
        Err(e) => err_json(&e.to_string()),
    }
}

// ── Helpers ─────────────────────────────────────────────────────────────────

async fn load_write_context(
    state: &Arc<Mutex<DaemonState>>,
) -> Result<(IcpPaths, Session, icp_vault::store::DeviceIdentity), String> {
    let st = state.lock().await;
    if !st.config.allow_writes {
        return Err("writes are disabled in daemon configuration".into());
    }
    let io = st.io();
    let session = io
        .load_session()
        .map_err(|e| format!("failed to load session: {e}"))?
        .ok_or_else(|| "not signed in to iCloud".to_string())?;
    if !session.is_joined() {
        return Err("device has not joined Octagon yet".into());
    }
    let device = io
        .load_or_create_device()
        .map_err(|e| format!("failed to load device: {e}"))?;
    Ok((st.keys.paths().clone(), session, device))
}

fn credential_to_app_json(c: &Credential) -> Value {
    let url = if c.domain.contains("://") || c.domain.is_empty() {
        c.domain.clone()
    } else {
        format!("https://{}", c.domain)
    };
    let (verification_code, totp_expires, totp_period, has_totp) = match c.generate_totp(None) {
        Some(t) => (t.code, t.expires as i64, t.period as i64, true),
        None => (String::new(), 0, 0, !c.totp.is_empty()),
    };
    json!({
        "url": url,
        "domain": c.domain,
        "username": c.username,
        "password": c.password,
        "title": c.title,
        "notes": c.notes,
        "mdat": c.mdat,
        "last_used": c.last_used,
        "group": c.group,
        "record_uuid": c.record_uuid,
        "etag": c.etag,
        "verification_code": verification_code,
        "totp_expires": totp_expires,
        "totp_period": totp_period,
        "has_totp": has_totp,
    })
}

fn passkey_to_app_json(pk: &Passkey) -> Value {
    json!({
        "credential_id": pk.credential_id_b64url(),
        "rp_id": pk.rp_id,
        "user_name": pk.user_name,
        "display_name": pk.display_name,
        "mdat": pk.mdat,
        "group": pk.group,
        "record_uuid": pk.record_uuid,
        "etag": pk.etag,
    })
}

fn err_json(msg: &str) -> Value {
    json!({ "ok": false, "error": msg })
}

fn auth_required_json() -> Value {
    json!({
        "ok": false,
        "auth_required": true,
        "error": "Vault is locked. Authenticate to unlock.",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use icp_crypto::passkey::generate_x963_p256_key;
    use icp_vault::hw_security::BackendKind;

    #[test]
    fn escrow_failure_is_readable() {
        let raw = r#"escrow gate error: escrowproxy/recover HTTP 500 Internal Server Error: {"version": Integer(1), "status": String("-6459"), "message": String("x")}"#;
        let msg = describe_join_error(raw);
        assert!(msg.starts_with("Apple refused the recovery (code -6459)."), "{msg}");
        assert_eq!(describe_join_error("other"), "other");
    }

    #[tokio::test]
    async fn unix_socket_rpc_end_to_end() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = IcpPaths::from_dir(tmp.path());
        let km = KeyManager::with_backend(paths.clone(), BackendKind::Keyfile);
        let io = VaultIo::new(&km);

        // Seed synthetic vault + passkey + config (require_auth=false for headless test)
        let mut cfg = DaemonConfig::default();
        cfg.require_auth_on_reveal = false;
        io.save_daemon_config(&cfg).unwrap();

        let creds = CredentialStore::new(vec![
            Credential {
                domain: "github.com".into(),
                username: "octocat".into(),
                password: "pw-123".into(),
                title: "GitHub".into(),
                mdat: 1700000000.0,
                notes: "dev".into(),
                last_used: 1700000100.0,
                totp: "otpauth://totp/GitHub:octocat?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=6&period=30".into(),
                group: String::new(),
                record_uuid: "UUID-1".into(),
                etag: "etag-1".into(),
            },
            Credential {
                domain: "AirPort".into(),
                username: "HomeWiFi".into(),
                password: "wifi-pw".into(),
                title: "HomeWiFi".into(),
                mdat: 1700000000.0,
                notes: String::new(),
                last_used: 0.0,
                totp: String::new(),
                group: String::new(),
                record_uuid: "UUID-2".into(),
                etag: "etag-2".into(),
            },
        ]);
        io.save_vault(&creds).unwrap();

        let (x963, cid) = generate_x963_p256_key();
        let pk = Passkey {
            credential_id: cid.clone(),
            rp_id: "github.com".into(),
            user_handle: vec![1, 2, 3],
            user_name: "octocat".into(),
            display_name: "Octocat".into(),
            private_key_x963: x963,
            mdat: 1700000000.0,
            group: String::new(),
            record_uuid: "PK-1".into(),
            etag: "pk-etag".into(),
        };
        let cid_b64 = pk.credential_id_b64url();
        io.save_passkeys(&PasskeyStore::new(vec![pk])).unwrap();

        let state = Arc::new(Mutex::new(DaemonState {
            keys: KeyManager::with_backend(paths.clone(), BackendKind::Keyfile),
            config: cfg,
            vault: None,
            passkeys: None,
            counts: VaultCounts::default(),
            unlocked: true,
            last_activity: Instant::now(),
            syncing: false,
            last_error: String::new(),
            pending_login: None,
            hub: Default::default(),
        }));
        state.lock().await.refresh_counts_from_disk();

        // 1. status
        let st = dispatch(json!({"op": "status"}), &state).await;
        assert_eq!(st["ok"], true);
        assert_eq!(st["password_count"], 1);
        assert_eq!(st["wifi_count"], 1);
        assert_eq!(st["totp_count"], 1);
        assert_eq!(st["passkey_count"], 1);

        // 2. list_vault
        let lv = dispatch(json!({"op": "list_vault"}), &state).await;
        assert_eq!(lv["ok"], true);
        assert_eq!(lv["credentials"].as_array().unwrap().len(), 1);
        assert_eq!(lv["wifi"].as_array().unwrap().len(), 1);
        assert_eq!(lv["passkeys"].as_array().unwrap().len(), 1);
        assert_eq!(lv["credentials"][0]["has_totp"], true);
        assert_eq!(lv["credentials"][0]["verification_code"].as_str().unwrap().len(), 6);

        // 3. query
        let q = dispatch(json!({"op": "query", "domain": "gist.github.com"}), &state).await;
        assert_eq!(q["ok"], true);
        assert_eq!(q["credentials"].as_array().unwrap().len(), 1);

        // 4. passkey_list + passkey_sign
        let pkl = dispatch(json!({"op": "passkey_list", "rp_id": "github.com"}), &state).await;
        assert_eq!(pkl["passkeys"].as_array().unwrap().len(), 1);

        let sig = dispatch(
            json!({
                "op": "passkey_sign",
                "rp_id": "github.com",
                "credential_id": cid_b64,
                "client_data_json": r#"{"type":"webauthn.get","challenge":"abc","origin":"https://github.com"}"#,
            }),
            &state,
        )
        .await;
        assert_eq!(sig["ok"], true);
        assert!(!sig["assertion"]["signature"].as_str().unwrap().is_empty());
    }
}
