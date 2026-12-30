//! CLI & Cirrus/Orion drop-in command interface for `icp-keychaind`.
//!
//! Subcommands:
//!   - (none) / `serve [--socket PATH]`        Run the Unix socket daemon
//!   - `passkeys available`                    Cirrus `orion-passkeys available`
//!   - `passkeys list --rp-id RP`              Cirrus `orion-passkeys list`
//!   - `passkeys sign --rp-id RP --credential-id ID --client-data-json B64URL`
//!   - `export`                                Cirrus `orion-export` JSON array
//!   - `status`                                Query running daemon or local status
//!   - `sync [--force]`                        Trigger iCloud Keychain sync
//!   - `security-info`                         Print hardware security status JSON
//!   - `upgrade-hw-key`                        Seal master key into TPM 2.0 / Apple SEP

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use icp_vault::hw_security::KeyManager;
use icp_vault::paths::IcpPaths;
use icp_vault::store::{Passkey, VaultIo, decode_b64url_flexible, normalize_rp_id};
use serde_json::{Value, json};

use crate::auth::{self, AuthMethod};
use crate::fido2;
use crate::native_messaging;
use crate::server;

pub fn run() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let paths = IcpPaths::from_env();

    match args.first().map(String::as_str) {
        None | Some("serve") | Some("--socket") => {
            init_logging();
            let socket = parse_flag_value(&args, "--socket").map(PathBuf::from);
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    eprintln!("error: failed to start async runtime: {e}");
                    return 1;
                }
            };
            match rt.block_on(server::run_server(paths, socket)) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("error: {e}");
                    1
                }
            }
        }
        Some("passkeys") => cmd_passkeys(&args[1..], &paths),
        Some("export") => cmd_export(&args[1..], &paths),
        Some("status") => cmd_status(&paths),
        Some("sync") => cmd_sync(&args[1..], &paths),
        Some("security-info") => cmd_security_info(&paths),
        Some("upgrade-hw-key") => cmd_upgrade_hw_key(&paths),
        Some("auth") => cmd_auth(&args[1..], &paths),
        Some("native-messaging") => native_messaging::run_stdio_host(&paths),
        Some("install-browser-hosts") => {
            native_messaging::cmd_install_browser_hosts(&args[1..], &paths)
        }
        Some("-h") | Some("--help") | Some("help") => {
            print_help();
            0
        }
        Some(other) => {
            eprintln!("error: unknown command {other:?} (try --help)");
            2
        }
    }
}

fn init_logging() {
    let filter = std::env::var("RUST_LOG").unwrap_or_else(|_| "info".to_string());
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

// ── Cirrus drop-in: `passkeys available | list | sign` ──────────────────────

fn cmd_passkeys(args: &[String], paths: &IcpPaths) -> i32 {
    match args.first().map(String::as_str) {
        Some("available") => {
            if !paths.passkeys_file().exists() {
                print_json(&json!({"available": false, "count": 0}));
                return 0;
            }
            let km = KeyManager::new(paths.clone());
            let io = VaultIo::new(&km);
            match io.load_passkeys() {
                Ok(store) => {
                    print_json(&json!({"available": true, "count": store.len()}));
                    0
                }
                Err(_) => {
                    print_json(&json!({"available": false, "count": 0}));
                    0
                }
            }
        }
        Some("list") => {
            let Some(rp_raw) = parse_flag_value(args, "--rp-id") else {
                eprintln!("error: missing or invalid --rp-id");
                return 2;
            };
            let rp_id = normalize_rp_id(&rp_raw);
            if rp_id.is_empty() {
                eprintln!("error: missing or invalid --rp-id");
                return 2;
            }
            let km = KeyManager::new(paths.clone());
            let io = VaultIo::new(&km);
            let matches: Vec<Value> = match io.load_passkeys() {
                Ok(store) => store
                    .match_rp_id(&rp_id)
                    .into_iter()
                    .map(Passkey::public_dict)
                    .collect(),
                Err(_) => Vec::new(),
            };
            print_json(&Value::Array(matches));
            0
        }
        Some("sign") => {
            let Some(rp_raw) = parse_flag_value(args, "--rp-id") else {
                eprintln!("error: missing --rp-id");
                return 2;
            };
            let Some(cred_b64) = parse_flag_value(args, "--credential-id") else {
                eprintln!("error: missing --credential-id");
                return 2;
            };
            let Some(cd_b64) = parse_flag_value(args, "--client-data-json") else {
                eprintln!("error: missing --client-data-json");
                return 2;
            };
            let rp_id = normalize_rp_id(&rp_raw);
            if rp_id.is_empty() {
                eprintln!("error: invalid --rp-id");
                return 2;
            }
            let Ok(cred_id) = decode_b64url_flexible(&cred_b64) else {
                eprintln!("error: invalid --credential-id");
                return 2;
            };
            let Ok(client_data_json) = decode_b64url_flexible(&cd_b64) else {
                eprintln!("error: invalid --client-data-json");
                return 2;
            };
            if cred_id.is_empty() || client_data_json.is_empty() {
                eprintln!("error: empty credential-id or client-data-json");
                return 2;
            }
            let Ok(cd_val) = serde_json::from_slice::<Value>(&client_data_json) else {
                eprintln!("error: client-data-json is not valid UTF-8 JSON");
                return 2;
            };
            if cd_val.get("type").and_then(|v| v.as_str()) != Some("webauthn.get") {
                eprintln!("error: client-data-json type must be webauthn.get");
                return 2;
            }

            let km = KeyManager::new(paths.clone());
            let io = VaultIo::new(&km);
            let Ok(store) = io.load_passkeys() else {
                eprintln!("error: unable to read passkeys store");
                return 1;
            };
            let Some(pk) = store.get(&rp_id, &cred_id) else {
                eprintln!("error: passkey not found for rpId");
                return 1;
            };
            match pk.sign_assertion(&client_data_json) {
                Ok(assertion) => {
                    if let Ok(val) = serde_json::to_value(assertion) {
                        print_json(&val);
                        0
                    } else {
                        1
                    }
                }
                Err(_) => {
                    eprintln!("error: failed to sign assertion");
                    1
                }
            }
        }
        _ => {
            eprintln!("usage: icp-keychaind passkeys <available|list --rp-id RP|sign --rp-id RP --credential-id ID --client-data-json B64URL>");
            2
        }
    }
}

// ── Cirrus drop-in: `export` ────────────────────────────────────────────────

fn cmd_export(args: &[String], paths: &IcpPaths) -> i32 {
    if !args.iter().any(|a| a == "--confirm-cleartext") {
        eprintln!("error: export prints every password and TOTP secret in cleartext");
        eprintln!("re-run with: icp-keychaind export --confirm-cleartext");
        return 2;
    }
    let km = KeyManager::new(paths.clone());
    let io = VaultIo::new(&km);
    let store = match io.load_vault() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: failed to read vault: {e}");
            return 1;
        }
    };

    let mut out = Vec::with_capacity(store.len());
    for c in store.all() {
        let domain = c.domain.trim();
        if domain.is_empty() {
            continue;
        }
        let url = if domain.contains("://") {
            domain.trim_end_matches('/').to_string()
        } else {
            format!("https://{}", domain.trim_end_matches('/'))
        };
        let verification_key = extract_totp_secret(&c.totp);
        out.push(json!({
            "url": url,
            "username": c.username,
            "password": c.password,
            "verification_key": verification_key,
        }));
    }
    print_json(&Value::Array(out));
    0
}

fn extract_totp_secret(totp: &str) -> String {
    let raw = totp.trim();
    if raw.is_empty() {
        return String::new();
    }
    let secret = if raw.to_ascii_lowercase().starts_with("otpauth://") {
        raw.split_once('?')
            .map(|(_, q)| q)
            .unwrap_or("")
            .split('&')
            .find_map(|pair| {
                let (k, v) = pair.split_once('=')?;
                if k.eq_ignore_ascii_case("secret") {
                    Some(v)
                } else {
                    None
                }
            })
            .unwrap_or("")
    } else {
        raw
    };
    let clean: String = secret
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if !clean.is_empty()
        && clean
            .bytes()
            .all(|b| matches!(b, b'A'..=b'Z' | b'2'..=b'7' | b'='))
    {
        clean
    } else {
        String::new()
    }
}

// ── Daemon client CLI commands ──────────────────────────────────────────────

fn cmd_status(paths: &IcpPaths) -> i32 {
    if let Ok(resp) = rpc_call(paths, &json!({"op": "status"}), Duration::from_secs(5)) {
        println!("{}", serde_json::to_string_pretty(&resp).unwrap_or_default());
        return 0;
    }
    // Offline fallback: read local metadata directly.
    let km = KeyManager::new(paths.clone());
    let io = VaultIo::new(&km);
    let sec = km.get_security_info();
    let sess = io.load_session().ok().flatten();
    let vault = io.load_vault().ok();
    let pks = io.load_passkeys().ok();
    let wifi = vault
        .as_ref()
        .map(|v| v.all().iter().filter(|c| c.is_wifi()).count())
        .unwrap_or(0);
    let pw = vault.as_ref().map(|v| v.len().saturating_sub(wifi)).unwrap_or(0);
    let totp = vault
        .as_ref()
        .map(|v| v.all().iter().filter(|c| !c.totp.is_empty()).count())
        .unwrap_or(0);
    let out = json!({
        "ok": true,
        "daemon_running": false,
        "logged_in": sess.as_ref().map(|s| s.is_logged_in()).unwrap_or(false),
        "joined": sess.as_ref().map(|s| s.is_joined()).unwrap_or(false),
        "account": sess.as_ref().map(|s| s.account_label()).unwrap_or(""),
        "password_count": pw,
        "totp_count": totp,
        "passkey_count": pks.as_ref().map(|p| p.len()).unwrap_or(0),
        "wifi_count": wifi,
        "security_backend": sec.security_backend,
        "hardware_backed": sec.hardware_backed,
        "tpm_available": sec.tpm_available,
        "sep_available": sec.sep_available,
        "mlock_active": sec.mlock_active,
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    0
}

fn cmd_sync(_args: &[String], paths: &IcpPaths) -> i32 {
    match rpc_call(
        paths,
        &json!({"op": "sync_now", "async": false}),
        Duration::from_secs(120),
    ) {
        Ok(resp) => {
            println!("{}", serde_json::to_string_pretty(&resp).unwrap_or_default());
            if resp.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                0
            } else {
                1
            }
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

fn cmd_security_info(paths: &IcpPaths) -> i32 {
    let km = KeyManager::new(paths.clone());
    let info = km.get_security_info();
    println!(
        "{}",
        serde_json::to_string_pretty(&info).unwrap_or_default()
    );
    0
}

fn cmd_upgrade_hw_key(paths: &IcpPaths) -> i32 {
    let km = KeyManager::new(paths.clone());
    match km.upgrade_to_hardware_key() {
        Ok(b) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "security_backend": b.as_str(),
                    "security_label": b.label(),
                    "hardware_backed": b.is_hardware(),
                }))
                .unwrap_or_default()
            );
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

fn cmd_auth(args: &[String], paths: &IcpPaths) -> i32 {
    match args.first().map(String::as_str) {
        None | Some("status") => {
            let km = KeyManager::new(paths.clone());
            let io = VaultIo::new(&km);
            let cfg = io.load_daemon_config();
            let caps = auth::probe_capabilities();
            let out = json!({
                "ok": true,
                "touch_id_available": caps.touch_id.available,
                "touch_id_enrolled": caps.touch_id.enrolled,
                "touch_id_detail": caps.touch_id.detail,
                "touch_id_enabled": cfg.touch_id_enabled,
                "security_key_enabled": cfg.security_key_enabled,
                "allow_password_fallback": cfg.allow_password_fallback,
                "fido2_devices": caps.fido2_devices,
                "security_keys": cfg.security_keys.iter().map(|k| json!({
                    "id": k.id,
                    "label": k.label,
                    "product_name": k.product_name,
                    "aaguid": k.aaguid,
                    "sign_count": k.sign_count,
                    "requires_uv": k.requires_uv,
                })).collect::<Vec<_>>(),
            });
            println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
            0
        }
        Some("enroll-key") => {
            let label = parse_flag_value(args, "--label");
            let pin = parse_flag_value(args, "--pin");
            let require_uv = args.iter().any(|a| a == "--require-uv");
            eprintln!("Touch your YubiKey / FIDO2 Security Key when it blinks...");
            let user = auth::current_username();
            match fido2::enroll_security_key(label.as_deref(), pin.as_deref(), require_uv, &user) {
                Ok(key) => {
                    let km = KeyManager::new(paths.clone());
                    let io = VaultIo::new(&km);
                    let mut cfg = io.load_daemon_config();
                    cfg.security_keys.retain(|k| k.id != key.id);
                    cfg.security_keys.push(key.clone());
                    cfg.security_key_enabled = true;
                    if let Err(e) = io.save_daemon_config(&cfg) {
                        eprintln!("error: failed to save config: {e}");
                        return 1;
                    }
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "ok": true,
                            "id": key.id,
                            "label": key.label,
                            "product_name": key.product_name,
                            "aaguid": key.aaguid,
                            "requires_uv": key.requires_uv,
                        }))
                        .unwrap_or_default()
                    );
                    0
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    1
                }
            }
        }
        Some("remove-key") => {
            let Some(id) = args.get(1) else {
                eprintln!("usage: icp-keychaind auth remove-key <KEY_ID>");
                return 2;
            };
            let km = KeyManager::new(paths.clone());
            let io = VaultIo::new(&km);
            let mut cfg = io.load_daemon_config();
            let before = cfg.security_keys.len();
            cfg.security_keys.retain(|k| k.id != *id);
            if cfg.security_keys.len() == before {
                eprintln!("error: security key {id:?} not found");
                return 1;
            }
            if let Err(e) = io.save_daemon_config(&cfg) {
                eprintln!("error: failed to save config: {e}");
                return 1;
            }
            println!("{{\"ok\":true,\"removed\":{id:?}}}");
            0
        }
        Some("test") => {
            let method = AuthMethod::parse(args.get(1).map(String::as_str));
            let pin = parse_flag_value(args, "--pin");
            let km = KeyManager::new(paths.clone());
            let io = VaultIo::new(&km);
            let cfg = io.load_daemon_config();
            match auth::authenticate(method, "Test Passwords unlock", &cfg, pin.as_deref()) {
                Ok(ok) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "ok": true,
                            "method_used": ok.method_used,
                            "key_label": ok.key_label,
                        }))
                        .unwrap_or_default()
                    );
                    0
                }
                Err(e) => {
                    eprintln!("error: {}", e.message);
                    1
                }
            }
        }
        _ => {
            eprintln!("usage: icp-keychaind auth <status|enroll-key [--label NAME] [--pin PIN]|remove-key ID|test [auto|touch_id|security_key|password]>");
            2
        }
    }
}

fn rpc_call(paths: &IcpPaths, payload: &Value, timeout: Duration) -> Result<Value, String> {
    let candidates = [paths.socket_path(), paths.keychain_socket_path()];
    let mut stream = None;
    for p in &candidates {
        if p.exists() {
            if let Ok(s) = UnixStream::connect(p) {
                stream = Some(s);
                break;
            }
        }
    }
    let mut stream = stream.ok_or_else(|| "icp-keychaind is not running".to_string())?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut raw = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    raw.push(b'\n');
    stream.write_all(&raw).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
    if n == 0 {
        return Err("daemon closed connection".into());
    }
    serde_json::from_str(&line).map_err(|e| e.to_string())
}

fn parse_flag_value(args: &[String], flag: &str) -> Option<String> {
    let prefix = format!("{flag}=");
    let mut iter = args.iter();
    while let Some(a) = iter.next() {
        if a == flag {
            return iter.next().cloned();
        }
        if let Some(val) = a.strip_prefix(&prefix) {
            return Some(val.to_string());
        }
    }
    None
}

fn print_json(v: &Value) {
    if let Ok(s) = serde_json::to_string(v) {
        println!("{s}");
    }
}

fn print_help() {
    println!(
        "icp-keychaind — Native Rust iCloud Keychain daemon & CLI\n\
         \n\
         USAGE:\n\
         \ticp-keychaind [serve] [--socket PATH]      Run Unix socket daemon (default)\n\
         \ticp-keychaind status                       Show daemon / vault status\n\
         \ticp-keychaind sync                         Sync vault & passkeys from iCloud\n\
         \ticp-keychaind security-info                Inspect TPM 2.0 / SEP / keyring status\n\
         \ticp-keychaind upgrade-hw-key               Upgrade master key to TPM 2.0 or SEP\n\
         \ticp-keychaind auth <status|enroll-key|remove-key|test>\n\
         \t                                           Manage Touch ID & YubiKey FIDO2 unlock\n\
         \ticp-keychaind native-messaging             Run WebExtensions Native Messaging stdio host\n\
         \ticp-keychaind install-browser-hosts [--chrome-extension-id ID]\n\
         \t                                           Install Chrome/Firefox Native Messaging manifests\n\
         \ticp-keychaind passkeys available           Check passkeys availability (Cirrus)\n\
         \ticp-keychaind passkeys list --rp-id RP     List matching passkeys (Cirrus)\n\
         \ticp-keychaind passkeys sign ...            Sign WebAuthn assertion (Cirrus)\n\
         \ticp-keychaind export --confirm-cleartext   Export credentials JSON in CLEARTEXT"
    );
}
