//! Data models, local password security analysis, formatting helpers, and rich `--mock` data.

use std::collections::{BTreeMap, HashMap};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

#[allow(dead_code)]
#[derive(Clone, Debug, Default, Deserialize)]
pub struct SecurityKeyInfo {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub product_name: String,
    #[serde(default)]
    pub aaguid: String,
    #[serde(default)]
    pub added_at: i64,
    #[serde(default)]
    pub last_used_at: i64,
    #[serde(default)]
    pub requires_uv: bool,
}

#[allow(dead_code)]
#[derive(Clone, Debug, Default, Deserialize)]
pub struct Fido2DeviceSummary {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub accessible: bool,
}

#[allow(dead_code)]
#[derive(Clone, Debug, Default, Deserialize)]
pub struct DaemonStatus {
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub logged_in: bool,
    #[serde(default)]
    pub account: String,
    #[serde(default)]
    pub has_saved_password: bool,
    #[serde(default)]
    pub joined: bool,
    #[serde(default)]
    pub syncing: bool,
    #[serde(default)]
    pub last_sync_ts: i64,
    #[serde(default)]
    pub last_error: String,
    #[serde(default)]
    pub password_count: usize,
    #[serde(default)]
    pub totp_count: usize,
    #[serde(default)]
    pub passkey_count: usize,
    #[serde(default)]
    pub wifi_count: usize,
    #[serde(default)]
    pub locked: bool,
    #[serde(default)]
    pub require_auth: bool,
    #[serde(default)]
    pub auto_sync_minutes: u32,
    #[serde(default)]
    pub idle_lock_minutes: u32,
    #[serde(default)]
    pub login_state: String,
    #[serde(default)]
    pub security_backend: String,
    #[serde(default)]
    pub hardware_backed: bool,
    #[serde(default)]
    pub tpm_available: bool,
    #[serde(default)]
    pub sep_available: bool,
    #[serde(default)]
    pub security_detail: String,
    #[serde(default)]
    pub touch_id_available: bool,
    #[serde(default)]
    pub touch_id_enrolled: bool,
    #[serde(default)]
    pub touch_id_detail: String,
    #[serde(default = "default_true_bool")]
    pub touch_id_enabled: bool,
    #[serde(default = "default_true_bool")]
    pub security_key_enabled: bool,
    #[serde(default = "default_true_bool")]
    pub allow_password_fallback: bool,
    #[serde(default)]
    pub security_keys: Vec<SecurityKeyInfo>,
    #[serde(default)]
    pub fido2_devices: Vec<Fido2DeviceSummary>,
    #[serde(default)]
    pub error: Option<String>,
}

fn default_true_bool() -> bool {
    true
}

impl DaemonStatus {
    pub fn touch_id_ready(&self) -> bool {
        self.touch_id_available && self.touch_id_enrolled && self.touch_id_enabled
    }

    pub fn security_key_ready(&self) -> bool {
        self.security_key_enabled && !self.security_keys.is_empty()
    }

    pub fn connected_fido2_name(&self) -> Option<&str> {
        self.fido2_devices
            .iter()
            .find(|d| d.accessible)
            .or_else(|| self.fido2_devices.first())
            .map(|d| d.name.as_str())
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct CredentialItem {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub mdat: f64,
    #[serde(default)]
    pub last_used: f64,
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub record_uuid: String,
    #[serde(default)]
    pub etag: String,
    #[serde(default)]
    pub verification_code: String,
    #[serde(default)]
    pub totp_expires: i64,
    #[serde(default)]
    pub totp_period: i64,
    #[serde(default)]
    pub has_totp: bool,
}

impl CredentialItem {
    pub fn display_title(&self) -> String {
        let t = self.title.trim();
        if !t.is_empty() {
            return t.to_owned();
        }
        let d = clean_domain(&self.domain);
        if !d.is_empty() {
            return d.to_owned();
        }
        "Untitled".to_owned()
    }

    pub fn clean_host(&self) -> &str {
        clean_domain(&self.domain)
    }

    pub fn recency(&self) -> f64 {
        if self.last_used > 0.0 {
            self.last_used
        } else {
            self.mdat
        }
    }
}

#[allow(dead_code)]
#[derive(Clone, Debug, Default, Deserialize)]
pub struct WifiItem {
    #[serde(default)]
    pub ssid: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub mdat: f64,
    #[serde(default)]
    pub group: String,
}

impl WifiItem {
    pub fn display_name(&self) -> &str {
        if !self.ssid.trim().is_empty() {
            self.ssid.trim()
        } else if !self.title.trim().is_empty() {
            self.title.trim()
        } else {
            "Wi-Fi Network"
        }
    }
}

#[allow(dead_code)]
#[derive(Clone, Debug, Default, Deserialize)]
pub struct PasskeyItem {
    #[serde(default)]
    pub credential_id: String,
    #[serde(default)]
    pub rp_id: String,
    #[serde(default)]
    pub user_name: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub mdat: f64,
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub record_uuid: String,
    #[serde(default)]
    pub etag: String,
}

impl PasskeyItem {
    pub fn display_title(&self) -> &str {
        let rp = clean_domain(&self.rp_id);
        if !rp.is_empty() { rp } else { "Passkey" }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct TotpCodeUpdate {
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub verification_code: String,
    #[serde(default)]
    pub totp_expires: i64,
    #[serde(default)]
    pub totp_period: i64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct EscrowBottle {
    pub index: usize,
    pub label: String,
}

#[derive(Clone, Debug, Default)]
pub struct VaultData {
    pub credentials: Vec<CredentialItem>,
    pub wifi: Vec<WifiItem>,
    pub passkeys: Vec<PasskeyItem>,
}

impl VaultData {
    pub fn shared_groups(&self) -> Vec<(String, usize)> {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for c in &self.credentials {
            let g = c.group.trim();
            if !g.is_empty() {
                *counts.entry(g.to_owned()).or_default() += 1;
            }
        }
        counts.into_iter().collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Category {
    All,
    Passkeys,
    Codes,
    Wifi,
    Security,
    Group(String),
}

impl Category {
    pub fn title(&self) -> String {
        match self {
            Self::All => "All".into(),
            Self::Passkeys => "Passkeys".into(),
            Self::Codes => "Codes".into(),
            Self::Wifi => "Wi-Fi".into(),
            Self::Security => "Security".into(),
            Self::Group(g) => g.clone(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SortMode {
    #[default]
    Alphabetical,
    RecentlyUsed,
    Modified,
}

impl SortMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Alphabetical => "A–Z",
            Self::RecentlyUsed => "Recent",
            Self::Modified => "Modified",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Alphabetical => Self::RecentlyUsed,
            Self::RecentlyUsed => Self::Modified,
            Self::Modified => Self::Alphabetical,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SelectedItem {
    Credential(usize),
    Passkey(usize),
    Wifi(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Strength {
    Weak,
    Fair,
    Strong,
}

impl Strength {
    pub fn label(self) -> &'static str {
        match self {
            Self::Weak => "Weak",
            Self::Fair => "Fair",
            Self::Strong => "Strong",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct SecurityFinding {
    pub strength: Option<Strength>,
    pub reused_with: Vec<usize>,
    pub is_weak: bool,
}

impl SecurityFinding {
    pub fn has_issue(&self) -> bool {
        self.is_weak || !self.reused_with.is_empty()
    }
}

#[allow(dead_code)]
#[derive(Clone, Debug, Default)]
pub struct SecurityReport {
    pub by_index: Vec<SecurityFinding>,
    pub issue_count: usize,
    pub reused_count: usize,
    pub weak_count: usize,
}

impl SecurityReport {
    pub fn analyze(creds: &[CredentialItem]) -> Self {
        let mut pw_groups: HashMap<&str, Vec<usize>> = HashMap::new();
        for (idx, c) in creds.iter().enumerate() {
            if !c.password.is_empty() {
                pw_groups.entry(c.password.as_str()).or_default().push(idx);
            }
        }
        let mut by_index = Vec::with_capacity(creds.len());
        let mut issue_count = 0;
        let mut reused_count = 0;
        let mut weak_count = 0;

        for (idx, c) in creds.iter().enumerate() {
            let strength = if c.password.is_empty() {
                None
            } else {
                Some(password_strength(&c.password))
            };
            let is_weak = strength == Some(Strength::Weak);
            let reused_with: Vec<usize> = pw_groups
                .get(c.password.as_str())
                .map(|indices| {
                    if indices.len() > 1 {
                        indices.iter().copied().filter(|&i| i != idx).collect()
                    } else {
                        Vec::new()
                    }
                })
                .unwrap_or_default();

            if is_weak {
                weak_count += 1;
            }
            if !reused_with.is_empty() {
                reused_count += 1;
            }
            let f = SecurityFinding {
                strength,
                reused_with,
                is_weak,
            };
            if f.has_issue() {
                issue_count += 1;
            }
            by_index.push(f);
        }

        Self {
            by_index,
            issue_count,
            reused_count,
            weak_count,
        }
    }
}

pub fn password_strength(pw: &str) -> Strength {
    let len = pw.chars().count();
    let has_lower = pw.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = pw.chars().any(|c| c.is_ascii_uppercase());
    let has_digit = pw.chars().any(|c| c.is_ascii_digit());
    let has_sym = pw.chars().any(|c| !c.is_alphanumeric());
    let classes = [has_lower, has_upper, has_digit, has_sym]
        .into_iter()
        .filter(|&b| b)
        .count();
    if len < 8 || (len < 10 && classes <= 1) {
        Strength::Weak
    } else if len >= 14 && classes >= 3 || len >= 18 && classes >= 2 {
        Strength::Strong
    } else {
        Strength::Fair
    }
}

pub fn generate_strong_password() -> String {
    const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const DIGITS: &[u8] = b"23456789";

    let mut bytes = [0u8; 32];
    let ok = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut bytes))
        .is_ok();
    if !ok {
        let mut x = (unix_now_f64().to_bits()) ^ 0x9E37_79B9_7F4A_7C15;
        for b in &mut bytes {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = (x & 0xFF) as u8;
        }
    }

    // Apple Strong Password style: 3 groups of 6 chars (`xxxxxx-xxxxxx-xxxxxx`) with
    // guaranteed uppercase + digit for maximum site compatibility & high entropy.
    let mut chars = [b'a'; 18];
    for (i, slot) in chars.iter_mut().enumerate() {
        *slot = LOWER[(bytes[i] as usize) % LOWER.len()];
    }
    let up_pos = (bytes[18] as usize) % 18;
    let mut dig_pos = (bytes[19] as usize) % 18;
    if dig_pos == up_pos {
        dig_pos = (dig_pos + 5) % 18;
    }
    chars[up_pos] = UPPER[(bytes[20] as usize) % UPPER.len()];
    chars[dig_pos] = DIGITS[(bytes[21] as usize) % DIGITS.len()];

    let s = std::str::from_utf8(&chars).unwrap_or("k9mP2vX8qLnR4zT7wB");
    format!("{}-{}-{}", &s[0..6], &s[6..12], &s[12..18])
}

pub fn clean_domain(domain: &str) -> &str {
    let mut d = domain.trim();
    if let Some(rest) = d.strip_prefix("https://") {
        d = rest;
    } else if let Some(rest) = d.strip_prefix("http://") {
        d = rest;
    }
    if let Some((host, _)) = d.split_once('/') {
        d = host;
    }
    if let Some(rest) = d.strip_prefix("www.") {
        d = rest;
    }
    d
}

/// Formats a 6-digit (or 8-digit) verification code with a crisp Apple space (`482 917`).
pub fn format_totp_code(code: &str) -> String {
    let clean: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    match clean.len() {
        6 => format!("{} {}", &clean[..3], &clean[3..]),
        8 => format!("{} {}", &clean[..4], &clean[4..]),
        0 => "——— ———".to_owned(),
        _ => clean,
    }
}

pub fn unix_now_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

pub fn format_relative_ts(ts: i64) -> String {
    if ts <= 0 {
        return "Never".into();
    }
    let now = unix_now_f64() as i64;
    let diff = (now - ts).max(0);
    if diff < 45 {
        "Just now".into()
    } else if diff < 3600 {
        format!("{}m ago", diff / 60)
    } else if diff < 86400 {
        format!("{}h ago", diff / 3600)
    } else if diff < 86400 * 30 {
        format!("{}d ago", diff / 86400)
    } else {
        format!("{}mo ago", diff / (86400 * 30))
    }
}

/// Deterministic realistic mock dataset for `--mock` and headless visual verification.
pub fn mock_vault_and_status() -> (DaemonStatus, VaultData) {
    let now = unix_now_f64() as i64;
    let period = 30;
    let expires = ((now / period) + 1) * period;

    let credentials = vec![
        CredentialItem {
            url: "https://github.com".into(),
            domain: "github.com".into(),
            username: "djdeveloperr".into(),
            password: "k9#mP2!vX8qL@nR4zT7w".into(),
            title: "GitHub".into(),
            notes: "Primary developer account · hardware security key + iCloud 2FA enabled.".into(),
            mdat: (now - 86400 * 4) as f64,
            last_used: (now - 1800) as f64,
            group: String::new(),
            record_uuid: "MOCK-UUID-GITHUB".into(),
            etag: "m1".into(),
            verification_code: mock_code(1, now / period),
            totp_expires: expires,
            totp_period: period,
            has_totp: true,
        },
        CredentialItem {
            url: "https://icloud.com".into(),
            domain: "icloud.com".into(),
            username: "dj@icloud.com".into(),
            password: "V8!nQ3$rM6xB9#kL2pW5".into(),
            title: "Apple Account".into(),
            notes: "Protected by Advanced Data Protection.".into(),
            mdat: (now - 86400 * 12) as f64,
            last_used: (now - 3600 * 5) as f64,
            group: String::new(),
            record_uuid: "MOCK-UUID-ICLOUD".into(),
            etag: "m2".into(),
            verification_code: String::new(),
            totp_expires: 0,
            totp_period: 0,
            has_totp: false,
        },
        CredentialItem {
            url: "https://dash.cloudflare.com".into(),
            domain: "cloudflare.com".into(),
            username: "ops@aurorasilicon.dev".into(),
            password: "t4@Z7vW1!mN8xC3qK9pR".into(),
            title: "Cloudflare".into(),
            notes: "DNS & R2 buckets".into(),
            mdat: (now - 86400 * 9) as f64,
            last_used: (now - 7200) as f64,
            group: "Engineering".into(),
            record_uuid: String::new(),
            etag: String::new(),
            verification_code: mock_code(2, now / period),
            totp_expires: expires,
            totp_period: period,
            has_totp: true,
        },
        CredentialItem {
            url: "https://console.aws.amazon.com".into(),
            domain: "aws.amazon.com".into(),
            username: "admin@aurorasilicon.dev".into(),
            password: "H2$pL9!wX5mT8vK3#cN6".into(),
            title: "AWS Console".into(),
            notes: "Production us-east-1 account".into(),
            mdat: (now - 86400 * 2) as f64,
            last_used: (now - 5400) as f64,
            group: "Engineering".into(),
            record_uuid: String::new(),
            etag: String::new(),
            verification_code: mock_code(3, now / period),
            totp_expires: expires,
            totp_period: period,
            has_totp: true,
        },
        CredentialItem {
            url: "https://linear.app".into(),
            domain: "linear.app".into(),
            username: "dj@aurorasilicon.dev".into(),
            password: "Q7#vB2!nM9xR4kW8$pL3".into(),
            title: "Linear".into(),
            notes: String::new(),
            mdat: (now - 86400 * 19) as f64,
            last_used: (now - 86400) as f64,
            group: "Engineering".into(),
            record_uuid: String::new(),
            etag: String::new(),
            verification_code: mock_code(4, now / period),
            totp_expires: expires,
            totp_period: period,
            has_totp: true,
        },
        CredentialItem {
            url: "https://stripe.com".into(),
            domain: "stripe.com".into(),
            username: "billing@aurorasilicon.dev".into(),
            password: "P5!rK8#tV2mX9$wB4nL7".into(),
            title: "Stripe Dashboard".into(),
            notes: "Live keys restricted to 2FA".into(),
            mdat: (now - 86400 * 24) as f64,
            last_used: (now - 86400 * 3) as f64,
            group: String::new(),
            record_uuid: "MOCK-UUID-STRIPE".into(),
            etag: "m6".into(),
            verification_code: mock_code(5, now / period),
            totp_expires: expires,
            totp_period: period,
            has_totp: true,
        },
        CredentialItem {
            url: "https://netflix.com".into(),
            domain: "netflix.com".into(),
            username: "family@icloud.com".into(),
            password: "reused-demo-pass!".into(),
            title: "Netflix".into(),
            notes: "Living room Apple TV profile".into(),
            mdat: (now - 86400 * 40) as f64,
            last_used: (now - 86400 * 6) as f64,
            group: "Family".into(),
            record_uuid: String::new(),
            etag: String::new(),
            verification_code: String::new(),
            totp_expires: 0,
            totp_period: 0,
            has_totp: false,
        },
        CredentialItem {
            url: "https://forum.example.org".into(),
            domain: "forum.example.org".into(),
            username: "djdev".into(),
            password: "reused-demo-pass!".into(),
            title: "Legacy Forum".into(),
            notes: "Old account — rotate password".into(),
            mdat: (now - 86400 * 120) as f64,
            last_used: 0.0,
            group: String::new(),
            record_uuid: "MOCK-UUID-FORUM".into(),
            etag: "m8".into(),
            verification_code: String::new(),
            totp_expires: 0,
            totp_period: 0,
            has_totp: false,
        },
        CredentialItem {
            url: "https://router.local".into(),
            domain: "router.local".into(),
            username: "admin".into(),
            password: "123456".into(),
            title: "Home Router".into(),
            notes: "Local LAN gateway".into(),
            mdat: (now - 86400 * 90) as f64,
            last_used: 0.0,
            group: "Family".into(),
            record_uuid: String::new(),
            etag: String::new(),
            verification_code: String::new(),
            totp_expires: 0,
            totp_period: 0,
            has_totp: false,
        },
    ];

    let wifi = vec![
        WifiItem {
            ssid: "Studio-6GHz".into(),
            title: "Studio-6GHz".into(),
            password: "w9#K2mP7!vX4qL8n".into(),
            notes: "UniFi U7 Pro · WPA3".into(),
            mdat: (now - 86400 * 10) as f64,
            group: "Family".into(),
        },
        WifiItem {
            ssid: "AuroraLab-5G".into(),
            title: "AuroraLab-5G".into(),
            password: "L4$rT9@mN2xB6vQ1".into(),
            notes: "Office VLAN".into(),
            mdat: (now - 86400 * 35) as f64,
            group: "Engineering".into(),
        },
    ];

    let passkeys = vec![
        PasskeyItem {
            credential_id: "pk_github_01".into(),
            rp_id: "github.com".into(),
            user_name: "djdeveloperr".into(),
            display_name: "Dj".into(),
            mdat: (now - 86400 * 8) as f64,
            group: String::new(),
            record_uuid: "MOCK-PK-GITHUB".into(),
            etag: "p1".into(),
        },
        PasskeyItem {
            credential_id: "pk_icloud_01".into(),
            rp_id: "apple.com".into(),
            user_name: "dj@icloud.com".into(),
            display_name: "Dj".into(),
            mdat: (now - 86400 * 21) as f64,
            group: String::new(),
            record_uuid: "MOCK-PK-APPLE".into(),
            etag: "p2".into(),
        },
        PasskeyItem {
            credential_id: "pk_google_01".into(),
            rp_id: "google.com".into(),
            user_name: "dj@gmail.com".into(),
            display_name: "Dj".into(),
            mdat: (now - 86400 * 14) as f64,
            group: String::new(),
            record_uuid: "MOCK-PK-GOOGLE".into(),
            etag: "p3".into(),
        },
    ];

    let status = DaemonStatus {
        ok: true,
        logged_in: true,
        account: "dj@icloud.com".into(),
        has_saved_password: false,
        joined: true,
        syncing: false,
        last_sync_ts: now - 120,
        last_error: String::new(),
        password_count: credentials.len(),
        totp_count: credentials.iter().filter(|c| c.has_totp).count(),
        passkey_count: passkeys.len(),
        wifi_count: wifi.len(),
        locked: false,
        require_auth: false,
        auto_sync_minutes: 15,
        idle_lock_minutes: 30,
        login_state: "idle".into(),
        security_backend: "tpm2".into(),
        hardware_backed: true,
        tpm_available: true,
        sep_available: false,
        security_detail: "TPM 2.0 sealed master key".into(),
        touch_id_available: false,
        touch_id_enrolled: false,
        touch_id_detail: "Not available on this device".into(),
        touch_id_enabled: true,
        security_key_enabled: true,
        allow_password_fallback: true,
        security_keys: vec![SecurityKeyInfo {
            id: "mock-yk5".into(),
            label: "YubiKey 5C NFC".into(),
            product_name: "YubiKey 5 Series".into(),
            aaguid: "2fc0579f-8113-47ea-b116-bb5a8db9202a".into(),
            added_at: now - 86400 * 5,
            last_used_at: now - 3600,
            requires_uv: false,
        }],
        fido2_devices: vec![Fido2DeviceSummary {
            path: "/dev/hidraw0".into(),
            name: "YubiKey 5 Series".into(),
            accessible: true,
        }],
        error: None,
    };

    (
        status,
        VaultData {
            credentials,
            wifi,
            passkeys,
        },
    )
}

pub fn mock_code(seed: u64, counter: i64) -> String {
    let mut x = seed
        .wrapping_mul(6364136223846793005)
        .wrapping_add(counter as u64 ^ 0x9E37_79B9_7F4A_7C15);
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    format!("{:06}", x % 1_000_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_domain_strips_scheme_www_and_path() {
        assert_eq!(
            clean_domain("https://www.github.com/DjDeveloperr"),
            "github.com"
        );
        assert_eq!(clean_domain("http://example.org/login"), "example.org");
        assert_eq!(clean_domain("  www.icloud.com  "), "icloud.com");
    }

    #[test]
    fn format_totp_code_groups_digits() {
        assert_eq!(format_totp_code("482917"), "482 917");
        assert_eq!(format_totp_code("12345678"), "1234 5678");
        assert_eq!(format_totp_code(""), "——— ———");
    }

    #[test]
    fn security_report_detects_weak_and_reused() {
        let (_, vault) = mock_vault_and_status();
        let report = SecurityReport::analyze(&vault.credentials);
        assert_eq!(report.weak_count, 1); // Home Router "123456"
        assert_eq!(report.reused_count, 2); // Netflix + Legacy Forum
        assert_eq!(report.issue_count, 3);
    }

    #[test]
    fn shared_groups_counts_sorted() {
        let (_, vault) = mock_vault_and_status();
        let groups = vault.shared_groups();
        assert_eq!(
            groups,
            vec![("Engineering".into(), 3), ("Family".into(), 2)]
        );
    }
}
