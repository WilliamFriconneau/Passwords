//! Central application state, non-blocking daemon workers, live TOTP rollover, and persistence.

mod list;
mod timing;

use list::ListCache;
use std::ops::Range;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};
use timing::{SaveDeadline, TotpSchedule};

use cupertino_kit::{Accent, Appearance, LibGlassBridge, ToastKind, WindowActivity};
use rune::edit::SecretInput;
use rune::{SecretCopy, TextEdit, Tx, Waker};
use serde::{Deserialize, Serialize};

use crate::daemon::{
    self, AuthErrorInfo, AuthSuccessInfo, ConfigPatch, LoginOutcome, VaultLoadError,
};
use crate::favicons::{CachedFavicon, FaviconStore};
use crate::model::{
    Category, CredentialItem, DaemonStatus, EscrowBottle, SecurityReport, SelectedItem, SortMode,
    TotpCodeUpdate, VaultData, generate_strong_password, mock_code, mock_vault_and_status,
    unix_now_f64,
};

const SECRET_CLIPBOARD_TTL: Duration = Duration::from_secs(30);
const TOAST_TTL: Duration = Duration::from_secs(3);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SavedPrefs {
    #[serde(default)]
    pub appearance: Appearance,
    #[serde(default)]
    pub accent: Accent,
    #[serde(default)]
    pub sort: SortMode,
    #[serde(default)]
    pub show_favicons: bool,
    #[serde(default)]
    pub window: Option<(i32, i32, u32, u32, bool)>,
}

impl Default for SavedPrefs {
    fn default() -> Self {
        Self {
            appearance: Appearance::System,
            accent: Accent::Blue,
            sort: SortMode::Alphabetical,
            show_favicons: false,
            window: None,
        }
    }
}

impl SavedPrefs {
    fn path() -> Option<PathBuf> {
        dirs::config_dir().map(|d| d.join("passwords").join("prefs.json"))
    }

    pub fn load() -> Self {
        let Some(p) = Self::path() else {
            return Self::default();
        };
        std::fs::read_to_string(p)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) {
        let Some(p) = Self::path() else { return };
        if let Some(parent) = p.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let _ = std::fs::write(p, json);
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Screen {
    Loading,
    Onboarding,
    Locked,
    Vault,
    DaemonError(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OnboardingStep {
    Credentials,
    TwoFactor,
    DevicePasscode,
}

#[derive(Clone, Debug)]
pub struct Toast {
    pub message: String,
    pub kind: ToastKind,
    pub expires_at: Instant,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EditorMode {
    Create,
    Edit { uuid: String, etag: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeleteTarget {
    Password {
        uuid: String,
        domain: String,
        username: String,
        title: String,
    },
    Passkey {
        uuid: String,
        rp_id: String,
        user_name: String,
    },
}

pub enum BgEvent {
    BootStatus(Result<DaemonStatus, String>),
    StatusRefreshed(Result<DaemonStatus, String>),
    VaultLoaded(Result<VaultData, VaultLoadError>),
    TotpRefreshed(u64, Result<Vec<TotpCodeUpdate>, String>),
    SyncFinished(Result<DaemonStatus, String>),
    AuthFinished(Result<AuthSuccessInfo, AuthErrorInfo>),
    LockFinished(Result<DaemonStatus, String>),
    ConfigUpdated(Result<DaemonStatus, String>),
    Fido2Enrolled(Result<DaemonStatus, AuthErrorInfo>),
    Fido2Removed(Result<DaemonStatus, String>),
    LoginResult(LoginOutcome),
    LogoutFinished(Result<DaemonStatus, String>),
    PasswordCreated(Result<CredentialItem, String>),
    PasswordUpdated(Result<CredentialItem, String>),
    PasswordDeleted(Result<String, String>),
    PasskeyDeleted(Result<String, String>),
    BrowserHostsInstalled(Result<(), String>),
}

pub struct PasswordsApp {
    pub mock: bool,
    pub prefs: SavedPrefs,
    prefs_save: SaveDeadline,
    pub cirrus_installed: bool,
    pub browser_hosts_installed: bool,
    pub browser_hosts_busy: bool,

    pub screen: Screen,
    pub status: DaemonStatus,
    pub vault: VaultData,
    pub security: SecurityReport,
    pub shared_groups: Vec<(String, usize)>,
    pub vault_revision: u64,
    list_cache: ListCache,
    visible_rows: Range<usize>,

    pub category: Category,
    pub search: TextEdit,
    pub selected: Option<SelectedItem>,
    pub password_revealed: bool,
    pub wifi_password_revealed: bool,
    pub sidebar_open: bool,

    // Onboarding wizard inputs
    pub onboarding_step: OnboardingStep,
    pub apple_id: TextEdit,
    pub apple_password: SecretInput,
    pub twofa_code: TextEdit,
    pub device_passcode: SecretInput,
    pub bottles: Vec<EscrowBottle>,
    pub selected_bottle: usize,
    pub confirm_escrow: bool,
    pub onboarding_busy: bool,
    /// The stored password is tried once per launch, never in a loop.
    saved_sign_in_tried: bool,
    pub onboarding_message: String,
    pub onboarding_error: Option<String>,

    // Lock screen
    pub unlock_busy: bool,
    pub unlock_method: Option<String>,
    pub unlock_pin: SecretInput,
    pub unlock_pin_required: bool,
    pub unlock_error: Option<String>,

    // Settings sheet
    pub settings_open: bool,
    pub confirm_signout: bool,
    pub fido2_adding: bool,
    pub fido2_label: TextEdit,
    pub fido2_pin: SecretInput,
    pub fido2_pin_needed: bool,
    pub fido2_busy: bool,
    pub fido2_error: Option<String>,

    // Password create / edit sheet
    pub editor_open: bool,
    pub editor_mode: EditorMode,
    pub ed_domain: TextEdit,
    pub ed_username: TextEdit,
    pub ed_password: TextEdit,
    pub ed_title: TextEdit,
    pub ed_busy: bool,
    pub ed_error: Option<String>,

    // Delete confirmation sheet
    pub delete_target: Option<DeleteTarget>,
    pub delete_busy: bool,
    pub delete_error: Option<String>,

    // Sync & TOTP refresh state
    pub syncing: bool,
    totp: TotpSchedule,
    pub detail_code: rune::RetainedRegion,
    pub last_totp_tick_sec: i64,
    pub now_unix: f64,

    // Feedback & clipboard
    pub toast: Option<Toast>,
    pub active_secret_copy: Option<SecretCopy>,

    // Compositor & redraw state
    pub glass: LibGlassBridge,
    pub dirty: bool,
    pub activity: WindowActivity,
    focused: bool,
    pub favicons: FaviconStore,

    // Background worker channel
    tx_bg: Sender<BgEvent>,
    rx_bg: Receiver<BgEvent>,
    waker: Option<Waker>,
}

impl PasswordsApp {
    pub fn new(mock: bool, prefs: SavedPrefs, force_onboarding: bool) -> Self {
        let (tx_bg, rx_bg) = mpsc::channel();
        let cirrus_installed = daemon::cirrus_binary().is_some();
        let browser_hosts_installed = daemon::browser_hosts_installed();
        let now_unix = unix_now_f64();

        let mut app = Self {
            mock,
            prefs,
            prefs_save: SaveDeadline::default(),
            cirrus_installed,
            browser_hosts_installed,
            browser_hosts_busy: false,
            screen: Screen::Loading,
            status: DaemonStatus::default(),
            vault: VaultData::default(),
            security: SecurityReport::default(),
            shared_groups: Vec::new(),
            vault_revision: 0,
            list_cache: ListCache::default(),
            visible_rows: 0..0,
            category: Category::All,
            search: TextEdit::default(),
            selected: None,
            password_revealed: false,
            wifi_password_revealed: false,
            sidebar_open: true,
            onboarding_step: OnboardingStep::Credentials,
            apple_id: TextEdit::default(),
            apple_password: SecretInput::default(),
            twofa_code: TextEdit::default(),
            device_passcode: SecretInput::default(),
            bottles: Vec::new(),
            selected_bottle: 0,
            confirm_escrow: false,
            onboarding_busy: false,
            saved_sign_in_tried: false,
            onboarding_message: String::new(),
            onboarding_error: None,
            unlock_busy: false,
            unlock_method: None,
            unlock_pin: SecretInput::default(),
            unlock_pin_required: false,
            unlock_error: None,
            settings_open: false,
            confirm_signout: false,
            fido2_adding: false,
            fido2_label: TextEdit::default(),
            fido2_pin: SecretInput::default(),
            fido2_pin_needed: false,
            fido2_busy: false,
            fido2_error: None,
            editor_open: false,
            editor_mode: EditorMode::Create,
            ed_domain: TextEdit::default(),
            ed_username: TextEdit::default(),
            ed_password: TextEdit::default(),
            ed_title: TextEdit::default(),
            ed_busy: false,
            ed_error: None,
            delete_target: None,
            delete_busy: false,
            delete_error: None,
            syncing: false,
            totp: TotpSchedule::default(),
            detail_code: rune::RetainedRegion::new(),
            last_totp_tick_sec: now_unix as i64,
            now_unix,
            toast: None,
            active_secret_copy: None,
            glass: LibGlassBridge::open(1),
            dirty: true,
            activity: WindowActivity::Focused,
            focused: true,
            favicons: FaviconStore::new(),
            tx_bg,
            rx_bg,
            waker: None,
        };

        if mock {
            let (st, vault) = mock_vault_and_status();
            app.status = st;
            app.vault = vault;
            app.recompute_vault_stats();
            app.screen = if force_onboarding {
                Screen::Onboarding
            } else {
                Screen::Vault
            };
            app.ensure_valid_selection();
        }
        app
    }

    pub fn set_waker(&mut self, waker: Waker) {
        self.favicons.set_waker(waker.clone());
        self.waker = Some(waker);
    }

    pub fn set_focus(&mut self, focused: bool, tx: &mut Tx) {
        self.focused = focused;
        self.set_visible(self.activity.is_visible(), tx);
    }

    pub fn set_visible(&mut self, visible: bool, tx: &mut Tx) {
        let was_visible = self.activity.is_visible();
        self.activity = match (visible, self.focused) {
            (false, _) => WindowActivity::Hidden,
            (true, true) => WindowActivity::Focused,
            (true, false) => WindowActivity::Unfocused,
        };
        self.glass
            .clear_when_inactive(visible && self.focused, false);
        if visible {
            self.now_unix = unix_now_f64();
            self.dirty = true;
            if !was_visible {
                self.request_visible_icons();
            }
            tx.wake_after(Duration::from_millis(16));
        } else {
            self.favicons.trim_for_rest();
        }
    }

    pub fn on_rest(&mut self, _: &mut Tx) -> bool {
        // Rune also rests a visible window after ten quiet seconds.
        if !self.activity.is_visible() {
            self.activity = WindowActivity::Sleeping;
        }
        self.glass
            .clear_when_inactive(self.activity == WindowActivity::Focused, false);
        self.favicons.trim_for_rest();
        false
    }

    pub fn favicon_for(&self, domain: &str) -> Option<CachedFavicon> {
        if !self.prefs.show_favicons {
            return None;
        }
        self.favicons.get(domain)
    }

    pub fn toggle_favicons(&mut self) {
        self.prefs.show_favicons = !self.prefs.show_favicons;
        self.prefs_changed();
        self.dirty = true;
        if self.prefs.show_favicons {
            self.request_visible_icons();
        } else {
            self.favicons.clear();
        }
    }

    pub fn boot(&mut self) {
        if self.mock {
            return;
        }
        self.screen = Screen::Loading;
        self.spawn_bg(|tx| {
            let res = daemon::ensure_daemon_running().and_then(|()| daemon::get_status());
            let _ = tx.send(BgEvent::BootStatus(res));
        });
    }

    fn spawn_bg(&self, job: impl FnOnce(Sender<BgEvent>) + Send + 'static) {
        let tx = self.tx_bg.clone();
        let waker = self.waker.clone();
        let _ = rune::task::spawn("passwords-bg", move || {
            job(tx);
            if let Some(w) = waker {
                w();
            }
        });
    }

    pub fn show_toast(&mut self, msg: impl Into<String>, kind: ToastKind) {
        self.toast = Some(Toast {
            message: msg.into(),
            kind,
            expires_at: Instant::now() + TOAST_TTL,
        });
        self.dirty = true;
    }

    pub fn copy_secret_with_toast(&mut self, value: &str, label: &str, tx: &mut Tx) {
        if value.is_empty() {
            return;
        }
        self.active_secret_copy = Some(tx.copy_secret(value.to_owned(), SECRET_CLIPBOARD_TTL));
        self.show_toast(format!("Copied {label}"), ToastKind::Success);
    }

    pub fn copy_plain_with_toast(&mut self, value: &str, label: &str, tx: &mut Tx) {
        if value.is_empty() {
            return;
        }
        tx.copy(value.to_owned());
        self.show_toast(format!("Copied {label}"), ToastKind::Success);
    }

    pub fn select_category(&mut self, cat: Category) {
        if self.category != cat {
            self.category = cat;
            self.password_revealed = false;
            self.wifi_password_revealed = false;
            self.ensure_valid_selection();
            self.dirty = true;
        }
    }

    pub fn select_item(&mut self, item: SelectedItem) {
        if self.selected.as_ref() != Some(&item) {
            self.selected = Some(item);
            self.request_visible_icons();
            self.password_revealed = false;
            self.wifi_password_revealed = false;
            self.dirty = true;
        }
    }

    pub fn cycle_sort(&mut self) {
        self.prefs.sort = self.prefs.sort.next();
        self.prefs_changed();
        self.dirty = true;
    }

    pub fn ensure_valid_selection(&mut self) {
        let items = self.visible_items();
        if let Some(sel) = &self.selected
            && items.contains(sel)
        {
            return;
        }
        self.selected = items.first().cloned();
    }

    pub fn step_selection(&mut self, delta: isize) {
        let items = self.visible_items();
        if items.is_empty() {
            self.selected = None;
            return;
        }
        let cur = self
            .selected
            .as_ref()
            .and_then(|s| items.iter().position(|x| x == s));
        let next = match cur {
            Some(i) => (i as isize + delta).clamp(0, items.len() as isize - 1) as usize,
            None => 0,
        };
        self.select_item(items[next].clone());
    }

    pub fn selected_credential(&self) -> Option<(usize, &CredentialItem)> {
        if let Some(SelectedItem::Credential(idx)) = self.selected {
            self.vault.credentials.get(idx).map(|c| (idx, c))
        } else {
            None
        }
    }

    // ── Daemon Actions ───────────────────────────────────────────────────────

    pub fn fetch_vault(&mut self) {
        if self.mock {
            self.screen = Screen::Vault;
            self.ensure_valid_selection();
            return;
        }
        self.spawn_bg(|tx| {
            let res = daemon::load_vault();
            let _ = tx.send(BgEvent::VaultLoaded(res));
        });
    }

    pub fn install_browser_hosts(&mut self) {
        if self.browser_hosts_busy {
            return;
        }
        if self.mock {
            self.browser_hosts_installed = true;
            self.show_toast(
                "Browser Native Messaging hosts installed",
                ToastKind::Success,
            );
            return;
        }
        self.browser_hosts_busy = true;
        self.spawn_bg(|tx| {
            let res = daemon::install_browser_hosts();
            let _ = tx.send(BgEvent::BrowserHostsInstalled(res));
        });
    }

    pub fn trigger_sync(&mut self) {
        if self.syncing {
            return;
        }
        if self.mock {
            self.status.last_sync_ts = unix_now_f64() as i64;
            self.show_toast("Synced iCloud Keychain", ToastKind::Success);
            return;
        }
        self.syncing = true;
        self.dirty = true;
        self.spawn_bg(|tx| {
            let res = daemon::sync_now();
            let _ = tx.send(BgEvent::SyncFinished(res));
        });
    }

    pub fn trigger_lock(&mut self) {
        self.password_revealed = false;
        self.wifi_password_revealed = false;
        self.settings_open = false;
        if self.mock {
            self.screen = Screen::Locked;
            self.status.locked = true;
            self.show_toast("Vault Locked", ToastKind::Info);
            return;
        }
        self.spawn_bg(|tx| {
            let res = daemon::lock_now();
            let _ = tx.send(BgEvent::LockFinished(res));
        });
    }

    pub fn open_settings(&mut self) {
        self.settings_open = true;
        self.confirm_signout = false;
        self.fido2_error = None;
        self.refresh_status();
        self.dirty = true;
    }

    pub fn close_settings(&mut self) {
        self.settings_open = false;
        self.confirm_signout = false;
        self.fido2_adding = false;
        self.fido2_pin.clear();
        self.fido2_pin_needed = false;
        self.fido2_error = None;
        self.dirty = true;
    }

    pub fn refresh_status(&mut self) {
        if self.mock {
            return;
        }
        self.spawn_bg(|tx| {
            let res = daemon::get_status();
            let _ = tx.send(BgEvent::StatusRefreshed(res));
        });
    }

    pub fn trigger_unlock(&mut self) {
        let method = if self.status.touch_id_ready() {
            "touch_id"
        } else if self.status.security_key_ready() {
            "security_key"
        } else {
            "auto"
        };
        self.trigger_unlock_with(method);
    }

    pub fn trigger_unlock_with(&mut self, method: &str) {
        if self.unlock_busy {
            return;
        }
        self.unlock_error = None;
        if method != "security_key" {
            self.unlock_pin_required = false;
        }
        if self.mock {
            self.screen = Screen::Vault;
            self.status.locked = false;
            self.unlock_pin.clear();
            self.unlock_pin_required = false;
            self.show_toast("Unlocked Passwords", ToastKind::Success);
            return;
        }
        self.unlock_busy = true;
        self.unlock_method = Some(method.to_owned());
        let method_owned = method.to_owned();
        let pin = if method == "security_key" {
            let p = self.unlock_pin.expose_secret(|s| s.to_owned());
            (!p.trim().is_empty()).then_some(p)
        } else {
            None
        };
        self.dirty = true;
        self.spawn_bg(move |tx| {
            let res = daemon::auth_check(
                "Unlock iCloud Passwords",
                Some(method_owned.as_str()),
                pin.as_deref(),
            );
            let _ = tx.send(BgEvent::AuthFinished(res));
        });
    }

    pub fn update_daemon_config(
        &mut self,
        require_auth: Option<bool>,
        auto_sync_minutes: Option<u32>,
        idle_lock_minutes: Option<u32>,
    ) {
        self.apply_config_patch(ConfigPatch {
            require_auth,
            auto_sync_minutes,
            idle_lock_minutes,
            ..Default::default()
        });
    }

    pub fn update_auth_config(
        &mut self,
        touch_id_enabled: Option<bool>,
        security_key_enabled: Option<bool>,
        allow_password_fallback: Option<bool>,
    ) {
        self.apply_config_patch(ConfigPatch {
            touch_id_enabled,
            security_key_enabled,
            allow_password_fallback,
            ..Default::default()
        });
    }

    fn apply_config_patch(&mut self, patch: ConfigPatch) {
        if self.mock {
            if let Some(v) = patch.require_auth {
                self.status.require_auth = v;
            }
            if let Some(v) = patch.auto_sync_minutes {
                self.status.auto_sync_minutes = v;
            }
            if let Some(v) = patch.idle_lock_minutes {
                self.status.idle_lock_minutes = v;
            }
            if let Some(v) = patch.touch_id_enabled {
                self.status.touch_id_enabled = v;
            }
            if let Some(v) = patch.security_key_enabled {
                self.status.security_key_enabled = v;
            }
            if let Some(v) = patch.allow_password_fallback {
                self.status.allow_password_fallback = v;
            }
            self.dirty = true;
            return;
        }
        self.spawn_bg(move |tx| {
            let res = daemon::set_config(patch);
            let _ = tx.send(BgEvent::ConfigUpdated(res));
        });
    }

    pub fn start_enroll_security_key(&mut self) {
        self.fido2_adding = true;
        self.fido2_error = None;
        self.fido2_pin.clear();
        self.fido2_pin_needed = false;
        let suggested = self
            .status
            .connected_fido2_name()
            .unwrap_or("YubiKey")
            .to_owned();
        self.fido2_label = TextEdit::new(suggested);
        self.refresh_status();
        self.dirty = true;
    }

    pub fn cancel_enroll_security_key(&mut self) {
        self.fido2_adding = false;
        self.fido2_busy = false;
        self.fido2_pin.clear();
        self.fido2_pin_needed = false;
        self.fido2_error = None;
        self.dirty = true;
    }

    pub fn submit_enroll_security_key(&mut self) {
        if self.fido2_busy {
            return;
        }
        let label = self.fido2_label.text.trim().to_owned();
        let pin = self.fido2_pin.expose_secret(|s| s.to_owned());
        let pin_opt = (!pin.trim().is_empty()).then_some(pin);

        if self.mock {
            let now = unix_now_f64() as i64;
            let idx = self.status.security_keys.len() + 1;
            self.status
                .security_keys
                .push(crate::model::SecurityKeyInfo {
                    id: format!("mock-key-{idx}"),
                    label: if label.is_empty() {
                        format!("YubiKey #{idx}")
                    } else {
                        label
                    },
                    product_name: "YubiKey 5 Series".into(),
                    aaguid: String::new(),
                    added_at: now,
                    last_used_at: now,
                    requires_uv: false,
                });
            self.fido2_adding = false;
            self.fido2_pin.clear();
            self.show_toast("Security Key Enrolled", ToastKind::Success);
            return;
        }

        self.fido2_busy = true;
        self.fido2_error = None;
        self.dirty = true;
        self.spawn_bg(move |tx| {
            let res = daemon::fido2_enroll(
                (!label.is_empty()).then_some(label.as_str()),
                pin_opt.as_deref(),
                false,
            );
            let _ = tx.send(BgEvent::Fido2Enrolled(res));
        });
    }

    pub fn remove_security_key(&mut self, id: String) {
        if self.fido2_busy {
            return;
        }
        if self.mock {
            self.status.security_keys.retain(|k| k.id != id);
            self.show_toast("Security Key Removed", ToastKind::Info);
            return;
        }
        self.fido2_busy = true;
        self.fido2_error = None;
        self.dirty = true;
        self.spawn_bg(move |tx| {
            let res = daemon::fido2_remove(&id);
            let _ = tx.send(BgEvent::Fido2Removed(res));
        });
    }

    pub fn submit_login_credentials(&mut self) {
        if self.onboarding_busy {
            return;
        }
        let apple_id = self.apple_id.text.trim().to_owned();
        let password = self.apple_password.expose_secret(|s| s.to_owned());
        let use_saved = password.is_empty() && self.status.has_saved_password;
        if !use_saved && (apple_id.is_empty() || password.is_empty()) {
            self.onboarding_error =
                Some("Enter both your Apple Account email and password.".into());
            self.dirty = true;
            return;
        }
        self.onboarding_error = None;
        self.onboarding_busy = true;
        self.onboarding_message = "Signing in with Apple Account…".into();
        self.dirty = true;

        if self.mock {
            self.onboarding_busy = false;
            self.onboarding_step = OnboardingStep::TwoFactor;
            self.onboarding_message =
                "A 6-digit verification code was sent to your trusted Apple devices.".into();
            return;
        }

        self.spawn_bg(move |tx| {
            let outcome = match daemon::ensure_daemon_running() {
                Ok(()) => daemon::login_start(&apple_id, &password),
                Err(e) => LoginOutcome::Error {
                    state: "error".into(),
                    error: e,
                },
            };
            let _ = tx.send(BgEvent::LoginResult(outcome));
        });
    }

    pub fn submit_login_2fa(&mut self) {
        if self.onboarding_busy {
            return;
        }
        let code: String = self
            .twofa_code
            .text
            .chars()
            .filter(|c| c.is_ascii_digit())
            .collect();
        if code.len() < 6 {
            self.onboarding_error = Some("Enter the 6-digit Apple verification code.".into());
            self.dirty = true;
            return;
        }
        self.onboarding_error = None;
        self.onboarding_busy = true;
        self.onboarding_message = "Verifying code…".into();
        self.dirty = true;

        if self.mock {
            self.onboarding_busy = false;
            self.screen = Screen::Vault;
            self.show_toast("Signed in to iCloud Keychain", ToastKind::Success);
            return;
        }

        self.spawn_bg(move |tx| {
            let outcome = daemon::login_2fa(&code);
            let _ = tx.send(BgEvent::LoginResult(outcome));
        });
    }

    pub fn submit_login_passcode(&mut self) {
        if self.onboarding_busy {
            return;
        }
        let passcode = self.device_passcode.expose_secret(|s| s.to_owned());
        if passcode.is_empty() {
            self.onboarding_error =
                Some("Enter the passcode for the selected Apple device.".into());
            self.dirty = true;
            return;
        }
        if !self.confirm_escrow {
            self.onboarding_error =
                Some("Confirm the device passcode checkbox before unlocking.".into());
            self.dirty = true;
            return;
        }
        let bottle_idx = self.selected_bottle;
        self.onboarding_error = None;
        self.onboarding_busy = true;
        self.onboarding_message = "Joining iCloud Keychain and decrypting vault…".into();
        self.dirty = true;

        self.spawn_bg(move |tx| {
            let outcome = daemon::login_passcode(&passcode, bottle_idx);
            let _ = tx.send(BgEvent::LoginResult(outcome));
        });
    }

    pub fn cancel_onboarding_step(&mut self) {
        self.onboarding_step = OnboardingStep::Credentials;
        self.onboarding_busy = false;
        self.onboarding_error = None;
        self.onboarding_message.clear();
        self.twofa_code.clear();
        self.device_passcode.clear();
        self.confirm_escrow = false;
        self.bottles.clear();
        if !self.mock {
            self.spawn_bg(|_| daemon::login_cancel());
        }
        self.dirty = true;
    }

    pub fn trigger_logout(&mut self) {
        self.settings_open = false;
        self.confirm_signout = false;
        self.editor_open = false;
        self.delete_target = None;
        self.clear_vault();
        self.selected = None;
        self.apple_password.clear();
        self.twofa_code.clear();
        self.device_passcode.clear();
        self.onboarding_step = OnboardingStep::Credentials;
        self.onboarding_error = None;
        self.onboarding_message.clear();

        if self.mock {
            self.status.logged_in = false;
            self.status.joined = false;
            self.screen = Screen::Onboarding;
            self.show_toast("Signed Out", ToastKind::Info);
            return;
        }
        self.spawn_bg(|tx| {
            let res = daemon::logout();
            let _ = tx.send(BgEvent::LogoutFinished(res));
        });
    }

    pub fn open_new_password_sheet(&mut self) {
        self.settings_open = false;
        self.delete_target = None;
        self.editor_mode = EditorMode::Create;
        self.ed_domain.clear();
        self.ed_username.clear();
        self.ed_password.clear();
        self.ed_title.clear();
        self.ed_busy = false;
        self.ed_error = None;
        self.editor_open = true;
        self.dirty = true;
    }

    pub fn open_edit_password_sheet(&mut self, idx: usize) {
        let Some(cred) = self.vault.credentials.get(idx).cloned() else {
            return;
        };
        if cred.record_uuid.is_empty() || !cred.group.trim().is_empty() {
            return;
        }
        self.settings_open = false;
        self.delete_target = None;
        self.editor_mode = EditorMode::Edit {
            uuid: cred.record_uuid,
            etag: cred.etag,
        };
        self.ed_domain = TextEdit::new(cred.domain);
        self.ed_username = TextEdit::new(cred.username);
        self.ed_password = TextEdit::new(cred.password);
        self.ed_title = TextEdit::new(cred.title);
        self.ed_busy = false;
        self.ed_error = None;
        self.editor_open = true;
        self.dirty = true;
    }

    pub fn close_editor(&mut self) {
        if self.ed_busy {
            return;
        }
        self.editor_open = false;
        self.ed_password.clear();
        self.ed_error = None;
        self.dirty = true;
    }

    pub fn generate_editor_password(&mut self) {
        self.ed_password = TextEdit::new(generate_strong_password());
        self.dirty = true;
    }

    pub fn submit_editor(&mut self) {
        if self.ed_busy {
            return;
        }
        let domain = self.ed_domain.text.trim().to_owned();
        let username = self.ed_username.text.trim().to_owned();
        let password = self.ed_password.text.clone();
        let title = self.ed_title.text.trim().to_owned();

        if domain.is_empty() {
            self.ed_error = Some("Enter a website domain (for example, github.com).".into());
            self.dirty = true;
            return;
        }
        if password.is_empty() {
            self.ed_error = Some("Enter or generate a password.".into());
            self.dirty = true;
            return;
        }

        self.ed_error = None;
        self.ed_busy = true;
        self.dirty = true;

        match self.editor_mode.clone() {
            EditorMode::Create => {
                if self.mock {
                    let now = unix_now_f64();
                    let cred = CredentialItem {
                        url: if domain.contains("://") {
                            domain.clone()
                        } else {
                            format!("https://{domain}")
                        },
                        domain: domain.clone(),
                        username,
                        password,
                        title: if title.is_empty() { domain } else { title },
                        mdat: now,
                        record_uuid: format!("MOCK-NEW-{}", now as u64),
                        etag: "m-new".into(),
                        ..CredentialItem::default()
                    };
                    self.handle_bg_event(BgEvent::PasswordCreated(Ok(cred)));
                    return;
                }
                self.spawn_bg(move |tx| {
                    let res = daemon::create_password(&domain, &username, &password, &title);
                    let _ = tx.send(BgEvent::PasswordCreated(res));
                });
            }
            EditorMode::Edit { uuid, etag } => {
                if self.mock {
                    let now = unix_now_f64();
                    let updated = self
                        .vault
                        .credentials
                        .iter()
                        .find(|c| c.record_uuid == uuid)
                        .cloned()
                        .map(|mut c| {
                            c.domain = domain.clone();
                            c.url = if domain.contains("://") {
                                domain.clone()
                            } else {
                                format!("https://{domain}")
                            };
                            c.username = username.clone();
                            c.password = password.clone();
                            if !title.is_empty() {
                                c.title = title.clone();
                            }
                            c.mdat = now;
                            c.etag = format!("{etag}+");
                            c
                        })
                        .ok_or_else(|| "Item not found".to_owned());
                    self.handle_bg_event(BgEvent::PasswordUpdated(updated));
                    return;
                }
                self.spawn_bg(move |tx| {
                    let res = daemon::update_password(
                        &uuid, &etag, &domain, &username, &password, &title,
                    );
                    let _ = tx.send(BgEvent::PasswordUpdated(res));
                });
            }
        }
    }

    pub fn ask_delete_password(&mut self, idx: usize) {
        let Some(cred) = self.vault.credentials.get(idx) else {
            return;
        };
        if cred.record_uuid.is_empty() || !cred.group.trim().is_empty() {
            return;
        }
        self.delete_error = None;
        self.delete_busy = false;
        self.delete_target = Some(DeleteTarget::Password {
            uuid: cred.record_uuid.clone(),
            domain: cred.domain.clone(),
            username: cred.username.clone(),
            title: cred.display_title(),
        });
        self.dirty = true;
    }

    pub fn ask_delete_passkey(&mut self, idx: usize) {
        let Some(pk) = self.vault.passkeys.get(idx) else {
            return;
        };
        if pk.record_uuid.is_empty() || !pk.group.trim().is_empty() {
            return;
        }
        self.delete_error = None;
        self.delete_busy = false;
        self.delete_target = Some(DeleteTarget::Passkey {
            uuid: pk.record_uuid.clone(),
            rp_id: pk.rp_id.clone(),
            user_name: pk.user_name.clone(),
        });
        self.dirty = true;
    }

    pub fn cancel_delete(&mut self) {
        if self.delete_busy {
            return;
        }
        self.delete_target = None;
        self.delete_error = None;
        self.dirty = true;
    }

    pub fn confirm_delete(&mut self) {
        if self.delete_busy {
            return;
        }
        let Some(target) = self.delete_target.clone() else {
            return;
        };
        self.delete_busy = true;
        self.delete_error = None;
        self.dirty = true;

        match target {
            DeleteTarget::Password { uuid, domain, .. } => {
                if self.mock {
                    self.handle_bg_event(BgEvent::PasswordDeleted(Ok(uuid)));
                    return;
                }
                self.spawn_bg(move |tx| {
                    let res = daemon::delete_password(&uuid, &domain);
                    let _ = tx.send(BgEvent::PasswordDeleted(res));
                });
            }
            DeleteTarget::Passkey { uuid, rp_id, .. } => {
                if self.mock {
                    self.handle_bg_event(BgEvent::PasskeyDeleted(Ok(uuid)));
                    return;
                }
                self.spawn_bg(move |tx| {
                    let res = daemon::delete_passkey(&uuid, &rp_id);
                    let _ = tx.send(BgEvent::PasskeyDeleted(res));
                });
            }
        }
    }

    fn clear_vault(&mut self) {
        self.vault = VaultData::default();
        self.security = SecurityReport::default();
        self.shared_groups.clear();
        self.vault_revision += 1;
        self.list_cache = ListCache::default();
        self.visible_rows = 0..0;
        self.favicons.clear();
        self.totp = TotpSchedule::default();
    }

    fn recompute_vault_stats(&mut self) {
        self.vault_revision += 1;
        self.shared_groups = self.vault.shared_groups();
        self.totp = TotpSchedule::from_vault(&self.vault);
        self.security = SecurityReport::analyze(&self.vault.credentials);
        self.status.password_count = self.vault.credentials.len();
        self.status.totp_count = self.vault.credentials.iter().filter(|c| c.has_totp).count();
        self.status.passkey_count = self.vault.passkeys.len();
        self.status.wifi_count = self.vault.wifi.len();
    }

    // ── Poll & Event Draining ────────────────────────────────────────────────

    pub fn poll(&mut self, tx: &mut Tx) -> bool {
        let mut changed = std::mem::take(&mut self.dirty);

        // Drain background daemon results.
        while let Ok(ev) = self.rx_bg.try_recv() {
            changed = true;
            self.handle_bg_event(ev);
        }

        // Drain newly decoded website favicons.
        if self.favicons.drain() {
            if self.activity.is_visible() {
                changed = true;
            } else {
                self.favicons.trim_for_rest();
            }
        }

        // Expire toast automatically with a single exact wakeup (no 250 ms polling).
        if let Some(t) = &self.toast {
            if Instant::now() >= t.expires_at {
                self.toast = None;
                changed = true;
            } else if self.activity.is_visible() {
                tx.wake_after(cupertino_kit::toast_wait(t.expires_at));
            }
        }

        self.poll_prefs(tx);

        // Tick 2FA countdown rings once per exact whole-second boundary (1 Hz instead of 10 Hz)
        // and stop completely when the window is hidden or not displaying a 2FA code.
        let showing_2fa = self.activity.is_visible()
            && self.screen == Screen::Vault
            && ((self.category == Category::Codes && !self.visible_items().is_empty())
                || self.selected_credential().is_some_and(|(_, c)| c.has_totp));
        if showing_2fa {
            let now = unix_now_f64();
            let now_sec = now.floor() as i64;
            if now_sec != self.last_totp_tick_sec {
                self.now_unix = now;
                self.last_totp_tick_sec = now_sec;
                // The Codes list has multiple live rows. Elsewhere only the detail
                // indicator needs to repaint on ticks between code rollovers.
                if !changed
                    && self.category != Category::Codes
                    && let Some(token) = self.detail_code.mount_token()
                {
                    tx.invalidate_region(token);
                } else {
                    changed = true;
                }
            }
            if self.totp.due(now_sec, Instant::now()) {
                self.refresh_totp_codes(now_sec);
                changed |= self.mock;
            }
            tx.wake_after(cupertino_kit::next_second_wait(now));
        }

        changed
    }

    fn refresh_totp_codes(&mut self, now_sec: i64) {
        if self.mock {
            let period = 30;
            let expires = ((now_sec / period) + 1) * period;
            let counter = now_sec / period;
            for (i, c) in self.vault.credentials.iter_mut().enumerate() {
                if c.has_totp {
                    c.verification_code = mock_code(i as u64 + 1, counter);
                    c.totp_expires = expires;
                    c.totp_period = period;
                }
            }
            self.totp = TotpSchedule::from_vault(&self.vault);
            return;
        }
        self.totp.in_flight = true;
        let revision = self.vault_revision;
        self.spawn_bg(move |tx| {
            let res = daemon::refresh_totp_codes();
            let _ = tx.send(BgEvent::TotpRefreshed(revision, res));
        });
    }

    fn handle_bg_event(&mut self, ev: BgEvent) {
        match ev {
            BgEvent::BootStatus(Ok(st)) => {
                self.status = st.clone();
                if !st.logged_in
                    && self.apple_id.text.is_empty()
                    && let Some(home) = dirs::home_dir()
                    && let Ok(file) =
                        std::fs::File::open(home.join(".local/state/apple-ecosystem/account.json"))
                    && let Some(email) = onboarding_email(file)
                {
                    self.apple_id = TextEdit::new(email);
                }
                if !st.logged_in || !st.joined {
                    self.screen = Screen::Onboarding;
                    if st.has_saved_password && !self.saved_sign_in_tried {
                        self.saved_sign_in_tried = true;
                        self.apple_id = TextEdit::new(st.account.clone());
                        self.submit_login_credentials();
                    }
                } else if st.locked || st.require_auth {
                    self.screen = Screen::Locked;
                } else {
                    self.fetch_vault();
                }
            }
            BgEvent::BootStatus(Err(err)) => {
                self.screen = Screen::DaemonError(err);
            }
            BgEvent::StatusRefreshed(Ok(st)) => {
                self.status = st;
            }
            BgEvent::StatusRefreshed(Err(_)) => {}
            BgEvent::VaultLoaded(Ok(vault)) => {
                self.vault = vault;
                self.recompute_vault_stats();
                self.status.locked = false;
                self.screen = Screen::Vault;
                self.now_unix = unix_now_f64();
                self.ensure_valid_selection();
                self.request_visible_icons();
            }
            BgEvent::VaultLoaded(Err(VaultLoadError::AuthRequired(msg))) => {
                self.unlock_error = if msg.is_empty() { None } else { Some(msg) };
                self.screen = Screen::Locked;
            }
            BgEvent::VaultLoaded(Err(VaultLoadError::DaemonUnavailable(e))) => {
                self.screen = Screen::DaemonError(e);
            }
            BgEvent::VaultLoaded(Err(VaultLoadError::Other(e))) => {
                self.show_toast(e, ToastKind::Error);
                self.screen = Screen::Vault;
            }
            BgEvent::TotpRefreshed(revision, res) => {
                if revision != self.vault_revision {
                    return;
                }
                if let Ok(updates) = res {
                    // Consume each matching update once, preserving the daemon identity pair.
                    let mut updates: std::collections::HashMap<_, _> = updates
                        .into_iter()
                        .map(|u| {
                            (
                                (u.domain, u.username),
                                (u.verification_code, u.totp_expires, u.totp_period),
                            )
                        })
                        .collect();
                    for c in self.vault.credentials.iter_mut().filter(|c| c.has_totp) {
                        if let Some((code, expires, period)) =
                            updates.remove(&(c.domain.clone(), c.username.clone()))
                        {
                            c.verification_code = code;
                            c.totp_expires = expires;
                            c.totp_period = period;
                        }
                    }
                    self.now_unix = unix_now_f64();
                }
                self.totp
                    .finish(&self.vault, unix_now_f64() as i64, Instant::now());
            }
            BgEvent::SyncFinished(Ok(st)) => {
                self.syncing = false;
                self.status = st;
                self.fetch_vault();
                self.show_toast("Synced iCloud Keychain", ToastKind::Success);
            }
            BgEvent::SyncFinished(Err(err)) => {
                self.syncing = false;
                self.show_toast(err, ToastKind::Error);
            }
            BgEvent::AuthFinished(Ok(info)) => {
                self.unlock_busy = false;
                self.unlock_method = None;
                self.unlock_pin.clear();
                self.unlock_pin_required = false;
                self.unlock_error = None;
                let msg = match info.method_used.as_str() {
                    "touch_id" => "Unlocked with Touch ID".to_owned(),
                    "security_key" => match info.key_label {
                        Some(lbl) if !lbl.is_empty() => format!("Unlocked with {lbl}"),
                        _ => "Unlocked with Security Key".to_owned(),
                    },
                    _ => "Unlocked Passwords".to_owned(),
                };
                self.show_toast(msg, ToastKind::Success);
                self.fetch_vault();
            }
            BgEvent::AuthFinished(Err(err)) => {
                self.unlock_busy = false;
                self.unlock_method = None;
                if err.pin_required {
                    self.unlock_pin_required = true;
                }
                self.unlock_error = Some(err.message);
                self.refresh_status();
            }
            BgEvent::LockFinished(Ok(st)) => {
                self.status = st;
                self.clear_vault();
                self.selected = None;
                self.unlock_pin.clear();
                self.unlock_pin_required = false;
                self.unlock_error = None;
                self.screen = Screen::Locked;
                self.show_toast("Vault Locked", ToastKind::Info);
            }
            BgEvent::LockFinished(Err(err)) => {
                self.show_toast(err, ToastKind::Error);
            }
            BgEvent::ConfigUpdated(Ok(st)) => {
                self.status = st;
                self.show_toast("Settings Saved", ToastKind::Success);
            }
            BgEvent::ConfigUpdated(Err(err)) => {
                self.show_toast(err, ToastKind::Error);
            }
            BgEvent::Fido2Enrolled(Ok(st)) => {
                self.fido2_busy = false;
                self.fido2_adding = false;
                self.fido2_pin.clear();
                self.fido2_pin_needed = false;
                self.fido2_error = None;
                self.status = st;
                self.show_toast("Security Key Enrolled", ToastKind::Success);
            }
            BgEvent::Fido2Enrolled(Err(err)) => {
                self.fido2_busy = false;
                if err.pin_required {
                    self.fido2_pin_needed = true;
                }
                self.fido2_error = Some(err.message);
                self.refresh_status();
            }
            BgEvent::Fido2Removed(Ok(st)) => {
                self.fido2_busy = false;
                self.fido2_error = None;
                self.status = st;
                self.show_toast("Security Key Removed", ToastKind::Info);
            }
            BgEvent::Fido2Removed(Err(err)) => {
                self.fido2_busy = false;
                self.fido2_error = Some(err);
            }
            BgEvent::LoginResult(outcome) => {
                self.onboarding_busy = false;
                match outcome {
                    LoginOutcome::Needs2fa { message, .. } => {
                        self.onboarding_step = OnboardingStep::TwoFactor;
                        self.onboarding_message = message;
                        self.onboarding_error = None;
                        self.twofa_code.clear();
                    }
                    LoginOutcome::NeedsPasscode { bottles, message } => {
                        self.onboarding_step = OnboardingStep::DevicePasscode;
                        self.bottles = bottles;
                        self.selected_bottle = 0;
                        self.confirm_escrow = false;
                        self.device_passcode.clear();
                        self.onboarding_message = message;
                        self.onboarding_error = None;
                    }
                    LoginOutcome::Done { message, .. } => {
                        self.apple_password.clear();
                        self.twofa_code.clear();
                        self.device_passcode.clear();
                        self.onboarding_step = OnboardingStep::Credentials;
                        self.onboarding_error = None;
                        self.show_toast(message, ToastKind::Success);
                        self.boot();
                    }
                    LoginOutcome::Error { state, error } => {
                        if state == "needs_2fa" {
                            self.onboarding_step = OnboardingStep::TwoFactor;
                        } else if state == "needs_passcode" {
                            self.onboarding_step = OnboardingStep::DevicePasscode;
                        }
                        self.onboarding_error = Some(error);
                    }
                }
            }
            BgEvent::LogoutFinished(Ok(st)) => {
                self.status = st;
                self.screen = Screen::Onboarding;
                self.show_toast("Signed Out", ToastKind::Info);
            }
            BgEvent::LogoutFinished(Err(err)) => {
                self.show_toast(err, ToastKind::Error);
            }
            BgEvent::PasswordCreated(Ok(cred)) => {
                self.ed_busy = false;
                self.editor_open = false;
                self.ed_password.clear();
                self.ed_error = None;
                let new_idx = self.vault.credentials.len();
                self.vault.credentials.push(cred);
                self.recompute_vault_stats();
                self.status.last_sync_ts = unix_now_f64() as i64;
                self.category = Category::All;
                self.selected = Some(SelectedItem::Credential(new_idx));
                self.password_revealed = false;
                self.request_visible_icons();
                self.show_toast("Saved to iCloud Keychain", ToastKind::Success);
            }
            BgEvent::PasswordCreated(Err(err)) => {
                self.ed_busy = false;
                self.ed_error = Some(err);
            }
            BgEvent::PasswordUpdated(Ok(updated)) => {
                self.ed_busy = false;
                self.editor_open = false;
                self.ed_password.clear();
                self.ed_error = None;
                let mut target_idx = None;
                for (i, c) in self.vault.credentials.iter_mut().enumerate() {
                    if c.record_uuid == updated.record_uuid {
                        *c = updated.clone();
                        target_idx = Some(i);
                        break;
                    }
                }
                self.recompute_vault_stats();
                self.status.last_sync_ts = unix_now_f64() as i64;
                if let Some(i) = target_idx {
                    self.selected = Some(SelectedItem::Credential(i));
                }
                self.password_revealed = false;
                self.request_visible_icons();
                self.show_toast("Updated in iCloud Keychain", ToastKind::Success);
            }
            BgEvent::PasswordUpdated(Err(err)) => {
                self.ed_busy = false;
                self.ed_error = Some(err);
            }
            BgEvent::PasswordDeleted(Ok(uuid)) => {
                self.delete_busy = false;
                self.delete_target = None;
                self.delete_error = None;
                self.vault.credentials.retain(|c| c.record_uuid != uuid);
                self.recompute_vault_stats();
                self.status.last_sync_ts = unix_now_f64() as i64;
                self.password_revealed = false;
                self.ensure_valid_selection();
                self.show_toast("Deleted from iCloud Keychain", ToastKind::Info);
            }
            BgEvent::PasswordDeleted(Err(err)) => {
                self.delete_busy = false;
                self.delete_error = Some(err);
            }
            BgEvent::PasskeyDeleted(Ok(uuid)) => {
                self.delete_busy = false;
                self.delete_target = None;
                self.delete_error = None;
                self.vault.passkeys.retain(|p| p.record_uuid != uuid);
                self.recompute_vault_stats();
                self.status.last_sync_ts = unix_now_f64() as i64;
                self.ensure_valid_selection();
                self.show_toast("Deleted Passkey from iCloud Keychain", ToastKind::Info);
            }
            BgEvent::PasskeyDeleted(Err(err)) => {
                self.delete_busy = false;
                self.delete_error = Some(err);
            }
            BgEvent::BrowserHostsInstalled(Ok(())) => {
                self.browser_hosts_busy = false;
                self.browser_hosts_installed = daemon::browser_hosts_installed();
                self.show_toast("Chrome & Firefox hosts installed", ToastKind::Success);
            }
            BgEvent::BrowserHostsInstalled(Err(err)) => {
                self.browser_hosts_busy = false;
                self.show_toast(err, ToastKind::Error);
            }
        }
    }
}

fn onboarding_email(reader: impl std::io::Read) -> Option<String> {
    #[derive(Deserialize)]
    struct Account {
        #[serde(alias = "email", alias = "account_email")]
        apple_id: String,
        signed_in: Option<bool>,
    }
    let account: Account = serde_json::from_reader(reader.take(64 * 1024)).ok()?;
    let email = account.apple_id.trim();
    let (local, domain) = email.split_once('@')?;
    (account.signed_in != Some(false)
        && !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && !email.contains(char::is_whitespace)
        && email.len() <= 254)
        .then(|| email.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn onboarding_only_reads_a_hub_email() {
        assert_eq!(
            onboarding_email(
                &br#"{"apple_id":"user@example.org","signed_in":true,"dsid":"ignored"}"#[..]
            )
            .as_deref(),
            Some("user@example.org")
        );
        assert!(
            onboarding_email(&br#"{"apple_id":"user@example.org","signed_in":false}"#[..])
                .is_none()
        );
        assert!(onboarding_email(&br#"{"apple_id":"12345678"}"#[..]).is_none());
        assert!(onboarding_email(&b"bad json"[..]).is_none());
    }
}
