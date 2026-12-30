//! Passwords — native macOS-style iCloud Keychain & 2FA desktop app for Linux.

mod daemon;
mod favicons;
mod model;
mod state;
mod ui;

use cupertino_kit::{Appearance, CupertinoAppExt, theme};
use rune::{App, AppSpec, Key, KeyEvent, Tx, WindowPlacement};

use model::Category;
use state::{PasswordsApp, SavedPrefs, Screen};

const DESKTOP_ID: &str = "com.djdeveloperr.Passwords";

fn main() {
    rune::set_app_id(DESKTOP_ID);
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).init();

    let headless = rune::is_headless();
    let extra = rune::extra_args();
    let mock =
        extra.iter().any(|a| a == "--mock") || (headless && !extra.iter().any(|a| a == "--real"));
    let force_onboarding = extra.iter().any(|a| a == "--onboarding");
    let start_codes = extra.iter().any(|a| a == "--codes");
    let start_light = extra.iter().any(|a| a == "--light");
    let start_new_sheet = extra.iter().any(|a| a == "--new-sheet");
    let start_settings = extra.iter().any(|a| a == "--settings");
    let start_locked = extra.iter().any(|a| a == "--locked");
    let start_select: Option<isize> = extra
        .iter()
        .find_map(|a| a.strip_prefix("--select="))
        .and_then(|v| v.parse().ok());

    let mut prefs = if headless {
        SavedPrefs {
            appearance: if start_light {
                Appearance::Light
            } else {
                Appearance::Dark
            },
            ..SavedPrefs::default()
        }
    } else {
        SavedPrefs::load()
    };
    if start_light {
        prefs.appearance = Appearance::Light;
    }

    let placement = if headless {
        None
    } else {
        prefs.window.map(|(x, y, w, h, maximized)| WindowPlacement {
            position: (x, y),
            content_position: (x, y),
            content_size: (w, h),
            maximized,
            ..Default::default()
        })
    };

    let initial_scheme = prefs.appearance.to_color_scheme();

    let spec = AppSpec {
        families: (theme::DEFAULT_SANS, theme::DEFAULT_MONO),
        min_size: Some((720.0, 480.0)),
        setup: Some(setup),
        poll: Some(poll),
        on_key: Some(on_key),
        ..AppSpec::without_init("Passwords", (1180.0, 740.0), ui::view)
    };

    let mut app = App::new(spec)
        .cupertino_low_power()
        .transparent(true)
        .color_scheme(initial_scheme)
        .on_placement(on_placement)
        .on_focus(PasswordsApp::set_focus)
        .on_visibility(on_visibility)
        .on_rest(PasswordsApp::on_rest)
        .on_close(PasswordsApp::flush_prefs)
        .on_quit(PasswordsApp::flush_prefs);

    // Only macOS uses a full-size titlebar. Elsewhere the window keeps the
    // frame and buttons of the desktop.
    #[cfg(target_os = "macos")]
    {
        app = app.titlebar(cupertino_kit::full_size_titlebar(44.0));
    }

    if let Some(p) = placement {
        app = app.window_placement(p);
    }

    app.init(move || {
        let mut s = PasswordsApp::new(mock, prefs, force_onboarding);
        if start_codes {
            s.select_category(Category::Codes);
        }
        if start_new_sheet {
            s.open_new_password_sheet();
        }
        if start_settings {
            s.open_settings();
        }
        if start_locked {
            s.screen = Screen::Locked;
            s.status.locked = true;
        }
        if let Some(delta) = start_select {
            s.step_selection(delta);
        }
        s
    })
    .run();
}

fn setup(s: &mut PasswordsApp, waker: rune::Waker) {
    s.set_waker(waker);
    s.boot();
}

fn poll(s: &mut PasswordsApp, _t: f64, tx: &mut Tx) -> bool {
    s.poll(tx)
}

fn on_visibility(s: &mut PasswordsApp, visible: bool, tx: &mut Tx) {
    s.set_visible(visible, tx);
}

fn on_placement(s: &mut PasswordsApp, p: WindowPlacement, tx: &mut Tx) -> bool {
    if p.minimized || p.full_screen {
        return false;
    }
    let frame = Some((
        p.content_position.0,
        p.content_position.1,
        p.content_size.0,
        p.content_size.1,
        p.maximized,
    ));
    if s.prefs.window != frame {
        s.prefs.window = frame;
        s.placement_changed(tx);
    }
    false
}

fn on_key(s: &mut PasswordsApp, e: &KeyEvent, tx: &mut Tx) -> bool {
    if e.is_command('f') {
        if s.screen == Screen::Vault {
            tx.focus("list-search-input", true);
            return true;
        }
    }
    if e.is_command('n') && s.screen == Screen::Vault {
        s.open_new_password_sheet();
        tx.focus("ed-domain-in", true);
        return true;
    }
    if e.is_command('r') && s.screen == Screen::Vault {
        s.trigger_sync();
        return true;
    }
    if e.is_command('l') && s.screen == Screen::Vault {
        s.trigger_lock();
        return true;
    }
    if e.is_command(',') && s.screen == Screen::Vault {
        if s.settings_open {
            s.close_settings();
        } else {
            s.open_settings();
        }
        return true;
    }

    if matches!(e.key, Key::Escape) {
        if !s.search.text.is_empty() {
            s.search.clear();
            s.ensure_valid_selection();
            return true;
        }
    }

    if tx.text_focused() {
        return false;
    }

    if s.screen == Screen::Locked && matches!(e.key, Key::Enter) {
        s.trigger_unlock();
        return true;
    }

    if s.screen == Screen::Vault {
        if matches!(&e.key, Key::Text(t) if t == "/") {
            tx.focus("list-search-input", true);
            return true;
        }
        if matches!(e.key, Key::Down) {
            s.step_selection(1);
            return true;
        }
        if matches!(e.key, Key::Up) {
            s.step_selection(-1);
            return true;
        }
        if e.is_command('c') {
            if let Some((_, cred)) = s.selected_credential() {
                if e.mods.shift && cred.has_totp && !cred.verification_code.is_empty() {
                    let code = cred.verification_code.clone();
                    s.copy_secret_with_toast(&code, "Verification Code", tx);
                    return true;
                }
                if !cred.password.is_empty() {
                    let pw = cred.password.clone();
                    s.copy_secret_with_toast(&pw, "Password", tx);
                    return true;
                }
            }
        }
    }

    false
}
