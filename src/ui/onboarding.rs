//! Apple Account sign-in onboarding wizard, Lock Screen, Daemon Error screen, and Settings sheet.

use cupertino_kit::{
    Accent, Appearance, Theme, Tint, accent_btn, destructive_btn, divider_subtle,
    glass_over_compositor, ic, icon_btn, icons, inset_divider, label, label_trunc, label_wrap,
    labeled_secret_field, labeled_text_field, modal_sheet_dismiss, pill_badge, pin_fill,
    secondary_btn, segmented_pill, switch_control, theme,
};
use rune::{Align, Color, Cursor, El, ScrollSpec, Tx, col, el, row};

use crate::model::format_relative_ts;
use crate::state::{OnboardingStep, PasswordsApp};

pub fn onboarding_view(s: &PasswordsApp, t: Theme) -> El {
    let icon_bg = t.accent;

    let step_content = match s.onboarding_step {
        OnboardingStep::Credentials => col()
            .w_full()
            .gap(14.0)
            .child(labeled_text_field(
                "ob-apple-id",
                "ob-apple-id-in",
                "Apple Account",
                "name@icloud.com",
                &s.apple_id,
                |s: &mut PasswordsApp| &mut s.apple_id,
                Some(|_s: &mut PasswordsApp, tx: &mut Tx| {
                    tx.focus("ob-apple-pw-in", true);
                }),
                t,
            ))
            .child(labeled_secret_field(
                "ob-apple-pw",
                "ob-apple-pw-in",
                "Password",
                if s.status.has_saved_password {
                    "Saved, leave empty to reuse"
                } else {
                    "Required"
                },
                &s.apple_password,
                |s: &mut PasswordsApp| &mut s.apple_password,
                Some(|s: &mut PasswordsApp, _tx: &mut Tx| s.submit_login_credentials()),
                t,
            ))
            .child(
                row()
                    .w_full()
                    .pt(4.0)
                    .gap(10.0)
                    .center_y()
                    .child(ic(&icons::SHIELD_CHECK, 15.0, t.green))
                    .child(
                        label_wrap(
                            "End-to-end encrypted iCloud Keychain sync. Shared automatically with Cirrus.",
                            theme::CAPTION,
                            t.text3,
                        )
                        .grow(1.0)
                        .shrink(),
                    ),
            )
            .child(
                el().w_full().pt(4.0).child(
                    accent_btn(
                        "ob-continue",
                        None,
                        if s.onboarding_busy {
                            "Signing In…"
                        } else {
                            "Continue"
                        },
                        t,
                    )
                    .w_full()
                    .h(38.0)
                    .disabled(s.onboarding_busy)
                    .on_press(|s: &mut PasswordsApp| s.submit_login_credentials()),
                ),
            ),

        OnboardingStep::TwoFactor => col()
            .w_full()
            .gap(14.0)
            .child(label_wrap(
                if s.onboarding_message.is_empty() {
                    "Enter the 6-digit verification code sent to your trusted Apple devices."
                } else {
                    s.onboarding_message.as_str()
                },
                theme::BODY,
                t.text2,
            ))
            .child(labeled_text_field(
                "ob-2fa",
                "ob-2fa-in",
                "Verification Code",
                "000 000",
                &s.twofa_code,
                |s: &mut PasswordsApp| &mut s.twofa_code,
                Some(|s: &mut PasswordsApp, _tx: &mut Tx| s.submit_login_2fa()),
                t,
            ))
            .child(
                row()
                    .w_full()
                    .pt(6.0)
                    .justify_between()
                    .child(
                        secondary_btn("ob-2fa-back", Some(&icons::CHEVRON_LEFT), "Back", t)
                            .disabled(s.onboarding_busy)
                            .on_press(|s: &mut PasswordsApp| s.cancel_onboarding_step()),
                    )
                    .child(
                        accent_btn(
                            "ob-2fa-verify",
                            None,
                            if s.onboarding_busy {
                                "Verifying…"
                            } else {
                                "Verify"
                            },
                            t,
                        )
                        .disabled(s.onboarding_busy)
                        .on_press(|s: &mut PasswordsApp| s.submit_login_2fa()),
                    ),
            ),

        OnboardingStep::DevicePasscode => {
            let mut bottle_list = col()
                .w_full()
                .radius(10.0)
                .continuous_corners()
                .fill(t.surface_alt)
                .border(t.hair, t.sep)
                .clip_rounded(10.0);
            let total = s.bottles.len();
            for (i, b) in s.bottles.iter().enumerate() {
                let active = s.selected_bottle == i;
                let idx = b.index;
                bottle_list = bottle_list.child(
                    row()
                        .key(format!("bottle-{i}"))
                        .w_full()
                        .h(40.0)
                        .px(12.0)
                        .gap(10.0)
                        .center_y()
                        .fill(if active {
                            t.accent.alpha(0.16)
                        } else {
                            Color::TRANSPARENT
                        })
                        .hover(t.hover)
                        .cursor(Cursor::Pointer)
                        .on_press(move |s: &mut PasswordsApp| s.selected_bottle = idx)
                        .child(label_trunc(&b.label, theme::BODY, t.text).grow(1.0).shrink())
                        .child(if active {
                            ic(&icons::CHECK, 14.0, t.accent_text)
                        } else {
                            el().size(14.0, 14.0)
                        }),
                );
                if i + 1 < total {
                    bottle_list = bottle_list.child(inset_divider(12.0, t));
                }
            }

            col()
                .w_full()
                .gap(14.0)
                .child(label_wrap(
                    "Choose a trusted Apple device and enter its passcode to unlock iCloud Keychain on this machine.",
                    theme::BODY,
                    t.text2,
                ))
                .child(bottle_list)
                .child(labeled_secret_field(
                    "ob-passcode",
                    "ob-passcode-in",
                    "Device Passcode",
                    "Enter passcode",
                    &s.device_passcode,
                    |s: &mut PasswordsApp| &mut s.device_passcode,
                    Some(|s: &mut PasswordsApp, _tx: &mut Tx| s.submit_login_passcode()),
                    t,
                ))
                .child(
                    row()
                        .key("ob-confirm-escrow")
                        .w_full()
                        .gap(10.0)
                        .center_y()
                        .cursor(Cursor::Pointer)
                        .on_press(|s: &mut PasswordsApp| s.confirm_escrow = !s.confirm_escrow)
                        .child(switch_control(
                            "ob-confirm-sw",
                            s.confirm_escrow,
                            "Confirm device passcode",
                            t,
                        )
                        .on_press(|s: &mut PasswordsApp| s.confirm_escrow = !s.confirm_escrow))
                        .child(
                            label_wrap(
                                "I understand Apple limits failed passcode attempts.",
                                theme::CAPTION,
                                t.text2,
                            )
                            .grow(1.0)
                            .shrink(),
                        ),
                )
                .child(
                    row()
                        .w_full()
                        .pt(4.0)
                        .justify_between()
                        .child(
                            secondary_btn("ob-pc-back", Some(&icons::CHEVRON_LEFT), "Back", t)
                                .disabled(s.onboarding_busy)
                                .on_press(|s: &mut PasswordsApp| s.cancel_onboarding_step()),
                        )
                        .child(
                            accent_btn(
                                "ob-pc-unlock",
                                Some(&icons::UNLOCK),
                                if s.onboarding_busy {
                                    "Unlocking…"
                                } else {
                                    "Unlock Keychain"
                                },
                                t,
                            )
                            .disabled(s.onboarding_busy)
                            .on_press(|s: &mut PasswordsApp| s.submit_login_passcode()),
                        ),
                )
        }
    };

    let mut card_body = col()
        .w(410.0)
        .px(28.0)
        .py(28.0)
        .gap(18.0)
        .child(
            col()
                .w_full()
                .items_center()
                .gap(10.0)
                .child(
                    el().size(56.0, 56.0)
                        .radius(15.0)
                        .continuous_corners()
                        .center()
                        .fill(icon_bg)
                        .child(ic(&icons::KEY, 27.0, Color::WHITE)),
                )
                .child(label("Passwords", theme::LARGE_TITLE, t.text))
                .child(label(
                    match s.onboarding_step {
                        OnboardingStep::Credentials => "Sign in with your Apple Account",
                        OnboardingStep::TwoFactor => "Two-Factor Authentication",
                        OnboardingStep::DevicePasscode => "Unlock iCloud Keychain",
                    },
                    theme::SUBHEAD,
                    t.text2,
                )),
        )
        .child(step_content);

    if let Some(err) = &s.onboarding_error {
        card_body = card_body.child(
            row()
                .w_full()
                .px(12.0)
                .py(9.0)
                .gap(8.0)
                .center_y()
                .radius(9.0)
                .fill(t.red.alpha(0.14))
                .child(ic(&icons::ALERT, 14.5, t.red))
                .child(
                    label_wrap(err.as_str(), theme::SMALL, t.red)
                        .grow(1.0)
                        .shrink(),
                ),
        );
    }

    let bg = if t.glass.solid {
        if t.dark {
            Color::srgb(0x0D0D0F)
        } else {
            Color::srgb(0xF2F2F7)
        }
    } else {
        Color::TRANSPARENT
    };

    let card_shell = if t.glass.solid {
        el().radius(18.0)
            .continuous_corners()
            .fill(if t.dark {
                Color::srgb(0x1A1A1D)
            } else {
                Color::srgb(0xFFFFFF)
            })
            .border(
                t.hair,
                if t.dark {
                    Color::WHITE.alpha(0.09)
                } else {
                    Color::BLACK.alpha(0.08)
                },
            )
            .shadow(
                16.0,
                36.0,
                Color::BLACK.alpha(if t.dark { 0.42 } else { 0.10 }),
            )
            .child(card_body)
    } else {
        glass_over_compositor(card_body, 18.0, Tint::Bar, t)
    };

    pin_fill(el().key("onboarding-root"))
        .fill(bg)
        .center()
        .child(
            el().pin(Some(0.0), Some(0.0), Some(0.0), None)
                .h(44.0)
                .window_drag(),
        )
        .child(card_shell)
}

pub fn lock_view(s: &PasswordsApp, t: Theme) -> El {
    let touch_ready = s.status.touch_id_ready();
    let yk_ready = s.status.security_key_ready();
    let allow_pw = s.status.allow_password_fallback || (!touch_ready && !yk_ready);

    // Primary unlock method priority: Touch ID (if enrolled & enabled) -> Security Key -> System Password
    let primary_method = if touch_ready {
        "touch_id"
    } else if yk_ready {
        "security_key"
    } else {
        "password"
    };

    let (hero_icon, hero_color, hero_bg) = match primary_method {
        "touch_id" => (&icons::FINGERPRINT, t.accent_text, t.accent.alpha(0.16)),
        "security_key" => (&icons::SECURITY_KEY, t.green, t.green.alpha(0.16)),
        _ => (&icons::LOCK, t.text, t.control),
    };

    let active_method = s.unlock_method.as_deref().unwrap_or(primary_method);
    let primary_label = if s.unlock_busy {
        match active_method {
            "touch_id" => "Touch the Touch ID sensor…",
            "security_key" => "Touch your Security Key…",
            _ => "Authenticating…",
        }
    } else {
        match primary_method {
            "touch_id" => "Unlock with Touch ID",
            "security_key" => "Unlock with Security Key",
            _ => "Unlock",
        }
    };

    let primary_icon = match primary_method {
        "touch_id" => &icons::FINGERPRINT,
        "security_key" => &icons::SECURITY_KEY,
        _ => &icons::UNLOCK,
    };

    let mut inner = col()
        .w(396.0)
        .px(28.0)
        .py(30.0)
        .items_center()
        .gap(14.0)
        .child(
            el().size(56.0, 56.0)
                .radius(15.0)
                .continuous_corners()
                .center()
                .fill(hero_bg)
                .child(ic(hero_icon, 27.0, hero_color)),
        )
        .child(label("Passwords is Locked", theme::PAGE_TITLE, t.text))
        .child(
            label_wrap(
                if s.status.account.is_empty() {
                    "Authenticate to view your saved passwords and verification codes."
                } else {
                    s.status.account.as_str()
                },
                theme::SUBHEAD,
                t.text2,
            )
            .align(Align::Center),
        );

    // Connected Security Key presence pill when a key is enrolled
    if yk_ready {
        let key_pill = if let Some(dev_name) = s.status.connected_fido2_name() {
            pill_badge(format!("{dev_name} connected"), t.green, 0.16)
        } else {
            pill_badge("Insert Security Key to unlock", t.text2, 0.12)
        };
        inner = inner.child(
            row().center_y().gap(6.0).child(key_pill).child(
                icon_btn(
                    "lock-refresh-hw",
                    &icons::REFRESH,
                    12.5,
                    t.text3,
                    "Re-scan Security Keys",
                    t,
                )
                .on_press(|s: &mut PasswordsApp| s.refresh_status()),
            ),
        );
    }

    // Inline FIDO2 PIN input when the connected YubiKey requires PIN / UV
    if s.unlock_pin_required {
        inner = inner.child(el().w_full().child(labeled_secret_field(
            "lock-fido-pin",
            "lock-fido-pin-in",
            "Security Key PIN",
            "Enter FIDO2 PIN",
            &s.unlock_pin,
            |s: &mut PasswordsApp| &mut s.unlock_pin,
            Some(|s: &mut PasswordsApp, _tx: &mut Tx| s.trigger_unlock_with("security_key")),
            t,
        )));
    }

    let primary_m = primary_method;
    inner = inner.child(
        el().w_full().pt(4.0).child(
            accent_btn("lock-unlock", Some(primary_icon), primary_label, t)
                .w_full()
                .h(38.0)
                .disabled(s.unlock_busy)
                .on_press(move |s: &mut PasswordsApp| s.trigger_unlock_with(primary_m)),
        ),
    );

    // Alternative unlock method buttons
    let mut alt_buttons = row().w_full().justify_center().gap(8.0);
    let mut has_alt = false;
    if touch_ready && primary_method != "touch_id" {
        has_alt = true;
        alt_buttons = alt_buttons.child(
            secondary_btn("lock-alt-tid", Some(&icons::FINGERPRINT), "Touch ID", t)
                .disabled(s.unlock_busy)
                .on_press(|s: &mut PasswordsApp| s.trigger_unlock_with("touch_id")),
        );
    }
    if yk_ready && primary_method != "security_key" {
        has_alt = true;
        alt_buttons = alt_buttons.child(
            secondary_btn("lock-alt-yk", Some(&icons::SECURITY_KEY), "Security Key", t)
                .disabled(s.unlock_busy)
                .on_press(|s: &mut PasswordsApp| s.trigger_unlock_with("security_key")),
        );
    }
    if allow_pw && primary_method != "password" {
        has_alt = true;
        alt_buttons = alt_buttons.child(
            secondary_btn("lock-alt-pw", Some(&icons::LOCK), "System Password", t)
                .disabled(s.unlock_busy)
                .on_press(|s: &mut PasswordsApp| s.trigger_unlock_with("password")),
        );
    }
    if has_alt {
        inner = inner.child(alt_buttons);
    }

    if let Some(err) = &s.unlock_error {
        inner = inner.child(
            row()
                .w_full()
                .px(12.0)
                .py(9.0)
                .gap(8.0)
                .center_y()
                .radius(9.0)
                .fill(t.red.alpha(0.14))
                .child(ic(&icons::ALERT, 14.5, t.red))
                .child(
                    label_wrap(err.as_str(), theme::SMALL, t.red)
                        .grow(1.0)
                        .shrink(),
                ),
        );
    }

    let bg = if t.glass.solid {
        if t.dark {
            Color::srgb(0x0D0D0F)
        } else {
            Color::srgb(0xF2F2F7)
        }
    } else {
        Color::TRANSPARENT
    };

    pin_fill(el().key("lock-root"))
        .fill(bg)
        .center()
        .child(
            el().pin(Some(0.0), Some(0.0), Some(0.0), None)
                .h(44.0)
                .window_drag(),
        )
        .child(glass_over_compositor(inner, 18.0, Tint::Bar, t))
}

pub fn loading_view(t: Theme) -> El {
    pin_fill(el().key("loading-root"))
        .fill(if t.glass.solid {
            t.bg
        } else {
            Color::TRANSPARENT
        })
        .center()
        .child(
            col()
                .items_center()
                .gap(12.0)
                .child(
                    el().size(48.0, 48.0)
                        .radius(13.0)
                        .continuous_corners()
                        .center()
                        .fill(t.accent)
                        .child(ic(&icons::KEY, 23.0, Color::WHITE)),
                )
                .child(label(
                    "Connecting to iCloud Keychain…",
                    theme::BODY,
                    t.text2,
                )),
        )
}

pub fn daemon_error_view(err: &str, t: Theme) -> El {
    let inner = col()
        .w(420.0)
        .px(28.0)
        .py(28.0)
        .items_center()
        .gap(14.0)
        .child(
            el().size(52.0, 52.0)
                .radius(14.0)
                .continuous_corners()
                .center()
                .fill(t.red.alpha(0.16))
                .child(ic(&icons::ALERT, 24.0, t.red)),
        )
        .child(label("Keychain Daemon Unavailable", theme::TITLE2, t.text))
        .child(label_wrap(err, theme::BODY, t.text2).align(Align::Center))
        .child(
            row().pt(6.0).gap(10.0).child(
                accent_btn("err-retry", Some(&icons::REFRESH), "Retry", t)
                    .on_press(|s: &mut PasswordsApp| s.boot()),
            ),
        );

    pin_fill(el().key("err-root"))
        .fill(if t.glass.solid {
            t.bg
        } else {
            Color::TRANSPARENT
        })
        .center()
        .child(glass_over_compositor(inner, 18.0, Tint::Bar, t))
}

pub fn settings_sheet(s: &PasswordsApp, win_h: f32, t: Theme) -> El {
    let header = row()
        .w_full()
        .center_y()
        .justify_between()
        .child(label("Settings", theme::TITLE2, t.text))
        .child(
            icon_btn(
                "set-close",
                &icons::CLOSE,
                14.0,
                t.text2,
                "Close Settings",
                t,
            )
            .on_press(|s: &mut PasswordsApp| s.close_settings()),
        );

    const APPEARANCES: [Appearance; 3] = [Appearance::System, Appearance::Dark, Appearance::Light];
    let appearance_seg = segmented_pill(
        "set-appearance",
        &["System", "Dark", "Light"],
        APPEARANCES
            .iter()
            .position(|a| *a == s.prefs.appearance)
            .unwrap_or_default(),
        |s: &mut PasswordsApp, i| {
            s.prefs.appearance = APPEARANCES[i];
            s.prefs_changed();
        },
        t,
    );

    // Accent swatches
    let mut swatches = row().gap(8.0).center_y();
    for (acc, name) in Accent::PRESETS {
        let (fill, _) = acc.colors(t.dark);
        let active = s.prefs.accent == acc;
        swatches = swatches.child(
            el().key(format!("acc-{name}"))
                .size(20.0, 20.0)
                .radius(10.0)
                .fill(fill)
                .border(
                    if active { 2.0 } else { 0.0 },
                    if active { t.text } else { Color::TRANSPARENT },
                )
                .cursor(Cursor::Pointer)
                .role("radio")
                .label(name)
                .on_press(move |s: &mut PasswordsApp| {
                    s.prefs.accent = acc;
                    s.prefs_changed();
                }),
        );
    }

    const MINUTES: [u32; 5] = [0, 5, 15, 30, 60];
    const LABELS: [&str; 5] = ["Off", "5m", "15m", "30m", "1h"];
    let selected = |mins| {
        MINUTES
            .iter()
            .position(|&m| m == mins)
            .unwrap_or(usize::MAX)
    };
    let sync_pills = segmented_pill(
        "set-sync",
        &LABELS,
        selected(s.status.auto_sync_minutes),
        |s: &mut PasswordsApp, i| s.update_daemon_config(None, Some(MINUTES[i]), None),
        t,
    );
    let lock_pills = segmented_pill(
        "set-lock",
        &LABELS[..4],
        selected(s.status.idle_lock_minutes),
        |s: &mut PasswordsApp, i| s.update_daemon_config(None, None, Some(MINUTES[i])),
        t,
    );

    // ── Touch ID & Hardware Security Keys (YubiKey / FIDO2) ─────────────────
    let touch_sub = if !s.status.touch_id_detail.is_empty() {
        s.status.touch_id_detail.as_str()
    } else if s.status.touch_id_available && s.status.touch_id_enrolled {
        "Touch ID ready"
    } else if s.status.touch_id_available {
        "No fingerprints enrolled"
    } else {
        "Not available on this device"
    };

    let touch_control = if s.status.touch_id_available && s.status.touch_id_enrolled {
        switch_control(
            "set-touch-id",
            s.status.touch_id_enabled,
            "Unlock with Touch ID",
            t,
        )
        .on_press(|s: &mut PasswordsApp| {
            let next = !s.status.touch_id_enabled;
            s.update_auth_config(Some(next), None, None);
        })
    } else if s.status.touch_id_available {
        pill_badge("Enroll Finger", t.orange, 0.16)
    } else {
        pill_badge("Unavailable", t.text3, 0.12)
    };

    let mut yk_card = col()
        .w_full()
        .radius(11.0)
        .continuous_corners()
        .fill(t.surface_alt)
        .border(t.hair, t.sep_subtle)
        .px(12.0)
        .py(11.0)
        .gap(10.0);

    let yk_header = row()
        .w_full()
        .center_y()
        .justify_between()
        .gap(8.0)
        .child(
            row()
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .center_y()
                .gap(8.0)
                .child(ic(&icons::SECURITY_KEY, 15.0, t.green))
                .child(
                    col()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0)
                        .gap(1.0)
                        .child(label("Hardware Security Keys", theme::BODY_STRONG, t.text))
                        .child(label_trunc(
                            if let Some(name) = s.status.connected_fido2_name() {
                                format!("{name} detected")
                            } else {
                                "YubiKey / FIDO2 over USB".into()
                            },
                            theme::CAPTION,
                            if s.status.connected_fido2_name().is_some() {
                                t.green
                            } else {
                                t.text3
                            },
                        )),
                ),
        )
        .child(
            row()
                .center_y()
                .gap(6.0)
                .child(
                    icon_btn(
                        "set-fido-scan",
                        &icons::REFRESH,
                        13.0,
                        t.text3,
                        "Scan for Security Keys",
                        t,
                    )
                    .on_press(|s: &mut PasswordsApp| s.refresh_status()),
                )
                .child(
                    secondary_btn("set-fido-add", None, "Add Key", t)
                        .disabled(s.fido2_busy || s.fido2_adding)
                        .on_press(|s: &mut PasswordsApp| s.start_enroll_security_key()),
                ),
        );
    yk_card = yk_card.child(yk_header);

    if !s.status.security_keys.is_empty() {
        let mut keys_list = col().w_full().gap(6.0);
        for k in &s.status.security_keys {
            let key_id = k.id.clone();
            let meta = if k.last_used_at > 0 {
                format!(
                    "{} · Last used {}",
                    k.product_name,
                    format_relative_ts(k.last_used_at)
                )
            } else if !k.product_name.is_empty() {
                k.product_name.clone()
            } else {
                "FIDO2 Security Key".into()
            };
            keys_list = keys_list.child(
                row()
                    .key(format!("enrolled-key-{}", k.id))
                    .w_full()
                    .px(10.0)
                    .py(7.0)
                    .radius(8.0)
                    .continuous_corners()
                    .fill(t.surface)
                    .border(t.hair, t.sep_subtle)
                    .center_y()
                    .justify_between()
                    .gap(8.0)
                    .child(
                        col()
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0)
                            .gap(1.0)
                            .child(label_trunc(&k.label, theme::SMALL_STRONG, t.text))
                            .child(label_trunc(meta, theme::CAPTION, t.text3)),
                    )
                    .child(
                        icon_btn(
                            &format!("rm-key-{}", k.id),
                            &icons::CLOSE,
                            12.5,
                            t.text3,
                            "Remove Security Key",
                            t,
                        )
                        .disabled(s.fido2_busy)
                        .on_press(move |s: &mut PasswordsApp| {
                            s.remove_security_key(key_id.clone())
                        }),
                    ),
            );
        }
        yk_card = yk_card.child(keys_list);
    } else if !s.fido2_adding {
        yk_card = yk_card.child(label_wrap(
            "Plug in a YubiKey or FIDO2 security key and click Add Key to unlock Passwords with a tap.",
            theme::CAPTION,
            t.text3,
        ));
    }

    if s.fido2_adding {
        let mut enroll_box = col()
            .w_full()
            .pt(4.0)
            .gap(10.0)
            .child(divider_subtle(t))
            .child(labeled_text_field(
                "set-fido-label",
                "set-fido-label-in",
                "Key Label",
                "YubiKey 5C",
                &s.fido2_label,
                |s: &mut PasswordsApp| &mut s.fido2_label,
                Some(|s: &mut PasswordsApp, _tx: &mut Tx| s.submit_enroll_security_key()),
                t,
            ));

        if s.fido2_pin_needed {
            enroll_box = enroll_box.child(labeled_secret_field(
                "set-fido-pin",
                "set-fido-pin-in",
                "FIDO2 PIN",
                "Enter Security Key PIN",
                &s.fido2_pin,
                |s: &mut PasswordsApp| &mut s.fido2_pin,
                Some(|s: &mut PasswordsApp, _tx: &mut Tx| s.submit_enroll_security_key()),
                t,
            ));
        }

        enroll_box = enroll_box.child(
            row()
                .w_full()
                .center_y()
                .justify_between()
                .gap(8.0)
                .child(if !s.fido2_pin_needed {
                    secondary_btn("set-fido-show-pin", None, "Enter PIN…", t)
                        .disabled(s.fido2_busy)
                        .on_press(|s: &mut PasswordsApp| s.fido2_pin_needed = true)
                } else {
                    el()
                })
                .child(
                    row()
                        .gap(8.0)
                        .child(
                            secondary_btn("set-fido-cancel", None, "Cancel", t)
                                .disabled(s.fido2_busy)
                                .on_press(|s: &mut PasswordsApp| s.cancel_enroll_security_key()),
                        )
                        .child(
                            accent_btn(
                                "set-fido-enroll",
                                Some(&icons::SECURITY_KEY),
                                if s.fido2_busy {
                                    "Touch Key…"
                                } else {
                                    "Enroll Key"
                                },
                                t,
                            )
                            .disabled(s.fido2_busy)
                            .on_press(|s: &mut PasswordsApp| s.submit_enroll_security_key()),
                        ),
                ),
        );

        yk_card = yk_card.child(enroll_box);
    }

    if let Some(err) = &s.fido2_error {
        yk_card = yk_card.child(
            row()
                .w_full()
                .px(10.0)
                .py(7.0)
                .gap(8.0)
                .center_y()
                .radius(8.0)
                .fill(t.red.alpha(0.14))
                .child(ic(&icons::ALERT, 13.5, t.red))
                .child(
                    label_wrap(err.as_str(), theme::CAPTION, t.red)
                        .grow(1.0)
                        .shrink(),
                ),
        );
    }

    let has_hw_unlock = s.status.touch_id_ready() || s.status.security_key_ready();

    let sec_label = if s.status.hardware_backed {
        format!(
            "Hardware-backed ({})",
            s.status.security_backend.to_uppercase()
        )
    } else if !s.status.security_backend.is_empty() {
        format!("Encrypted ({})", s.status.security_backend)
    } else {
        "Encrypted local vault".into()
    };

    let signout_row = if s.confirm_signout {
        row()
            .w_full()
            .center_y()
            .justify_between()
            .child(label(
                "Sign out and clear local vault?",
                theme::SMALL_STRONG,
                t.red,
            ))
            .child(
                row()
                    .gap(8.0)
                    .child(
                        secondary_btn("so-cancel", None, "Cancel", t)
                            .on_press(|s: &mut PasswordsApp| s.confirm_signout = false),
                    )
                    .child(
                        destructive_btn("so-confirm", Some(&icons::LOGOUT), "Sign Out", t)
                            .on_press(|s: &mut PasswordsApp| s.trigger_logout()),
                    ),
            )
    } else {
        row()
            .w_full()
            .center_y()
            .justify_between()
            .child(
                col()
                    .gap(1.0)
                    .child(label(
                        if s.status.account.is_empty() {
                            "Apple Account"
                        } else {
                            s.status.account.as_str()
                        },
                        theme::BODY_STRONG,
                        t.text,
                    ))
                    .child(label(sec_label, theme::CAPTION, t.text3)),
            )
            .child(
                destructive_btn("so-ask", Some(&icons::LOGOUT), "Sign Out", t)
                    .on_press(|s: &mut PasswordsApp| s.confirm_signout = true),
            )
    };

    let max_body_h = (win_h - 236.0).clamp(200.0, 480.0);
    let mut scroll_body = col()
        .key("settings-scroll-body")
        .w_full()
        .max_h(max_body_h)
        .pb(4.0)
        .gap(12.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(
            row()
                .w_full()
                .center_y()
                .justify_between()
                .child(label("Appearance", theme::BODY, t.text))
                .child(appearance_seg),
        )
        .child(
            row()
                .w_full()
                .center_y()
                .justify_between()
                .child(label("Accent", theme::BODY, t.text))
                .child(swatches),
        )
        .child(
            row()
                .w_full()
                .center_y()
                .justify_between()
                .child(
                    col()
                        .gap(1.0)
                        .child(label("Website Icons", theme::BODY, t.text))
                        .child(label(
                            "Fetch and cache site favicons",
                            theme::CAPTION,
                            t.text3,
                        )),
                )
                .child(
                    switch_control("set-favicons", s.prefs.show_favicons, "Website Icons", t)
                        .on_press(|s: &mut PasswordsApp| s.toggle_favicons()),
                ),
        )
        .child(divider_subtle(t))
        .child(
            row()
                .w_full()
                .center_y()
                .justify_between()
                .child(
                    col()
                        .gap(1.0)
                        .child(label("Require Authentication", theme::BODY, t.text))
                        .child(label(
                            "Prompt before viewing passwords",
                            theme::CAPTION,
                            t.text3,
                        )),
                )
                .child(
                    switch_control(
                        "set-req-auth",
                        s.status.require_auth,
                        "Require Authentication",
                        t,
                    )
                    .on_press(|s: &mut PasswordsApp| {
                        let next = !s.status.require_auth;
                        s.update_daemon_config(Some(next), None, None);
                    }),
                ),
        )
        .child(
            row()
                .w_full()
                .center_y()
                .justify_between()
                .gap(10.0)
                .child(
                    row()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0)
                        .center_y()
                        .gap(8.0)
                        .child(ic(
                            &icons::FINGERPRINT,
                            15.5,
                            if s.status.touch_id_available && s.status.touch_id_enrolled {
                                t.accent_text
                            } else {
                                t.text3
                            },
                        ))
                        .child(
                            col()
                                .grow(1.0)
                                .shrink()
                                .min_w(0.0)
                                .gap(1.0)
                                .child(label("Touch ID", theme::BODY, t.text))
                                .child(label_trunc(touch_sub, theme::CAPTION, t.text3)),
                        ),
                )
                .child(touch_control),
        )
        .child(yk_card);

    if has_hw_unlock {
        scroll_body = scroll_body.child(
            row()
                .w_full()
                .center_y()
                .justify_between()
                .child(
                    col()
                        .gap(1.0)
                        .child(label("System Password Fallback", theme::BODY, t.text))
                        .child(label(
                            "Allow login password if key is absent",
                            theme::CAPTION,
                            t.text3,
                        )),
                )
                .child(
                    switch_control(
                        "set-pw-fallback",
                        s.status.allow_password_fallback,
                        "System Password Fallback",
                        t,
                    )
                    .on_press(|s: &mut PasswordsApp| {
                        let next = !s.status.allow_password_fallback;
                        s.update_auth_config(None, None, Some(next));
                    }),
                ),
        );
    }

    scroll_body = scroll_body
        .child(
            row()
                .w_full()
                .center_y()
                .justify_between()
                .child(label("Auto-Sync", theme::BODY, t.text))
                .child(sync_pills),
        )
        .child(
            row()
                .w_full()
                .center_y()
                .justify_between()
                .child(label("Auto-Lock", theme::BODY, t.text))
                .child(lock_pills),
        )
        .child(divider_subtle(t))
        .child(
            row()
                .w_full()
                .center_y()
                .justify_between()
                .gap(8.0)
                .child(
                    row()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0)
                        .center_y()
                        .gap(8.0)
                        .child(ic(&icons::GLOBE, 14.5, t.accent_text))
                        .child(
                            col()
                                .grow(1.0)
                                .shrink()
                                .min_w(0.0)
                                .gap(1.0)
                                .child(label("Chrome & Firefox Extensions", theme::BODY, t.text))
                                .child(label_trunc(
                                    "Chrome, Brave, Vivaldi, Edge, Firefox, LibreWolf, Zen",
                                    theme::CAPTION,
                                    t.text3,
                                )),
                        ),
                )
                .child(
                    row()
                        .center_y()
                        .gap(6.0)
                        .child(pill_badge(
                            if s.browser_hosts_installed {
                                "Hosts Ready"
                            } else {
                                "Not Installed"
                            },
                            if s.browser_hosts_installed {
                                t.green
                            } else {
                                t.orange
                            },
                            0.15,
                        ))
                        .child(
                            secondary_btn(
                                "set-install-hosts",
                                None,
                                if s.browser_hosts_busy {
                                    "Installing…"
                                } else if s.browser_hosts_installed {
                                    "Refresh"
                                } else {
                                    "Install"
                                },
                                t,
                            )
                            .disabled(s.browser_hosts_busy)
                            .on_press(|s: &mut PasswordsApp| s.install_browser_hosts()),
                        ),
                ),
        )
        .child(
            row()
                .w_full()
                .center_y()
                .justify_between()
                .child(
                    row()
                        .center_y()
                        .gap(8.0)
                        .child(ic(&icons::GLOBE, 14.5, t.accent_text))
                        .child(label("Cirrus Browser Integration", theme::BODY, t.text)),
                )
                .child(pill_badge(
                    if s.cirrus_installed {
                        "Shared Daemon"
                    } else {
                        "Daemon Ready"
                    },
                    t.green,
                    0.15,
                )),
        );

    let content = col()
        .w_full()
        .gap(12.0)
        .child(header)
        .child(divider_subtle(t))
        .child(scroll_body)
        .child(divider_subtle(t))
        .child(signout_row);

    modal_sheet_dismiss(
        "settings-modal",
        480.0,
        content,
        t,
        PasswordsApp::close_settings,
    )
}
