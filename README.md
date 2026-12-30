# Passwords

A native macOS-style **iCloud Keychain, Passkeys & 2FA** desktop app and hardware-backed Rust daemon (`icp-keychaind`) for Linux.

<p align="center">
  <img src="assets/screenshot.png" alt="Passwords for Linux — Liquid Glass iCloud Keychain desktop app" width="100%" />
</p>

## Highlights

- **100% Pure Rust, Zero Python & Zero OpenSSL** — Both the desktop GUI (`passwords`) and the background iCloud Keychain daemon (`icp-keychaind`) live in one Cargo workspace using `rustls` with Apple's embedded Root CA. The stripped `icp-keychaind` binary is **~6.3 MB** and idles at **~6 MB RSS**.
- **Liquid Glass Design** — 3-column adaptive layout powered by [cupertino-kit](https://github.com/DjDeveloperr/cupertino-kit), [Rune](https://github.com/anomalyco/rune), and [libglass](https://github.com/DjDeveloperr/libglass) (240 Hz optical frost on Hyprland + solid fallback elsewhere), with category tiles (**All**, **Passkeys**, **Codes**, **Wi-Fi**, **Security**), **Shared Groups**, and inset-grouped detail cards.
- **Full iCloud Keychain Support** — Passwords (read, create, edit, and delete with guarded CKKS writes), live **2FA Verification Codes** with smooth 30-second radial countdown rings, synced **WebAuthn Passkeys** (list, sign, create, delete), **Wi-Fi** credentials, and **Shared Password Groups** (CloudKit PCS).
- **Hardware-Backed Vault Security** — Seals the 32-byte vault master key in **TPM 2.0** (direct `/dev/tpmrm0` TCG protocol, `systemd-creds`, `tpm2-tools`, or Linux kernel `trusted` keys) or **Apple SEP** (on Aurora Silicon), falling back gracefully through OS Secret Service and Linux kernel `@u` keyrings. Hardened with `mlock`, `zeroize`, `PR_SET_DUMPABLE=0`, `SO_PEERCRED` UID checks, and a zero-orphan vault guarantee.
- **Built-In Apple Account Onboarding** — Complete native sign-in flow right inside the app (GSA SRP → 6-digit Apple 2FA → Trusted Device Passcode escrow recovery → Octagon join → encrypted CKKS sync).
- **Cross-Browser AutoFill & Passkeys** — Native Messaging host (`icp-keychaind native-messaging`) and Manifest V3 WebExtension (`browser-extension/`) for **Chrome, Chromium, Brave, Vivaldi, Edge, Firefox, LibreWolf, and Zen** with inline Shadow DOM autofill, live 30s TOTP verification codes, Save/Update prompts, password generation, and an optional WebAuthn Passkey bridge with native security-key fallback.
- **Drop-In Cirrus Integration** — Installs `~/.config/icp/orion-passkeys` and `~/.config/icp/orion-export` wrappers backed by `icp-keychaind` and exposes both `icp-orion.sock` and `icp-keychain.sock` so [Cirrus](https://github.com/DjDeveloperr/Cirrus) and **Passwords** share one encrypted session, passkey signer, and sync schedule.

## Workspace Architecture

| Crate | Purpose |
| --- | --- |
| [`passwords`](src/) | Native Liquid Glass desktop app (Passwords, Passkeys, Live Codes, Wi-Fi, Shared Groups, Onboarding) |
| [`icp-proto`](crates/icp-proto/) | Wire-compatible protobuf codec, Cuttlefish, CloudKit framing, CKKS records, and `NSKeyedArchiver` |
| [`icp-crypto`](crates/icp-crypto/) | GSA SRP, Escrow SRP & `OTBottle`, CKKS ECIES / SF-ECIES / AES-256-SIV, Octagon P-384, PCS RFC 6637, WebAuthn P-256 & CBOR, TOTP |
| [`icp-vault`](crates/icp-vault/) | Hardware key sealing (TPM 2.0 / Apple SEP / Secret Service / kernel `keyctl`), `mlock` + `zeroize`, atomic encrypted store (`~/.config/icp/`) |
| [`icp-client`](crates/icp-client/) | Pure-Rust async Apple Auth, Anisette, Escrow recovery, Octagon peer join, CloudKit CKKS sync/writes, and PCS shared groups |
| [`icp-daemon`](crates/icp-daemon/) | `icp-keychaind` Unix socket RPC server, WebExtensions Native Messaging host (`native-messaging`, `install-browser-hosts`), & Cirrus drop-in CLI |
| [`browser-extension`](browser-extension/) | Zero-dependency Manifest V3 WebExtension for Chrome/Chromium/Brave/Vivaldi/Edge and Firefox/LibreWolf/Zen |

## Quick Start

1. **Run a local Anisette v3 server** (required for Apple Account sign-in and iCloud sync) on port `6970` (or set `ICP_ANISETTE_URL` in `~/.config/systemd/user/icp-orion-daemon.service`):

```bash
# Example using anisette-rs:
anisette-rs --state-dir ~/.local/share/anisette-rs serve --port 6970
```

2. **Build and install Passwords + `icp-keychaind`**:

```bash
./packaging/install.sh
```

This builds the entire release workspace (`passwords` + `icp-keychaind`), installs the binaries into `~/.local/bin`, writes the desktop entry and Cirrus helper wrappers, and installs, enables, and starts `icp-orion-daemon.service`.

Run the GUI with realistic demo data (no Apple Account required):

```bash
passwords --mock
```

### Daemon CLI

```bash
icp-keychaind status                  # Check session, sync status, item counts, and security backend
icp-keychaind sync                    # Trigger an immediate iCloud Keychain sync
icp-keychaind security-info           # Inspect TPM 2.0 / Apple SEP / keyring & mlock status
icp-keychaind upgrade-hw-key          # Re-seal the local vault master key into TPM 2.0 or Apple SEP
icp-keychaind install-browser-hosts   # Install Chrome & Firefox Native Messaging host manifests
icp-keychaind native-messaging        # WebExtensions stdio Native Messaging host (invoked by browser)
```

## Browser Extensions (Chrome & Firefox)

`./packaging/install.sh` automatically builds `browser-extension/` and runs `icp-keychaind install-browser-hosts`, registering `org.aurorasilicon.passwords.json` for **Chrome, Chromium, Brave, Vivaldi, Edge, Firefox, LibreWolf, and Zen**.

To build or install the browser extension manually:

```bash
./browser-extension/build.sh
icp-keychaind install-browser-hosts
```

### Chrome / Chromium / Brave / Vivaldi / Edge

1. Open `chrome://extensions` (or `brave://extensions`, `vivaldi://extensions`, `edge://extensions`).
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select `browser-extension/dist/chrome` (or `~/.local/share/passwords/browser-extension/chrome` if installed via `install.sh`).
4. Because `manifest.chrome.json` embeds a deterministic public key, Chrome always assigns extension ID `epjpmlaabmfeaicllidepdfedfeifefa`, matching the installed Native Messaging manifest automatically.
   - If you repackage with a custom key/ID, register it with `icp-keychaind install-browser-hosts --chrome-extension-id <your-32-char-id>`.

### Firefox / LibreWolf / Zen

1. **Quick test (temporary add-on):** open `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on…** → select `browser-extension/dist/firefox/manifest.json`.
2. **Packaged install:** install `browser-extension/dist/passwords-firefox.xpi` (or `~/.local/share/passwords/browser-extension/passwords-firefox.xpi`). The Gecko add-on ID `passwords@aurorasilicon.org` matches the installed Firefox/LibreWolf/Zen Native Messaging manifests automatically.

### Browser Integration Security Model

- **Browser-Verified Origin Isolation:** The background script derives origins exclusively from the browser-provided frame/tab URL (`sender.url` / `sender.tab.url`)—never trusting page or content-script claims. Domain matching enforces strict eTLD+1 & public-suffix boundaries (e.g., `sub.github.com` matches `github.com`, while `evil-github.com` and `evil.github.io` vs. `victim.github.io` never match).
- **Vault Lock Enforcement:** All credential, TOTP, and passkey requests honor `icp-keychaind`'s lock state and idle timeout; locked vaults trigger OS Touch ID, YubiKey FIDO2, or Polkit authentication.
- **Shadow DOM UI & Explicit Passkey Confirmation:** Inline autofill popovers, Save/Update banners, and WebAuthn passkey dialogs render inside closed Shadow DOM roots. Passkey signing/creation always requires explicit user confirmation and falls back seamlessly to native browser or hardware security keys.

### Enabling TPM 2.0 Hardware Sealing

If your Linux machine has a TPM 2.0 device (`/dev/tpmrm0`) but your user is not yet in the `tss` group:

```bash
sudo usermod -aG tss "$USER"
# Log out and back in, then seal your existing vault master key into TPM 2.0:
icp-keychaind upgrade-hw-key
```

Your encrypted vault files (`session.enc`, `vault.enc`, `passkeys.enc`) remain untouched—only the 32-byte master key is re-sealed inside the TPM.

## Stored Sign-In

After a successful sign-in the Apple Account password is kept inside `session.enc`, sealed with the same master key as the vault, so expired tokens are renewed without typing it again. Any process running as your user can ask for that key, so treat your user session as trusted. Signing out erases it, and a password Apple refuses is forgotten immediately. Device passcodes are never stored.

## Safety Guards for iCloud Writes

Every write to iCloud Keychain CKKS (`create_password`, `update_password`, `delete_password`, `create_passkey`, `delete_passkey`) is strictly guarded:

- **UUID collision checks** + CloudKit `SAVE_SEMANTICS_IF_NOT_EXISTS` on creation.
- **Mandatory `etag` concurrency checks** + `SAVE_SEMANTICS_IF_UNCHANGED` on updates, preserving all existing Apple plist attributes.
- **Pre-flight local round-trip decryption verification** on the exact encoded wire record before transmitting a single byte to Apple.
- **Decrypted domain / `rpId` verification** before any deletion.

## Keyboard Shortcuts

| Shortcut | Action |
| --- | --- |
| `Ctrl+F` or `/` | Focus search |
| `Ctrl+N` | Create new password |
| `↑` / `↓` | Navigate items |
| `Ctrl+C` | Copy selected password (Wayland password-hinted auto-clear after 30 s) |
| `Ctrl+Shift+C` | Copy selected 2FA verification code |
| `Ctrl+R` | Sync iCloud Keychain now |
| `Ctrl+L` | Lock vault |
| `Ctrl+,` | Open Settings |
| `Esc` | Close modal or clear search |

## Credits & Acknowledgements

- **[Sank6 / iCloud-Keychain-for-Linux](https://github.com/Sank6/iCloud-Keychain-for-Linux)** — This project's native Rust iCloud Keychain engine (`icp-proto`, `icp-crypto`, `icp-vault`, `icp-client`, `icp-daemon`) is a clean-room Rust rewrite built upon the protocol research, cryptographic documentation, and original Python reference implementation by **Sank6**. Huge credit and thanks to Sank6 for pioneering iCloud Keychain on Linux.
- Built with [cupertino-kit](https://github.com/DjDeveloperr/cupertino-kit), [Rune](https://github.com/anomalyco/rune), and [libglass](https://github.com/DjDeveloperr/libglass).

## License

MIT — see [LICENSE](LICENSE).
