// Passwords — Toolbar Popup Controller
// Displays matching site logins, live 30s TOTP countdown rings, passkeys,
// full-vault search, strong password generator, and vault lock/unlock controls.

"use strict";

const api = typeof globalThis.browser !== "undefined" ? globalThis.browser : globalThis.chrome;

const state = {
  status: null,
  settings: {
    passkeyBridgeEnabled: false,
    inlineAutofillEnabled: true,
    savePromptsEnabled: true,
  },
  activeTab: null,
  siteCreds: [],
  sitePasskeys: [],
  allCreds: [],
  allPasskeys: [],
  activeTabName: "site", // "site" | "all" | "generator"
  settingsOpen: false,
  genMode: "apple", // "apple" | "custom"
  generatedPassword: "",
  totpTimer: null,
  totpRefreshing: false,
};

const $ = (id) => document.getElementById(id);

function sendBg(msg) {
  return new Promise((resolve) => {
    try {
      api.runtime.sendMessage(msg, (resp) => {
        if (api.runtime.lastError) {
          resolve({ ok: false, error: api.runtime.lastError.message });
          return;
        }
        resolve(resp || { ok: false });
      });
    } catch (err) {
      resolve({ ok: false, error: err?.message || "extension error" });
    }
  });
}

let toastTimer = null;
function showToast(text) {
  const el = $("toast");
  el.textContent = text;
  el.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add("hidden"), 2000);
}

async function copyText(text, label) {
  try {
    await navigator.clipboard.writeText(text);
    showToast(`Copied ${label}`);
  } catch {
    showToast("Clipboard permission denied");
  }
}

function escapeHtml(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function formatTotp(code) {
  const clean = String(code || "").replace(/\s+/g, "");
  if (clean.length === 6) return `${clean.slice(0, 3)} ${clean.slice(3)}`;
  if (clean.length === 8) return `${clean.slice(0, 4)} ${clean.slice(4)}`;
  return clean;
}

function initialsFor(title, domain) {
  const src = (title || domain || "P").replace(/^www\./i, "").trim();
  return (src[0] || "P").toUpperCase();
}

// ── View Switching ──────────────────────────────────────────────────────────

function showView(name) {
  ["view-settings", "view-offline", "view-locked", "view-main"].forEach((id) => {
    $(id).classList.toggle("hidden", id !== name);
  });
}

function setActiveTab(tabName) {
  state.activeTabName = tabName;
  document.querySelectorAll(".seg-btn").forEach((btn) => {
    const active = btn.dataset.tab === tabName;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", String(active));
  });
  $("tab-site").classList.toggle("hidden", tabName !== "site");
  $("tab-all").classList.toggle("hidden", tabName !== "all");
  $("tab-generator").classList.toggle("hidden", tabName !== "generator");

  if (tabName === "all") {
    loadAllAccounts($("search-input").value);
  } else if (tabName === "generator" && !state.generatedPassword) {
    regeneratePassword();
  }
}

// ── Boot & Status Rendering ─────────────────────────────────────────────────

async function boot() {
  const settingsResp = await sendBg({ type: "get_settings" });
  if (settingsResp?.ok && settingsResp.settings) {
    state.settings = settingsResp.settings;
  }
  syncSettingsUi();

  const st = await sendBg({ type: "status" });
  state.status = st;
  state.activeTab = st?.active_tab || null;

  if (!st || !st.ok || !st.daemon_running) {
    $("status-subtitle").textContent = "Disconnected";
    $("btn-lock").classList.add("hidden");
    $("offline-title").textContent = st?.native_host_error
      ? "Native Host Not Installed"
      : "Daemon Not Running";
    $("offline-message").textContent =
      st?.error ||
      "Make sure icp-orion-daemon.service is running and the Native Messaging host is installed.";
    if (!state.settingsOpen) showView("view-offline");
    renderDaemonInfo();
    return;
  }

  const total = st.total_count || 0;
  $("status-subtitle").textContent = st.locked
    ? "Vault Locked"
    : st.account
      ? `${st.account} · ${total} items`
      : `${total} items synced`;

  $("btn-lock").classList.toggle("hidden", Boolean(st.locked) || !st.require_auth);
  renderDaemonInfo();

  if (st.locked) {
    renderLockedView(st);
    if (!state.settingsOpen) showView("view-locked");
    return;
  }

  if (!state.settingsOpen) showView("view-main");
  await loadSiteAccounts();
  startTotpTicker();
}

function renderLockedView(st) {
  const am = st.auth_methods || {};
  const primaryBtn = $("btn-unlock-primary");
  const altWrap = $("unlock-alt-methods");
  altWrap.innerHTML = "";
  $("unlock-error").classList.add("hidden");

  let primaryMethod = "password";
  let primaryLabel = "Unlock with System Password";
  if (am.touch_id_ready) {
    primaryMethod = "touch_id";
    primaryLabel = "Unlock with Touch ID";
  } else if (am.security_key_ready) {
    primaryMethod = "security_key";
    primaryLabel = "Unlock with Security Key";
  }

  primaryBtn.textContent = primaryLabel;
  primaryBtn.onclick = () => triggerUnlock(primaryMethod);

  const alts = [];
  if (am.touch_id_ready && primaryMethod !== "touch_id") {
    alts.push(["touch_id", "Touch ID"]);
  }
  if (am.security_key_ready && primaryMethod !== "security_key") {
    alts.push(["security_key", "Security Key"]);
  }
  if (am.allow_password_fallback && primaryMethod !== "password") {
    alts.push(["password", "System Password"]);
  }
  for (const [method, lbl] of alts) {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "btn btn-secondary sm";
    b.textContent = lbl;
    b.addEventListener("click", () => triggerUnlock(method));
    altWrap.appendChild(b);
  }
}

async function triggerUnlock(method) {
  const primaryBtn = $("btn-unlock-primary");
  const errBox = $("unlock-error");
  errBox.classList.add("hidden");
  primaryBtn.disabled = true;
  primaryBtn.textContent =
    method === "touch_id"
      ? "Touch ID…"
      : method === "security_key"
        ? "Touch Security Key…"
        : "Authenticating…";

  const pin = $("unlock-pin").value || undefined;
  const resp = await sendBg({ type: "unlock", method, pin });
  primaryBtn.disabled = false;

  if (resp?.ok && resp.authenticated) {
    $("unlock-pin").value = "";
    $("pin-wrap").classList.add("hidden");
    showToast("Vault unlocked");
    await boot();
    return;
  }

  if (resp?.pin_required) {
    $("pin-wrap").classList.remove("hidden");
    $("unlock-pin").focus();
  }
  errBox.textContent = resp?.error || "Unlock failed";
  errBox.classList.remove("hidden");
  if (state.status) renderLockedView(state.status);
}

// ── Site & All Account Lists ────────────────────────────────────────────────

async function loadSiteAccounts() {
  const host = state.activeTab?.host;
  $("active-host").textContent = host || "Unsupported page";
  $("btn-add-login").classList.toggle("hidden", !host);

  if (!host) {
    state.siteCreds = [];
    state.sitePasskeys = [];
    $("site-count").textContent = "0";
    $("site-list").innerHTML =
      `<div class="empty-state">Open a website to autofill matching accounts, or switch to <strong>All</strong> to search your vault.</div>`;
    return;
  }

  const resp = await sendBg({ type: "list_for_origin" });
  if (resp?.locked || resp?.auth_required) {
    await boot();
    return;
  }
  state.siteCreds = Array.isArray(resp?.credentials) ? resp.credentials : [];
  state.sitePasskeys = Array.isArray(resp?.passkeys) ? resp.passkeys : [];

  const total = state.siteCreds.length + state.sitePasskeys.length;
  $("site-count").textContent = String(total);
  renderAccountList($("site-list"), state.siteCreds, state.sitePasskeys, true);
}

async function loadAllAccounts(query) {
  const resp = await sendBg({ type: "search", query: query || "", limit: 150 });
  if (resp?.locked || resp?.auth_required) {
    await boot();
    return;
  }
  state.allCreds = Array.isArray(resp?.credentials) ? resp.credentials : [];
  state.allPasskeys = Array.isArray(resp?.passkeys) ? resp.passkeys : [];
  renderAccountList($("all-list"), state.allCreds, state.allPasskeys, false);
}

function renderAccountList(container, creds, passkeys, isSiteView) {
  container.innerHTML = "";
  if (creds.length === 0 && passkeys.length === 0) {
    container.innerHTML = `<div class="empty-state">${
      isSiteView
        ? "No saved logins or passkeys match this site."
        : "No matching accounts found."
    }</div>`;
    return;
  }

  for (const cred of creds) {
    container.appendChild(buildCredentialCard(cred, isSiteView));
  }

  if (passkeys.length > 0) {
    const lbl = document.createElement("div");
    lbl.className = "group-label";
    lbl.textContent = "Passkeys";
    container.appendChild(lbl);

    for (const pk of passkeys) {
      const card = document.createElement("div");
      card.className = "card cred-card";
      const rp = pk.rp_id || pk.rpId || "Passkey";
      const user = pk.user_name || pk.userName || pk.display_name || pk.displayName || "Passkey";
      card.innerHTML = `
        <div class="cred-top">
          <div class="avatar passkey">PK</div>
          <div class="cred-meta">
            <div class="cred-title">${escapeHtml(user)}</div>
            <div class="cred-sub">${escapeHtml(rp)} · Synced Passkey</div>
          </div>
        </div>
      `;
      container.appendChild(card);
    }
  }
}

function buildCredentialCard(cred, allowFill) {
  const card = document.createElement("div");
  card.className = "card cred-card";
  const title = cred.title || cred.domain || "Account";
  const sub = cred.username ? `${cred.username} · ${cred.domain}` : cred.domain;

  const top = document.createElement("div");
  top.className = "cred-top";
  top.innerHTML = `
    <div class="avatar">${escapeHtml(initialsFor(cred.title, cred.domain))}</div>
    <div class="cred-meta">
      <div class="cred-title">${escapeHtml(title)}</div>
      <div class="cred-sub">${escapeHtml(sub)}</div>
    </div>
    <div class="cred-actions"></div>
  `;

  const actions = top.querySelector(".cred-actions");
  if (allowFill) {
    const fillBtn = document.createElement("button");
    fillBtn.type = "button";
    fillBtn.className = "btn btn-primary sm";
    fillBtn.textContent = "Fill";
    fillBtn.addEventListener("click", async () => {
      const resp = await sendBg({
        type: "autofill_active_tab",
        username: cred.username || "",
        password: cred.password || "",
        totp: cred.verification_code || "",
      });
      if (resp?.ok) {
        showToast("Filled into page");
        window.close();
      } else {
        showToast(resp?.error || "Could not fill page");
      }
    });
    actions.appendChild(fillBtn);
  } else if (cred.username) {
    const copyUserBtn = document.createElement("button");
    copyUserBtn.type = "button";
    copyUserBtn.className = "btn btn-secondary sm";
    copyUserBtn.textContent = "User";
    copyUserBtn.addEventListener("click", () => copyText(cred.username, "username"));
    actions.appendChild(copyUserBtn);
  }

  const copyPwBtn = document.createElement("button");
  copyPwBtn.type = "button";
  copyPwBtn.className = "btn btn-secondary sm";
  copyPwBtn.textContent = "Copy";
  copyPwBtn.title = "Copy Password";
  copyPwBtn.addEventListener("click", () => copyText(cred.password || "", "password"));
  actions.appendChild(copyPwBtn);

  card.appendChild(top);

  if (cred.has_totp && cred.verification_code) {
    const period = cred.totp_period > 0 ? cred.totp_period : 30;
    const now = Math.floor(Date.now() / 1000);
    const rem = Math.max(0, (cred.totp_expires || 0) - now);
    const circ = 2 * Math.PI * 8;
    const offset = circ * (1 - Math.min(1, rem / period));

    const totpRow = document.createElement("div");
    totpRow.className = "totp-row";
    totpRow.dataset.uuid = cred.record_uuid || "";
    totpRow.dataset.expires = String(cred.totp_expires || 0);
    totpRow.dataset.period = String(period);
    totpRow.innerHTML = `
      <div class="totp-left">
        <svg class="totp-ring" viewBox="0 0 20 20">
          <circle class="totp-ring-bg" cx="10" cy="10" r="8"></circle>
          <circle class="totp-ring-fg ${rem <= 5 ? "expiring" : ""}" cx="10" cy="10" r="8"
            stroke-dasharray="${circ.toFixed(2)}"
            stroke-dashoffset="${offset.toFixed(2)}"></circle>
        </svg>
        <span class="totp-code">${escapeHtml(formatTotp(cred.verification_code))}</span>
        <span class="totp-sec">${rem}s</span>
      </div>
      <div style="display:flex;gap:4px">
        ${allowFill ? `<button type="button" class="btn btn-secondary sm" data-totp-fill>Fill</button>` : ""}
        <button type="button" class="btn btn-secondary sm" data-totp-copy>Copy</button>
      </div>
    `;

    totpRow.querySelector("[data-totp-copy]").addEventListener("click", () => {
      const code = totpRow.querySelector(".totp-code").textContent.replace(/\s+/g, "");
      copyText(code, "2FA code");
    });
    const fillCodeBtn = totpRow.querySelector("[data-totp-fill]");
    if (fillCodeBtn) {
      fillCodeBtn.addEventListener("click", async () => {
        const code = totpRow.querySelector(".totp-code").textContent.replace(/\s+/g, "");
        const resp = await sendBg({
          type: "autofill_active_tab",
          totp: code,
          onlyTotp: true,
        });
        if (resp?.ok) {
          showToast("Filled 2FA code");
          window.close();
        } else {
          await copyText(code, "2FA code");
        }
      });
    }

    card.appendChild(totpRow);
  }

  return card;
}

// ── Live 30s TOTP Countdown Ring & Rollover ─────────────────────────────────

function startTotpTicker() {
  if (state.totpTimer) clearInterval(state.totpTimer);
  state.totpTimer = setInterval(async () => {
    const rows = document.querySelectorAll(".totp-row");
    if (rows.length === 0) return;

    const now = Math.floor(Date.now() / 1000);
    const circ = 2 * Math.PI * 8;
    let needsRefresh = false;

    rows.forEach((row) => {
      const expires = Number(row.dataset.expires || 0);
      const period = Math.max(1, Number(row.dataset.period || 30));
      const rem = Math.max(0, expires - now);
      const fg = row.querySelector(".totp-ring-fg");
      const sec = row.querySelector(".totp-sec");
      if (fg) {
        const offset = circ * (1 - Math.min(1, rem / period));
        fg.style.strokeDashoffset = offset.toFixed(2);
        fg.classList.toggle("expiring", rem <= 5);
      }
      if (sec) sec.textContent = `${rem}s`;
      if (expires > 0 && now >= expires) {
        needsRefresh = true;
      }
    });

    if (needsRefresh && !state.totpRefreshing) {
      state.totpRefreshing = true;
      try {
        if (state.activeTabName === "site") {
          await loadSiteAccounts();
        } else if (state.activeTabName === "all") {
          await loadAllAccounts($("search-input").value);
        }
      } finally {
        state.totpRefreshing = false;
      }
    }
  }, 500);
}

// ── Password Generator ──────────────────────────────────────────────────────

function renderHighlightedPassword(pw) {
  const out = $("gen-output");
  out.innerHTML = "";
  for (const ch of pw) {
    const span = document.createElement("span");
    span.textContent = ch;
    if (/[0-9]/.test(ch)) span.className = "ch-num";
    else if (/[^a-zA-Z0-9-]/.test(ch)) span.className = "ch-sym";
    out.appendChild(span);
  }
}

async function regeneratePassword() {
  const params =
    state.genMode === "apple"
      ? { style: "apple" }
      : {
          style: "custom",
          length: Number($("gen-len").value || 20),
          uppercase: $("gen-upper").checked,
          lowercase: $("gen-lower").checked,
          digits: $("gen-digits").checked,
          symbols: $("gen-symbols").checked,
        };
  const resp = await sendBg({ type: "generate_password", ...params });
  if (resp?.ok && resp.password) {
    state.generatedPassword = resp.password;
    renderHighlightedPassword(resp.password);
    $("gen-entropy").textContent = `${resp.entropy_bits || 70} bits`;
  }
}

// ── Settings Panel ──────────────────────────────────────────────────────────

function syncSettingsUi() {
  $("toggle-passkeys").checked = Boolean(state.settings.passkeyBridgeEnabled);
  $("toggle-inline").checked = Boolean(state.settings.inlineAutofillEnabled);
  $("toggle-save").checked = Boolean(state.settings.savePromptsEnabled);
}

function renderDaemonInfo() {
  const box = $("settings-daemon-info");
  const st = state.status;
  if (!st || !st.daemon_running) {
    box.innerHTML = `<div class="info-row"><span class="info-key">Status</span><span class="info-val">Disconnected</span></div>`;
    return;
  }
  const sec = st.hardware_backed
    ? `Hardware (${(st.security_backend || "").toUpperCase()})`
    : st.security_backend || "Encrypted";
  box.innerHTML = `
    <div class="info-row"><span class="info-key">Account</span><span class="info-val">${escapeHtml(st.account || "Not signed in")}</span></div>
    <div class="info-row"><span class="info-key">Vault Security</span><span class="info-val">${escapeHtml(sec)}</span></div>
    <div class="info-row"><span class="info-key">Items</span><span class="info-val">${st.password_count || 0} logins · ${st.totp_count || 0} 2FA · ${st.passkey_count || 0} passkeys</span></div>
    <div class="info-row"><span class="info-key">Daemon Version</span><span class="info-val">icp-keychaind ${escapeHtml(st.version || "0.1.0")}</span></div>
  `;
}

// ── Event Listeners ─────────────────────────────────────────────────────────

$("btn-retry").addEventListener("click", () => boot());

$("btn-lock").addEventListener("click", async () => {
  await sendBg({ type: "lock" });
  showToast("Vault locked");
  await boot();
});

$("btn-settings").addEventListener("click", () => {
  state.settingsOpen = !state.settingsOpen;
  if (state.settingsOpen) {
    showView("view-settings");
  } else {
    boot();
  }
});

$("btn-settings-done").addEventListener("click", () => {
  state.settingsOpen = false;
  boot();
});

async function updateSetting(key, value) {
  state.settings[key] = value;
  await sendBg({ type: "set_settings", patch: { [key]: value } });
}

$("toggle-passkeys").addEventListener("change", (e) =>
  updateSetting("passkeyBridgeEnabled", e.target.checked)
);
$("toggle-inline").addEventListener("change", (e) =>
  updateSetting("inlineAutofillEnabled", e.target.checked)
);
$("toggle-save").addEventListener("change", (e) =>
  updateSetting("savePromptsEnabled", e.target.checked)
);

document.querySelectorAll(".seg-btn").forEach((btn) => {
  btn.addEventListener("click", () => setActiveTab(btn.dataset.tab));
});

let searchDebounce = null;
$("search-input").addEventListener("input", (e) => {
  const q = e.target.value;
  if (q.trim().length > 0 && state.activeTabName !== "all") {
    setActiveTab("all");
    return;
  }
  clearTimeout(searchDebounce);
  searchDebounce = setTimeout(() => {
    if (state.activeTabName === "all") {
      loadAllAccounts(q);
    }
  }, 100);
});

// Add Login Form
$("btn-add-login").addEventListener("click", () => {
  $("add-login-form").classList.toggle("hidden");
  $("add-error").classList.add("hidden");
  if (!$("add-login-form").classList.contains("hidden")) {
    $("add-username").focus();
  }
});

$("btn-add-cancel").addEventListener("click", () => {
  $("add-login-form").classList.add("hidden");
});

$("btn-add-gen").addEventListener("click", async () => {
  const resp = await sendBg({ type: "generate_password", style: "apple" });
  if (resp?.ok && resp.password) {
    $("add-password").type = "text";
    $("add-password").value = resp.password;
  }
});

$("add-login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const username = $("add-username").value.trim();
  const password = $("add-password").value;
  const errBox = $("add-error");
  errBox.classList.add("hidden");
  if (!password) {
    errBox.textContent = "Password is required.";
    errBox.classList.remove("hidden");
    return;
  }

  const saveBtn = $("btn-add-save");
  saveBtn.disabled = true;
  saveBtn.textContent = "Saving…";

  const resp = await sendBg({
    type: "save_password",
    origin: state.activeTab?.origin,
    domain: state.activeTab?.host,
    username,
    password,
    title: state.activeTab?.title || state.activeTab?.host,
  });

  saveBtn.disabled = false;
  saveBtn.textContent = "Save to iCloud";

  if (resp?.ok) {
    $("add-username").value = "";
    $("add-password").value = "";
    $("add-login-form").classList.add("hidden");
    showToast("Saved to iCloud Keychain");
    await loadSiteAccounts();
  } else {
    errBox.textContent = resp?.error || "Failed to save password.";
    errBox.classList.remove("hidden");
  }
});

// Generator Controls
$("gen-mode-apple").addEventListener("click", () => {
  state.genMode = "apple";
  $("gen-mode-apple").classList.add("active");
  $("gen-mode-custom").classList.remove("active");
  $("gen-custom-opts").classList.add("hidden");
  regeneratePassword();
});

$("gen-mode-custom").addEventListener("click", () => {
  state.genMode = "custom";
  $("gen-mode-custom").classList.add("active");
  $("gen-mode-apple").classList.remove("active");
  $("gen-custom-opts").classList.remove("hidden");
  regeneratePassword();
});

$("gen-len").addEventListener("input", (e) => {
  $("gen-len-val").textContent = e.target.value;
  regeneratePassword();
});

["gen-upper", "gen-lower", "gen-digits", "gen-symbols"].forEach((id) => {
  $(id).addEventListener("change", regeneratePassword);
});

$("btn-gen-refresh").addEventListener("click", regeneratePassword);
$("btn-gen-copy").addEventListener("click", () => {
  if (state.generatedPassword) copyText(state.generatedPassword, "password");
});
$("btn-gen-fill").addEventListener("click", async () => {
  if (!state.generatedPassword) return;
  const resp = await sendBg({
    type: "autofill_active_tab",
    password: state.generatedPassword,
    onlyPassword: true,
  });
  if (resp?.ok) {
    showToast("Filled generated password");
    window.close();
  } else {
    await copyText(state.generatedPassword, "password");
  }
});

boot();
