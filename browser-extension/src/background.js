// Passwords — Cross-Browser MV3 Background Service Worker / Script
// Manages the Native Messaging host ("org.aurorasilicon.passwords"), enforces
// strict browser-verified tab/frame origins, maintains toolbar badge counts,
// and coordinates Save/Update prompts and WebAuthn passkey requests.

"use strict";

const api = typeof globalThis.browser !== "undefined" ? globalThis.browser : globalThis.chrome;
const NATIVE_HOST_NAME = "org.aurorasilicon.passwords";
const PENDING_SAVE_TTL_MS = 3 * 60 * 1000;

const DEFAULT_SETTINGS = Object.freeze({
  passkeyBridgeEnabled: false,
  inlineAutofillEnabled: true,
  savePromptsEnabled: true,
});

// ── Native Messaging Port Manager ───────────────────────────────────────────

let nativePort = null;
let nextRequestId = 1;
const pendingRequests = new Map(); // id -> { resolve, timer }

function disconnectNativePort(reason) {
  const errMsg = reason || "Native Messaging host disconnected";
  nativePort = null;
  for (const [id, entry] of pendingRequests.entries()) {
    clearTimeout(entry.timer);
    entry.resolve({
      ok: false,
      daemon_running: false,
      native_host_error: true,
      error: errMsg,
    });
    pendingRequests.delete(id);
  }
}

function ensureNativePort() {
  if (nativePort) {
    return nativePort;
  }
  const port = api.runtime.connectNative(NATIVE_HOST_NAME);
  port.onMessage.addListener((msg) => {
    if (!msg || typeof msg !== "object") return;
    const id = msg.id;
    if (id !== undefined && pendingRequests.has(id)) {
      const entry = pendingRequests.get(id);
      pendingRequests.delete(id);
      clearTimeout(entry.timer);
      entry.resolve(msg);
    }
  });
  port.onDisconnect.addListener(() => {
    const lastErr = api.runtime.lastError?.message || "Native Messaging host exited";
    disconnectNativePort(lastErr);
  });
  nativePort = port;
  return port;
}

function sendNative(op, params = {}, timeoutMs = 15000) {
  return new Promise((resolve) => {
    let port;
    try {
      port = ensureNativePort();
    } catch (err) {
      resolve({
        ok: false,
        daemon_running: false,
        native_host_error: true,
        error: err?.message || "Failed to launch Native Messaging host",
      });
      return;
    }

    const id = nextRequestId++;
    const timer = setTimeout(() => {
      if (pendingRequests.has(id)) {
        pendingRequests.delete(id);
        resolve({
          ok: false,
          error: `Timed out waiting for ${op}`,
        });
      }
    }, timeoutMs);

    pendingRequests.set(id, { resolve, timer });
    try {
      port.postMessage({ id, op, ...params });
    } catch (err) {
      pendingRequests.delete(id);
      clearTimeout(timer);
      disconnectNativePort(err?.message || "Native Messaging postMessage failed");
      resolve({
        ok: false,
        daemon_running: false,
        native_host_error: true,
        error: err?.message || "Native Messaging postMessage failed",
      });
    }
  });
}

// ── Cross-Browser API Helpers ───────────────────────────────────────────────

async function getSettings() {
  try {
    const res = await api.storage.local.get("icp_settings");
    return { ...DEFAULT_SETTINGS, ...(res?.icp_settings || {}) };
  } catch {
    return { ...DEFAULT_SETTINGS };
  }
}

async function saveSettings(patch) {
  const current = await getSettings();
  const next = { ...current, ...patch };
  await api.storage.local.set({ icp_settings: next });
  return next;
}

function parseHttpOrigin(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return null;
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    if (!u.hostname) return null;
    return {
      origin: u.origin,
      host: u.hostname.toLowerCase(),
      url: u.href,
    };
  } catch {
    return null;
  }
}

/**
 * Extract the verified origin of a content script message strictly from the
 * browser-supplied `sender` object (NEVER trusting any origin/url field sent
 * inside the message payload).
 *
 * Uses `sender.url` (exact frame document URL) so a cross-origin iframe cannot
 * access credentials belonging to its parent tab.
 */
function verifiedSenderOrigin(sender) {
  if (!sender || !sender.tab) return null;
  return parseHttpOrigin(sender.url || sender.tab.url);
}

async function getActiveTab() {
  const tabs = await api.tabs.query({ active: true, currentWindow: true });
  return tabs && tabs.length > 0 ? tabs[0] : null;
}

// ── Badge Count Management ──────────────────────────────────────────────────

async function updateBadgeForTab(tabId, url) {
  if (typeof tabId !== "number" || tabId < 0) return;
  const parsed = parseHttpOrigin(url);
  if (!parsed) {
    await setTabBadge(tabId, "");
    return;
  }

  const resp = await sendNative("list_for_origin", { origin: parsed.origin }, 6000);
  if (!resp || !resp.ok) {
    await setTabBadge(tabId, "");
    return;
  }
  const count = (resp.credentials?.length || 0) + (resp.passkeys?.length || 0);
  await setTabBadge(tabId, count > 0 ? String(count > 99 ? "99+" : count) : "");
}

async function setTabBadge(tabId, text) {
  try {
    await api.action.setBadgeText({ tabId, text });
    if (text) {
      await api.action.setBadgeBackgroundColor({ tabId, color: "#007AFF" });
      if (typeof api.action.setBadgeTextColor === "function") {
        await api.action.setBadgeTextColor({ tabId, color: "#FFFFFF" });
      }
    }
  } catch {
    // Tab may have been closed concurrently.
  }
}

async function refreshActiveTabBadge() {
  try {
    const tab = await getActiveTab();
    if (tab && typeof tab.id === "number") {
      await updateBadgeForTab(tab.id, tab.url);
    }
  } catch {
    // Ignore when no active window exists.
  }
}

api.tabs.onActivated.addListener(async ({ tabId }) => {
  try {
    const tab = await api.tabs.get(tabId);
    if (tab) {
      await updateBadgeForTab(tabId, tab.url);
    }
  } catch {
    // Ignore transient tab errors.
  }
});

api.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.url || changeInfo.status === "complete") {
    updateBadgeForTab(tabId, changeInfo.url || tab?.url);
  }
});

// ── Pending Save / Update Password Prompt State ─────────────────────────────

const pendingSaveByTab = new Map(); // tabId -> { mode, origin, host, domain, username, password, title, record_uuid, etag, expiresAt }

function getPendingSave(tabId, currentHost) {
  const entry = pendingSaveByTab.get(tabId);
  if (!entry) return null;
  if (Date.now() > entry.expiresAt) {
    pendingSaveByTab.delete(tabId);
    return null;
  }
  // Only show the pending save prompt on the same host or parent/subdomain after login redirect.
  const h = (currentHost || "").toLowerCase();
  const saved = (entry.host || "").toLowerCase();
  const related =
    h === saved ||
    h.endsWith("." + saved) ||
    saved.endsWith("." + h);
  if (!related) return null;
  return entry;
}

api.tabs.onRemoved.addListener((tabId) => {
  pendingSaveByTab.delete(tabId);
});

async function evaluateFormSubmission(sender, payload) {
  const verified = verifiedSenderOrigin(sender);
  if (!verified || typeof sender.tab?.id !== "number") {
    return { ok: false, prompt: null };
  }
  const settings = await getSettings();
  if (!settings.savePromptsEnabled) {
    return { ok: true, prompt: null };
  }

  const username = String(payload.username || "").trim();
  const password = String(payload.password || "");
  const title = String(payload.title || "").trim() || verified.host;
  if (!password || password.length < 1 || password.length > 512) {
    return { ok: true, prompt: null };
  }

  const existing = await sendNative("list_for_origin", { origin: verified.origin }, 8000);
  if (!existing || !existing.ok) {
    // Vault locked or daemon unavailable; do not hold plaintext passwords in memory.
    return { ok: true, prompt: null };
  }

  const creds = Array.isArray(existing.credentials) ? existing.credentials : [];
  // Exact match already saved -> no prompt needed.
  const exact = creds.find(
    (c) =>
      String(c.password || "") === password &&
      (username === "" || String(c.username || "").toLowerCase() === username.toLowerCase())
  );
  if (exact) {
    pendingSaveByTab.delete(sender.tab.id);
    return { ok: true, prompt: null };
  }

  // Same username with different password -> offer Update.
  const sameUser = username
    ? creds.find((c) => String(c.username || "").toLowerCase() === username.toLowerCase())
    : creds.length === 1
      ? creds[0]
      : null;

  const prompt = sameUser && sameUser.record_uuid && sameUser.etag
    ? {
        mode: "update",
        origin: verified.origin,
        host: verified.host,
        domain: sameUser.domain || verified.host,
        username: username || sameUser.username || "",
        password,
        title: sameUser.title || title,
        record_uuid: sameUser.record_uuid,
        etag: sameUser.etag,
        expiresAt: Date.now() + PENDING_SAVE_TTL_MS,
      }
    : {
        mode: "save",
        origin: verified.origin,
        host: verified.host,
        domain: verified.host,
        username,
        password,
        title,
        record_uuid: "",
        etag: "",
        expiresAt: Date.now() + PENDING_SAVE_TTL_MS,
      };

  pendingSaveByTab.set(sender.tab.id, prompt);
  return { ok: true, prompt };
}

// ── Message Router (Content Scripts + Popup) ────────────────────────────────

async function handleMessage(msg, sender) {
  if (!msg || typeof msg !== "object" || typeof msg.type !== "string") {
    return { ok: false, error: "invalid message" };
  }

  // Reject any message not coming from this extension.
  if (sender && sender.id && sender.id !== api.runtime.id) {
    return { ok: false, error: "unauthorized sender" };
  }

  const isContentScript = Boolean(sender && sender.tab);

  switch (msg.type) {
    // ── Shared Settings ───────────────────────────────────────────────────
    case "get_settings": {
      return { ok: true, settings: await getSettings() };
    }

    case "set_settings": {
      if (isContentScript) {
        return { ok: false, error: "settings may only be changed from the popup" };
      }
      const next = await saveSettings(msg.patch || {});
      return { ok: true, settings: next };
    }

    // ── Status & Vault Lock/Unlock ────────────────────────────────────────
    case "ping": {
      return sendNative("ping", {}, 5000);
    }

    case "status": {
      const resp = await sendNative("status", {}, 6000);
      if (!isContentScript) {
        const tab = await getActiveTab();
        const parsed = parseHttpOrigin(tab?.url);
        resp.active_tab = tab
          ? {
              id: tab.id,
              origin: parsed?.origin || null,
              host: parsed?.host || null,
              title: tab.title || "",
            }
          : null;
      }
      return resp;
    }

    case "unlock": {
      const resp = await sendNative(
        "unlock",
        {
          method: msg.method || "auto",
          pin: msg.pin || undefined,
          reason: "Unlock Passwords for Browser AutoFill",
        },
        65000
      );
      if (resp && resp.ok) {
        refreshActiveTabBadge();
      }
      return resp;
    }

    case "lock": {
      if (isContentScript) {
        return { ok: false, error: "lock only allowed from popup" };
      }
      const resp = await sendNative("lock", {}, 5000);
      refreshActiveTabBadge();
      return resp;
    }

    // ── Credentials & TOTP ────────────────────────────────────────────────
    case "list_for_origin": {
      let origin;
      if (isContentScript) {
        const verified = verifiedSenderOrigin(sender);
        if (!verified) {
          return { ok: false, error: "unsupported tab origin" };
        }
        origin = verified.origin;
      } else {
        const tab = await getActiveTab();
        const parsed = parseHttpOrigin(tab?.url);
        if (!parsed) {
          return { ok: true, origin: null, host: null, credentials: [], passkeys: [] };
        }
        origin = parsed.origin;
      }
      return sendNative("list_for_origin", { origin }, 12000);
    }

    case "search": {
      if (isContentScript) {
        return { ok: false, error: "vault search is only available in the popup" };
      }
      const tab = await getActiveTab();
      const parsed = parseHttpOrigin(tab?.url);
      return sendNative(
        "search",
        {
          query: String(msg.query || ""),
          origin: parsed?.origin || undefined,
          limit: msg.limit || 150,
        },
        15000
      );
    }

    case "get_totp": {
      if (isContentScript) {
        // Content scripts may only refresh TOTP for an account matching their verified origin.
        const verified = verifiedSenderOrigin(sender);
        if (!verified) return { ok: false, error: "unsupported tab origin" };
        const list = await sendNative("list_for_origin", { origin: verified.origin }, 10000);
        if (!list.ok) return list;
        const match = (list.credentials || []).find(
          (c) =>
            (msg.record_uuid && c.record_uuid === msg.record_uuid) ||
            (!msg.record_uuid && c.has_totp)
        );
        if (!match || !match.verification_code) {
          return { ok: false, error: "no matching verification code for this origin" };
        }
        return {
          ok: true,
          record_uuid: match.record_uuid,
          domain: match.domain,
          username: match.username,
          code: match.verification_code,
          expires: match.totp_expires,
          period: match.totp_period || 30,
          remaining: match.totp_remaining || 0,
        };
      }
      return sendNative(
        "get_totp",
        {
          record_uuid: msg.record_uuid || undefined,
          domain: msg.domain || undefined,
          username: msg.username || undefined,
        },
        10000
      );
    }

    case "generate_password": {
      return sendNative(
        "generate_password",
        {
          style: msg.style || "apple",
          length: msg.length,
          uppercase: msg.uppercase,
          lowercase: msg.lowercase,
          digits: msg.digits,
          symbols: msg.symbols,
          avoid_ambiguous: msg.avoid_ambiguous,
        },
        5000
      );
    }

    // ── Save / Update Passwords ───────────────────────────────────────────
    case "form_submitted": {
      if (!isContentScript) return { ok: false, error: "content script only" };
      return evaluateFormSubmission(sender, msg);
    }

    case "get_pending_save": {
      if (!isContentScript || typeof sender.tab?.id !== "number") {
        return { ok: true, prompt: null };
      }
      const verified = verifiedSenderOrigin(sender);
      if (!verified) return { ok: true, prompt: null };
      const prompt = getPendingSave(sender.tab.id, verified.host);
      return { ok: true, prompt };
    }

    case "dismiss_pending_save": {
      if (sender?.tab?.id !== undefined) {
        pendingSaveByTab.delete(sender.tab.id);
      }
      return { ok: true };
    }

    case "save_password": {
      let origin;
      if (isContentScript) {
        const verified = verifiedSenderOrigin(sender);
        if (!verified) return { ok: false, error: "unsupported tab origin" };
        origin = verified.origin;
      } else {
        const parsed = parseHttpOrigin(msg.origin || msg.url);
        origin = parsed ? parsed.origin : undefined;
      }
      const resp = await sendNative(
        "save_password",
        {
          origin,
          domain: origin ? undefined : msg.domain,
          username: String(msg.username || ""),
          password: String(msg.password || ""),
          title: msg.title ? String(msg.title) : undefined,
          notes: msg.notes ? String(msg.notes) : undefined,
        },
        60000
      );
      if (resp.ok) {
        if (sender?.tab?.id !== undefined) {
          pendingSaveByTab.delete(sender.tab.id);
        }
        refreshActiveTabBadge();
      }
      return resp;
    }

    case "update_password": {
      let origin;
      if (isContentScript) {
        const verified = verifiedSenderOrigin(sender);
        if (!verified) return { ok: false, error: "unsupported tab origin" };
        origin = verified.origin;
      }
      const resp = await sendNative(
        "update_password",
        {
          uuid: String(msg.uuid || msg.record_uuid || ""),
          expected_etag: String(msg.expected_etag || msg.etag || ""),
          origin,
          domain: origin ? undefined : msg.domain,
          username: msg.username !== undefined ? String(msg.username) : undefined,
          password: msg.password !== undefined ? String(msg.password) : undefined,
          title: msg.title !== undefined ? String(msg.title) : undefined,
        },
        60000
      );
      if (resp.ok) {
        if (sender?.tab?.id !== undefined) {
          pendingSaveByTab.delete(sender.tab.id);
        }
        refreshActiveTabBadge();
      }
      return resp;
    }

    // ── Popup -> Active Tab Autofill Relay ────────────────────────────────
    case "autofill_active_tab": {
      if (isContentScript) return { ok: false, error: "popup only" };
      const tab = await getActiveTab();
      if (!tab || typeof tab.id !== "number") {
        return { ok: false, error: "no active tab" };
      }
      try {
        const resp = await api.tabs.sendMessage(tab.id, {
          type: "fill_credential",
          username: msg.username || "",
          password: msg.password || "",
          totp: msg.totp || "",
          onlyTotp: Boolean(msg.onlyTotp),
          onlyPassword: Boolean(msg.onlyPassword),
        }, { frameId: 0 });
        return resp || { ok: true };
      } catch (err) {
        return {
          ok: false,
          error: err?.message || "Could not reach page content script (try reloading the tab)",
        };
      }
    }

    // ── WebAuthn Passkey Bridge (Strictly Verified Origin) ────────────────
    case "passkey_list": {
      if (!isContentScript) return { ok: false, error: "content script only" };
      const verified = verifiedSenderOrigin(sender);
      if (!verified) return { ok: false, error: "unsupported origin for WebAuthn" };
      const settings = await getSettings();
      if (!settings.passkeyBridgeEnabled) {
        return { ok: false, disabled: true, passkeys: [] };
      }
      return sendNative(
        "passkey_list",
        {
          origin: verified.origin,
          rp_id: msg.rpId || verified.host,
          allow_credentials: Array.isArray(msg.allowCredentials) ? msg.allowCredentials : [],
        },
        10000
      );
    }

    case "passkey_get": {
      if (!isContentScript) return { ok: false, error: "content script only" };
      const verified = verifiedSenderOrigin(sender);
      if (!verified) return { ok: false, error: "unsupported origin for WebAuthn" };
      const settings = await getSettings();
      if (!settings.passkeyBridgeEnabled) {
        return { ok: false, disabled: true };
      }
      return sendNative(
        "passkey_get",
        {
          origin: verified.origin,
          rp_id: msg.rpId || verified.host,
          credential_id: String(msg.credentialId || ""),
          client_data_json: String(msg.clientDataJSON || ""),
        },
        15000
      );
    }

    case "passkey_create": {
      if (!isContentScript) return { ok: false, error: "content script only" };
      const verified = verifiedSenderOrigin(sender);
      if (!verified) return { ok: false, error: "unsupported origin for WebAuthn" };
      const settings = await getSettings();
      if (!settings.passkeyBridgeEnabled) {
        return { ok: false, disabled: true };
      }
      const resp = await sendNative(
        "passkey_create",
        {
          origin: verified.origin,
          rp_id: msg.rpId || verified.host,
          user_handle: String(msg.userHandle || ""),
          user_name: String(msg.userName || ""),
          display_name: String(msg.displayName || ""),
          client_data_json: String(msg.clientDataJSON || ""),
        },
        60000
      );
      if (resp.ok) {
        refreshActiveTabBadge();
      }
      return resp;
    }

    default:
      return { ok: false, error: `unknown message type: ${msg.type}` };
  }
}

api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  handleMessage(msg, sender)
    .then((resp) => sendResponse(resp))
    .catch((err) => sendResponse({ ok: false, error: err?.message || "internal error" }));
  return true; // Keep message channel open for async response
});
