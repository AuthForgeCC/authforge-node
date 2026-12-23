import { spawnSync } from "node:child_process";
import { createHash, createPublicKey, randomBytes, verify } from "node:crypto";
import {
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { mkdir, open, rename, rm } from "node:fs/promises";
import http from "node:http";
import https from "node:https";
import os from "node:os";
import { basename, dirname, isAbsolute, join, win32 as win32Path } from "node:path";
import { performance } from "node:perf_hooks";
import { clearInterval as clearIntervalTimer, setInterval as setIntervalTimer } from "node:timers";

const DEFAULT_API_BASE_URL = "https://auth.authforge.cc";
const RATE_LIMIT_RETRY_DELAYS = [2, 5];
const NETWORK_RETRY_DELAY = 2;
// The server's session TTL: 24 hours unless ttlSeconds asks for another
// value, which it clamps to 1 hour .. 7 days.
const DEFAULT_SESSION_TTL_SECONDS = 86400;
const MIN_SESSION_TTL_SECONDS = 3600;
const MAX_SESSION_TTL_SECONDS = 604800;
// Plain http is accepted only for a server on this machine (tests, a local
// fake server); everything else must be https.
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "[::1]", "::1", "localhost"]);
const KNOWN_SERVER_ERRORS = new Set([
  "invalid_app",
  "app_secret_required",
  "invalid_key",
  "expired",
  "revoked",
  "hwid_mismatch",
  "no_credits",
  "app_burn_cap_reached",
  "blocked",
  "rate_limited",
  "replay_detected",
  "app_disabled",
  "session_expired",
  "revoke_requires_session",
  "bad_request",
  "malformed_request",
  "demo_quota_exceeded",
  "system_error",
  // Only inside a refusal the server signed: see SIGNED_ONLY_ERROR_CODES.
  "kill_switch",
  "signed_out",
  // Self-serve offline activation (`/auth/offline/activate`).
  "offline_activation_disabled",
  "offline_activation_requires_perpetual",
  "offline_activation_requires_seats",
  "offline_activation_limit_reached",
  // SDK code: the activation response's file failed local verification.
  "offline_file_rejected",
]);

// The only codes that are a definitive verdict on the session or license.
// Every other code, including ones this SDK version doesn't know, is transient.
const DEFINITIVE_ERROR_CODES = new Set([
  "revoked",
  "expired",
  "hwid_mismatch",
  "blocked",
  "session_expired",
  "malformed_request",
  "app_disabled",
  "invalid_app",
  "app_secret_required",
  "signature_mismatch",
  "kill_switch",
  "signed_out",
  "offline_activation_disabled",
  "offline_activation_requires_perpetual",
  "offline_activation_requires_seats",
  "offline_activation_limit_reached",
  "offline_file_rejected",
]);

// Documentation only: named codes known to be transient. Classification is
// "not in DEFINITIVE_ERROR_CODES", so http_error_<status> and unknown codes
// are transient too.
const TRANSIENT_ERROR_CODES = new Set([
  "network_error",
  "timeout",
  "rate_limited",
  "system_error",
  "server_error",
  "handler_error",
  "invalid_json_response",
  "response_not_json_object",
  "unexpected_response",
  "no_credits",
  "demo_quota_exceeded",
  "app_burn_cap_reached",
  "bad_request",
  "invalid_key",
  "replay_detected",
  "revoke_requires_session",
  "missing_session_token",
  "nonce_mismatch",
  "file_write_failed",
  "unknown_error",
]);
// The codes of the kill switch and of "sign out everywhere". The server sends
// them only inside a signed refusal, next to an unsigned code that older SDKs
// know (`app_disabled`, `session_expired`). They end a session, so this SDK
// takes them from a refusal it has verified and from nowhere else: as the
// unsigned `error` of an answer they are `unexpected_response`.
const SIGNED_ONLY_ERROR_CODES = new Set(["kill_switch", "signed_out"]);
const SERVER_ERROR_CODE_RE = /^[a-z][a-z0-9_]{0,63}$/;
// The same for the SDK's own checks of an answer, some of which name a field
// in its spelling (missing_sessionToken).
const RESULT_CODE_RE = /^[a-z][A-Za-z0-9_]{0,63}$/;

const SUCCESS_STATUSES = new Set(["ok", "success", "valid", "true", "1"]);

/**
 * Classify a failure code (or an `AuthForgeError`). Only the definitive
 * allowlist (`definitiveErrorCodes`) is fatal; every other code is transient,
 * including `http_error_<status>`, `no_credits` and unknown codes. Values that
 * are neither a string nor an `AuthForgeError` carry no verdict and count as
 * transient.
 */
export function isTransientError(errorOrCode) {
  const code = errorOrCode instanceof AuthForgeError ? errorOrCode.code : errorOrCode;
  if (typeof code !== "string") return true;
  return !DEFINITIVE_ERROR_CODES.has(code);
}

/**
 * A failure with a machine-readable `code`: the server's error code
 * (`revoked`, `hwid_mismatch`, ...) or an SDK code (`network_error`,
 * `timeout`, `http_error_502`, `unexpected_response`, ...). `message` equals
 * `code` for server errors, with two exceptions: a `rate_limited` answer
 * that names its limit or its wait carries that after the code
 * (`rate_limited: ...`), and `app_secret_required` carries what to change
 * after the code (`app_secret_required: ...`). For `kill_switch` the text
 * you wrote in the dashboard follows the code, and `killSwitchMessage` holds
 * that text alone (`null` when you wrote none, and for every other code).
 */
export class AuthForgeError extends Error {
  constructor(code, message = code, options = undefined) {
    super(message, options);
    this.name = "AuthForgeError";
    this.code = code;
    const text = options?.killSwitchMessage;
    this.killSwitchMessage = typeof text === "string" && text !== "" ? text : null;
  }

  /** True when retrying later can succeed. */
  get transient() {
    return isTransientError(this.code);
  }

  /** True when AuthForge definitively rejected the session or license. */
  get fatal() {
    return !this.transient;
  }
}

/**
 * The message for `app_secret_required`: the app requires its app secret
 * and this client sent none. Final until the client is given the secret or
 * the app's setting is changed, so the message names both.
 */
const APP_SECRET_REQUIRED_MESSAGE =
  "app_secret_required: this app requires its app secret and the request sent none. Give the client the app " +
  "secret, or stop requiring it in the AuthForge dashboard: the app's Settings, General, App secret requirement";

function sleepSeconds(seconds) {
  return new Promise((resolve) => {
    setTimeout(resolve, seconds * 1000);
  });
}

/**
 * The message for a `rate_limited` answer: the code, then which limit was
 * reached and how long until the minute ends, as far as the server said so.
 * These fields are not signed, so they only make this text. `limit` picks
 * one of the fixed sentences below and is never copied; each number counts
 * only as a whole number in its range. Nothing waits on `retryAfter`, and
 * the retries do not change. An older server, or fields that do not
 * validate, leave the bare `rate_limited`.
 */
function rateLimitMessage(response) {
  const perMinute = response?.limitPerMinute;
  const retryAfter = response?.retryAfter;
  const parts = [];
  if (Number.isInteger(perMinute) && perMinute >= 1 && perMinute <= 100000) {
    switch (response.limit) {
      case "license":
        parts.push(`this license was checked more than ${perMinute} times in the last minute`);
        break;
      case "seat":
      case "device":
        parts.push(`this device checked this license more than ${perMinute} times in the last minute`);
        break;
      case "shared_license":
        parts.push(`this license was checked more than ${perMinute} times in the last minute across all its devices`);
        break;
      case "ip":
        parts.push(`this IP address sent more than ${perMinute} requests in the last minute`);
        break;
      default:
        break;
    }
  }
  if (Number.isInteger(retryAfter) && retryAfter >= 1 && retryAfter <= 60) {
    parts.push(retryAfter === 1 ? "retry in 1 second" : `retry in ${retryAfter} seconds`);
  }
  return parts.length > 0 ? `rate_limited: ${parts.join("; ")}` : "rate_limited";
}

/**
 * Refuse an API base URL that would send the app secret and license key in
 * the clear: https only, except plain http to 127.0.0.1, ::1 or localhost.
 */
function checkApiBaseUrl(apiBaseUrl) {
  let url;
  try {
    url = new URL(apiBaseUrl);
  } catch {
    throw new Error("apiBaseUrl must be an absolute https URL");
  }
  if (url.protocol === "https:") {
    return;
  }
  if (url.protocol === "http:" && LOOPBACK_HOSTS.has(url.hostname.toLowerCase())) {
    return;
  }
  throw new Error("apiBaseUrl must use https; plain http is only allowed for 127.0.0.1, ::1 or localhost");
}

/**
 * The `updatesUntil` of a signed payload (a login, renewal or check-in answer,
 * or an offline license file): the end of the license's update window as the
 * server signed it, an ISO 8601 string. `undefined` when the license has no
 * window, which is also what a value that is not a non-empty string counts
 * as. The SDK reports it and decides nothing from it: a license whose window
 * has ended logs in like any other.
 */
function updatesUntilFrom(payload) {
  const value = payload?.updatesUntil;
  return typeof value === "string" && value !== "" ? value : undefined;
}

/**
 * The `appMessages` of a signed payload, in the order the server sent them. An
 * answer without the field has none. An entry without an id or a title is left
 * out, and so is a link that is not `https://`.
 */
function appMessagesFrom(payload) {
  const entries = Array.isArray(payload?.appMessages) ? payload.appMessages : [];
  const text = (value) => (typeof value === "string" && value !== "" ? value : null);
  return entries
    .filter((entry) => text(entry?.id) !== null && text(entry.title) !== null)
    .map((entry) => ({
      id: entry.id,
      title: entry.title,
      body: text(entry.body) ?? "",
      severity: text(entry.severity) ?? "info",
      link: text(entry.link)?.startsWith("https://") ? entry.link : null,
      showOnce: entry.showOnce === true,
      endsAt: text(entry.endsAt),
    }));
}

/**
 * An app version as four numbers, or `null` when it is not one to four whole
 * numbers of at most nine digits joined by dots. A missing part counts as 0,
 * so `2.4` equals `2.4.0`.
 */
function versionNumbers(value) {
  if (typeof value !== "string" || !/^[0-9]{1,9}(?:\.[0-9]{1,9}){0,3}$/.test(value)) {
    return null;
  }
  const numbers = value.split(".").map(Number);
  return [0, 1, 2, 3].map((index) => numbers[index] ?? 0);
}

/** Below 0 when `left` is the older of two results of `versionNumbers()`, 0 when they are equal. */
function compareVersionNumbers(left, right) {
  const index = left.findIndex((number, i) => number !== right[i]);
  return index === -1 ? 0 : left[index] - right[index];
}

/** `minAppVersion` or `latestAppVersion` of a signed payload; `null` without one that is a version. */
function signedAppVersion(payload, field) {
  const value = payload?.[field];
  return versionNumbers(value) === null ? null : value;
}

/** How many delivered show-once messages the state file remembers. */
const MESSAGE_STATE_LIMIT = 500;

/**
 * The message state file of an app that names none: one per app in the user's
 * own data folder, the same for every AuthForge SDK. `null` when there is no
 * such folder (a service without `HOME`).
 */
export function defaultMessageStatePath(appId, platform = process.platform, env = process.env) {
  const home = env.HOME || "";
  let folder = "AuthForge";
  let base;
  if (platform === "win32") {
    base = env.LOCALAPPDATA || "";
  } else if (platform === "darwin") {
    base = home && join(home, "Library", "Application Support");
  } else {
    folder = "authforge";
    base = env.XDG_STATE_HOME || (home && join(home, ".local", "state"));
  }
  if (!isAbsolute(base)) {
    return null;
  }
  const name = createHash("sha256").update(appId, "utf8").digest("hex").slice(0, 32);
  return join(base, folder, "messages", `${name}.json`);
}

/**
 * The ids in the message state file; none when there is no file yet. Throws
 * when it cannot be read or is not a file the SDK wrote, so that another file
 * is never overwritten.
 */
function readMessageState(filePath) {
  let content;
  try {
    content = readFileSync(filePath, "utf8");
  } catch (error) {
    if (error?.code === "ENOENT") {
      return [];
    }
    throw error;
  }
  if (content.trim() === "") {
    return [];
  }
  const shown = JSON.parse(content)?.shownMessages;
  if (!Array.isArray(shown)) {
    throw new Error("not an AuthForge message state file");
  }
  return shown.filter((entry) => typeof entry === "string");
}

/**
 * Add an id to the message state file. It is read again before and after,
 * because another copy of the app may be writing to it too. Synchronous, so
 * that a program that exits right after its login has remembered what it
 * showed.
 */
function recordShownMessage(filePath, id) {
  for (let i = 0; i < 3; i += 1) {
    const shown = readMessageState(filePath);
    if (shown.includes(id)) {
      return;
    }
    replaceMessageState(filePath, [...shown, id].slice(-MESSAGE_STATE_LIMIT));
  }
}

/** Write the message state file with one rename. */
function replaceMessageState(filePath, shownMessages) {
  const text = `${JSON.stringify({ shownMessages })}\n`;
  const dir = dirname(filePath);
  mkdirSync(dir, { recursive: true });
  const tmpPath = join(dir, `.${basename(filePath)}.${randomBytes(6).toString("hex")}.tmp`);
  try {
    const descriptor = openSync(tmpPath, "wx");
    try {
      writeSync(descriptor, text);
      fsyncSync(descriptor);
    } finally {
      closeSync(descriptor);
    }
    renameSync(tmpPath, filePath);
  } catch (error) {
    rmSync(tmpPath, { force: true });
    throw error;
  }
}

/**
 * Unix seconds from a signed `timestamp` / `licenseExpiresAt`: an ISO 8601
 * string, or a number of seconds. `null` when the value is not usable.
 */
function unixSecondsFrom(value) {
  if (typeof value === "number") {
    return Number.isFinite(value) ? value : null;
  }
  if (typeof value === "string" && value.trim() !== "") {
    const ms = Date.parse(value);
    return Number.isFinite(ms) ? ms / 1000 : null;
  }
  return null;
}

function cloneObject(value) {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    return { ...value };
  }
  return null;
}

function toBase64Url(rawBase64) {
  return rawBase64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function createEd25519PublicKey(rawBase64) {
  return createPublicKey({
    key: {
      crv: "Ed25519",
      kty: "OKP",
      x: toBase64Url(rawBase64),
    },
    format: "jwk",
  });
}

/**
 * Normalize the public-key argument into a non-empty array of base64 strings.
 *
 * Accepts:
 *   - "abc..."                 (single key — historical contract)
 *   - ["abc...", "def..."]     (key set — current first, previous(es) after)
 *   - "abc...,def..."          (legacy comma-separated for env-var convenience)
 *
 * Returns the trimmed list of keys. Throws if no usable key is present so
 * the constructor can surface "publicKey must be a non-empty string" errors
 * unchanged.
 */
function normalizePublicKeyList(input) {
  const out = [];
  const push = (value) => {
    if (typeof value !== "string") return;
    const trimmed = value.trim();
    if (trimmed) out.push(trimmed);
  };
  if (Array.isArray(input)) {
    for (const entry of input) push(entry);
  } else if (typeof input === "string") {
    if (input.includes(",")) {
      for (const entry of input.split(",")) push(entry);
    } else {
      push(input);
    }
  }
  return out;
}

/**
 * Verify a payload signature against one or more trusted Ed25519 public keys.
 *
 * Accepting a list lets a deployment publish a new public key while clients
 * are still pinned to the previous one — the SDK trusts both during the
 * rotation window and falls back automatically when the server-side key
 * changes. Returns `true` on the first match.
 */
export function verifyPayloadSignatureEd25519(payloadBase64, signatureBase64, publicKeyOrKeys) {
  const keys = normalizePublicKeyList(publicKeyOrKeys);
  if (keys.length === 0) return false;
  for (const key of keys) {
    try {
      const isValid = verify(
        null,
        Buffer.from(payloadBase64, "utf8"),
        createEd25519PublicKey(key),
        Buffer.from(signatureBase64, "base64"),
      );
      if (isValid) return true;
    } catch {
      // Malformed key — try the next one rather than failing the whole set.
    }
  }
  return false;
}

// ---------------------------------------------------------------------------
// Offline license files (`.authforge`)
//
// A cloud-minted, Ed25519-signed document for machines that never phone home.
// This is a SEPARATE mode from the grace period: the grace period continues a
// signed session after one online activation, while an offline file is
// verified locally with only the app public key and the machine HWID. Nothing
// here performs network I/O or starts online check-ins.
// ---------------------------------------------------------------------------

const OFFLINE_LICENSE_FILE_VERSION = 1;
const OFFLINE_BEGIN_LICENSE = "-----BEGIN AUTHFORGE LICENSE-----";
const OFFLINE_END_LICENSE = "-----END AUTHFORGE LICENSE-----";
const OFFLINE_BEGIN_SIGNATURE = "-----BEGIN AUTHFORGE SIGNATURE-----";
const OFFLINE_END_SIGNATURE = "-----END AUTHFORGE SIGNATURE-----";
const OFFLINE_BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const ARMOR_LINE_WIDTH = 64;

// Activation requests (`.authforge-request`): unsigned transport for a HWID so
// the operator can mint a bound `.authforge` file without the customer pasting
// a raw string. Distinct markers from BEGIN AUTHFORGE LICENSE. Not signed;
// the Checksum header is the only integrity check. Keep SDK_TAG in sync with
// package.json version.
const ACTIVATION_REQUEST_VERSION = 1;
const ACTIVATION_REQUEST_TYP = "authforge-activation-request";
const BEGIN_ACTIVATION_REQUEST = "-----BEGIN AUTHFORGE ACTIVATION REQUEST-----";
const END_ACTIVATION_REQUEST = "-----END AUTHFORGE ACTIVATION REQUEST-----";
const SDK_TAG = "node/3.3.0";
// Sent on every API request so the server can tell SDK builds apart.
const SDK_HEADER_NAME = "X-AuthForge-SDK";
const SDK_HEADER_VALUE = `authforge-${SDK_TAG}`;
const MAX_REQUEST_HWID = 256;
const MAX_REQUEST_MACHINE_NAME = 128;
const MAX_REQUEST_OS = 64;
const MAX_REQUEST_SDK = 64;
const MAX_REQUEST_LICENSE_KEY = 64;

function clipRequestField(value, max) {
  if (typeof value !== "string" || value.length === 0) return "";
  return value.length <= max ? value : value.slice(0, max);
}

function jsonEscapeRequest(value) {
  let out = "";
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    const ch = value[i];
    switch (ch) {
      case "\\":
        out += "\\\\";
        break;
      case '"':
        out += '\\"';
        break;
      case "\b":
        out += "\\b";
        break;
      case "\f":
        out += "\\f";
        break;
      case "\n":
        out += "\\n";
        break;
      case "\r":
        out += "\\r";
        break;
      case "\t":
        out += "\\t";
        break;
      default:
        if (code < 0x20) {
          out += `\\u00${code.toString(16).padStart(2, "0")}`;
        } else {
          out += ch;
        }
    }
  }
  return `"${out}"`;
}

function wrapArmor64(value) {
  const lines = [];
  for (let i = 0; i < value.length; i += ARMOR_LINE_WIDTH) {
    lines.push(value.slice(i, i + ARMOR_LINE_WIDTH));
  }
  return lines.join("\n");
}

function canonicalActivationRequestJson({ appId, hwid, createdAt, machineName, os: osName, sdk, licenseKey }) {
  const parts = [
    `"v":${ACTIVATION_REQUEST_VERSION}`,
    `"typ":${jsonEscapeRequest(ACTIVATION_REQUEST_TYP)}`,
    `"appId":${jsonEscapeRequest(appId)}`,
    `"hwid":${jsonEscapeRequest(clipRequestField(hwid, MAX_REQUEST_HWID))}`,
    `"createdAt":${jsonEscapeRequest(createdAt)}`,
  ];
  if (machineName) parts.push(`"machineName":${jsonEscapeRequest(clipRequestField(machineName, MAX_REQUEST_MACHINE_NAME))}`);
  if (osName) parts.push(`"os":${jsonEscapeRequest(clipRequestField(osName, MAX_REQUEST_OS))}`);
  if (sdk) parts.push(`"sdk":${jsonEscapeRequest(clipRequestField(sdk, MAX_REQUEST_SDK))}`);
  if (licenseKey) parts.push(`"licenseKey":${jsonEscapeRequest(clipRequestField(licenseKey, MAX_REQUEST_LICENSE_KEY))}`);
  return `{${parts.join(",")}}`;
}

function detectOsLabel() {
  switch (process.platform) {
    case "win32":
      return clipRequestField(`Windows ${os.release()}`, MAX_REQUEST_OS);
    case "darwin":
      return clipRequestField(`macOS ${os.release()}`, MAX_REQUEST_OS);
    default:
      return clipRequestField(`${os.type()} ${os.release()}`, MAX_REQUEST_OS);
  }
}

/**
 * Build armored `.authforge-request` text from explicit fields. Exported so
 * the vector generator and tests share one encoder with the client.
 */
export function formatActivationRequest({
  appId,
  hwid,
  createdAt,
  machineName,
  os: osName,
  sdk,
  licenseKey,
}) {
  const json = canonicalActivationRequestJson({
    appId,
    hwid,
    createdAt,
    machineName,
    os: osName,
    sdk,
    licenseKey,
  });
  const payloadBase64 = Buffer.from(json, "utf8").toString("base64");
  const checksum = createHash("sha256").update(payloadBase64, "utf8").digest("hex").slice(0, 16);
  const clean = (value) => String(value).replace(/[\r\n]+/g, " ").trim();
  return [
    BEGIN_ACTIVATION_REQUEST,
    `Version: ${ACTIVATION_REQUEST_VERSION}`,
    `App-Id: ${clean(appId)}`,
    `Checksum: ${checksum}`,
    "",
    wrapArmor64(payloadBase64),
    END_ACTIVATION_REQUEST,
    "",
  ].join("\n");
}

export const offlineLicenseErrors = [
  "bad_armor",
  "bad_signature",
  "unsupported_version",
  "malformed_payload",
  "wrong_app",
  "expired",
  "hwid_mismatch",
];

/**
 * Parse armored `.authforge` text into `{ headers, payloadBase64, signatureBase64 }`
 * or `null` when the armor is malformed. Tolerates CRLF, a UTF-8 BOM, any
 * re-wrapping of the base64 body and text before/after the armor.
 * `payloadBase64` is exactly the string the signature covers.
 */
export function parseLicenseFile(text) {
  if (typeof text !== "string") return null;
  const lines = text.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n").split("\n");
  const beginIdx = lines.findIndex((l) => l.trim() === OFFLINE_BEGIN_LICENSE);
  if (beginIdx === -1) return null;
  const endIdx = lines.findIndex((l, i) => i > beginIdx && l.trim() === OFFLINE_END_LICENSE);
  if (endIdx === -1) return null;
  const sigBeginIdx = lines.findIndex((l, i) => i > endIdx && l.trim() === OFFLINE_BEGIN_SIGNATURE);
  if (sigBeginIdx === -1) return null;
  const sigEndIdx = lines.findIndex((l, i) => i > sigBeginIdx && l.trim() === OFFLINE_END_SIGNATURE);
  if (sigEndIdx === -1) return null;

  const block = lines.slice(beginIdx + 1, endIdx);
  const blankIdx = block.findIndex((l) => l.trim() === "");
  if (blankIdx === -1) return null;
  const headers = {};
  for (const raw of block.slice(0, blankIdx)) {
    const line = raw.trim();
    const colon = line.indexOf(":");
    if (colon <= 0) return null;
    headers[line.slice(0, colon).trim()] = line.slice(colon + 1).trim();
  }
  const payloadBase64 = block.slice(blankIdx + 1).join("").replace(/\s+/g, "");
  const signatureBase64 = lines.slice(sigBeginIdx + 1, sigEndIdx).join("").replace(/\s+/g, "");
  if (!payloadBase64 || !OFFLINE_BASE64_RE.test(payloadBase64)) return null;
  if (!signatureBase64 || !OFFLINE_BASE64_RE.test(signatureBase64)) return null;
  return { headers, payloadBase64, signatureBase64 };
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function isStringArray(value) {
  return Array.isArray(value) && value.length > 0 && value.every((v) => typeof v === "string" && v.length > 0);
}

function validateOfflinePayloadShape(payload) {
  if (payload.typ !== "authforge-license") return false;
  for (const field of ["appId", "licenseKey", "jti", "kid", "issuedAt"]) {
    if (typeof payload[field] !== "string" || payload[field].length === 0) return false;
  }
  if (payload.expiresAt !== null && (typeof payload.expiresAt !== "string" || payload.expiresAt.length === 0)) {
    return false;
  }
  if (!isPlainObject(payload.hwid)) return false;
  if (payload.hwid.mode === "bound") {
    if (!isStringArray(payload.hwid.hwids)) return false;
  } else if (payload.hwid.mode !== "any") {
    return false;
  }
  return true;
}

/**
 * Verify an offline `.authforge` license file with NO network access.
 *
 * Check order (fixed across every SDK): bad_armor -> bad_signature ->
 * unsupported_version -> malformed_payload -> wrong_app -> expired ->
 * hwid_mismatch. The signature is checked before the payload JSON is
 * decoded so a forged file never reaches the parser.
 *
 * @param {object} params
 * @param {string} params.file      Armored file text.
 * @param {string} params.appId     Your app id; must match the payload.
 * @param {string|readonly string[]} params.publicKey  Trusted public key(s).
 * @param {string|null} [params.hwid]  Local HWID (required for bound files).
 * @param {Date|number} [params.now]   Clock override (tests).
 * @returns {{ok: true, license: object, payloadBase64: string, signatureBase64: string} | {ok: false, error: string}}
 */
export function verifyLicenseFile({ file, appId, publicKey, hwid = null, now = undefined }) {
  const parsed = parseLicenseFile(file);
  if (!parsed) return { ok: false, error: "bad_armor" };

  if (!verifyPayloadSignatureEd25519(parsed.payloadBase64, parsed.signatureBase64, publicKey)) {
    return { ok: false, error: "bad_signature" };
  }

  let payload;
  try {
    payload = JSON.parse(Buffer.from(parsed.payloadBase64, "base64").toString("utf8"));
  } catch {
    return { ok: false, error: "malformed_payload" };
  }
  if (!isPlainObject(payload)) return { ok: false, error: "malformed_payload" };
  if (payload.v !== OFFLINE_LICENSE_FILE_VERSION) return { ok: false, error: "unsupported_version" };
  if (!validateOfflinePayloadShape(payload)) return { ok: false, error: "malformed_payload" };

  if (payload.appId !== appId) return { ok: false, error: "wrong_app" };

  const nowMs = now instanceof Date ? now.getTime() : typeof now === "number" ? now : Date.now();
  if (payload.expiresAt !== null) {
    const exp = new Date(payload.expiresAt).getTime();
    if (!Number.isFinite(exp) || exp <= nowMs) return { ok: false, error: "expired" };
  }

  if (payload.hwid.mode === "bound") {
    const local = typeof hwid === "string" ? hwid.trim() : "";
    if (!local || !payload.hwid.hwids.includes(local)) return { ok: false, error: "hwid_mismatch" };
  }

  const updatesUntil = updatesUntilFrom(payload);
  return {
    ok: true,
    license: {
      appId: payload.appId,
      licenseKey: payload.licenseKey,
      jti: payload.jti,
      keyId: payload.kid,
      issuedAt: payload.issuedAt,
      expiresAt: payload.expiresAt,
      hwidPolicy: payload.hwid.mode === "bound" ? { mode: "bound", hwids: [...payload.hwid.hwids] } : { mode: "any" },
      ...(typeof payload.label === "string" ? { label: payload.label } : {}),
      ...(Object.hasOwn(payload, "licenseExpiresAt") ? { licenseExpiresAt: payload.licenseExpiresAt ?? null } : {}),
      ...(updatesUntil !== undefined ? { updatesUntil } : {}),
      licenseVariables: cloneObject(payload.licenseVariables),
      appVariables: cloneObject(payload.appVariables),
      payload: { ...payload },
    },
    payloadBase64: parsed.payloadBase64,
    signatureBase64: parsed.signatureBase64,
  };
}

/**
 * Write `text` to `filePath` atomically: a temp file in the same directory is
 * written, flushed and renamed over the target, so readers see either the old
 * file or the complete new one. Parent directories are created. On failure
 * the temp file is removed and `filePath` is left as it was.
 */
async function writeFileAtomic(filePath, text) {
  const dir = dirname(filePath);
  await mkdir(dir, { recursive: true });
  const tmpPath = join(dir, `.${basename(filePath)}.${randomBytes(6).toString("hex")}.tmp`);
  let handle = null;
  try {
    handle = await open(tmpPath, "wx");
    await handle.writeFile(Buffer.from(text, "utf8"));
    await handle.sync();
    await handle.close();
    handle = null;
    await rename(tmpPath, filePath);
  } catch (error) {
    if (handle !== null) {
      await handle.close().catch(() => {});
    }
    await rm(tmpPath, { force: true }).catch(() => {});
    throw error;
  }
}

function postJson(urlText, body, timeoutSeconds) {
  const payload = JSON.stringify(body);
  const url = new URL(urlText);
  const options = {
    method: "POST",
    protocol: url.protocol,
    hostname: url.hostname,
    port: url.port || undefined,
    path: `${url.pathname}${url.search}`,
    headers: {
      "Content-Type": "application/json",
      "Content-Length": Buffer.byteLength(payload),
      [SDK_HEADER_NAME]: SDK_HEADER_VALUE,
    },
    timeout: timeoutSeconds * 1000,
  };

  const transport = url.protocol === "http:" ? http : https;
  return new Promise((resolve, reject) => {
    const request = transport.request(options, (response) => {
      const chunks = [];
      // A connection that closes before the body is complete is a lost
      // response, not an answer: it rejects like a refused connection, so it
      // is retried instead of parsed. (Before, it never settled: no 'end' and
      // no request 'error' follow a response that was cut off.)
      const incomplete = () => reject(new Error("connection closed before the response was complete"));
      response.on("data", (chunk) => chunks.push(chunk));
      response.on("error", (error) => reject(error));
      response.on("close", () => {
        if (!response.complete) {
          incomplete();
        }
      });
      response.on("end", () => {
        if (!response.complete) {
          incomplete();
          return;
        }
        const raw = Buffer.concat(chunks).toString("utf8");
        resolve({ statusCode: response.statusCode ?? 0, raw });
      });
    });

    request.on("timeout", () => {
      request.destroy(new Error("timeout"));
    });

    request.on("error", (error) => {
      reject(error);
    });

    request.write(payload);
    request.end();
  });
}

// HWID v2: sha256("authforge-hwid-v2|" + appId + "|" + machineId), where machineId is
// the OS machine id (macOS IOPlatformUUID, Linux /etc/machine-id, Windows MachineGuid).
// Every SDK derives the same value; conformance is pinned by hwid_vectors.json.
const HWID_V2_PREFIX = "authforge-hwid-v2|";
const MACHINE_ID_COMMAND_TIMEOUT_MS = 2000;
// A machine id command that could not start or did not answer in time runs
// once more with this deadline before the SDK falls back to the legacy
// fingerprint (a slow start at logon, an antivirus scan of the new process).
const MACHINE_ID_RETRY_TIMEOUT_MS = 5000;
// What a request says about the HWID it carries (hwid_vectors.json, "report").
// Fixed words only: the server records them and decides nothing from them.
const HWID_SOURCES = ["machine-id", "legacy", "override"];
const HWID_READS = ["first", "retry", "late"];
const HWID_FALLBACK_REASONS = ["no-source", "no-file", "bad-file", "not-started", "timeout", "failed", "no-id", "registry", "error"];
const HWID_FALLBACK_ADDRESSES = ["found", "none"];

/** The fixed words of the HWID report, as `hwid_vectors.json` lists them. */
export const hwidReportWords = Object.freeze({
  sources: Object.freeze([...HWID_SOURCES]),
  reads: Object.freeze([...HWID_READS]),
  fallbackReasons: Object.freeze([...HWID_FALLBACK_REASONS]),
  fallbackAddresses: Object.freeze([...HWID_FALLBACK_ADDRESSES]),
});

/**
 * The request fields that say where an HWID came from: `hwidSource`, and
 * with it `hwidRead` (which read gave the machine id) or
 * `hwidFallbackReason` and `hwidFallbackAddress` (why the SDK fell back to
 * the legacy fingerprint, and whether that has a network address). A word
 * outside the fixed lists is an error, never a field.
 * @param {{ source: string, read?: string, reason?: string, address?: string }} state
 * @returns {Record<string, string>}
 */
export function hwidReportFields(state) {
  const word = (list, value, name) => {
    if (!list.includes(value)) {
      throw new Error(`${name} is not a word of the HWID report`);
    }
    return value;
  };
  const source = word(HWID_SOURCES, state?.source, "source");
  if (source === "machine-id") {
    return { hwidSource: source, hwidRead: word(HWID_READS, state.read, "read") };
  }
  if (source === "legacy") {
    return {
      hwidSource: source,
      hwidFallbackReason: word(HWID_FALLBACK_REASONS, state.reason, "reason"),
      hwidFallbackAddress: word(HWID_FALLBACK_ADDRESSES, state.address, "address"),
    };
  }
  return { hwidSource: source };
}
const LINUX_MACHINE_ID_PATHS = ["/etc/machine-id", "/var/lib/dbus/machine-id"];
const MACOS_IOREG = "/usr/sbin/ioreg";
// Where reg.exe is on every standard Windows install. See _regExePath().
const WINDOWS_REG_EXE = "C:\\Windows\\System32\\reg.exe";
const REG_QUERY_MACHINE_GUID = ["query", "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid", "/reg:64"];

/**
 * Derive the HWID from an already-normalized machine id (or a `legacy:` fallback id).
 * @param {string} appId
 * @param {string} machineId
 * @returns {string}
 */
export function hwidFromMachineId(appId, machineId) {
  return createHash("sha256").update(`${HWID_V2_PREFIX}${appId}|${machineId}`, "utf8").digest("hex");
}

/**
 * Trim and lowercase an OS machine id; `null` when it is not a usable id.
 * @param {string | null | undefined} raw
 * @returns {string | null}
 */
export function normalizeMachineId(raw) {
  if (typeof raw !== "string") return null;
  const value = raw.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, "").toLowerCase();
  if (value.length < 8 || value.length > 128) return null;
  if (!/^[0-9a-f-]+$/.test(value)) return null;
  if (/^[0-]+$/.test(value)) return null;
  return value;
}

/**
 * Extract IOPlatformUUID from `ioreg -rd1 -c IOPlatformExpertDevice` output.
 * @param {string} output
 * @returns {string | null}
 */
export function parseIoregPlatformUuid(output) {
  const match = /"IOPlatformUUID"\s*=\s*"([^"]+)"/.exec(String(output ?? ""));
  return match ? match[1] : null;
}

/**
 * Extract MachineGuid from `reg.exe query ... /v MachineGuid` output.
 * @param {string} output
 * @returns {string | null}
 */
export function parseRegQueryMachineGuid(output) {
  for (const line of String(output ?? "").split(/\r?\n/)) {
    const tokens = line.split(/[ \t\r\n]+/).filter(Boolean);
    if (tokens.length >= 3 && tokens[0].toLowerCase() === "machineguid" && tokens[1] === "REG_SZ") {
      return tokens[2];
    }
  }
  return null;
}

/** The `hwidFallbackReason` word for a machine id command that gave no output. */
function commandFailureCode(result) {
  if (result.error) {
    return result.error.code === "ETIMEDOUT" ? "timeout" : "not-started";
  }
  return "failed";
}

/** Why a machine id command gave no output: for the fallback warning. */
function describeCommandFailure(name, result) {
  if (result.error) {
    if (result.error.code === "ETIMEDOUT") {
      return `${name} did not answer within ${MACHINE_ID_RETRY_TIMEOUT_MS / 1000} s`;
    }
    return `${name} could not start (${result.error.code ?? result.error.message})`;
  }
  if (result.signal) {
    return `${name} was stopped by ${result.signal}`;
  }
  return `${name} exited with status ${result.status}`;
}

export class AuthForgeClient {
  constructor(
    appId,
    appSecret,
    publicKey,
    heartbeatMode,
    heartbeatInterval = 900,
    apiBaseUrl = DEFAULT_API_BASE_URL,
    onFailure = null,
    requestTimeout = 15,
    ttlSeconds = null,
    hwidOverride = null,
  ) {
    let onlineHeartbeat = false;
    let autoRenew = true;
    let exitOnFailure = false;
    let appVersion = null;
    let onMessage = null;
    let messageStatePath = null;
    if (appId && typeof appId === "object" && !Array.isArray(appId)) {
      const options = appId;
      appId = options.appId;
      appSecret = options.appSecret;
      publicKey = options.publicKey;
      heartbeatMode = options.heartbeatMode;
      onlineHeartbeat = options.onlineHeartbeat ?? false;
      heartbeatInterval = options.heartbeatInterval ?? 900;
      apiBaseUrl = options.apiBaseUrl ?? DEFAULT_API_BASE_URL;
      onFailure = options.onFailure ?? null;
      requestTimeout = options.requestTimeout ?? 15;
      ttlSeconds = options.ttlSeconds ?? null;
      hwidOverride = options.hwidOverride ?? null;
      autoRenew = options.autoRenew ?? true;
      exitOnFailure = options.exitOnFailure ?? false;
      appVersion = options.appVersion ?? null;
      onMessage = options.onMessage ?? null;
      messageStatePath = options.messageStatePath ?? null;
    }

    if (!appId || typeof appId !== "string") {
      throw new Error("appId must be a non-empty string");
    }
    // Optional. Empty/omitted: the client sends no app secret. That is right
    // for an app that does not require it (the app's setting in the
    // dashboard) and for offline-only clients (loginFromFile). An app that
    // requires it answers such a request `app_secret_required`.
    if (appSecret == null || appSecret === undefined) {
      appSecret = "";
    } else if (typeof appSecret !== "string") {
      throw new Error("appSecret must be a string or omitted");
    }
    const publicKeyList = normalizePublicKeyList(publicKey);
    if (publicKeyList.length === 0) {
      throw new Error("publicKey must be a non-empty string or array of strings");
    }
    // `heartbeatMode` is a deprecated shim. The product policy is:
    // grace period by default (no network after activate/validate until the
    // session TTL expires), or opt-in online check-ins via `onlineHeartbeat`.
    let mode = null;
    if (heartbeatMode !== null && heartbeatMode !== undefined && String(heartbeatMode) !== "") {
      mode = String(heartbeatMode).toUpperCase();
      if (mode !== "LOCAL" && mode !== "SERVER") {
        throw new Error("heartbeatMode must be LOCAL or SERVER");
      }
      process.emitWarning(
        "heartbeatMode is deprecated: use onlineHeartbeat: true for online check-ins; the default is the grace period behavior",
        "DeprecationWarning",
      );
    }
    // A non-finite interval would become a 1 ms timer (setInterval(NaN)),
    // and every tick may now send a request.
    if (!Number.isFinite(Number(heartbeatInterval)) || heartbeatInterval < 10) {
      throw new Error("heartbeatInterval must be >= 10");
    }
    if (appVersion !== null && typeof appVersion !== "string") {
      throw new Error("appVersion must be a string or omitted");
    }
    if (onMessage !== null && typeof onMessage !== "function") {
      throw new Error("onMessage must be a function or omitted");
    }
    if (messageStatePath !== null && typeof messageStatePath !== "string") {
      throw new Error("messageStatePath must be a string or omitted");
    }

    this.appId = appId;
    this.appSecret = appSecret;
    // `publicKey` is the historical name; we now hold the full list to
    // support key rotation, but expose `.publicKey` as the first (primary)
    // entry for callers that read it directly.
    this.publicKeys = publicKeyList;
    this.publicKey = publicKeyList[0];
    // Effective policy: online check-ins when opted in explicitly or via the
    // legacy "SERVER" mode; otherwise the grace period behavior.
    this.onlineHeartbeat = Boolean(onlineHeartbeat) || mode === "SERVER";
    // Back-compat alias for callers that still read `heartbeatMode`.
    this.heartbeatMode = this.onlineHeartbeat ? "SERVER" : "LOCAL";
    this.heartbeatInterval = Number.parseInt(String(heartbeatInterval), 10);
    this.apiBaseUrl = String(apiBaseUrl).replace(/\/+$/, "");
    checkApiBaseUrl(this.apiBaseUrl);
    this.onFailure = typeof onFailure === "function" ? onFailure : null;
    this.requestTimeout = requestTimeout;
    // Requested grace period duration in seconds (equals the session TTL).
    // Server default is 24h; the server clamps requests to 1h..7d.
    const parsedTtl = Number.parseInt(String(ttlSeconds ?? ""), 10);
    this.ttlSeconds = Number.isFinite(parsedTtl) && parsedTtl > 0 ? parsedTtl : null;
    // The version of the app this SDK is part of ("2.4.1"), or null. Sent as
    // `appVersion` with a login, validateLicense(), a renewal and
    // activateOffline(); the server records it and decides nothing from it.
    this.appVersion = appVersion?.trim() || null;
    // Called with each new message of the app's owner; see _deliverMessages().
    this.onMessage = onMessage;
    // Where delivered show-once messages are remembered, or null.
    // `""` turns the file off.
    this.messageStatePath = messageStatePath === null ? defaultMessageStatePath(appId) : messageStatePath || null;
    this._deliveredMessageIds = new Set();
    this._messageStateWarned = false;
    // Renew a session that has lapsed (POST /auth/renew), and in the default
    // mode refresh one that is near its end with a check-in. Off = 2.0.1.
    this.autoRenew = Boolean(autoRenew);
    // 2.0.1 behaviour, opt-in: process.exit(1) when a failure has no
    // onFailure to go to (or onFailure throws). Off, the SDK never exits.
    this.exitOnFailure = Boolean(exitOnFailure);

    const ttl =
      this.ttlSeconds === null
        ? DEFAULT_SESSION_TTL_SECONDS
        : Math.min(MAX_SESSION_TTL_SECONDS, Math.max(MIN_SESSION_TTL_SECONDS, this.ttlSeconds));
    if (this.heartbeatInterval >= ttl / 2) {
      console.warn(
        `AuthForge: heartbeatInterval ${this.heartbeatInterval}s is at least half the session TTL ${ttl}s; sessions may lapse between background checks`,
      );
    }

    this._heartbeatTimer = null;
    this._heartbeatStarted = false;
    this._heartbeatInFlight = false;
    // Bumped by login() and logout(). A heartbeat captures it when it starts
    // and drops its result if it changed while the request was in flight.
    this._sessionGeneration = 0;

    this._licenseKey = null;
    this._sessionToken = null;
    // "online" after login()/validate, "offline" after loginFromFile(), null
    // when logged out. Drives isAuthenticated(), selfBan() and the heartbeat
    // guard so the two modes can never be confused for each other.
    this._sessionKind = null;
    this._sessionExpiresIn = null;
    // The signed session's lifetime (seconds, from the payload's own
    // timestamp and expiry) and both local clocks when it was received. See
    // _sessionSecondsLeft().
    this._sessionLifetime = null;
    this._sessionWallAtReceipt = null;
    this._sessionMonoAtReceipt = null;
    this._lastNonce = null;
    this._rawPayloadB64 = null;
    this._signature = null;
    this._keyId = null;
    this._sessionData = null;
    this._appVariables = null;
    this._licenseVariables = null;
    this._authenticated = false;
    this._offlineLicense = null;
    // { reason, code, error } of the last failure reported with a reason;
    // see getLastFailure().
    this._lastFailure = null;
    // The HWID with its source, or null while it is pending: the machine id
    // could not be read here, and the first use reads it once more before
    // any fallback. See _settleHwid().
    this._hwidState = this._resolveHwid(hwidOverride);
  }

  /** The settled HWID. Reading it settles a pending one. */
  get _hwid() {
    return this._settleHwid().hwid;
  }

  /** The settled HWID's source. Reading it settles a pending one. */
  get _hwidSource() {
    return this._settleHwid().source;
  }

  /**
   * The last failure the client reported (`login_failed`, `heartbeat_failed`
   * or `offline_login_failed`), with or without an `onFailure` callback:
   * `{ reason, code, error }`, or `null`. `code` is the server's error code
   * or the SDK's own (`network_error`, `session_expired`, ...). A successful
   * `login()` or `loginFromFile()` clears it; `logout()` does not.
   */
  getLastFailure() {
    return this._lastFailure ? { ...this._lastFailure } : null;
  }

  /** Wall clock, Unix seconds. Read through this method so tests can move it. */
  _wallClock() {
    return Date.now() / 1000;
  }

  /** Monotonic clock, seconds from an arbitrary origin. Read through this method so tests can move it. */
  _monotonicClock() {
    return performance.now() / 1000;
  }

  /**
   * Seconds the online session has left: its signed lifetime minus the time
   * since it was received, by whichever clock says more time has passed. The
   * monotonic clock keeps counting when the wall clock is set back; the wall
   * clock keeps counting while the machine sleeps.
   */
  _sessionSecondsLeft() {
    if (this._sessionLifetime === null) {
      // No receipt clock (state set without a signed response): judge by the
      // absolute expiry on the wall clock, as 2.0.1 did.
      if (this._sessionExpiresIn === null) {
        return Number.POSITIVE_INFINITY;
      }
      return Number(this._sessionExpiresIn) - this._wallClock();
    }
    const elapsed = Math.max(
      this._monotonicClock() - this._sessionMonoAtReceipt,
      this._wallClock() - this._sessionWallAtReceipt,
    );
    return this._sessionLifetime - elapsed;
  }

  /**
   * Lifetime of a signed session: its end (`expiresIn`, lowered to the
   * license's `licenseExpiresAt` when there is one) minus the payload's own
   * `timestamp`. Both come from the server, so a local clock that is off by a
   * constant amount does not matter. Without a usable timestamp the local
   * wall clock stands in for it.
   */
  _signedSessionLifetime(parsed) {
    let end = parsed.expiresIn;
    const licenseEnd = typeof parsed.sessionData.licenseExpiresAt === "string"
      ? unixSecondsFrom(parsed.sessionData.licenseExpiresAt)
      : null;
    if (licenseEnd !== null && licenseEnd < end) {
      end = licenseEnd;
    }
    const issued = unixSecondsFrom(parsed.sessionData.timestamp) ?? this._wallClock();
    return end - issued;
  }

  /**
   * The lifetime of a signed session (`_signedSessionLifetime()`), which must
   * have some left: a session that is already over is refused with
   * `session_expired`, by `login()`, a renewal, a check-in and
   * `validateLicense()` alike.
   */
  _requireSessionLifetime(parsed) {
    const lifetime = this._signedSessionLifetime(parsed);
    if (!(lifetime > 0)) {
      throw new AuthForgeError("session_expired", "session_expired: the signed session has no lifetime left");
    }
    return lifetime;
  }

  /**
   * The time to judge a message's end by, in Unix seconds. For an online
   * session it is the signed time of the latest answer plus the time since it
   * arrived, so a local clock that is wrong does not matter. An offline file
   * has only the local clock, as its own expiry has.
   */
  _serverNow() {
    if (this._sessionKind === "online" && this._sessionLifetime !== null) {
      const signedAt = unixSecondsFrom(this._sessionData?.timestamp);
      if (signedAt !== null) {
        return signedAt + (this._sessionLifetime - this._sessionSecondsLeft());
      }
    }
    return this._wallClock();
  }

  /**
   * Hand each message this client has not delivered yet to `onMessage`. Runs
   * after a login, a renewal, a check-in or an offline file was accepted.
   *
   * A message is delivered once per client, by its id, so an edited one is
   * not delivered again. A show-once message is also skipped when the state
   * file has its id, and its id is written there once the callback has
   * returned (or the promise it returned has resolved, which nothing waits
   * for): one whose callback threw comes again at the next start.
   */
  _deliverMessages() {
    if (this.onMessage === null) {
      return;
    }
    const pending = this.getAppMessages().filter(({ id }) => !this._deliveredMessageIds.has(id));
    for (const { id } of pending) {
      this._deliveredMessageIds.add(id);
    }
    for (const message of pending) {
      const { id } = message;
      let remember = message.showOnce && this.messageStatePath !== null;
      if (remember) {
        try {
          if (this._tryMessageState(() => readMessageState(this.messageStatePath)).includes(id)) {
            continue;
          }
        } catch (error) {
          this._warnMessageState(error);
          remember = false;
        }
      }
      const shown = () => {
        if (remember) {
          try {
            this._tryMessageState(() => recordShownMessage(this.messageStatePath, id));
          } catch (error) {
            this._warnMessageState(error);
          }
        }
      };
      const failed = (error) => console.warn(`AuthForge: onMessage threw ${error instanceof Error ? error.message : String(error)}`);
      try {
        const result = this.onMessage(message);
        if (typeof result?.then === "function") {
          Promise.resolve(result).then(shown, failed);
        } else {
          shown();
        }
      } catch (error) {
        failed(error);
      }
    }
  }

  /**
   * Read or write the state file. Windows refuses access to a file that
   * another copy of the app is replacing, so a failure is tried again for a
   * tenth of a second; no longer once the file was reported unusable.
   */
  _tryMessageState(action) {
    for (let left = this._messageStateWarned ? 0 : 4; left > 0; left -= 1) {
      try {
        return action();
      } catch (error) {
        if (typeof error?.code !== "string") {
          throw error; // not a failed file operation
        }
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25);
      }
    }
    return action();
  }

  /** Say once that show-once messages cannot be remembered. */
  _warnMessageState(error) {
    if (this._messageStateWarned) {
      return;
    }
    this._messageStateWarned = true;
    console.warn(
      `AuthForge: cannot use the message state file ${this.messageStatePath} (${error?.message ?? error}); show-once messages are shown again at the next start`,
    );
  }

  /** `"online"`, `"offline"` or `null` when not authenticated. */
  getSessionKind() {
    return this._sessionKind;
  }

  /**
   * The HWID this client sends to AuthForge (or `hwidOverride` if set).
   * Customers on air-gapped machines report this value to the operator so an
   * offline `.authforge` file can be bound to it.
   */
  getHwid() {
    return this._hwid;
  }

  /**
   * Where the HWID in use comes from: `"machine-id"` (the OS machine id),
   * `"legacy"` (the pre-2.0 fingerprint, used only when the machine id could
   * not be read at construction and again at the first use of the HWID; a
   * warning on stderr then says why) or `"override"` (`hwidOverride`).
   */
  getHwidSource() {
    return this._hwidSource;
  }

  /**
   * Build an activation request (`.authforge-request`) for this machine.
   * No network, no session, no app secret. The HWID is the same value
   * `login()` / `loginFromFile()` use. `machineName` is omitted unless
   * `includeMachineName` is true (hostnames are often a person's name).
   *
   * @param {{ includeMachineName?: boolean, machineName?: string, os?: string, omitOs?: boolean, sdk?: string, omitSdk?: boolean, licenseKey?: string, createdAt?: string }} [options]
   */
  createActivationRequest(options = {}) {
    const createdAt = options.createdAt ?? new Date().toISOString();
    const machineName = options.includeMachineName
      ? options.machineName || os.hostname()
      : undefined;
    const osName = options.omitOs ? undefined : (options.os ?? detectOsLabel());
    const sdk = options.omitSdk ? undefined : (options.sdk ?? SDK_TAG);
    const licenseKey =
      options.licenseKey !== undefined ? options.licenseKey : this._licenseKey || undefined;
    return formatActivationRequest({
      appId: this.appId,
      hwid: this._hwid,
      createdAt,
      machineName,
      os: osName,
      sdk,
      licenseKey,
    });
  }

  /**
   * Write an activation request to `path` (UTF-8). Same options as
   * {@link createActivationRequest}.
   */
  writeActivationRequest(filePath, options = {}) {
    writeFileSync(filePath, this.createActivationRequest(options), "utf8");
  }

  /**
   * Authorize from a cloud-minted offline license file (`.authforge`) with NO
   * network access. Accepts a filesystem path or the armored text itself.
   *
   * On success the client is authenticated (`isAuthenticated()`,
   * `getSessionData()`, `getAppVariables()`, `getLicenseVariables()` work) and
   * `getOfflineLicense()` describes the file. No grace-period timer and no
   * online check-ins are started - the file's own `expiresAt` is the only
   * clock. Online `login()` is untouched.
   *
   * Returns `true`/`false`; failures are reported through `onFailure` with
   * reason `offline_login_failed` and `getLastFailure()` (never
   * `process.exit`, even with `exitOnFailure` - an unreadable file should
   * not kill an air-gapped process without a chance to show the user why).
   */
  loginFromFile(pathOrText) {
    let text;
    try {
      text = this._readLicenseFileInput(pathOrText);
    } catch (error) {
      this._failSoft("offline_login_failed", error);
      return false;
    }
    const result = verifyLicenseFile({
      file: text,
      appId: this.appId,
      publicKey: this.publicKeys,
      hwid: this._hwid,
      now: this._wallClock() * 1000,
    });
    if (!result.ok) {
      this._failSoft("offline_login_failed", new Error(result.error));
      return false;
    }
    this._applyOfflineLicense(result);
    this._deliverMessages();
    return true;
  }

  /**
   * Verify a `.authforge` file with this client's app id, public key(s) and
   * HWID, without touching session state. Pure; never throws for bad input.
   */
  verifyLicenseFile(pathOrText, options = {}) {
    let text;
    try {
      text = this._readLicenseFileInput(pathOrText);
    } catch (error) {
      return { ok: false, error: `read_error: ${error instanceof Error ? error.message : String(error)}` };
    }
    return verifyLicenseFile({
      file: text,
      appId: this.appId,
      publicKey: this.publicKeys,
      hwid: this._hwid,
      now: options.now ?? this._wallClock() * 1000,
    });
  }

  /** Details of the offline file the client authenticated with, or `null`. */
  getOfflineLicense() {
    return this._offlineLicense ? { ...this._offlineLicense } : null;
  }

  /**
   * Self-serve offline activation: turn a license key into a lifetime,
   * HWID-bound `.authforge` file with one online call
   * (`POST /auth/offline/activate`), then run from that file.
   *
   * Unlike air-gapped files this is an online call, and an app that requires
   * its app secret needs it here too. A new machine costs
   * the app owner 2 credits; the same machine activating again gets the
   * identical file back for free (`replay`).
   *
   * The returned file is verified locally (signature, app id, this HWID)
   * BEFORE anything is written. With `path`, it is then written atomically
   * (parent directories created). On success the client holds an offline
   * session exactly as after `loginFromFile()`: no heartbeat, no grace timer.
   *
   * Resolves `true`. On failure it rejects with an `AuthForgeError`
   * (`offline_activation_limit_reached`, `hwid_mismatch`, `invalid_key`,
   * `offline_file_rejected`, ...), never calls `onFailure` or
   * `process.exit`, writes nothing and leaves the session as it was.
   *
   * @param {string} licenseKey
   * @param {{ path?: string | null }} [options]
   */
  async activateOffline(licenseKey, options = {}) {
    if (!licenseKey || typeof licenseKey !== "string") {
      throw new Error("licenseKey must be a non-empty string");
    }
    const filePath = options?.path ?? null;
    if (filePath !== null && (typeof filePath !== "string" || filePath.length === 0)) {
      throw new Error("path must be a non-empty string when set");
    }

    const body = {
      appId: this.appId,
      ...this._appSecretField(),
      licenseKey,
      hwid: this._hwid,
      nonce: this._generateNonce(),
      ...this._appVersionField(),
      ...this._hwidReportFields(),
    };
    let responseObject;
    try {
      // Same retries as login(); a network failure throws, never reaching
      // onFailure / process.exit.
      responseObject = await this._postJson("/auth/offline/activate", body);
    } catch (error) {
      throw this._toAuthForgeError(error);
    }
    if (!this._isSuccessStatus(responseObject?.status)) {
      throw this._failureFrom(responseObject, { licenseKey: body.licenseKey, hwid: body.hwid, nonce: body.nonce });
    }
    const file = responseObject.file;
    if (typeof file !== "string" || file.length === 0) {
      throw new AuthForgeError("unexpected_response", "unexpected_response: success without a file");
    }

    // The server's hwid_mismatch means "no free seat"; a file this machine
    // cannot use is a different failure, so the verifier's reason goes in
    // the message and never becomes the code.
    const result = verifyLicenseFile({
      file,
      appId: this.appId,
      publicKey: this.publicKeys,
      hwid: this._hwid,
    });
    if (!result.ok) {
      throw new AuthForgeError("offline_file_rejected", `offline_file_rejected: ${result.error}`);
    }

    if (filePath !== null) {
      try {
        await writeFileAtomic(filePath, file);
      } catch (error) {
        // Transient: activating this machine again returns the same file free.
        throw new AuthForgeError(
          "file_write_failed",
          `file_write_failed: ${error instanceof Error ? error.message : String(error)}`,
          { cause: error },
        );
      }
    }
    this._applyOfflineLicense(result);
    this._deliverMessages();
    return true;
  }

  _readLicenseFileInput(pathOrText) {
    if (typeof pathOrText !== "string" || pathOrText.length === 0) {
      throw new Error("license file must be a path or the armored text");
    }
    if (pathOrText.includes(OFFLINE_BEGIN_LICENSE)) {
      return pathOrText;
    }
    return readFileSync(pathOrText, "utf8");
  }

  _applyOfflineLicense(result) {
    // Stop any online session first so the two modes never overlap.
    this.logout();
    const { license } = result;
    this._licenseKey = license.licenseKey;
    // Offline files carry no server session token. The explicit session kind
    // (not a token sentinel) is what makes isAuthenticated() true and keeps
    // selfBan()/heartbeats from ever contacting the server for this session.
    this._sessionToken = null;
    this._sessionKind = "offline";
    this._sessionExpiresIn = license.expiresAt ? Math.floor(new Date(license.expiresAt).getTime() / 1000) : null;
    this._rawPayloadB64 = result.payloadBase64;
    this._signature = result.signatureBase64;
    this._keyId = license.keyId;
    this._sessionData = { ...license.payload };
    this._appVariables = license.appVariables;
    this._licenseVariables = license.licenseVariables;
    this._offlineLicense = {
      licenseKey: license.licenseKey,
      jti: license.jti,
      keyId: license.keyId,
      issuedAt: license.issuedAt,
      expiresAt: license.expiresAt,
      hwidPolicy: license.hwidPolicy,
      ...(license.label !== undefined ? { label: license.label } : {}),
      ...(license.licenseExpiresAt !== undefined ? { licenseExpiresAt: license.licenseExpiresAt } : {}),
      ...(license.updatesUntil !== undefined ? { updatesUntil: license.updatesUntil } : {}),
    };
    this._authenticated = true;
    this._lastFailure = null;
  }

  _failSoft(reason, error) {
    // The verifier's code (bad_signature, expired, ...), or read_error when
    // the file could not be read at all.
    const code = offlineLicenseErrors.includes(error?.message) ? error.message : "read_error";
    this._lastFailure = { reason, code, error };
    if (this.onFailure) {
      try {
        this.onFailure(reason, error);
      } catch {
        // Caller's callback threw; nothing else to do offline.
      }
    }
  }

  /**
   * The `appSecret` field of a request body: present when the client has a
   * secret, left out entirely when it has none (never sent empty).
   */
  _appSecretField() {
    return this.appSecret ? { appSecret: this.appSecret } : {};
  }

  /**
   * The `appVersion` field of a request body: left out entirely when the app
   * did not give its version.
   */
  _appVersionField() {
    return this.appVersion ? { appVersion: this.appVersion } : {};
  }

  /**
   * What a validation, a renewal and an offline activation say about the
   * HWID they carry: where it came from, which read gave the machine id, or
   * why the SDK fell back and whether the fallback has a network address.
   * The server records it in the auth log and decides nothing from it.
   */
  _hwidReportFields() {
    return hwidReportFields(this._settleHwid());
  }

  async login(licenseKey) {
    if (!licenseKey || typeof licenseKey !== "string") {
      throw new Error("licenseKey must be a non-empty string");
    }
    this._sessionGeneration += 1;
    try {
      await this._validateAndStore(licenseKey);
      this._lastFailure = null;
      this._startHeartbeatOnce();
    } catch (error) {
      this._reportFailure("login_failed", error);
      return false;
    }
    this._deliverMessages();
    return true;
  }

  async selfBan(options = {}) {
    if (options !== null && typeof options !== "object") {
      throw new Error("options must be an object");
    }
    const opts = options ?? {};
    const blacklistHwid = opts.blacklistHwid !== false;
    // Off unless asked for: an IP is often shared (an office, a school, a
    // carrier NAT), so blocking it can lock out other customers.
    const blacklistIp = opts.blacklistIp === true;
    const requestedRevoke = opts.revokeLicense !== false;
    const sessionTokenOption =
      typeof opts.sessionToken === "string" && opts.sessionToken.trim()
        ? opts.sessionToken.trim()
        : null;
    const licenseKeyOption =
      typeof opts.licenseKey === "string" && opts.licenseKey.trim()
        ? opts.licenseKey.trim()
        : null;

    // An offline session has no server session and must never phone home on
    // its own. Callers who pass an explicit licenseKey/sessionToken are
    // asking about a *different* credential and still get the normal paths.
    if (this._sessionKind === "offline" && !sessionTokenOption && !licenseKeyOption) {
      throw new Error("offline_session");
    }

    const sessionToken = sessionTokenOption || this._sessionToken;

    if (sessionToken) {
      const body = {
        appId: this.appId,
        sessionToken,
        hwid: this._hwid,
        revokeLicense: requestedRevoke,
        blacklistHwid,
        blacklistIp,
      };
      const responseObject = await this._postJson("/auth/selfban", body);
      if (!this._isSuccessStatus(responseObject?.status)) {
        throw this._selfBanFailure(responseObject);
      }
      return responseObject;
    }

    const licenseKey = licenseKeyOption || this._licenseKey;
    if (!licenseKey) {
      throw new Error("missing_license_key");
    }
    const body = {
      appId: this.appId,
      ...this._appSecretField(),
      licenseKey,
      hwid: this._hwid,
      nonce: this._generateNonce(),
      revokeLicense: false,
      blacklistHwid,
      blacklistIp,
    };
    const responseObject = await this._postJson("/auth/selfban", body);
    if (!this._isSuccessStatus(responseObject?.status)) {
      throw this._selfBanFailure(responseObject);
    }
    return responseObject;
  }

  logout() {
    if (this._heartbeatTimer !== null) {
      clearIntervalTimer(this._heartbeatTimer);
    }
    this._heartbeatTimer = null;
    this._heartbeatStarted = false;
    this._sessionGeneration += 1;

    this._licenseKey = null;
    this._sessionToken = null;
    this._sessionKind = null;
    this._sessionExpiresIn = null;
    this._sessionLifetime = null;
    this._sessionWallAtReceipt = null;
    this._sessionMonoAtReceipt = null;
    this._lastNonce = null;
    this._rawPayloadB64 = null;
    this._signature = null;
    this._keyId = null;
    this._sessionData = null;
    this._appVariables = null;
    this._licenseVariables = null;
    this._authenticated = false;
    this._offlineLicense = null;
  }

  /**
   * Whether the client holds a session that is still valid right now. An
   * online session counts only while its signed lifetime lasts by the local
   * clocks, and an offline file only before its `expiresAt`, whether or not
   * a background check has run since. A pure query: it never ends the
   * session or calls `onFailure`.
   */
  isAuthenticated() {
    if (!this._authenticated) {
      return false;
    }
    switch (this._sessionKind) {
      case "online":
        return Boolean(this._sessionToken) && this._sessionSecondsLeft() > 0;
      case "offline": {
        const expiresAt = this._offlineLicense?.expiresAt ?? null;
        return expiresAt === null || new Date(expiresAt).getTime() > this._wallClock() * 1000;
      }
      case null:
        return false;
      default:
        return false;
    }
  }

  getSessionData() {
    return this._sessionData ? { ...this._sessionData } : null;
  }

  /**
   * The end of the license's update window, from the latest signed payload
   * the client holds (login, renewal, check-in or offline file), or `null`.
   */
  getUpdatesUntil() {
    return updatesUntilFrom(this._sessionData) ?? null;
  }

  /**
   * The current messages of the app's owner, in the dashboard's order; empty
   * when there are none or the client holds no session. From the latest
   * signed payload (login, renewal, check-in or offline file). A message is
   * left out once its `endsAt` has passed. All current ones are listed, also
   * those `onMessage` has already received. The texts are plain text.
   */
  getAppMessages() {
    const now = this._serverNow();
    return appMessagesFrom(this._sessionData).filter(({ endsAt }) => {
      const ends = unixSecondsFrom(endsAt);
      return ends === null || now < ends;
    });
  }

  /** The oldest version of the app its owner still supports, or `null`. */
  getMinAppVersion() {
    return signedAppVersion(this._sessionData, "minAppVersion");
  }

  /** The newest version of the app, as its owner set it, or `null`. */
  getLatestAppVersion() {
    return signedAppVersion(this._sessionData, "latestAppVersion");
  }

  /**
   * Whether `appVersion` is below the minimum version: `false` also when no
   * minimum is set, `null` when the SDK cannot tell (no session, or there is
   * a minimum but `appVersion` was not given or is not one to four whole
   * numbers joined by dots). Only reported: the session goes on either way.
   */
  isUpdateRequired() {
    return this._isOlderThan(this.getMinAppVersion());
  }

  /**
   * Whether `appVersion` is below the newest version: `false` also when none
   * is set, `null` as for `isUpdateRequired()`.
   */
  isUpdateAvailable() {
    return this._isOlderThan(this.getLatestAppVersion());
  }

  _isOlderThan(version) {
    if (this._sessionData === null) {
      return null;
    }
    const signed = versionNumbers(version);
    if (signed === null) {
      return false;
    }
    const own = versionNumbers(this.appVersion);
    return own === null ? null : compareVersionNumbers(own, signed) < 0;
  }

  getAppVariables() {
    return this._appVariables ? { ...this._appVariables } : null;
  }

  getLicenseVariables() {
    return this._licenseVariables ? { ...this._licenseVariables } : null;
  }

  _startHeartbeatOnce() {
    // Offline sessions have no grace period and no online check-ins: the
    // file's own expiresAt is the only clock. Never start a timer for them.
    if (this._heartbeatStarted || this._sessionKind === "offline") {
      return;
    }
    this._heartbeatStarted = true;
    this._heartbeatTimer = setIntervalTimer(() => {
      this._heartbeatTick().catch(() => {
        // _heartbeatTick handles failures and interval clearing.
      });
    }, this.heartbeatInterval * 1000);
  }

  /**
   * Run one background check (what the timer runs). Only an online session
   * is checked: once it has ended, or for an offline file, a tick does
   * nothing.
   *
   * Online check-ins post `/auth/heartbeat`; the default mode re-verifies the
   * stored session locally and, with `autoRenew`, refreshes it with one
   * check-in near its end. With `autoRenew`, a lapsed session (a check-in
   * answered `session_expired`, or a lifetime that has run out) is renewed
   * with `POST /auth/renew`. See `_onlineCheck()` and `_defaultModeCheck()`.
   *
   * A failure that remains is reported as `heartbeat_failed`: definitive
   * failures drop the stored session first, so neither the grace period nor
   * `isAuthenticated()` keeps the app running on it; transient ones keep the
   * session. `onFailure` may call `logout()`, `isAuthenticated()` or
   * `login()`. A check that was in flight when `logout()`/`login()` ran is
   * discarded.
   */
  async _heartbeatTick() {
    if (this._sessionKind !== "online" || this._heartbeatInFlight) {
      return;
    }
    const generation = this._sessionGeneration;
    this._heartbeatInFlight = true;
    let failure = null;
    try {
      failure = this.onlineHeartbeat
        ? await this._onlineCheck(generation)
        : await this._defaultModeCheck(generation);
    } catch (error) {
      failure = this._heartbeatError(error);
    } finally {
      this._heartbeatInFlight = false;
    }
    if (generation !== this._sessionGeneration) {
      return;
    }
    if (failure === null) {
      this._deliverMessages();
      return;
    }
    if (failure.fatal) {
      this.logout();
    }
    this._reportFailure("heartbeat_failed", failure);
  }

  /**
   * Online check-ins: one `/auth/heartbeat`. Returns the failure to report,
   * or `null`. With `autoRenew`, a `session_expired` answer, or a transient
   * failure once the session's lifetime is over, renews the session instead.
   */
  async _onlineCheck(generation) {
    let failure;
    try {
      await this._serverHeartbeat(generation);
      return null;
    } catch (error) {
      failure = this._toAuthForgeError(error);
    }
    if (generation !== this._sessionGeneration) {
      return null;
    }
    if (
      this.autoRenew &&
      (failure.code === "session_expired" || (failure.transient && this._sessionSecondsLeft() <= 0))
    ) {
      return this._renewSession(generation, true);
    }
    return this._heartbeatError(failure);
  }

  /**
   * The default (grace period) mode. The stored signed session is
   * re-verified locally. Without `autoRenew` nothing is sent and the
   * session ends with `session_expired` when its lifetime is over (2.0.1).
   * With `autoRenew`, a session in the last part of its lifetime (at most a
   * fifth of it, or two check-in intervals, whichever is longer) is
   * refreshed with one check-in, and one whose lifetime is over is renewed.
   * A transient failure of the refresh is not reported: the next tick tries
   * again, and the grace period never reported check-in failures.
   */
  async _defaultModeCheck(generation) {
    if (!this.autoRenew) {
      this._gracePeriodCheck();
      return null;
    }
    this._verifyStoredSession();
    const left = this._sessionSecondsLeft();
    if (left <= 0) {
      return this._renewSession(generation, false);
    }
    const lifetime = this._sessionLifetime ?? 0;
    if (left > Math.max(lifetime / 5, 2 * this.heartbeatInterval)) {
      return null;
    }
    let failure;
    try {
      await this._serverHeartbeat(generation);
      return null;
    } catch (error) {
      failure = this._toAuthForgeError(error);
    }
    if (generation !== this._sessionGeneration) {
      return null;
    }
    if (failure.code === "session_expired") {
      return this._renewSession(generation, false);
    }
    return failure.fatal ? failure : null;
  }

  /**
   * `POST /auth/renew`: a new signed session for this device, checked as a
   * login response is (status, nonce, signature, the signed `hwid` and
   * `licenseKey`). It replaces the session and both variable maps; a renewal
   * that answers without variables clears them. Costs one credit, as a
   * login does.
   *
   * Returns the failure to report, or `null`: a definitive code ends the
   * session with that code; a transient one keeps the session while its
   * lifetime lasts (reported only with online check-ins), after which the
   * session ends with `session_expired`. A renewal that was in flight when
   * `logout()`/`login()` ran is discarded.
   */
  async _renewSession(generation, reportTransient) {
    const licenseKey = this._licenseKey;
    const body = {
      appId: this.appId,
      ...this._appSecretField(),
      licenseKey,
      hwid: this._hwid,
      nonce: this._generateNonce(),
      // The session being renewed, expired or not. After "sign out
      // everywhere" the server renews only for a device that shows a session
      // issued since then; without it every later renewal would be refused.
      ...(this._sessionToken ? { sessionToken: this._sessionToken } : {}),
    };
    if (this.ttlSeconds !== null) {
      body.ttlSeconds = this.ttlSeconds;
    }
    Object.assign(body, this._appVersionField(), this._hwidReportFields());
    let failure;
    try {
      const responseObject = await this._postJson("/auth/renew", body);
      if (generation !== this._sessionGeneration) {
        return null;
      }
      if (!this._isSuccessStatus(responseObject?.status)) {
        this._requireHeartbeatVerdict(responseObject);
      }
      const expectedNonce = String(body.nonce ?? "").trim();
      this._applySignedResponse(responseObject, expectedNonce, licenseKey, "renew", {
        hwid: body.hwid,
        licenseKey,
      });
      return null;
    } catch (error) {
      failure = this._toAuthForgeError(error);
    }
    if (generation !== this._sessionGeneration) {
      return null;
    }
    if (failure.fatal) {
      return failure;
    }
    if (this._sessionSecondsLeft() > 0) {
      return reportTransient ? failure : null;
    }
    return new AuthForgeError("session_expired", "session_expired", { cause: failure });
  }

  _toAuthForgeError(error) {
    if (error instanceof AuthForgeError) {
      return error;
    }
    const message = error instanceof Error ? error.message : String(error);
    const code = message.split(":", 1)[0].trim().toLowerCase();
    return new AuthForgeError(SERVER_ERROR_CODE_RE.test(code) ? code : "unknown_error", message, {
      cause: error,
    });
  }

  _heartbeatError(error) {
    const failure = this._toAuthForgeError(error);
    // A transient failure can't extend the session past its signed lifetime.
    if (failure.transient && this._sessionSecondsLeft() <= 0) {
      return new AuthForgeError("session_expired", "session_expired", { cause: failure });
    }
    return failure;
  }

  async _serverHeartbeat(generation = this._sessionGeneration) {
    const sessionToken = this._sessionToken;
    if (!sessionToken) {
      throw new Error("missing_session_token");
    }
    const body = {
      appId: this.appId,
      sessionToken,
      nonce: this._generateNonce(),
      hwid: this._hwid,
    };
    // Network failures surface once, as heartbeat_failed / network_error.
    const responseObject = await this._postJson("/auth/heartbeat", body);
    if (generation !== this._sessionGeneration) {
      return;
    }
    if (!this._isSuccessStatus(responseObject?.status)) {
      this._requireHeartbeatVerdict(responseObject);
    }
    const expectedNonce = String(body.nonce ?? "").trim();
    // A check-in answer that names another device or license (when it
    // names them) is someone else's session: signature_mismatch.
    this._applySignedResponse(responseObject, expectedNonce, null, "heartbeat", {
      hwid: body.hwid,
      licenseKey: this._licenseKey,
    });
  }

  /**
   * A failed check-in is an AuthForge verdict only when the body is
   * `{"status": "failed", "error": "<code>"}`. Anything else (a proxy, a
   * captive portal, a half-written reply) is `unexpected_response`.
   */
  _requireHeartbeatVerdict(responseObject) {
    const status = responseObject?.status;
    const error = responseObject?.error;
    const isFailed = typeof status === "string" && status.trim().toLowerCase() === "failed";
    const hasCode = typeof error === "string" && error.trim() !== "";
    if (!isFailed || !hasCode) {
      throw new AuthForgeError(
        "unexpected_response",
        `unexpected_response: status=${JSON.stringify(status ?? null)} error=${JSON.stringify(error ?? null)}`,
      );
    }
  }

  /**
   * Grace period check: without any network call, re-verify the signed
   * session obtained from activate/validate and fail once its lifetime (the
   * grace period) is over.
   */
  _gracePeriodCheck() {
    this._verifyStoredSession();
    if (this._sessionSecondsLeft() <= 0) {
      throw new Error("session_expired");
    }
  }

  /** Re-verify the stored signed session locally (no network, no expiry check). */
  _verifyStoredSession() {
    const rawPayloadB64 = this._rawPayloadB64;
    const signature = this._signature;

    if (!rawPayloadB64 || !signature) {
      throw new Error("missing_local_verification_state");
    }

    this._verifySignature(rawPayloadB64, signature);
    if (this._sessionExpiresIn === null) {
      throw new Error("missing_session_expiry");
    }
  }

  async _validateAndStore(licenseKey) {
    const body = {
      appId: this.appId,
      ...this._appSecretField(),
      licenseKey,
      hwid: this._hwid,
      nonce: this._generateNonce(),
    };
    if (this.ttlSeconds !== null) {
      body.ttlSeconds = this.ttlSeconds;
    }
    Object.assign(body, this._appVersionField(), this._hwidReportFields());
    // Network failures surface once, as login_failed / network_error.
    const responseObject = await this._postJson("/auth/validate", body);
    const expectedNonce = String(body.nonce ?? "").trim();
    this._applySignedResponse(responseObject, expectedNonce, licenseKey, "validate", {
      hwid: body.hwid,
      licenseKey: body.licenseKey,
    });
  }

  /**
   * Validates a license with the same request and Ed25519 verification as login,
   * without mutating session state or starting heartbeats.
   */
  async validateLicense(licenseKey) {
    if (!licenseKey || typeof licenseKey !== "string") {
      throw new Error("licenseKey must be a non-empty string");
    }
    try {
      const body = {
        appId: this.appId,
        ...this._appSecretField(),
        licenseKey,
        hwid: this._hwid,
        nonce: this._generateNonce(),
      };
      if (this.ttlSeconds !== null) {
        body.ttlSeconds = this.ttlSeconds;
      }
      Object.assign(body, this._appVersionField(), this._hwidReportFields());
      const responseObject = await this._postJson("/auth/validate", body);
      const expectedNonce = String(body.nonce ?? "").trim();
      const parsed = this._parseValidateSuccess(responseObject, expectedNonce, {
        hwid: body.hwid,
        licenseKey: body.licenseKey,
      });
      // As login() does: a signed session whose lifetime is over is refused.
      this._requireSessionLifetime(parsed);
      return {
        valid: true,
        sessionToken: parsed.sessionToken,
        expiresIn: parsed.expiresIn,
        sessionData: parsed.sessionData,
        appVariables: parsed.appVariables,
        licenseVariables: parsed.licenseVariables,
        keyId: parsed.keyId,
        ...(parsed.sessionExpiresAt !== undefined ? { sessionExpiresAt: parsed.sessionExpiresAt } : {}),
        ...(parsed.licenseExpiresAt !== undefined ? { licenseExpiresAt: parsed.licenseExpiresAt } : {}),
        ...(parsed.updatesUntil !== undefined ? { updatesUntil: parsed.updatesUntil } : {}),
        ...(parsed.maxHwidSlots !== undefined ? { maxHwidSlots: parsed.maxHwidSlots } : {}),
        ...(parsed.hwidCount !== undefined ? { hwidCount: parsed.hwidCount } : {}),
        ...(parsed.licenseLabel !== undefined ? { licenseLabel: parsed.licenseLabel } : {}),
      };
    } catch (error) {
      const err = error instanceof Error ? error : new Error(String(error));
      return { valid: false, code: this._resultCode(err), error: err };
    }
  }

  /**
   * The `code` of a failed `validateLicense()`: an `AuthForgeError`'s own
   * code. Any other error is one of the SDK's checks of the answer, whose
   * message is the code itself (`nonce_mismatch`, `missing_sessionToken`,
   * ...); a message that is not a code is `unknown_error`.
   */
  _resultCode(error) {
    if (error instanceof AuthForgeError) {
      return error.code;
    }
    return RESULT_CODE_RE.test(error.message) ? error.message : "unknown_error";
  }


  /**
   * The failure of a refused `/auth/selfban` call: a plain Error whose
   * message is the server's code, as before 3.2.0. That call's refusals are
   * not signed, so the two codes that only a signed refusal may carry are
   * `unexpected_response` here too.
   */
  _selfBanFailure(responseObject) {
    const code = this._extractServerError(responseObject);
    if (SIGNED_ONLY_ERROR_CODES.has(code)) {
      return new Error(`unexpected_response: ${code} without a signed refusal`);
    }
    return new Error(this._serverErrorMessage(responseObject));
  }

  /**
   * The failure of an answer whose unsigned `status` is not a success.
   * `request` is what the answer has to be bound to: the `licenseKey`, the
   * `hwid` and the `nonce` this client sent (for a check-in, the license key
   * of its session).
   *
   * - No signed part (no `payload`, no `signature`): the unsigned `error`, as
   *   in every release before 3.2.0. The two codes that only a signed
   *   refusal may carry are `unexpected_response` here.
   * - A signed part that verifies and is bound to this request: the code
   *   inside it (`kill_switch`, `signed_out`), and for the kill switch the
   *   seller's message. The unsigned `error` beside it is ignored.
   * - A signed part that does not verify, or that was signed for another
   *   request, device, license or app, or that is no refusal:
   *   `unexpected_response`, a transient code. It is treated as an answer
   *   that got damaged on the way, so it ends no session.
   */
  _failureFrom(responseObject, request) {
    const signed = this._readSignedFailure(responseObject, request);
    if (signed.kind === "accepted") {
      if (signed.code === "kill_switch" && signed.message !== null) {
        return new AuthForgeError(signed.code, `${signed.code}: ${signed.message}`, {
          killSwitchMessage: signed.message,
        });
      }
      return new AuthForgeError(signed.code, signed.code);
    }
    if (signed.kind === "rejected") {
      return new AuthForgeError("unexpected_response", `unexpected_response: ${signed.reason}`);
    }
    const code = this._extractServerError(responseObject);
    if (SIGNED_ONLY_ERROR_CODES.has(code)) {
      return new AuthForgeError("unexpected_response", `unexpected_response: ${code} without a signed refusal`);
    }
    return new AuthForgeError(code, this._serverErrorMessage(responseObject));
  }

  /**
   * Read the signed part of a refusal (the server's
   * public-auth/signed-failure.ts; the shared cases are in
   * `signed_failure_vectors.json`). Returns `{ kind: "unsigned" }` when the
   * answer has none, `{ kind: "accepted", code, message }` when it verifies
   * and is this request's, and `{ kind: "rejected", reason }` otherwise.
   *
   * Accepted means all of: the signature over the payload text verifies with
   * one of this client's public keys; the payload is a JSON object whose own
   * `status` is exactly `failed` and whose `error` is a code; its `appId`,
   * `licenseKey` and `hwid` are strings equal to this client's app id and to
   * the request's values; its `nonce` is the request's (a request that sent
   * none accepts only a payload that has none). Nothing is taken from a
   * payload before its signature has verified.
   */
  _readSignedFailure(responseObject, request) {
    const payload = responseObject?.payload;
    const signature = responseObject?.signature;
    const absent = (value) => value === undefined || value === null;
    if (absent(payload) && absent(signature)) {
      return { kind: "unsigned" };
    }
    const rejected = (reason) => ({ kind: "rejected", reason });
    if (typeof payload !== "string" || payload === "" || typeof signature !== "string" || signature === "") {
      return rejected("the refusal's signed part is incomplete");
    }
    try {
      this._verifySignature(payload, signature);
    } catch {
      return rejected("the refusal's signature does not verify");
    }
    let body;
    try {
      body = this._decodePayloadJson(payload);
    } catch {
      return rejected("the signed payload is not a refusal");
    }
    if (body.status !== "failed" || typeof body.error !== "string" || !SERVER_ERROR_CODE_RE.test(body.error)) {
      return rejected("the signed payload is not a refusal");
    }
    const same = (signedValue, sent) => typeof sent === "string" && typeof signedValue === "string" && signedValue === sent;
    const nonceMatches = absent(request?.nonce) ? !Object.hasOwn(body, "nonce") : same(body.nonce, request.nonce);
    if (
      !same(body.appId, this.appId) ||
      !same(body.licenseKey, request?.licenseKey) ||
      !same(body.hwid, request?.hwid) ||
      !nonceMatches
    ) {
      return rejected("the signed refusal is not for this request");
    }
    const message = typeof body.message === "string" && body.message !== "" ? body.message : null;
    return { kind: "accepted", code: body.error, message };
  }

  /**
   * `binding` is the `{ hwid, licenseKey }` of the request (validate,
   * renewal) or of the session (check-in). The server echoes both into the
   * signed payload; a response naming another device or license is a valid
   * signature relayed from someone else's session, so it fails as
   * `signature_mismatch`. Each field is enforced only when the payload
   * carries it as a string (older servers send neither on check-ins).
   */
  _parseValidateSuccess(responseObject, expectedNonce, binding = null) {
    if (!this._isSuccessStatus(responseObject?.status)) {
      throw this._failureFrom(responseObject, {
        licenseKey: binding?.licenseKey,
        hwid: binding?.hwid,
        nonce: expectedNonce,
      });
    }

    const rawPayloadB64 = this._requireStr(responseObject, "payload");
    const signature = this._requireStr(responseObject, "signature");
    const payloadObject = this._decodePayloadJson(rawPayloadB64);

    const receivedNonce = String(payloadObject.nonce ?? "").trim();
    if (receivedNonce !== expectedNonce) {
      throw new Error("nonce_mismatch");
    }

    this._verifySignature(rawPayloadB64, signature);

    if (binding !== null) {
      for (const field of ["hwid", "licenseKey"]) {
        if (typeof payloadObject[field] === "string" && payloadObject[field] !== binding[field]) {
          throw new AuthForgeError(
            "signature_mismatch",
            "signature_mismatch: signed response is for a different device or license",
          );
        }
      }
    }

    // A refusal the server signed (the kill switch, a sign-out) says
    // `status: "failed"` inside the payload. It is never a session, whatever
    // the unsigned status beside the payload says: that one can be changed
    // on the way. It is no verdict on the license either, so the code is a
    // transient one.
    if (typeof payloadObject.status === "string" && payloadObject.status.trim().toLowerCase() === "failed") {
      throw new AuthForgeError(
        "unexpected_response",
        "unexpected_response: the signed payload is a refusal, the answer says success",
      );
    }

    const sessionToken = String(payloadObject.sessionToken ?? "").trim();
    if (!sessionToken) {
      throw new Error("missing_sessionToken");
    }

    const expiresFromToken = this._extractExpiresInFromSessionToken(sessionToken);
    const expiresFromPayload = payloadObject.expiresIn;
    let expiresIn = expiresFromToken;

    if (expiresIn === null && expiresFromPayload !== undefined && expiresFromPayload !== null) {
      expiresIn = Number.parseInt(String(expiresFromPayload), 10);
    }
    if (expiresIn === null || Number.isNaN(expiresIn)) {
      throw new Error("missing_expiresIn");
    }

    const keyId = typeof responseObject?.keyId === "string" ? responseObject.keyId : null;
    /** @type {Record<string, unknown>} */
    const extra = {};
    if (typeof payloadObject.sessionExpiresAt === "string" && payloadObject.sessionExpiresAt !== "") {
      extra.sessionExpiresAt = payloadObject.sessionExpiresAt;
    }
    if (Object.hasOwn(payloadObject, "licenseExpiresAt")) {
      const le = payloadObject.licenseExpiresAt;
      extra.licenseExpiresAt = typeof le === "string" ? le : null;
    }
    const updatesUntil = updatesUntilFrom(payloadObject);
    if (updatesUntil !== undefined) {
      extra.updatesUntil = updatesUntil;
    }
    if (payloadObject.maxHwidSlots !== undefined && payloadObject.maxHwidSlots !== null) {
      const n = Number.parseInt(String(payloadObject.maxHwidSlots), 10);
      if (!Number.isNaN(n)) {
        extra.maxHwidSlots = n;
      }
    }
    if (payloadObject.hwidCount !== undefined && payloadObject.hwidCount !== null) {
      const n = Number.parseInt(String(payloadObject.hwidCount), 10);
      if (!Number.isNaN(n)) {
        extra.hwidCount = n;
      }
    }
    if (typeof payloadObject.licenseLabel === "string" && payloadObject.licenseLabel !== "") {
      extra.licenseLabel = payloadObject.licenseLabel;
    }
    return {
      sessionToken,
      expiresIn: Number.parseInt(String(expiresIn), 10),
      sessionData: { ...payloadObject },
      appVariables: this._extractOptionalMap(payloadObject.appVariables),
      licenseVariables: this._extractOptionalMap(payloadObject.licenseVariables),
      keyId,
      rawPayloadB64,
      signature,
      ...extra,
    };
  }

  /**
   * Store a signed session from a login (`context` "validate"), a check-in
   * ("heartbeat") or a renewal ("renew"). A session whose signed lifetime is
   * already over is refused with `session_expired`. A check-in keeps the
   * stored variables unless it resends them; a login or a renewal replaces
   * both maps (absent = none).
   */
  _applySignedResponse(responseObject, expectedNonce, licenseKey, context = "validate", binding = null) {
    const parsed = this._parseValidateSuccess(responseObject, expectedNonce, binding);
    const lifetime = this._requireSessionLifetime(parsed);

    if (licenseKey !== null) {
      this._licenseKey = licenseKey;
    }
    this._sessionToken = parsed.sessionToken;
    this._sessionKind = "online";
    this._sessionExpiresIn = parsed.expiresIn;
    this._sessionLifetime = lifetime;
    this._sessionWallAtReceipt = this._wallClock();
    this._sessionMonoAtReceipt = this._monotonicClock();
    this._lastNonce = expectedNonce;
    this._rawPayloadB64 = parsed.rawPayloadB64;
    this._signature = parsed.signature;
    this._keyId = parsed.keyId;
    this._sessionData = parsed.sessionData;
    if (context === "heartbeat") {
      // A check-in payload carries no variables. Keep the ones login stored
      // unless the server resends them.
      if (Object.hasOwn(parsed.sessionData, "appVariables")) {
        this._appVariables = parsed.appVariables;
      }
      if (Object.hasOwn(parsed.sessionData, "licenseVariables")) {
        this._licenseVariables = parsed.licenseVariables;
      }
    } else {
      this._appVariables = parsed.appVariables;
      this._licenseVariables = parsed.licenseVariables;
    }
    this._authenticated = true;
  }

  // Throws on every failure and never calls onFailure: each caller reports
  // a failure once, in its own way.
  //
  // Every attempt after the first (the transport retry and the rate-limit
  // retries) carries a fresh nonce: the server records a nonce when it reads
  // the request, so resending one whose response was lost would be refused
  // as a replay. After a response, `data` holds the body that produced it,
  // so the caller checks the response against that attempt's nonce. Only a
  // request that got no HTTP response (refused, reset, closed before the
  // response was complete, timed out) is retried, once; any HTTP response is
  // final except a rate limit.
  async _postJson(path, data) {
    const url = `${this.apiBaseUrl}${path}`;
    const body = { ...data };
    const hasNonce = Object.hasOwn(body, "nonce");
    let attempts = 0;
    let rateAttempt = 0;

    while (true) {
      let networkAttempt = 0;
      let parsedResponse = null;
      let lastStatusCode = 0;

      while (true) {
        if (attempts > 0 && hasNonce) {
          body.nonce = this._generateNonce();
        }
        attempts += 1;
        let statusCode = 0;
        let raw = "";
        try {
          ({ statusCode, raw } = await postJson(url, body, this.requestTimeout));
        } catch (error) {
          if (networkAttempt === 0) {
            networkAttempt += 1;
            await this._sleep(NETWORK_RETRY_DELAY);
            continue;
          }
          const code = error instanceof Error && error.message === "timeout" ? "timeout" : "network_error";
          throw new AuthForgeError(code, `url_error: ${error}`, { cause: error });
        }

        lastStatusCode = statusCode;
        if (statusCode >= 400) {
          try {
            parsedResponse = this._parseResponseObject(raw);
          } catch (error) {
            throw new AuthForgeError(`http_error_${statusCode}`, `http_error_${statusCode}`, { cause: error });
          }
        } else {
          parsedResponse = this._parseResponseObject(raw);
        }

        for (const key of Object.keys(data)) {
          delete data[key];
        }
        Object.assign(data, body);
        break;
      }

      // no_credits / demo_quota_exceeded / app_burn_cap_reached also use
      // HTTP 429 but are not worth retrying; only retry a genuine rate limit.
      const serverError = this._extractServerError(parsedResponse);
      const isRateLimited =
        serverError === "rate_limited" || (lastStatusCode === 429 && serverError === "unknown_error");
      if (isRateLimited && rateAttempt < RATE_LIMIT_RETRY_DELAYS.length) {
        await this._sleep(RATE_LIMIT_RETRY_DELAYS[rateAttempt]);
        rateAttempt += 1;
        continue;
      }
      return parsedResponse;
    }
  }

  _sleep(seconds) {
    return sleepSeconds(seconds);
  }

  _parseResponseObject(rawResponse) {
    let parsed;
    try {
      parsed = JSON.parse(rawResponse);
    } catch (error) {
      throw new Error("invalid_json_response", { cause: error });
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("response_not_json_object");
    }
    return parsed;
  }

  /** This machine's HWID, ignoring `hwidOverride`. */
  _getHwid() {
    return this._machineHwid().hwid;
  }

  /**
   * This machine's HWID with its source, read now and on its own (no
   * override, and not this client's settled state): the OS machine id, or
   * the legacy fingerprint (and the reason) when the machine id cannot be
   * read.
   */
  _machineHwid() {
    const read = this._readMachineId(false);
    if (read.machineId !== null) {
      return { hwid: hwidFromMachineId(this.appId, read.machineId), source: "machine-id", reason: null };
    }
    return { ...this._legacyHwid(read), reason: read.reason };
  }

  /** The legacy fallback for a read that failed, as the settled state. */
  _legacyHwid(read) {
    const mac = this._safeMacAddress();
    return {
      hwid: hwidFromMachineId(this.appId, `legacy:${this._legacyFingerprint(mac)}`),
      source: "legacy",
      reason: read.code,
      address: mac === "unavailable" ? "none" : "found",
    };
  }

  /**
   * The OS machine id, normalized: `{ machineId, reason, code, attempt }`.
   * Without an id, `machineId` is `null`, `reason` says why in words (for
   * the warning) and `code` is its `hwidFallbackReason` word. `attempt` is
   * 2 when the second run of a command gave the id. Linux reads
   * /etc/machine-id (then /var/lib/dbus/machine-id), Windows asks reg.exe
   * for MachineGuid and macOS asks ioreg for IOPlatformUUID. `late` is the
   * read at the first use of the HWID: a command runs once, with the longer
   * deadline.
   */
  _readMachineId(late = false) {
    const platform = this._machineIdPlatform();
    try {
      if (platform === "linux") {
        return this._readLinuxMachineId();
      }
      if (platform === "win32") {
        const regExe = this._regExePath();
        if (regExe === null) {
          return { machineId: null, reason: "reg.exe not found", code: "no-source", attempt: 1 };
        }
        return this._machineIdFromCommand("reg.exe", regExe, REG_QUERY_MACHINE_GUID, parseRegQueryMachineGuid, late);
      }
      if (platform === "darwin") {
        return this._machineIdFromCommand(
          "ioreg",
          MACOS_IOREG,
          ["-rd1", "-c", "IOPlatformExpertDevice"],
          parseIoregPlatformUuid,
          late,
        );
      }
      return { machineId: null, reason: `no machine id source on ${platform}`, code: "no-source", attempt: 1 };
    } catch (error) {
      return { machineId: null, reason: `unexpected error: ${error?.message ?? error}`, code: "error", attempt: 1 };
    }
  }

  _readLinuxMachineId() {
    const problems = [];
    let code = "no-file";
    for (const file of LINUX_MACHINE_ID_PATHS) {
      let text;
      try {
        text = this._readMachineIdFile(file);
      } catch (error) {
        problems.push(`${file}: ${error?.code === "ENOENT" ? "missing" : (error?.code ?? "unreadable")}`);
        continue;
      }
      const machineId = normalizeMachineId(text);
      if (machineId) {
        return { machineId, reason: null, code: null, attempt: 1 };
      }
      problems.push(`${file}: not a machine id`);
      code = "bad-file";
    }
    return { machineId: null, reason: problems.join("; "), code, attempt: 1 };
  }

  /**
   * Run a machine id command (absolute path, no shell, no window) with a
   * 2 s deadline; when it could not start, did not answer in time or exited
   * with an error, run it once more with 5 s before giving up. A command
   * that exited cleanly without an id in its output is not run again. The
   * late read is one run with 5 s.
   */
  _machineIdFromCommand(name, file, args, parse, late = false) {
    const failed = (run) => Boolean(run.error) || run.status !== 0;
    let attempt = 1;
    let result = this._runMachineIdCommand(file, args, late ? MACHINE_ID_RETRY_TIMEOUT_MS : MACHINE_ID_COMMAND_TIMEOUT_MS);
    if (!late && failed(result)) {
      attempt = 2;
      result = this._runMachineIdCommand(file, args, MACHINE_ID_RETRY_TIMEOUT_MS);
    }
    if (failed(result)) {
      return { machineId: null, reason: describeCommandFailure(name, result), code: commandFailureCode(result), attempt };
    }
    const machineId = normalizeMachineId(parse(result.stdout));
    if (machineId === null) {
      return { machineId: null, reason: `${name} printed no usable machine id`, code: "no-id", attempt };
    }
    return { machineId, reason: null, code: null, attempt };
  }

  _runMachineIdCommand(file, args, timeoutMs) {
    const result = spawnSync(file, args, {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      timeout: timeoutMs,
      windowsHide: true,
    });
    return { error: result.error ?? null, status: result.status, signal: result.signal, stdout: result.stdout ?? "" };
  }

  _machineIdPlatform() {
    return process.platform;
  }

  _readMachineIdFile(file) {
    return readFileSync(file, "utf8");
  }

  _fileExists(file) {
    return existsSync(file);
  }

  /**
   * reg.exe by absolute path, or `null`. The standard location is used
   * whenever it exists, so the SystemRoot environment variable, which a
   * launcher can point at a folder holding a stand-in reg.exe that prints a
   * chosen MachineGuid, does not choose the HWID (audit SDK-CPP-CTOR-1).
   * Node has no registry API and no way to ask Windows for its system
   * folder without a native module, so SystemRoot is read only when Windows
   * is not in C:\Windows, and only as an absolute path with a drive letter;
   * such a machine got its HWID through SystemRoot in 2.0.1 too, so it keeps
   * the same one.
   */
  _regExePath() {
    if (this._fileExists(WINDOWS_REG_EXE)) {
      return WINDOWS_REG_EXE;
    }
    const systemRoot = process.env.SystemRoot;
    if (typeof systemRoot === "string" && /^[A-Za-z]:[\\/]/.test(systemRoot)) {
      const candidate = win32Path.join(systemRoot, "System32", "reg.exe");
      if (this._fileExists(candidate)) {
        return candidate;
      }
    }
    return null;
  }

  // Pre-2.0 fingerprint, kept only as the fallback when no OS machine id is readable.
  _legacyFingerprint(mac = this._safeMacAddress()) {
    const cpu = this._safeCpuInfo();
    const host = this._safeHostname();
    const material = `mac:${mac}|cpu:${cpu}|host:${host}`;
    return createHash("sha256").update(material, "utf8").digest("hex");
  }

  /**
   * At construction: the settled HWID for an override or a machine id that
   * was read, or `null` (pending) when the machine id could not be read.
   * Nothing is decided then: see _settleHwid().
   */
  _resolveHwid(hwidOverride) {
    if (typeof hwidOverride === "string") {
      const trimmed = hwidOverride.trim();
      if (trimmed) {
        return { hwid: trimmed, source: "override" };
      }
    }
    const read = this._readMachineId(false);
    if (read.machineId === null) {
      return null;
    }
    return {
      hwid: hwidFromMachineId(this.appId, read.machineId),
      source: "machine-id",
      read: read.attempt === 2 ? "retry" : "first",
    };
  }

  /**
   * The HWID with its source, fixed from here on. A client whose machine id
   * could not be read at construction reads it once more at the first use
   * of the HWID (a slow start at logon may be over by then) and falls back
   * to the legacy fingerprint, with one warning, only when that fails too.
   * One client never reports two HWIDs.
   */
  _settleHwid() {
    if (this._hwidState === null) {
      const read = this._readMachineId(true);
      if (read.machineId !== null) {
        this._hwidState = { hwid: hwidFromMachineId(this.appId, read.machineId), source: "machine-id", read: "late" };
      } else {
        this._hwidState = this._legacyHwid(read);
        console.warn(`AuthForge: could not read the OS machine id (${read.reason}); using the legacy fingerprint as the HWID`);
      }
    }
    return this._hwidState;
  }

  _safeMacAddress() {
    try {
      const interfaces = os.networkInterfaces() ?? {};
      for (const entries of Object.values(interfaces)) {
        if (!entries) {
          continue;
        }
        for (const entry of entries) {
          if (!entry || entry.internal) {
            continue;
          }
          const mac = String(entry.mac ?? "").trim();
          if (mac && mac !== "00:00:00:00:00:00") {
            return mac.toLowerCase();
          }
        }
      }
      return "unavailable";
    } catch {
      return "unavailable";
    }
  }

  _safeCpuInfo() {
    try {
      const cpuModel = os.cpus()?.[0]?.model;
      return String(cpuModel || "unavailable");
    } catch {
      return "unavailable";
    }
  }

  _safeHostname() {
    try {
      return String(os.hostname() || "unavailable");
    } catch {
      return "unavailable";
    }
  }

  _decodePayloadJson(payloadB64) {
    const payloadBytes = this._decodeBase64Any(payloadB64);
    let payloadObj;
    try {
      payloadObj = JSON.parse(payloadBytes.toString("utf8"));
    } catch (error) {
      throw new Error("invalid_payload_json", { cause: error });
    }
    if (!payloadObj || typeof payloadObj !== "object" || Array.isArray(payloadObj)) {
      throw new Error("payload_not_json_object");
    }
    return payloadObj;
  }

  _decodeBase64Any(value) {
    const padded = this._addBase64Padding(value);
    try {
      return Buffer.from(padded, "base64");
    } catch {
      const urlSafe = padded.replace(/-/g, "+").replace(/_/g, "/");
      return Buffer.from(urlSafe, "base64");
    }
  }

  _decodeSessionTokenBody(sessionToken) {
    const parts = String(sessionToken).split(".");
    if (parts.length < 2) {
      return null;
    }
    const payloadPart = this._addBase64Padding(parts[0]).replace(/-/g, "+").replace(/_/g, "/");
    try {
      const decoded = Buffer.from(payloadPart, "base64").toString("utf8");
      const payload = JSON.parse(decoded);
      if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
        return null;
      }
      return payload;
    } catch {
      return null;
    }
  }

  _extractExpiresInFromSessionToken(sessionToken) {
    const payload = this._decodeSessionTokenBody(sessionToken);
    if (!payload || payload.exp === undefined || payload.exp === null) {
      return null;
    }
    const value = Number.parseInt(String(payload.exp), 10);
    return Number.isNaN(value) ? null : value;
  }

  _addBase64Padding(text) {
    const remainder = text.length % 4;
    if (remainder === 0) {
      return text;
    }
    return `${text}${"=".repeat(4 - remainder)}`;
  }

  _verifySignature(rawPayloadB64, signature) {
    const sigBuf = Buffer.from(String(signature).trim(), "base64");
    const payloadBuf = Buffer.from(rawPayloadB64, "utf8");
    for (const key of this.publicKeys) {
      let isValid = false;
      try {
        isValid = verify(null, payloadBuf, createEd25519PublicKey(key), sigBuf);
      } catch {
        // Malformed entry — skip and try the next.
      }
      if (isValid) return;
    }
    throw new Error("signature_mismatch");
  }

  _generateNonce() {
    return randomBytes(16).toString("hex");
  }

  _isSuccessStatus(status) {
    if (typeof status === "boolean") {
      return status;
    }
    if (status === null || status === undefined) {
      return false;
    }
    return SUCCESS_STATUSES.has(String(status).trim().toLowerCase());
  }

  _requireStr(obj, key) {
    const value = obj?.[key];
    if (value === null || value === undefined) {
      throw new Error(`missing_${key}`);
    }
    const text = String(value);
    if (!text) {
      throw new Error(`empty_${key}`);
    }
    return text;
  }

  _extractServerError(obj) {
    // Pass through codes this SDK version doesn't know yet instead of
    // collapsing them into unknown_error.
    const rawError = typeof obj?.error === "string" ? obj.error.trim().toLowerCase() : "";
    if (KNOWN_SERVER_ERRORS.has(rawError) || SERVER_ERROR_CODE_RE.test(rawError)) {
      return rawError;
    }
    const status = String(obj?.status ?? "").trim().toLowerCase();
    if (KNOWN_SERVER_ERRORS.has(status)) {
      return status;
    }
    return "unknown_error";
  }

  /**
   * The message of a failed answer: its code, for `rate_limited` the code
   * followed by the server's explanation (see `rateLimitMessage()`), and for
   * `app_secret_required` the code followed by what to change. The code is
   * always what `_extractServerError()` returns.
   */
  _serverErrorMessage(obj) {
    const code = this._extractServerError(obj);
    if (code === "rate_limited") return rateLimitMessage(obj);
    return code === "app_secret_required" ? APP_SECRET_REQUIRED_MESSAGE : code;
  }

  _extractOptionalMap(value) {
    return cloneObject(value);
  }

  /**
   * Report a `login_failed` or `heartbeat_failed` failure: record it for
   * getLastFailure(), then hand it to `onFailure`. Without a callback the SDK
   * never ends the process unless `exitOnFailure` asks for 2.0.1's exit: a
   * failed login only returns false, a transient background failure writes
   * one warning line, and a session that ended writes one line saying so.
   * With `exitOnFailure`, a missing callback (except for a transient
   * background failure) or a callback that throws exits with status 1.
   */
  _reportFailure(reason, error) {
    this._lastFailure = { reason, code: this._toAuthForgeError(error).code, error };
    if (this.onFailure) {
      try {
        this.onFailure(reason, error);
      } catch {
        // Dropped: the SDK does not end the process for the caller's
        // exception unless asked to.
        if (this.exitOnFailure) {
          process.exit(1);
        }
      }
      return;
    }
    if (reason === "heartbeat_failed" && error.transient) {
      console.warn(`AuthForge: background check failed (${error.code}); retrying next interval`);
      return;
    }
    if (this.exitOnFailure) {
      process.exit(1);
      return;
    }
    if (reason === "heartbeat_failed") {
      console.warn(`AuthForge: session ended (${error.code})`);
    }
  }
}

export const knownServerErrors = [...KNOWN_SERVER_ERRORS];
export const transientErrorCodes = [...TRANSIENT_ERROR_CODES];
export const definitiveErrorCodes = [...DEFINITIVE_ERROR_CODES];
