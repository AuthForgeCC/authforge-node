export type HeartbeatMode = "SERVER" | "LOCAL";

export interface SessionData {
  [key: string]: unknown;
}

export interface VariableMap {
  [key: string]: unknown;
}

export interface AuthForgeClientOptions {
  appId: string;
  /**
   * Optional. Needed only while the app requires its app secret (the app's
   * Settings, General, "App secret requirement" in the dashboard): such an
   * app answers a request without it `app_secret_required`. Omit it, or pass
   * `""` / `null`, for an app that does not require it, and the client sends
   * no secret on `login`, `validateLicense`, renewal, `selfBan` and
   * `activateOffline`; the build then contains nothing secret. Also omit it
   * for offline-only clients (`loginFromFile`). When set, it is sent as
   * before.
   */
  appSecret?: string | null;
  /**
   * Trusted Ed25519 public key(s). Pass a single base64 string for the common
   * case, or an array (current key first, previous key(s) after) to remain
   * verifying during a server-side rotation. A comma-separated string is also
   * accepted for environment-variable convenience.
   */
  publicKey: string | readonly string[];
  /**
   * Enable online check-ins: a POST /auth/heartbeat every `heartbeatInterval`
   * seconds, which picks up a revocation, an expiry or a device reset while
   * the app runs (it does not detect two copies running on one device ID).
   * Defaults to `false`: the client runs on the signed session without
   * contacting AuthForge until the last part of the session's lifetime, when
   * `autoRenew` refreshes it with one check-in.
   */
  onlineHeartbeat?: boolean;
  /**
   * @deprecated Use `onlineHeartbeat: true` for online check-ins; the default
   * is the grace period behavior. "SERVER" maps to `onlineHeartbeat: true`,
   * "LOCAL" maps to the default.
   */
  heartbeatMode?: string;
  /**
   * Seconds between background checks (default 900, at least 10). A value of
   * at least half the session TTL writes one warning to stderr: sessions may
   * lapse between checks.
   */
  heartbeatInterval?: number;
  /**
   * Must be https. Plain http is refused at construction unless the host is
   * `127.0.0.1`, `::1` or `localhost` (a local test server).
   */
  apiBaseUrl?: string;
  /**
   * Called on `login_failed`, `heartbeat_failed` and `offline_login_failed`.
   * `selfBan()` failures, network ones included, reject instead and never
   * call it. For `heartbeat_failed`, `error` is an
   * `AuthForgeError`: transient failures keep checking in, fatal ones have
   * already cleared the session. The callback may call `logout()`,
   * `isAuthenticated()` or `login()`. Without a callback the SDK never ends
   * the process (unless `exitOnFailure`): a failed `login()` returns `false`
   * (the reason is in `getLastFailure()`), a transient background check
   * failure logs a one-line warning to stderr and check-ins continue, and a
   * background failure that ends the session logs
   * `AuthForge: session ended (<code>)`. An exception thrown by the callback
   * is dropped.
   */
  onFailure?: ((reason: string, error: Error | null) => void) | null;
  /**
   * Renew the session instead of losing it (default `true`): a session whose
   * lifetime has run out, or a check-in answered `session_expired`, gets a new
   * signed session from POST /auth/renew (1 credit, like a login), and in the
   * default mode the session is refreshed with one check-in (1/10 credit, as
   * any check-in) in the last fifth of its lifetime (at least two
   * `heartbeatInterval`s). `false` keeps 2.0.1's behaviour: the session ends
   * when its lifetime is over.
   */
  autoRenew?: boolean;
  /**
   * 2.0.1's process exit, opt-in (default `false`): `process.exit(1)` when a
   * `login_failed` or a session-ending `heartbeat_failed` has no `onFailure`,
   * or when `onFailure` throws. Never for `offline_login_failed`.
   */
  exitOnFailure?: boolean;
  requestTimeout?: number;
  /**
   * Requested grace period duration in seconds (equals the session token
   * lifetime). Server default is 24h (86400); the server clamps requests to
   * [3600, 604800] (1h to 7d). Omitted/null uses the server default.
   * Online check-ins preserve this TTL.
   */
  ttlSeconds?: number | null;
  /** Custom HWID / identity (e.g. `discord:123`, `tg:456`). */
  hwidOverride?: string | null;
  /**
   * The version of your own app, for example `2.4.1`. Sent with a login,
   * `validateLicense()`, a renewal and `activateOffline()`, and recorded in
   * the app's auth log; AuthForge decides nothing from it. Up to 64
   * characters: ASCII letters, digits, spaces and `. _ + - ( )`, starting with
   * a letter or a digit; the server ignores a value of another form. Omitted,
   * nothing is sent.
   *
   * `isUpdateRequired()` compares it with the minimum version, for which it
   * has to be one to four whole numbers joined by dots.
   */
  appVersion?: string | null;
  /**
   * Called with each new message of the app's owner: on `login()`,
   * `loginFromFile()` and `activateOffline()` before they return, and after a
   * background check that brought one. Each message once per client, by its
   * id. A `showOnce` message is delivered once across restarts (see
   * `messageStatePath`).
   *
   * Return soon. An error it throws (or a promise it returns that rejects) is
   * written to stderr as one line; nothing else happens, except that a
   * `showOnce` message is then delivered again at the next start. `title` and
   * `body` are plain text: never render them as HTML or Markdown.
   */
  onMessage?: ((message: AppMessage) => void | Promise<void>) | null;
  /**
   * The file in which the SDK remembers which `showOnce` messages `onMessage`
   * has received. Omitted, it is a file for this app in the user's own data
   * folder: `%LOCALAPPDATA%\AuthForge\messages` on Windows,
   * `~/Library/Application Support/AuthForge/messages` on macOS, otherwise
   * `$XDG_STATE_HOME/authforge/messages` or `~/.local/state/authforge/messages`.
   * The SDK creates the file and its folder when the first such message is
   * delivered; it holds the ids of the messages and nothing else. A file the
   * SDK did not write is never overwritten. With `""` the SDK writes no file.
   */
  messageStatePath?: string | null;
}

/**
 * A message the app's owner wrote in the AuthForge dashboard, as the server
 * signed it. `title` and `body` are plain text, whatever they look like: show
 * them as text and never render them as HTML or Markdown.
 */
export type AppMessage = {
  id: string;
  title: string;
  /** May be empty, and may contain line breaks (`\n`). */
  body: string;
  severity: "info" | "warning" | "critical" | (string & {});
  /** An `https://` address, or `null`. */
  link: string | null;
  /** The owner wants it shown once on each machine. See `messageStatePath`. */
  showOnce: boolean;
  /** When it stops being current (ISO 8601), or `null`. */
  endsAt: string | null;
};

export type ValidateLicenseSuccess = {
  valid: true;
  sessionToken: string;
  expiresIn: number;
  sessionData: SessionData;
  appVariables: VariableMap | null;
  licenseVariables: VariableMap | null;
  keyId: string | null;
  /** ISO 8601 session expiry (newer servers). */
  sessionExpiresAt?: string;
  /** ISO 8601 license expiry; `null` when key is lifetime (explicit JSON null). */
  licenseExpiresAt?: string | null;
  /**
   * ISO 8601 end of the license's update window; absent when the license has
   * none. Compare it with your build's date to decide whether this customer
   * is entitled to the version. The SDK decides nothing from it.
   */
  updatesUntil?: string;
  maxHwidSlots?: number;
  hwidCount?: number;
  licenseLabel?: string;
};

export type ValidateLicenseFailure = {
  valid: false;
  /**
   * Machine-readable code: the server's (`invalid_key`, `revoked`, ...) or
   * the SDK's (`network_error`, `timeout`, `signature_mismatch`, ...), never
   * a sentence. What there is to say beyond the code (the explanation of a
   * `rate_limited`, what the connection reported) is in `error.message`.
   */
  code: string;
  error: Error;
};

export type ValidateLicenseResult = ValidateLicenseSuccess | ValidateLicenseFailure;

/**
 * Failure passed to `onFailure`. For `heartbeat_failed` the error is always an
 * `AuthForgeError`. `code` is the server's error code from the response body
 * (any HTTP status, passed through even when this SDK version doesn't know
 * it), or an SDK code such as `network_error`, `timeout`,
 * `http_error_<status>` (non-JSON error body), `unexpected_response` (a failed
 * check-in whose body is not `{"status":"failed","error":"<code>"}`) or
 * `signature_mismatch` (a bad signature, or a signed login, check-in or
 * renewal response whose `hwid` / `licenseKey` are not this client's).
 *
 * `message` is the code for server errors, with two exceptions. For
 * `rate_limited` it also says which limit was reached and when the minute
 * ends, when the server says so: `rate_limited: this license was checked
 * more than 20 times in the last minute; retry in 37 seconds`. `code` stays
 * `rate_limited`. That text comes from an answer that is not signed: show
 * it, do not parse it or wait on it. For `app_secret_required` (the app
 * requires its app secret and the client sent none; definitive) it also
 * says what to change: pass `appSecret`, or stop requiring it in the
 * dashboard under the app's Settings, General, "App secret requirement".
 * `code` stays `app_secret_required`.
 */
export declare class AuthForgeError extends Error {
  constructor(code: string, message?: string, options?: { cause?: unknown; killSwitchMessage?: string | null });
  readonly name: "AuthForgeError";
  readonly code: string;
  /**
   * For `kill_switch`: the text the app's owner wrote for the app's users
   * when switching the app off, taken from the refusal AuthForge signed.
   * Plain text of up to 200 characters. `null` when there is none, and for
   * every other code. `message` holds it too, after `kill_switch: `.
   */
  readonly killSwitchMessage: string | null;
  /**
   * `true` unless `code` is in `definitiveErrorCodes`: network failures,
   * `rate_limited`, `system_error`, `no_credits`, `http_error_<status>`,
   * `unexpected_response`, unknown codes, ... Transient check-in failures
   * keep the session and keep checking in.
   */
  readonly transient: boolean;
  /**
   * `true` when `code` is in `definitiveErrorCodes` (`revoked`, `expired`,
   * `hwid_mismatch`, `blocked`, `session_expired`, `malformed_request`,
   * `app_disabled`, `invalid_app`, `signature_mismatch`, `kill_switch`,
   * `signed_out`, and the
   * `OfflineActivationErrorCode`s). After a fatal `heartbeat_failed` the
   * stored session has already been cleared.
   */
  readonly fatal: boolean;
}

/**
 * Same classification as `AuthForgeError.transient`, for an error or a bare
 * code: `true` unless the code is in `definitiveErrorCodes`. Anything that is
 * neither a string nor an `AuthForgeError` returns `true`.
 */
export declare function isTransientError(errorOrCode: unknown): boolean;

/**
 * Named codes known to be transient, for reference. Classification does not
 * depend on this list: every code outside `definitiveErrorCodes` is transient.
 */
export declare const transientErrorCodes: readonly string[];

/**
 * The only codes treated as a definitive verdict (fatal). `kill_switch` (the
 * app was switched off for its users) and `signed_out` ("sign out
 * everywhere" on the license) are reported only from a refusal the server
 * signed for the request at hand; an answer that carries either without a
 * valid signature is `unexpected_response`, which is transient.
 */
export declare const definitiveErrorCodes: readonly string[];

export declare function verifyPayloadSignatureEd25519(
  payloadBase64: string,
  signatureBase64: string,
  publicKey: string | readonly string[],
): boolean;

// ---------------------------------------------------------------------------
// Offline license files (`.authforge`) - separate mode from the grace period.
// ---------------------------------------------------------------------------

export type OfflineHwidPolicy = { mode: "bound"; hwids: string[] } | { mode: "any" };

export type OfflineLicenseError =
  | "bad_armor"
  | "bad_signature"
  | "unsupported_version"
  | "malformed_payload"
  | "wrong_app"
  | "expired"
  | "hwid_mismatch";

export interface OfflineLicense {
  appId: string;
  licenseKey: string;
  /** Unique id of this minted file. */
  jti: string;
  /** App signing key id that signed the file. */
  keyId: string;
  issuedAt: string;
  /** ISO 8601 file expiry, or `null` for a lifetime file. */
  expiresAt: string | null;
  hwidPolicy: OfflineHwidPolicy;
  label?: string;
  licenseExpiresAt?: string | null;
  /** ISO 8601 end of the license's update window when the file was made; absent when it had none. */
  updatesUntil?: string;
  licenseVariables: VariableMap | null;
  appVariables: VariableMap | null;
  /** Full decoded payload (forward-compatible: unknown fields preserved). */
  payload: SessionData;
}

export type VerifyLicenseFileResult =
  | { ok: true; license: OfflineLicense; payloadBase64: string; signatureBase64: string }
  | { ok: false; error: OfflineLicenseError | string };

export interface ParsedLicenseFile {
  headers: Record<string, string>;
  payloadBase64: string;
  signatureBase64: string;
}

/** Parse armored `.authforge` text; `null` when the armor is malformed. */
export declare function parseLicenseFile(text: string): ParsedLicenseFile | null;

export interface ActivationRequestFields {
  appId: string;
  hwid: string;
  createdAt: string;
  machineName?: string;
  os?: string;
  sdk?: string;
  licenseKey?: string;
}

export interface CreateActivationRequestOptions {
  /** Include hostname. Off by default — hostnames are often a person's name. */
  includeMachineName?: boolean;
  machineName?: string;
  os?: string;
  omitOs?: boolean;
  sdk?: string;
  omitSdk?: boolean;
  licenseKey?: string;
  /** Test override. Default is now (UTC, millisecond `Z`). */
  createdAt?: string;
}

/** Armored `.authforge-request` text from explicit fields. */
export declare function formatActivationRequest(fields: ActivationRequestFields): string;

/**
 * The message state file of an app that names none (see `messageStatePath`),
 * or `null` when the user has no data folder.
 */
export declare function defaultMessageStatePath(
  appId: string,
  platform?: string,
  env?: Record<string, string | undefined>,
): string | null;

/** HWID v2: `sha256("authforge-hwid-v2|" + appId + "|" + machineId)` as lowercase hex. */
export declare function hwidFromMachineId(appId: string, machineId: string): string;
/** Trimmed, lowercased OS machine id, or `null` if it is not a usable id. */
export declare function normalizeMachineId(raw: string | null | undefined): string | null;
/** `IOPlatformUUID` from `ioreg -rd1 -c IOPlatformExpertDevice` output, or `null`. */
export declare function parseIoregPlatformUuid(output: string): string | null;
/** `MachineGuid` from `reg.exe query ... /v MachineGuid` output, or `null`. */
export declare function parseRegQueryMachineGuid(output: string): string | null;

/** Which read gave the OS machine id: the first, the retry at construction, or the one at the first use of the HWID. */
export type HwidRead = "first" | "retry" | "late";
/** Why the machine id could not be read, as a request reports it. */
export type HwidFallbackReason =
  | "no-source"
  | "no-file"
  | "bad-file"
  | "not-started"
  | "timeout"
  | "failed"
  | "no-id"
  | "registry"
  | "error";
/** Whether the legacy fingerprint has a network address. */
export type HwidFallbackAddress = "found" | "none";
/** The fixed words of the HWID report (see `hwidReportFields`). */
export declare const hwidReportWords: {
  readonly sources: readonly HwidSource[];
  readonly reads: readonly HwidRead[];
  readonly fallbackReasons: readonly HwidFallbackReason[];
  readonly fallbackAddresses: readonly HwidFallbackAddress[];
};
/**
 * The fields a validation, a renewal and an offline activation add to their
 * request body to say where the HWID came from. AuthForge records them in
 * the auth log and decides nothing from them. Throws for a word outside the
 * fixed lists.
 */
export declare function hwidReportFields(state: {
  source: HwidSource;
  read?: HwidRead;
  reason?: HwidFallbackReason;
  address?: HwidFallbackAddress;
}): {
  hwidSource: HwidSource;
  hwidRead?: HwidRead;
  hwidFallbackReason?: HwidFallbackReason;
  hwidFallbackAddress?: HwidFallbackAddress;
};

/**
 * Verify a `.authforge` file locally (no network). Check order:
 * bad_armor -> bad_signature -> unsupported_version -> malformed_payload ->
 * wrong_app -> expired -> hwid_mismatch.
 */
export declare function verifyLicenseFile(params: {
  file: string;
  appId: string;
  publicKey: string | readonly string[];
  hwid?: string | null;
  now?: Date | number;
}): VerifyLicenseFileResult;

export declare const offlineLicenseErrors: readonly OfflineLicenseError[];

/**
 * Codes added for self-serve offline activation (`activateOffline`). All are
 * fatal. The first four come from the server; `offline_file_rejected` is the
 * SDK's code for a returned file that fails local verification (the
 * verifier's reason, e.g. `bad_signature`, is in the error message).
 */
export type OfflineActivationErrorCode =
  | "offline_activation_disabled"
  | "offline_activation_requires_perpetual"
  | "offline_activation_requires_seats"
  | "offline_activation_limit_reached"
  | "offline_file_rejected";

export interface ActivateOfflineOptions {
  /**
   * Where to save the `.authforge` file. Written atomically (temp file +
   * rename) after it verifies; parent directories are created. Omit to only
   * start the offline session.
   */
  path?: string | null;
}

export interface SelfBanOptions {
  /** Blacklist this machine's HWID. Default `true`. */
  blacklistHwid?: boolean;
  /**
   * Blacklist the caller's IP. Default `false` (only `true` turns it on): an
   * IP is often shared by an office, a school or a carrier NAT.
   */
  blacklistIp?: boolean;
  /** Revoke the license. Default `true`; only honored in post-session mode. */
  revokeLicense?: boolean;
  /** Session to ban with (post-session mode). Defaults to the current session. */
  sessionToken?: string;
  /** License key for pre-session mode, used when there is no session token. */
  licenseKey?: string;
}

/** Where the HWID comes from; see `getHwidSource()`. */
export type HwidSource = "machine-id" | "legacy" | "override";

/** The last failure the client reported; see `getLastFailure()`. */
export interface AuthForgeFailure {
  reason: "login_failed" | "heartbeat_failed" | "offline_login_failed";
  /**
   * The server's error code, or the SDK's (`network_error`, `session_expired`,
   * `signature_mismatch`, ...). For `offline_login_failed`: the verifier's code
   * (`bad_signature`, `expired`, ...) or `read_error` when the file could not
   * be read.
   */
  code: string;
  error: Error | null;
}

/** How the client authenticated: server session (`login`) or local file (`loginFromFile`/`activateOffline`). */
export type SessionKind = "online" | "offline";

export interface OfflineLicenseSummary {
  licenseKey: string;
  jti: string;
  keyId: string;
  issuedAt: string;
  expiresAt: string | null;
  hwidPolicy: OfflineHwidPolicy;
  label?: string;
  licenseExpiresAt?: string | null;
  /** ISO 8601 end of the license's update window when the file was made; absent when it had none. */
  updatesUntil?: string;
}

export declare class AuthForgeClient {
  constructor(options: AuthForgeClientOptions);
  constructor(
    appId: string,
    appSecret: string | null | undefined,
    publicKey: string | readonly string[],
    heartbeatMode?: string,
    heartbeatInterval?: number,
    apiBaseUrl?: string,
    onFailure?: ((reason: string, error: Error | null) => void) | null,
    requestTimeout?: number,
    ttlSeconds?: number | null,
    hwidOverride?: string | null,
  );

  readonly appId: string;
  readonly appSecret: string;
  /** Primary (first) trusted public key. See `publicKeys` for the full list. */
  readonly publicKey: string;
  readonly publicKeys: readonly string[];
  /**
   * Effective policy: `true` when online check-ins are enabled, `false` when
   * the client relies on the grace period.
   */
  readonly onlineHeartbeat: boolean;
  /**
   * @deprecated Read `onlineHeartbeat` instead. "SERVER" when online
   * check-ins are enabled, "LOCAL" otherwise.
   */
  readonly heartbeatMode: HeartbeatMode;
  readonly heartbeatInterval: number;
  readonly apiBaseUrl: string;
  readonly onFailure: ((reason: string, error: Error | null) => void) | null;
  readonly requestTimeout: number;
  readonly ttlSeconds: number | null;
  readonly autoRenew: boolean;
  readonly exitOnFailure: boolean;
  /** The app's own version as given in the options, or `null`. */
  readonly appVersion: string | null;
  readonly onMessage: ((message: AppMessage) => void | Promise<void>) | null;
  /** The file in use, or `null` when the SDK writes none. */
  readonly messageStatePath: string | null;

  login(licenseKey: string): Promise<boolean>;
  /**
   * Same cryptographic validation as login, without session mutation or heartbeats.
   */
  validateLicense(licenseKey: string): Promise<ValidateLicenseResult>;
  /**
   * Report tampering via `/auth/selfban`: blacklist this HWID/IP and, with a
   * session, optionally revoke the license. Uses the session token when there
   * is one, otherwise the license key (pre-session mode, never revokes).
   * Resolves with the server response. Every failure rejects, network ones as
   * an `AuthForgeError` (`network_error` / `timeout`); never calls `onFailure`
   * or `process.exit`. After `loginFromFile()` with no explicit
   * `licenseKey` / `sessionToken`, rejects with `offline_session`.
   */
  selfBan(options?: SelfBanOptions): Promise<Record<string, unknown>>;
  /**
   * Authorize from an offline `.authforge` license file (path or armored text)
   * with no network access. Never starts the grace-period timer or online
   * check-ins. Failures call `onFailure("offline_login_failed", error)`, are
   * recorded for `getLastFailure()` and return `false` (never `process.exit`,
   * even with `exitOnFailure`).
   */
  loginFromFile(pathOrText: string): boolean;
  /**
   * Self-serve offline activation: one `POST /auth/offline/activate` call
   * turns the key into a lifetime file bound to this HWID. Sends the app
   * secret when the client has one; an app that requires it refuses a call
   * without it (`app_secret_required`). 2 credits per new machine (charged
   * to the app owner); the same machine activating again is free and gets
   * the identical file. The file is
   * verified locally before it is written to `options.path`; on success the
   * client holds an offline session exactly as after `loginFromFile()`.
   *
   * Resolves `true`. Rejects with an `AuthForgeError` on refusal or failure
   * (`offline_activation_limit_reached`, `hwid_mismatch` (no free seat),
   * `invalid_key`, `offline_file_rejected`, `file_write_failed`,
   * `rate_limited`, `network_error`, ...). Never calls `onFailure` or
   * `process.exit`, and never writes `path` on failure.
   */
  activateOffline(licenseKey: string, options?: ActivateOfflineOptions): Promise<boolean>;
  /** Verify a `.authforge` file with this client's app id / keys / HWID; no state change. */
  verifyLicenseFile(pathOrText: string, options?: { now?: Date | number }): VerifyLicenseFileResult;
  /** Offline file the client authenticated with, or `null`. */
  getOfflineLicense(): OfflineLicenseSummary | null;
  /**
   * HWID sent to AuthForge (or `hwidOverride`). Share it with the operator to get a bound file.
   * When the OS machine id could not be read at construction, the first call
   * that needs the HWID (this one included) reads it once more, which can
   * take up to 5 s, before the SDK falls back to the legacy fingerprint.
   */
  getHwid(): string;
  /**
   * Where the HWID comes from: `"machine-id"` (the OS machine id),
   * `"legacy"` (the pre-2.0 fingerprint, used only when the machine id could
   * not be read at construction and again at the first use of the HWID; a
   * warning on stderr then names the reason) or `"override"` (`hwidOverride`).
   */
  getHwidSource(): HwidSource;
  /**
   * The last failure reported with a reason (`login_failed`,
   * `heartbeat_failed`, `offline_login_failed`), with or without
   * `onFailure`, or `null`. A successful `login()` or `loginFromFile()`
   * clears it; `logout()` does not. Background failures that are not
   * reported (a default-mode refresh or renewal that failed transiently and
   * will be tried again) are not recorded.
   */
  getLastFailure(): AuthForgeFailure | null;
  /**
   * Activation request (`.authforge-request`) for this machine. No network,
   * no app secret. `machineName` is omitted unless `includeMachineName` is true.
   */
  createActivationRequest(options?: CreateActivationRequestOptions): string;
  /** Write an activation request to `path`. */
  writeActivationRequest(path: string, options?: CreateActivationRequestOptions): void;
  logout(): void;
  /**
   * `true` while the client holds a valid session: an online one (login)
   * whose signed lifetime has not run out by the local clocks, or an offline
   * one (loginFromFile / activateOffline) before the file's `expiresAt`. Read
   * at call time, without waiting for a background check. A pure query: it
   * never ends the session or calls `onFailure`.
   */
  isAuthenticated(): boolean;
  /**
   * Which kind of session the client holds: `"online"` after `login()`,
   * `"offline"` after `loginFromFile()` or `activateOffline()`, `null` when
   * logged out. `selfBan()`
   * without an explicit `licenseKey`/`sessionToken` throws `offline_session`
   * on an offline session and never contacts the server.
   */
  getSessionKind(): SessionKind | null;
  /**
   * The latest decoded signed payload: from the last login, renewal or
   * check-in (a check-in's payload carries no variables), or the offline file. Read
   * variables through `getAppVariables()` / `getLicenseVariables()`.
   */
  getSessionData(): SessionData | null;
  /**
   * The end of the license's update window (ISO 8601), or `null` when the
   * license has none or the client holds no session. It comes from the latest
   * signed payload: a login, a renewal, a check-in (so it follows a renewal
   * of the customer's subscription while the app runs with online check-ins),
   * or the offline file, where it is the value at the time the file was made.
   * The SDK decides nothing from it: a license whose window has ended logs in
   * like any other. Compare it with the date of your build.
   */
  getUpdatesUntil(): string | null;
  /**
   * The current messages of the app's owner, in the dashboard's order; empty
   * when there are none or the client holds no session. From the latest
   * signed payload: a login, a renewal, a check-in, or the offline file, which
   * holds the ones that were current when it was made. A message is left out
   * once its `endsAt` has passed. All current ones are listed, also those
   * `onMessage` has already received.
   */
  getAppMessages(): AppMessage[];
  /** The oldest version of the app its owner still supports (`"2.1.0"`), or `null`. */
  getMinAppVersion(): string | null;
  /** The newest version of the app, as its owner set it, or `null`. */
  getLatestAppVersion(): string | null;
  /**
   * Whether this copy of the app is older than the minimum version. `false`
   * also when no minimum is set. `null` when the SDK cannot tell: there is no
   * session, or there is a minimum but `appVersion` was not given or cannot
   * be compared (`2.4.1` can, `2.4.1-beta` cannot). The SDK only reports it:
   * the session goes on, and what to show or block is up to the app.
   */
  isUpdateRequired(): boolean | null;
  /**
   * Whether this copy of the app is older than `getLatestAppVersion()`.
   * `false` also when no latest version is set, and `null` as for
   * `isUpdateRequired()`.
   */
  isUpdateAvailable(): boolean | null;
  /** App variables from the last login or renewal (or offline file); kept across check-ins. */
  getAppVariables(): VariableMap | null;
  /** License variables from the last login or renewal (or offline file); kept across check-ins. */
  getLicenseVariables(): VariableMap | null;
}

export declare const knownServerErrors: string[];
