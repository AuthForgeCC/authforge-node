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
   * Required for online APIs (`login`, `validateLicense`, `selfBan`,
   * `activateOffline`).
   * Omit, or pass `""` / `null`, for offline-only clients (`loginFromFile`).
   * Air-gapped builds should not ship the App Secret.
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
   * Enable online check-ins: periodic POST /auth/heartbeat calls for fast
   * revocation and concurrent-use detection. Defaults to `false`, which means
   * the client runs through the grace period on the signed session without
   * contacting AuthForge until the session TTL expires.
   */
  onlineHeartbeat?: boolean;
  /**
   * @deprecated Use `onlineHeartbeat: true` for online check-ins; the default
   * is the grace period behavior. "SERVER" maps to `onlineHeartbeat: true`,
   * "LOCAL" maps to the default.
   */
  heartbeatMode?: string;
  heartbeatInterval?: number;
  apiBaseUrl?: string;
  /**
   * Called on `login_failed`, `heartbeat_failed` and `offline_login_failed`.
   * `selfBan()` failures, network ones included, reject instead and never
   * call it. For `heartbeat_failed`, `error` is an
   * `AuthForgeError`: transient failures keep checking in, fatal ones have
   * already cleared the session. The callback may call `logout()`,
   * `isAuthenticated()` or `login()`. Without a callback, a transient
   * background check failure logs a one-line warning to stderr and check-ins
   * continue; any other failure exits the process.
   */
  onFailure?: ((reason: string, error: Error | null) => void) | null;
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
}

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
  maxHwidSlots?: number;
  hwidCount?: number;
  licenseLabel?: string;
};

export type ValidateLicenseFailure = {
  valid: false;
  /** Machine-readable code (e.g. invalid_key, signature_mismatch, url_error: …). */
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
 * `signature_mismatch` (a bad signature, or a signed `/auth/validate`
 * response whose `hwid` / `licenseKey` are not the ones this client sent).
 */
export declare class AuthForgeError extends Error {
  constructor(code: string, message?: string, options?: { cause?: unknown });
  readonly name: "AuthForgeError";
  readonly code: string;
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
   * `app_disabled`, `invalid_app`, `signature_mismatch`, and the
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

/** The only codes treated as a definitive verdict (fatal). */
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

/** HWID v2: `sha256("authforge-hwid-v2|" + appId + "|" + machineId)` as lowercase hex. */
export declare function hwidFromMachineId(appId: string, machineId: string): string;
/** Trimmed, lowercased OS machine id, or `null` if it is not a usable id. */
export declare function normalizeMachineId(raw: string | null | undefined): string | null;
/** `IOPlatformUUID` from `ioreg -rd1 -c IOPlatformExpertDevice` output, or `null`. */
export declare function parseIoregPlatformUuid(output: string): string | null;
/** `MachineGuid` from `reg.exe query ... /v MachineGuid` output, or `null`. */
export declare function parseRegQueryMachineGuid(output: string): string | null;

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
  /** Blacklist the caller's IP. Default `true`. */
  blacklistIp?: boolean;
  /** Revoke the license. Default `true`; only honored in post-session mode. */
  revokeLicense?: boolean;
  /** Session to ban with (post-session mode). Defaults to the current session. */
  sessionToken?: string;
  /** License key for pre-session mode, used when there is no session token. */
  licenseKey?: string;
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
   * check-ins. Failures call `onFailure("offline_login_failed", error)` and
   * return `false` (never `process.exit`).
   */
  loginFromFile(pathOrText: string): boolean;
  /**
   * Self-serve offline activation: one `POST /auth/offline/activate` call
   * turns the key into a lifetime file bound to this HWID. Needs the app
   * secret. 2 credits per new machine (charged to the app owner); the same
   * machine activating again is free and gets the identical file. The file is
   * verified locally before it is written to `options.path`; on success the
   * client holds an offline session exactly as after `loginFromFile()`.
   *
   * Resolves `true`. Rejects with an `AuthForgeError` on refusal or failure
   * (`offline_activation_limit_reached`, `hwid_mismatch` (no free seat),
   * `invalid_key`, `offline_file_rejected`, `file_write_failed`,
   * `rate_limited`, `network_error`, ...). Never calls `onFailure` or
   * `process.exit`, and never writes `path` on failure. A missing app secret
   * rejects with a plain `Error` before any request.
   */
  activateOffline(licenseKey: string, options?: ActivateOfflineOptions): Promise<boolean>;
  /** Verify a `.authforge` file with this client's app id / keys / HWID; no state change. */
  verifyLicenseFile(pathOrText: string, options?: { now?: Date | number }): VerifyLicenseFileResult;
  /** Offline file the client authenticated with, or `null`. */
  getOfflineLicense(): OfflineLicenseSummary | null;
  /** HWID sent to AuthForge (or `hwidOverride`). Share it with the operator to get a bound file. */
  getHwid(): string;
  /**
   * Activation request (`.authforge-request`) for this machine. No network,
   * no app secret. `machineName` is omitted unless `includeMachineName` is true.
   */
  createActivationRequest(options?: CreateActivationRequestOptions): string;
  /** Write an activation request to `path`. */
  writeActivationRequest(path: string, options?: CreateActivationRequestOptions): void;
  logout(): void;
  /** `true` for an online session (login) or an offline one (loginFromFile / activateOffline). */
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
   * The latest decoded signed payload: from the last login (or offline file),
   * or from the last online check-in, whose payload carries no variables. Read
   * variables through `getAppVariables()` / `getLicenseVariables()`.
   */
  getSessionData(): SessionData | null;
  /** App variables from the last login (or offline file); kept across online check-ins. */
  getAppVariables(): VariableMap | null;
  /** License variables from the last login (or offline file); kept across online check-ins. */
  getLicenseVariables(): VariableMap | null;
}

export declare const knownServerErrors: string[];
