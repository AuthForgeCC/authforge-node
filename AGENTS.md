# AuthForge SDK - AI Agent Reference

> This file is optimized for AI coding agents (Cursor, Copilot, Claude Code, etc.).
> It contains everything needed to correctly integrate AuthForge licensing into a project.

## What AuthForge does

AuthForge is a license key validation service. Your app activates online: it sends a license key + hardware ID to `POST /auth/validate`, and the server checks revocation, expiry, HWID binding, and credits, then returns an Ed25519-signed session with a TTL.

After activation the client follows one of two policies:

- **Grace period (default)**: the app keeps running on the signed session without contacting AuthForge. The SDK re-verifies the signature locally in the background. With `autoRenew` (on by default) it refreshes the session with one check-in near its end (the last fifth of its lifetime) and renews a session that lapsed with `POST /auth/renew` (1 credit), so a long-running process keeps its license. The session TTL is 24h by default; the server clamps requests to 1h to 7d (`ttlSeconds`).
- **Online check-ins (opt-in, `onlineHeartbeat: true`)**: the SDK periodically calls `POST /auth/heartbeat`, which picks up a revocation, an expiry or a device reset while the app runs. Check-ins do not detect two copies running on one device ID. With `autoRenew`, a check-in answered `session_expired` renews the session instead of ending it.

If the license is revoked or expired, the background check ends the session and you handle it (typically stop licensed work and exit cleanly). The SDK never ends the process itself unless `exitOnFailure: true` is passed (2.0.1 did).

There is also a **separate** mode for machines that can never reach the internet: **offline license files (`.authforge`)**. The operator mints a signed file in the AuthForge cloud; `loginFromFile()` verifies it locally with the app public key and the machine HWID, with zero network calls. Those builds never need the App Secret (omit `appSecret`). Only use it when the user explicitly asks for air-gapped / offline-file licensing. The default integration is always online `login()` + grace period. To collect the HWID for a bound file, write an **activation request** (`.authforge-request`) with `createActivationRequest` / `writeActivationRequest`. It is not a license, is not signed, and does not mint anything. Prefer it over printing the raw HWID.

A third, also **separate** mode is **self-serve offline activation** (`activateOffline()`), for apps sold as a one-time purchase: on first run the end user enters their key, one online call (`POST /auth/offline/activate`) returns a lifetime `.authforge` file bound to that machine, and from then on the app runs from the file with `loginFromFile()` and no network. Unlike air-gapped files it is an online call: it sends the App Secret when the client has one, and an app that requires its app secret refuses it without (`app_secret_required`). The app owner must opt in on the app, and only perpetual, seat-limited licenses qualify. Only use it when the user asks for one-time-purchase / activate-once offline licensing.

## Billing model (so you can pick sensible intervals)

- **1 `login()` or `validateLicense()` = 1 credit** (one `/auth/validate` debit).
- **1 renewal = 1 credit** (`POST /auth/renew`, only when a session lapsed).
- **10 check-ins = 1 credit** (billed on every 10th successful check-in per license). In the default mode the refresh near the end of each session is one check-in (1/10 credit); with `autoRenew: false` the grace period costs nothing after the initial activate.
- **1 offline file mint = 1 credit** (charged to the operator when the file is minted). `loginFromFile()` / `verifyLicenseFile()` cost nothing.
- **1 new offline activation = 2 credits; re-activating the same machine is free** (`activateOffline()`, charged to the app owner; a refused activation costs nothing).
- Keep `heartbeatInterval` at `>= 10` seconds (`900` / 15 min is the common desktop default). `/auth/heartbeat` is limited to 6 requests/minute per license key, and revocations still take effect on the **next** check-in.

## Installation

Install from npm as **`@authforgecc/sdk`**:

```bash
npm install @authforgecc/sdk
```

Or copy `authforge.mjs` into your project (single file, Node.js built-ins only). Requires Node.js 18+.

## Minimal working integration

```js
import process from "node:process";
import { AuthForgeClient, AuthForgeError } from "@authforgecc/sdk";

// Aborted when the license is lost; the app listens and shuts down cleanly.
const licenseLost = new AbortController();

const onFailure = (reason, error) => {
  if (reason === "heartbeat_failed" && error instanceof AuthForgeError && error.transient) {
    return; // network blip / rate_limited: the SDK checks in again next interval
  }
  console.error(`AuthForge: ${reason}`);
  if (error) {
    console.error(error);
  }
  licenseLost.abort(error); // do not process.exit() here: let the app save first
};

const client = new AuthForgeClient({
  appId: "YOUR_APP_ID",
  publicKey: "YOUR_PUBLIC_KEY",
  onFailure,
});

const licenseKey = process.argv[2]?.trim();
if (!licenseKey) {
  console.error("Provide a license key.");
  process.exit(1);
}

const ok = await client.login(licenseKey);
if (!ok) {
  console.error(`Login failed: ${client.getLastFailure()?.code}`); // invalid_key, expired, network_error, ...
  process.exit(1);
}

licenseLost.signal.addEventListener(
  "abort",
  () => {
    // Save the user's work and close servers/timers here; Node then exits on its own.
    client.logout();
    process.exitCode = 1;
  },
  { once: true },
);

// --- Your application code starts here ---
console.log("Running with a valid license.");
// Long-running work should watch licenseLost.signal (pass it to fetch(), or check
// licenseLost.signal.aborted between steps) and stop cleanly when it fires.
// --- Your application code ends here ---

client.logout();
```

If the app requires its app secret, add `appSecret: "YOUR_APP_SECRET"`. A new app does not require it; ask the user if unsure.

This default configuration activates online once and then runs on the signed session, refreshing it with one check-in near the end of each session lifetime (`autoRenew`). To enable online check-ins, add `onlineHeartbeat: true` (and optionally tune `heartbeatInterval`).

## Constructor parameters

| Parameter | Type | Required | Default | Description |
| --------- | ---- | -------- | ------- | ----------- |
| `appId` | `string` | yes | - | Application ID |
| `appSecret` | `string` | no | - | Application secret. Needed only while the app requires it (dashboard: the app's Settings, General, "App secret requirement"); such an app answers a request without it `app_secret_required`. Omit it or pass `""` for an app that does not require it: the client then sends no secret on `login` / `validateLicense` / renewal / `selfBan` / `activateOffline`, and the build contains nothing secret. Also omit it for `loginFromFile`-only builds. |
| `publicKey` | `string \| readonly string[]` | yes | - | Base64 Ed25519 public key from the dashboard (3rd positional arg, or `publicKey` in the options object). Accepts one key, an array, or a comma-separated string; the SDK trusts a signature matching **any** entry (key rotation) |
| `onlineHeartbeat` | `boolean` | no | `false` | Enable online check-ins (periodic `/auth/heartbeat`: pick up a revocation, an expiry or a device reset; they do not detect two copies on one device ID). When `false`, the app runs on the signed session and contacts AuthForge only to refresh or renew it |
| `heartbeatMode` | `string` | no | - | **Deprecated.** `"SERVER"` or `"LOCAL"` (case-insensitive); still the 4th positional arg for compatibility. See [Migrating from heartbeatMode](#migrating-from-heartbeatmode) |
| `heartbeatInterval` | `number` | no | `900` | Seconds between background checks (minimum `10`). At least half the session TTL prints a warning: sessions may lapse between checks |
| `apiBaseUrl` | `string` | no | `https://auth.authforge.cc` | API base URL. Must be https; plain http only for `127.0.0.1`, `::1` or `localhost` (refused at construction otherwise) |
| `onFailure` | `(reason: string, error: Error \| null) => void \| null` | no | `null` | Called on login/check-in/network failure. If omitted, the SDK does not exit: a failed `login()` returns `false` (reason in `getLastFailure()`), a transient background check failure prints a one-line warning to stderr and check-ins continue, and a failure that ends the session prints `AuthForge: session ended (<code>)` |
| `autoRenew` | `boolean` | no | `true` | Refresh the session near its end (default mode, one check-in) and renew a lapsed one (`POST /auth/renew`, 1 credit). `false` = 2.0.1: the session ends when its lifetime is over |
| `exitOnFailure` | `boolean` | no | `false` | Restore 2.0.1's `process.exit(1)` when a failure has no `onFailure` (or it throws) |
| `requestTimeout` | `number` | no | `15` | HTTP timeout (seconds) |
| `ttlSeconds` | `number \| null` | no | `null` (server default: 86400) | Requested grace period duration (session TTL) in seconds. Server clamps to `[3600, 604800]` (1h to 7d) and preserves the lifetime across check-in refreshes. |
| `hwidOverride` | `string \| null` | no | `null` | Optional custom HWID/subject string. When set to a non-empty value (for example `tg:123456789`), the SDK sends it instead of generating a machine fingerprint. |
| `appVersion` | `string \| null` | no | `null` | The version of your own app, for example `2.4.1`. Sent with `login()`, `validateLicense()`, a renewal and `activateOffline()`, and recorded in your app's auth log; AuthForge decides nothing from it. Up to 64 characters: ASCII letters, digits, spaces and `. _ + - ( )`, starting with a letter or a digit; the server ignores a value of another form. Left out, nothing is sent. |
| `onMessage` | `(message: AppMessage) => void \| null` | no | `null` | Receives each new message you wrote to your users in the dashboard. Also called from the background check |
| `messageStatePath` | `string \| null` | no | `null` | The file in which the SDK remembers which show-once messages were delivered. By default one file per app in the user's own data folder; `messageStatePath: ""` writes no file, and such a message then comes once per start |

For Telegram/Discord bot flows, prefer immutable IDs (`tg:<user_id>`, `discord:<user_id>`) instead of usernames.

## Migrating from heartbeatMode

`heartbeatMode` is deprecated but still accepted (options object or 4th positional arg). Passing it emits a `DeprecationWarning`; an invalid value still throws `heartbeatMode must be LOCAL or SERVER`.

- `"LOCAL"` maps to the default grace period behavior: remove the option.
- `"SERVER"` maps to `onlineHeartbeat: true`.

```js
// Before
new AuthForgeClient({ appId, appSecret, publicKey, heartbeatMode: "SERVER" });

// After
new AuthForgeClient({ appId, appSecret, publicKey, onlineHeartbeat: true });
```

The client exposes `onlineHeartbeat` (boolean, the effective policy) and keeps a back-compat `heartbeatMode` property (`"SERVER"` when check-ins are enabled, `"LOCAL"` otherwise). Prefer `onlineHeartbeat`.

## Methods

| Method | Returns | Description |
| ------ | ------- | ----------- |
| `login(licenseKey)` | `Promise<boolean>` | Activates online: validates license, verifies signatures, starts the background check interval |
| `validateLicense(licenseKey)` | `Promise<ValidateLicenseResult>` | Same validate + signatures as login; does not mutate session or start background checks; **never** calls `onFailure` or `process.exit`: use the result object. On failure `code` is the bare code to compare (`revoked`, `network_error`, `timeout`, ...), `error.message` the text to log |
| `loginFromFile(pathOrText)` | `boolean` | Offline mode: verifies a `.authforge` file locally (no network), authenticates the client, never starts background checks. Failures -> `onFailure("offline_login_failed", error)` + `false`; never `process.exit` |
| `activateOffline(licenseKey, { path }?)` | `Promise<boolean>` | Self-serve offline activation: one `POST /auth/offline/activate` returns a lifetime file bound to this HWID; verified locally, written atomically to `path`, then an offline session starts (as `loginFromFile`). Failures reject with `AuthForgeError`; never `onFailure` / `process.exit` |
| `verifyLicenseFile(pathOrText, options?)` | `VerifyLicenseFileResult` | Same offline checks without changing client state |
| `getOfflineLicense()` | `OfflineLicenseSummary \| null` | `jti`, `expiresAt`, `hwidPolicy`, … of the offline file in use |
| `getSessionKind()` | `"online" \| "offline" \| null` | Kind of session the client holds; `null` when logged out |
| `getHwid()` | `string` | HWID this client sends; the customer reports it so the operator can mint a bound file |
| `getHwidSource()` | `"machine-id" \| "legacy" \| "override"` | Where the HWID comes from; `"legacy"` means the OS machine id could not be read at construction and again at the first use of the HWID (a stderr warning then says why) |
| `getLastFailure()` | `{ reason, code, error } \| null` | Last reported failure, with or without `onFailure`; cleared by a successful `login()` / `loginFromFile()`, not by `logout()` |
| `createActivationRequest(options?)` | `string` | Unsigned `.authforge-request` for this machine. No network, no secret, callable before `login()`. Hostname omitted unless `includeMachineName: true` |
| `writeActivationRequest(path, options?)` | `void` | Writes that file as UTF-8 |
| `logout()` | `void` | Stops background checks and clears session state |
| `isAuthenticated()` | `boolean` | Whether the session is valid now: an online session whose signed lifetime has not run out (local clocks), or an offline file before its `expiresAt`. A pure query |
| `getSessionData()` | `Record<string, unknown> \| null` | Decoded signed payload map |
| `getUpdatesUntil()` | `string \| null` | End of the license's update window (ISO 8601) from the latest signed payload (login, renewal, check-in) or the offline file; `null` when the license has none. The SDK decides nothing from it |
| `getAppMessages()` | `AppMessage[]` | The current messages of the app's owner, in the dashboard's order, delivered ones included |
| `getMinAppVersion()`, `getLatestAppVersion()` | `string \| null` | The oldest version of the app still supported and the newest one, as its owner set them |
| `isUpdateRequired()`, `isUpdateAvailable()` | `boolean \| null` | Whether `appVersion` is older than the minimum and than the newest version; `null` when the SDK cannot tell. Only reported |
| `getAppVariables()` | `Record<string, unknown> \| null` | App-scoped variables (from login or the last renewal) |
| `getLicenseVariables()` | `Record<string, unknown> \| null` | License-scoped variables (from login or the last renewal) |

## Error codes the server can return

Full set (`knownServerErrors`): invalid_app, app_secret_required, invalid_key, expired, revoked, hwid_mismatch, no_credits, app_burn_cap_reached, blocked, rate_limited, replay_detected, app_disabled, session_expired, revoke_requires_session, bad_request, malformed_request, demo_quota_exceeded, system_error, offline_activation_disabled, offline_activation_requires_perpetual, offline_activation_requires_seats, offline_activation_limit_reached, offline_file_rejected (SDK code). Unrecognized codes are passed through verbatim.

Notes:
- `replay_detected` comes from `/auth/validate` and `/auth/renew` (a renewal runs validate's checks), never from `/auth/heartbeat`. `rate_limited` can be returned by `/auth/validate`, `/auth/renew` (validate's limits) and `/auth/heartbeat` (heartbeat is license-limited at 6/min and has no app-layer IP limit).
- `/auth/heartbeat` returns `hwid_mismatch` when the HWID is no longer bound to the license (for example after an HWID reset) and `blocked` when the HWID/IP is blacklisted or not whitelisted.
- `app_burn_cap_reached` means the app's configured credit burn cap is hit; `revoke_requires_session` means a pre-session self-ban tried to revoke a license (only session-authenticated self-ban can revoke).
- `session_expired` is also raised locally when the session's lifetime runs out and it cannot be renewed (or `autoRenew` is off). With `autoRenew`, a check-in answered `session_expired` renews first.
- `signature_mismatch` (SDK code) is raised for a bad signature and for a signed login, check-in or renewal response whose `hwid` or `licenseKey` is not this client's.
- Check-ins keep the app and license variables from `login()`; a new `login()` or a renewal replaces them.
- `kill_switch` (the app's owner switched the app off for its users) and `signed_out` ("sign out everywhere" on the license; a new `login()` works) are reported only from a refusal the server signed for this very request. Both are definitive. `error.killSwitchMessage` is the owner's text for the app's users, or `null`. An answer that carries either code without a valid signature is `unexpected_response` (transient) and ends no session.

Heartbeat failure classification (`AuthForgeError.transient` / `isTransientError()`):
- **Definitive** (allowlist, exported as `definitiveErrorCodes`): `revoked`, `expired`, `hwid_mismatch`, `blocked`, `session_expired`, `malformed_request`, `app_disabled`, `invalid_app`, `app_secret_required`, `signature_mismatch`, `kill_switch`, `signed_out`, plus the self-serve activation codes `offline_activation_disabled`, `offline_activation_requires_perpetual`, `offline_activation_requires_seats`, `offline_activation_limit_reached`, `offline_file_rejected`. The SDK clears the stored session and stops check-ins before calling `onFailure`.
- **Transient**: everything else, including `network_error`, `timeout`, `rate_limited`, `system_error`, `no_credits`, `demo_quota_exceeded`, `app_burn_cap_reached`, `bad_request`, `invalid_key`, `unexpected_response`, every `http_error_<status>` and unknown codes. The session is kept and the SDK checks in again next interval; once the session's lifetime is over it renews (`autoRenew`), and if that fails too the failure becomes a definitive `session_expired`. In the default mode, transient refresh and renewal failures are not reported at all.
- A failed check-in is a verdict only when its body is `{"status":"failed","error":"<code>"}`; any other failure body is `unexpected_response` (raw `status`/`error` in the message).
- Only `rate_limited` (or a 429 with no error code) is retried inside the request (2s, then 5s), plus one retry after 2s when no HTTP response arrived at all. Every attempt carries a fresh nonce. `no_credits`, `demo_quota_exceeded` and `app_burn_cap_reached` are never retried immediately.
- A `rate_limited` failure's `message` explains the limit when the server does, for example `rate_limited: this license was checked more than 20 times in the last minute; retry in 37 seconds`. Branch on `error.code`, which stays exactly `rate_limited` (also in `getLastFailure().code` and a `validateLicense()` result's `code`). The text comes from the server's unsigned answer and is for display only: do not parse it and do not wait on it; the SDK does not either, and its retries are unchanged. An older server gives the bare `rate_limited`.
- `onFailure` may call `logout()`, `isAuthenticated()` or `login()`. A check-in still in flight when `logout()`/`login()` runs is discarded.

## Common patterns

### Reading license variables (feature gating)

```js
const varsMap = client.getLicenseVariables() ?? {};
const tier = varsMap.tier;
```

### Update window (paid upgrades, a year of updates; only when asked)

A license can carry `updatesUntil`, the date up to which the customer gets new versions. It is signed and reported; the SDK never refuses a license because of it. Gate on it only when the user asks for paid upgrades or an update window, and compare it with a build date the build writes into the app, never with the current time:

```js
const updatesUntil = client.getUpdatesUntil(); // after login(), loginFromFile() or activateOffline()
if (updatesUntil !== null && Date.parse(BUILD_DATE) > Date.parse(updatesUntil)) {
  // this build is outside the customer's update window
}
```

`null` means the license has no window (do not treat it as ended). `validateLicense()` returns the same value as `updatesUntil` on a successful result.

### Remote messages and the minimum version (only when asked)

The app's owner writes messages and sets a minimum version in the dashboard (the app's Settings, Messages). Both are signed and only reported; the app decides what to show or block:

```js
const client = new AuthForgeClient({
  // ...
  appVersion: APP_VERSION,
  onMessage: (message) => showNotice(message.title, message.body), // plain text: textContent, never innerHTML
});
if ((await client.login(licenseKey)) && client.isUpdateRequired()) {
  showNotice("Update needed", `Version ${client.getMinAppVersion()} or newer is supported.`);
}
```

`onMessage` gets each message once per client, before the login call returns or from a background check. The SDK remembers delivered show-once messages in a file of its own in the user's data folder; `messageStatePath` names another one, and `messageStatePath: ""` writes none. `getAppMessages()` lists all current ones. `isUpdateRequired()` is `null` when the SDK cannot tell (no session, or `appVersion` missing or not one to four whole numbers joined by dots); do not treat that as outdated.

### Kill switch (only when asked)

The app's owner can switch the app off for everyone in the dashboard, with a short message. The SDK reports it; the app decides what to do:

```js
onFailure: (reason, error) => {
  if (error.code === "kill_switch") {
    showNotice(error.killSwitchMessage ?? "This app is not available at the moment."); // plain text
    requestShutdown(); // the SDK never ends the process for this
  }
},
```

It arrives at the next `login()`, refresh or renewal in the default mode (at most one session lifetime later), and within one `heartbeatInterval` with `onlineHeartbeat: true`. An offline file never learns of it.

### Graceful shutdown

```js
client.logout();
```

### Offline license file (air-gapped machine, only when asked)

```js
// Step 1 (customer machine): print the HWID so the operator can bind the file to it.
console.log(client.getHwid());

// Step 2 (operator): mint the .authforge file in the dashboard or via
// POST /v1/licenses/{licenseKey}/offline-files and deliver it out-of-band.

// Step 3 (customer machine): authorize with the file. No network, no check-ins.
if (!client.loginFromFile("./license.authforge")) {
  // onFailure already received ("offline_login_failed", Error(code)) where code is one of
  // bad_armor | bad_signature | unsupported_version | malformed_payload | wrong_app | expired | hwid_mismatch
  process.exit(1);
}
```

Offline file error codes (in check order): `bad_armor`, `bad_signature`, `unsupported_version`, `malformed_payload`, `wrong_app`, `expired`, `hwid_mismatch`.

### Self-serve offline activation (one-time purchase, only when asked)

Separate from the air-gapped flow above: activation is an online call (the build ships the App Secret only if the app requires it), the app owner has enabled self-serve offline activation on the app, and the licenses are perpetual and seat-limited. 1 new offline activation = 2 credits (charged to the app owner); re-activating the same machine is free and returns the identical file.

```js
import { existsSync } from "node:fs";
import { AuthForgeClient, AuthForgeError } from "@authforgecc/sdk";

const LICENSE_PATH = "./license.authforge"; // a writable per-user location

const client = new AuthForgeClient({
  appId: "YOUR_APP_ID",
  publicKey: "YOUR_PUBLIC_KEY",
  onFailure: () => {}, // loginFromFile() reports here; activateOffline() throws instead
});

if (!(existsSync(LICENSE_PATH) && client.loginFromFile(LICENSE_PATH))) {
  const key = await promptForKey(); // app UI
  try {
    await client.activateOffline(key, { path: LICENSE_PATH }); // verifies, then writes atomically
  } catch (error) {
    if (!(error instanceof AuthForgeError)) throw error;
    if (error.code === "offline_activation_limit_reached") {
      showError("This key is activated on its maximum number of computers. Please contact the vendor.");
    } else if (error.code === "invalid_key") {
      showError("That license key is not valid."); // classified transient, but a retry needs a different key
    } else if (error.transient) {
      showError("Activation failed, please try again later."); // network, rate_limited, no_credits, ...
    } else {
      showError(`Activation refused: ${error.code}`); // revoked, hwid_mismatch (no free seat), ...
    }
  }
}
// On success: getSessionKind() === "offline", no background checks; next launch takes the loginFromFile() branch.
```

If the app requires its app secret, add `appSecret: process.env.AUTHFORGE_APP_SECRET`. A new app does not require it; ask the user if unsure.

Codes (all fatal): `offline_activation_disabled` (app has not opted in), `offline_activation_requires_perpetual`, `offline_activation_requires_seats` (shared keys cannot self-serve), `offline_activation_limit_reached` (every machine slot used; HWID resets do not free them; tell the user to contact the vendor), `offline_file_rejected` (SDK code: the returned file failed local verification and was not written; the verifier's reason is in `error.message`). The server's `hwid_mismatch` here means no free seat. `file_write_failed` (transient) means the verified file could not be saved; activating again is free. Existing codes keep their meaning and classification.

### Custom error handling

Server error codes appear as `AuthForgeError` in the `error` passed to `onFailure`: `error.code` is the code (for example `invalid_key`, `revoked`, `hwid_mismatch`), `error.message` the message. Reasons are `login_failed`, `heartbeat_failed`, or `offline_login_failed`. A `login()` network failure is reported once, as `login_failed` with `error.code` `network_error` or `timeout`. For `heartbeat_failed`, `error` is always an `AuthForgeError`; use `error.transient` to tolerate outages. `selfBan()` never calls `onFailure`: every failure, including a network one (`error.code` `network_error` or `timeout`), rejects the returned promise.

```js
import { AuthForgeError } from "@authforgecc/sdk";

const licenseLost = new AbortController(); // the app listens for "abort", saves work, then exits

const onFailure = (reason, error) => {
  if (reason === "heartbeat_failed" && error instanceof AuthForgeError && error.transient) {
    return; // no verdict (network, rate_limited, no_credits, ...): SDK retries next interval
  }
  // Definitive heartbeat failures have already cleared the session.
  const code = error?.code ?? error?.message;
  if (new Set(["invalid_key", "expired", "revoked", "hwid_mismatch", "blocked"]).has(code)) {
    console.error(`License issue: ${code}`);
  }
  licenseLost.abort(error);
};
```

`process.exit(1)` inside `onFailure` is a last resort: it does not wait for pending writes, so save the user's work first.

## Do NOT

- Do not render `error.killSwitchMessage` as HTML or Markdown, and do not exit before the user has seen it: it is plain text the app's owner wrote for them
- Do not treat `unexpected_response` as the kill switch: an answer that claims `kill_switch` without a valid signature is a transient failure, and the SDK keeps the session
- Do not render a message's `title` or `body` as HTML or Markdown: they are plain text
- Do not end the app because of `isUpdateRequired()` unless the user asks for that; the usual reading is a notice with a way to update
- Do not add the app secret to a build whose app does not require it - leave `appSecret` out; the app ID and the public key are not secrets, and the build then contains nothing secret. Ask the user whether their app requires the app secret (a new app does not; dashboard: the app's Settings, General, "App secret requirement") instead of guessing
- Do not hardcode the app secret as a plain string literal in source when the app does require it - use environment variables or encrypted config
- Do not treat `app_secret_required` as a network blip or retry it - it is definitive: the app requires its app secret and the client has none; pass `appSecret`, or the app owner stops requiring it in the dashboard
- Do not embed the App Secret in air-gapped / `loginFromFile` builds - omit it or pass `""`; verification only needs app id + public key
- Do not skip the `onFailure` callback (or checking `isAuthenticated()`) - without it the SDK does not stop your app: a definitive failure only ends the session and prints `AuthForge: session ended (<code>)`, and the app keeps running unless it checks
- Do not call `process.exit()` from `onFailure` as the normal shutdown path - signal the app (for example an `AbortController`) so it can save work and exit cleanly
- Do not treat every `heartbeat_failed` as a network blip or every one as fatal - check `error.transient` (only the `definitiveErrorCodes` allowlist is fatal). Fatal failures have already cleared the session, so do not keep the app running on it
- Do not call `login()` on every app action - call it once at startup; the background checks handle the rest
- Do not use `heartbeatMode` in new code - it is deprecated; use `onlineHeartbeat: true` when you need online check-ins, or nothing at all for the default grace period
- Do not treat the grace period as persistent offline licensing - it is session continuation after one successful online activation, and revocations are only picked up at the next check-in or renewal
- Do not turn `autoRenew` off for a long-running process unless it should stop when the session TTL runs out - with it off, the session ends at the end of its lifetime as in 2.0.1
- Do not pass `blacklistIp: true` to `selfBan()` casually - it is off by default because one IP is often shared by an office, a school or a carrier NAT
- Do not reach for `loginFromFile()` unless the user explicitly needs air-gapped / offline-file licensing - the default is online `login()` + grace period
- Do not expect an online revoke to disable an offline file that is already on a customer machine - the file stays valid until its own `expiresAt`; prefer short expiries and HWID-bound files
- Do not use `activateOffline()` for air-gapped builds or confuse it with them - it needs one online call; air-gapped builds use operator-minted files and make none. Files from `activateOffline()` are lifetime: a refund, chargeback or revoke cannot reach them
- Do not call `activateOffline()` on every launch - try `loginFromFile(path)` first and activate only when there is no file or it fails; each new machine costs 2 credits (same machine is free)
- Do not treat the server's `hwid_mismatch` from `activateOffline()` as a local file problem - it means no free seat; a file that fails local checks is `offline_file_rejected`
- Do not mint or accept `hwid.mode: "any"` files casually - anyone who copies an unbound file has a working license
- Do not call `loginFromFile()` with another app's public key or app id - the file is rejected with `bad_signature` / `wrong_app` by design
- Do not try to build `.authforge` files client-side - only the AuthForge cloud holds the signing key; there is no BYO issuer
- Do not call `selfBan()` or any other online method after `loginFromFile()` - an offline session has no server session (`getSessionKind()` is `"offline"`), so `selfBan()` rejects with `offline_session` without contacting the server and online check-ins never start; machines that can reach AuthForge should use online `login()`
- Do not bind an offline file to an HWID collected before upgrading to 2.0 - HWID v2 replaced the old fingerprint, so pre-2.0 HWIDs no longer match; collect it again with `createActivationRequest()` (since 2.0 any AuthForge SDK gives the same HWID for the same app id and machine)

## HWID v2

The HWID is `sha256("authforge-hwid-v2|" + appId + "|" + machineId)` (lowercase hex), where `machineId` is the trimmed, lowercased OS machine id: macOS `IOPlatformUUID`, Linux `/etc/machine-id` (then `/var/lib/dbus/machine-id`), Windows `MachineGuid` (64-bit registry view). Windows: `C:\Windows\System32\reg.exe` (`SystemRoot` only when Windows is installed elsewhere); macOS: `/usr/sbin/ioreg`; a command that cannot start, times out (2 s) or exits with an error runs once more with 5 s. A client that could not read the OS id at construction decides nothing then: the first call that needs the HWID (`login()`, `validateLicense()`, `getHwid()`, `getHwidSource()`, `createActivationRequest()`, a file check, `activateOffline()`, `selfBan()`) reads it once more (blocking up to 5 s on Windows and macOS, where it is a command; no wait on Linux) and uses it when that works. A computer that 3.2.0 put on the fallback only because the read at construction failed therefore moves to its machine-id HWID with 3.3.0, once; on a full license that is one `hwid_mismatch` until the license's HWIDs are reset. Only when that fails too does the SDK fall back to `legacy:<pre-2.0 fingerprint>`; `getHwidSource()` then returns `"legacy"` and one stderr line names the reason. The HWID never changes during the life of a client. `login()`, `validateLicense()`, a renewal and `activateOffline()` also send `hwidSource` and, with it, `hwidRead` (`first`, `retry`, `late`) or `hwidFallbackReason` and `hwidFallbackAddress`: fixed words that AuthForge records in the auth log and decides nothing from. Do not branch on them and do not send your own. Cloned VMs and images share one machine id (and so one seat): regenerate it per clone (sysprep; `systemd-machine-id-setup` after removing `/etc/machine-id`; never bake it into container images or mount the host's) or pass a per-instance `hwidOverride`. For containers, use `hwidOverride`.

`hwid_vectors.json` (version 3; its `report` section pins the words above and what each state sends) is generated by `authforge-node/generate_hwid_vectors.mjs`. Its `macosDiskInput` and `unusable` sections belong to the Python, C# and C++ SDKs (the disk input of their fallback fingerprint on macOS, and the fingerprints they refuse with `hwid_override_required`); this SDK has neither, but their reference functions (`macosDiskInput`, `usableMacDisk`, `usableNode`) live in the generator, and `authforge.test.mjs` checks that the file is exactly what the generator writes. Regenerating it means copying the file unmodified into all six SDK repos in the same change.

## Activation request vectors

`activation_request_vectors.json` is generated by `authforge-node/generate_activation_request_vectors.mjs`. Regenerating it means copying the file unmodified into all six SDK repos and `platform/frontend/src/test/fixtures/activation_request_vectors.json` in the same change. The vector `sdk` value is a frozen encoding fixture, not the live SDK tag.
