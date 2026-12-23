# Changelog

## Unreleased

### Changed: check this when upgrading

- **A computer that was on its fallback HWID only because of a failed first read changes HWID once.** A computer on which 3.2.0 could not read the machine id when the client was created, but on which the read at the first use works, was on its fallback HWID with 3.2.0 and has its machine-id HWID from 3.3.0. This also holds when the command (`reg.exe`, `ioreg`) exits with an error once and works on the next run, because 3.2.0 did not run it again after an error. On a license with a free seat the computer takes one more seat. On a license with no free seat it is refused with `hwid_mismatch` until the license's HWIDs are reset: by you in the dashboard or through the Developer API, or by the customer in the self-service portal, where your reset policy allows it. After that it stays on the machine id. This should be rare: it needs a machine id read that failed at every start of the app and works a moment later.

### Fixes

- **A slow start no longer gives a computer a second HWID.** When the OS machine id could not be read at construction (on Windows `reg.exe`, on macOS `ioreg`, did not answer in time, for example at logon), the SDK fell back to the legacy fingerprint at once, and the license server saw a second device: a license with one seat answered `hwid_mismatch`, and one with free seats lost a seat. The client now decides nothing at construction in that case. The first call that needs the HWID (`login()`, `validateLicense()`, `getHwid()`, `getHwidSource()`, `createActivationRequest()`, a license file check, `activateOffline()`, `selfBan()`) reads the machine id once more, with 5 s for a command, and uses it when that read works. Only when it fails too does the SDK fall back, and the warning on stderr is written then, not at construction. A client whose first read works behaves as before, and a HWID never changes during the life of a client.
- A machine id command that exits with an error is run once more with 5 s, as one that could not start or timed out already was.
- The legacy fingerprint itself is computed as before: a machine on which the machine id cannot be read at the first use either keeps its HWID. Tests now hold how its three inputs are read (the network address, the processor's model, the host name), not only how they are joined.
- The first call that needs the HWID can block for up to 5 s when the machine id could not be read at construction: one more run of `reg.exe` on Windows or `ioreg` on macOS. On Linux the id is a file and there is no wait. A client whose first read worked never waits.

### Added

- **The SDK reports where the HWID came from.** `login()`, `validateLicense()`, a renewal and `activateOffline()` send `hwidSource` (`machine-id`, `legacy`, `override`) and, with it, `hwidRead` (`first`, `retry`, `late`: which read gave the machine id) or `hwidFallbackReason` and `hwidFallbackAddress` (why the SDK fell back, as one word of a fixed list, and whether the fingerprint has a network address). The values are fixed words: no text, path or address. AuthForge records them in the app's auth log, the dashboard marks a device that is on a fallback ID, and nothing is decided from them. A check-in and `selfBan()` do not send them. No method or option of the client changes; the module gains two exports (next line). An older AuthForge backend ignores the fields.
- `hwidReportFields()` and `hwidReportWords` are exported for the shared vectors; an app does not need them.
- The shared vectors cover it: `hwid_vectors.json` is version 3 with a `report` section, a check-in in `session_scenario_vectors.json` must not carry the report, and the request of `self_serve_activation_vectors.json` carries `hwidSource`. `hwid_vectors.json` also has two sections for the Python, C# and C++ SDKs, whose fallback fingerprint has a disk input: `macosDiskInput` (what is hashed for the disk on macOS) and `unusable` (the fingerprints for which those SDKs fail with `hwid_override_required`). This SDK's fingerprint has neither; the reference functions for both live in `generate_hwid_vectors.mjs`, and a test holds the file to what the generator writes.

## 3.2.0

### Added

- **`appVersion`**: a new option (options object only) for the version of your own app, for example `2.4.1`. It is sent as `appVersion` with `login()`, `validateLicense()`, a renewal and `activateOffline()`, and AuthForge records it in the app's auth log and decides nothing from it. Up to 64 characters: ASCII letters, digits, spaces and `. _ + - ( )`, starting with a letter or a digit; the server ignores a value of another form. Anything but a string throws at construction. An app that does not use it sends exactly what it sent before.
- **Remote messages**: `onMessage` receives each message you write to your users in the dashboard, and `getAppMessages()` lists the current ones. They come with a login, a renewal, a check-in or an offline file, as plain text that your app shows as it likes. A show-once message is delivered once on each computer: the SDK remembers its id in a file in the user's own data folder. `messageStatePath` names another file, and `messageStatePath: ""` writes none.
- **The minimum version**: `getMinAppVersion()` and `getLatestAppVersion()` return the versions you set in the dashboard, and `isUpdateRequired()` and `isUpdateAvailable()` compare them with `appVersion`. The SDK only reports them; the session goes on.
- **The kill switch and "sign out everywhere"**: when you switch your app off in the dashboard (Settings, Danger zone), `login()`, `validateLicense()`, a renewal, a check-in and `activateOffline()` fail with the new code `kill_switch`, and `error.killSwitchMessage` holds the text you wrote for your users. "Sign out everywhere" on a license ends its older sessions at their next check-in or renewal with the new code `signed_out`; a new `login()` works. Both codes are definitive (`error.fatal`) and are in `definitiveErrorCodes` and `knownServerErrors`. The SDK still never ends your process for a failure unless `exitOnFailure` asks for it. Before 3.2.0 these two refusals were reported as `app_disabled` and `session_expired`.
- The SDK reports the two codes only from a refusal whose signature verifies with your public key and that was signed for this app, license, device and request. An answer that claims either without passing that check is `unexpected_response`, a transient failure, and ends no session. Refusals the server does not sign (`revoked`, `app_disabled` for a paused app, and the rest) are read as before. One thing differs for an answer the server never sends: a failed answer that carries a signed part (`payload` or `signature`) which does not pass that check is `unexpected_response` whatever the unsigned code beside it, also when that code is one the server does not sign, such as `revoked`. An app sees this only when an answer was changed on the way, or when its build cannot verify the answer, for example because it does not hold the key the server signs with. `selfBan()`, whose refusals are not signed, reports neither code: an answer to it that carries one is `unexpected_response: <code> without a signed refusal`, as a plain `Error` like its other refusals.
- A renewal (`POST /auth/renew`) now sends the session token it renews. After "sign out everywhere" the server renews only for a session issued since then; without the token, every later renewal of that license was refused.
- An app that uses none of this behaves as before: no callback, no file and the same requests, except for the renewal's session token.

### Fixes

- **`validateLicense()` returns the documented code on a network failure.** When the request got no complete answer from the server, `code` in the result is now `network_error`, or `timeout` when the time ran out. Until now it held the error's message (`url_error: <what the connection reported>`), so an app that compared the code with `network_error` or `timeout` never matched. The text is still in `error.message`. **Check this when upgrading** if your app looks for `url_error` in `code`: compare with `network_error` and `timeout`, or read `error.message`. `login()`, check-ins, renewals, `activateOffline()` and `selfBan()` already reported these codes and are unchanged.
- `code` is never a sentence: a failure without a code of its own is `unknown_error`, as `getLastFailure().code` is after `login()`. Every other code is the same as before.
- **A refusal that the server signed is never a session.** A refusal such as the kill switch's says `"status":"failed"` inside its signed payload. `login()`, `validateLicense()`, a renewal and a check-in now refuse such a payload with `unexpected_response` when the unsigned `status` beside it says success: that one can be changed on the way. An answer whose unsigned `status` is `failed` is read as a refusal: the SDK reports the code inside a signed part that it has verified (see the kill switch above), and the unsigned code as before when the answer has none. Such an answer was already refused, with `missing_sessionToken`, because it holds no session token; the refusal no longer rests on that. `unexpected_response` is a transient code, so a check-in or a renewal that gets such an answer keeps the session it has.
- **`validateLicense()` refuses a session that is already over.** For a correctly signed answer whose lifetime had ended (its end is not after the time it was signed, or the license ended before that time), `validateLicense()` returned `valid: true`. It now returns `valid: false` with the code `session_expired`, as `login()` does and as the validate-only calls of the other AuthForge SDKs do.

## 3.1.0

### Added

- `getUpdatesUntil()`: the end of the license's update window (`updatesUntil`, ISO 8601) from the latest signed payload (login, renewal, check-in) or the offline file, or `null` when the license has none. `validateLicense()` returns it as `updatesUntil` on a successful result, and `verifyLicenseFile()` and `getOfflineLicense()` report it for an offline file. The SDK decides nothing from the date: a license whose window has ended logs in like any other. Needs no change in an app that does not use it.
- The shared vectors cover it: four cases in `offline_license_vectors.json` and the `update_window` scenario in `session_scenario_vectors.json`.
- **The app secret is optional.** A client created without `appSecret` (omitted, `null` or `""`) now makes its online calls and sends no `appSecret` field: `login()`, `validateLicense()`, a renewal, `selfBan()` before a session and `activateOffline()`. Use it for an app that does not require its app secret, which the app's owner sets in the dashboard under the app's Settings, General, "App secret requirement"; such a build contains nothing secret. Until now these calls threw `appSecret is required for online APIs; omit it only when using loginFromFile` before any request; code that relied on that error for a missing secret now gets the server's answer instead. A client that has an app secret sends it exactly as before, so code written for 3.0 needs no change. Needs an AuthForge backend with the setting; an older one answers a request without the secret `bad_request`.
- **`app_secret_required`**, a new definitive code (`knownServerErrors`, `definitiveErrorCodes`): the app requires its app secret and the client sent none. It is not retried and ends a session when a renewal gets it. Its message says what to change: `app_secret_required: this app requires its app secret and the request sent none. Give the client the app secret, or stop requiring it in the AuthForge dashboard: the app's Settings, General, App secret requirement`. The code itself (`error.code`, `getLastFailure().code`, the `code` of a `validateLicense()` result) is exactly `app_secret_required`; `selfBan()` rejects with a plain `Error` whose message starts with the code.
- The shared vectors cover it: the `no_app_secret` scenario in `session_scenario_vectors.json`.

### Behaviour changes

- **A `rate_limited` failure says which limit was reached.** The server now explains a rate limit, and the SDK puts that in the failure's message after the code, for example `rate_limited: this license was checked more than 20 times in the last minute; retry in 37 seconds` (the limit can also be this device's, a shared license's across all its devices, or the IP address's). The message is on the error wherever a rate limit is reported: a failed `login()` (`onFailure`, `getLastFailure().error`), the `error` of a `validateLicense()` result, a check-in or renewal, `activateOffline()` and `selfBan()`. The code is unchanged: `error.code`, `getLastFailure().code` and the `code` of a `validateLicense()` result are still exactly `rate_limited`, the failure is still transient, and the stderr line still prints only the code. Code that compares `error.message` with `"rate_limited"` should compare `error.code` instead; `selfBan()` rejects with a plain `Error` that has no `code`, so there check that the message starts with `rate_limited`. The text comes from the server's unsigned answer and is for display only: the SDK builds it from its own sentences and two numbers it checks, copies no text from the server and decides nothing from it. Nothing waits on it either: the retries are the same (after 2s, then 5s). An older server, or an answer whose fields cannot be used, gives the bare `rate_limited` as before.

### Package

- The npm package includes `AGENTS.md`, the reference for AI coding agents, next to the README, so an agent finds it in `node_modules/@authforgecc/sdk/`.

## 3.0.1

### Package

- The package description, keywords and README tagline describe the SDK as software licensing with license keys, HWID locking and Ed25519-verified responses, instead of license key authentication.
- No code changes: the SDK behaves exactly as 3.0.0 and only reports version 3.0.1 (`authforge-node/3.0.1` in the `X-AuthForge-SDK` header).

## 3.0.0

### Behaviour changes

- **The SDK no longer ends your process.** Without an `onFailure` callback, a failed `login()` returns `false` and writes nothing (the reason is in the new `getLastFailure()`), and a background check that ends the session writes `AuthForge: session ended (<code>)` to stderr and leaves `isAuthenticated()` `false`, instead of calling `process.exit(1)`. An exception thrown by `onFailure` is dropped instead of exiting. An app that relied on the exit to stop must now check the result of `login()` and `isAuthenticated()`, or pass `onFailure`; `exitOnFailure: true` restores 2.0.1's behaviour exactly.
- **Sessions are renewed instead of lost (`autoRenew`, on by default).** In the default mode the SDK refreshes the session with one check-in in the last fifth of its lifetime (at least two `heartbeatInterval`s), at the check-in price (1/10 credit); a transient failure of that check-in is not reported and is retried at the next tick. A session that lapsed anyway (a check-in answered `session_expired`, a sleep past the TTL, a rotated signing secret) is renewed with `POST /auth/renew` for 1 credit, the price of a login; the renewal is checked like a login response and replaces the session and both variable maps. A process built from the quick start no longer stops a day after it starts. `autoRenew: false` keeps 2.0.1's behaviour. Needs the AuthForge backend with `/auth/renew`; against one without it, a session ends at the end of its lifetime as before.
- **`selfBan()` no longer blocks the IP address by default.** `blacklistIp` is now `false` unless you pass `true`: an IP is often shared by an office, a school or a carrier NAT. The HWID blacklist and the revoke keep their defaults.
- **A plain `http://` `apiBaseUrl` is refused** at construction unless the host is `127.0.0.1`, `::1` or `localhost`, so the app secret and the license key are never sent in the clear.
- **Session expiry follows the signed payload and two clocks.** A session's lifetime is the signed `expiresIn` minus the signed `timestamp` (cut short at `licenseExpiresAt`), and the time since it was received is the larger of the monotonic and the wall clock: a clock that is wrong by a constant amount no longer matters, setting it back no longer stretches a session, and time asleep still counts. `isAuthenticated()` applies this when called, so it is `false` as soon as the lifetime (or an offline file's `expiresAt`) is over, before any background check. A login whose signed session has no lifetime left fails with `session_expired`.

### Fixes

- **A request whose response was lost is retried with a fresh nonce.** The network retry resent the same nonce, which the server had already recorded, so it was refused as a replay. Every attempt now carries its own nonce and the answer is checked against the nonce that produced it. Only a request that got no HTTP response is retried; any HTTP response is final except a rate limit.
- **A response cut off before its end no longer hangs.** The request never settled, so `login()` never returned, and a background check never finished and no later one ever ran. It now counts as a lost response and is retried once.
- **A check-in answer signed for another device or license is rejected** (`signature_mismatch`, ends the session), as a login answer already was.
- **The HWID can no longer be chosen through `SystemRoot`.** `reg.exe` is run from `C:\Windows\System32` whenever it is there; `SystemRoot` is read only when Windows is installed elsewhere. `reg.exe` and `ioreg` that could not start or did not answer within 2 s are run once more with 5 s before the SDK falls back to the legacy fingerprint.
- A non-finite `heartbeatInterval` (`NaN`, `Infinity`) is refused instead of becoming a 1 ms timer.

### Added

- `autoRenew` and `exitOnFailure` options (see above).
- `getLastFailure()`: the last failure reported (`login_failed`, `heartbeat_failed`, `offline_login_failed`) as `{ reason, code, error }`, with or without `onFailure`. A successful `login()` or `loginFromFile()` clears it; `logout()` does not.
- `getHwidSource()`: `"machine-id"`, `"legacy"` or `"override"`. When the OS machine id cannot be read, one line on stderr names the reason before the legacy fingerprint is used.
- A warning on stderr when `heartbeatInterval` is at least half the session TTL, since a session could lapse between two checks.
- `session_scenario_vectors.json` and its generator: session scenarios every AuthForge SDK runs against a local fake server.

### Docs

- README and AGENTS.md: renewal and its price, the clocks, the no-exit default, the http rule, the `blacklistIp` default, cloned machines sharing a machine id (regenerate it per clone or pass a per-instance `hwidOverride`), and what online check-ins do: they pick up a revocation, an expiry or a device reset, and do not detect two copies on one device ID.

## 2.0.1

### Fixes

- **App and license variables no longer disappear after the first online check-in.** With `onlineHeartbeat: true`, `getAppVariables()` and `getLicenseVariables()` returned `null` once the first check-in succeeded (15 minutes after login by default): a check-in response carries no variables, and the SDK replaced the stored ones with nothing. Apps that gate tiers or features on variables silently dropped paying users to their default tier, or threw when reading a property of `null`. The variables from `login()` are now kept until the next `login()` or `logout()`. A new `login()` still replaces them, and clears them when the server sends none. `getSessionData()` is unchanged: it holds the latest signed payload, which after a check-in has no variables. Apps on the default grace period were not affected.
- **A signed response issued for another device or license is rejected.** `login()` and `validateLicense()` verified the signature and nonce of a `/auth/validate` response, but not who the response was issued to. A proxy between the app and AuthForge could forward every user's request under one purchased license, and each app accepted the answer on any machine. The SDK now requires the `hwid` and `licenseKey` in the signed response to equal the ones it sent (`hwidOverride` included) and otherwise fails as it does for a bad signature: `login()` reports `login_failed` with `error.code` `signature_mismatch`, `validateLicense()` returns `code: "signature_mismatch"`. AuthForge echoes both values in every validate response, so nothing changes for apps that talk to it directly. A response without the two fields is accepted as before.
- **Typings: `hwidOverride` as the tenth positional constructor argument.** The runtime accepted it but `authforge.d.ts` did not declare it, so TypeScript rejected the call (`TS2554`). The options-object constructor was not affected.

### Added

- Every request to the AuthForge API carries an `X-AuthForge-SDK: authforge-node/<version>` header, so the SDK build can be identified when diagnosing a problem. Request bodies are unchanged.

### Docs

- README: the offline license file example used a `#` comment inside a JavaScript block.

## 2.0.0

### Breaking

- **HWID v2: the HWID is derived from the OS machine id.** `sha256("authforge-hwid-v2|" + appId + "|" + machineId)` as lowercase hex, where `machineId` is the trimmed, lowercased OS id: macOS `IOPlatformUUID` (from `/usr/sbin/ioreg`), Linux `/etc/machine-id` then `/var/lib/dbus/machine-id`, Windows `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` (64-bit view, via `reg.exe /reg:64`). The previous MAC + CPU + hostname fingerprint changed whenever the first network interface or the hostname changed (macOS rotates private Wi-Fi addresses per network); it is kept only as a fallback, as `legacy:<old fingerprint>`, when no valid OS id can be read.
- **Every bound HWID changes once on upgrade.** Online, a device rebinds into a free HWID slot, or the license needs an HWID reset. Offline `.authforge` files bound to a pre-2.0 HWID fail with `hwid_mismatch` and must be re-issued (collect the new HWID with `createActivationRequest()`).
- HWIDs are now identical across all AuthForge SDKs for the same app id and machine, and different between apps on the same machine. Containers without a unique `/etc/machine-id` should pass `hwidOverride`.
- `hwidOverride` behaves as before.
- **`login()` fires `onFailure` once on a network failure.** When `/auth/validate` is still unreachable after the network retry, `login()` calls `onFailure("login_failed", error)` with `error.code` `network_error` or `timeout`, and resolves `false`. Previously it called `onFailure("network_error", error)` first and then `onFailure("login_failed", error)`. Without a callback, the process now exits on `login_failed`. This matches check-ins (1.4.0) and the C++ SDK. Callers reacting to the `network_error` reason after `login()` should check `error.code` on `login_failed` instead.
- **`selfBan()` reports a network failure once, by rejecting.** When `/auth/selfban` is still unreachable after the network retry, `selfBan()` rejects with an `AuthForgeError` whose `code` is `network_error` or `timeout`, and never calls `onFailure` or `process.exit`. Previously it called `onFailure("network_error", error)` (or, without a callback, exited the process) and then rejected. Server rejections already only rejected. The `network_error` failure reason no longer exists; `onFailure` reasons are `login_failed`, `heartbeat_failed` and `offline_login_failed`.

### Added

- Exported helpers `hwidFromMachineId`, `normalizeMachineId`, `parseIoregPlatformUuid`, `parseRegQueryMachineGuid`, with typings.
- Cross-SDK conformance vectors `hwid_vectors.json`, generated by `generate_hwid_vectors.mjs`.
- `authforge.d.ts` declares `selfBan(options?: SelfBanOptions)` and `SelfBanOptions`; the method was missing from the typings.

### Fixes

- The npm package description showed a mangled em dash (`â€”`).

## 1.5.0

### Features

- **Self-serve offline activation.** New `activateOffline(licenseKey, { path })` -> `Promise<boolean>`: one call to `POST /auth/offline/activate` turns a license key into a lifetime `.authforge` file bound to this machine's HWID (the same HWID `login()` sends). The file is verified locally (signature against the configured public key(s), app id, HWID) before anything is written; with `path` it is written atomically (temp file + rename, parent directories created). On success the client holds an offline session exactly as after `loginFromFile()`, with no background checks. Needs the app secret, unlike air-gapped files. 2 credits per new machine, charged to the app owner; re-activating the same machine is free and returns the identical file. A refund or revoke cannot reach files already issued.
- Failures reject with an `AuthForgeError` and never call `onFailure` or `process.exit`; nothing is written to `path` and the client does not become authenticated (an existing session is left as it was, as with `loginFromFile()`). Retries match `login()` (`rate_limited`, one network retry).
- **New codes**, all fatal and in `knownServerErrors` / `definitiveErrorCodes`: `offline_activation_disabled`, `offline_activation_requires_perpetual`, `offline_activation_requires_seats`, `offline_activation_limit_reached` (from the server) and `offline_file_rejected` (SDK: the returned file failed local verification; the verifier's reason is in the message). The server's `hwid_mismatch` keeps meaning "no free seat". New transient SDK code `file_write_failed` when the verified file cannot be saved. A success response without `file` is `unexpected_response` (transient).
- `authforge.d.ts`: `activateOffline`, `ActivateOfflineOptions`, `OfflineActivationErrorCode`.
- Tests run every case in the shared `self_serve_activation_vectors.json`.

## 1.4.1

### Fixes

- **No more exit on transient failures without a callback.** Without `onFailure`, a transient background check failure (network outage, timeout, `rate_limited`, `system_error`, `no_credits`, ...) no longer calls `process.exit(1)`. The SDK writes one line to stderr, `AuthForge: background check failed (<code>); retrying next interval`, keeps the session and checks in again on the next interval. Previously a brief outage killed any app that enabled online check-ins without setting a callback.
- Unchanged: without a callback, definitive failures (including the `session_expired` a transient failure becomes once the session TTL has passed) and failed `login()` calls still call `process.exit(1)`.

### Docs

- The README and `AGENTS.md` examples no longer call `process.exit(1)` from `onFailure`. They abort an `AbortController` that the app listens to, so it can save work, close what it opened and exit; `process.exit` is kept as a last resort after saving.

## 1.4.0

### Behavior changes for callers

- **Typed heartbeat errors.** `onFailure("heartbeat_failed", error)` now always receives an `AuthForgeError` (new export) with `code`, `transient` and `fatal`. For server errors `error.message` equals the code.
- **Classification.** Only a definitive allowlist is fatal: `revoked`, `expired`, `hwid_mismatch`, `blocked`, `session_expired`, `malformed_request`, `app_disabled`, `invalid_app`, `signature_mismatch`. Everything else is transient, including `no_credits`, `demo_quota_exceeded`, `app_burn_cap_reached`, `bad_request`, `invalid_key`, every `http_error_<status>` and unknown codes.
- **Transient failures keep checking in.** Previously any heartbeat failure stopped the timer. Now the session is kept and the next interval checks in again; once the signed session's TTL has passed, a transient failure is reported as `session_expired`.
- **Definitive failures clear the session first.** The stored session is cleared (as `logout()` does) and check-ins stop before `onFailure` runs, so `isAuthenticated()` is already `false` there. `onFailure` may call `logout()`, `isAuthenticated()` or `login()`, and a check-in still in flight when `logout()`/`login()` runs is discarded.
- **`unexpected_response`.** A failed check-in only counts as a verdict when its body is `{"status":"failed","error":"<code>"}`. Any other failure body (for example from a proxy) is reported as transient `unexpected_response`, with the raw `status`/`error` in the message.
- **Rate-limit retries.** Only `rate_limited`, or HTTP 429 with no error code, is retried (after 2s, then 5s). `no_credits`, `demo_quota_exceeded` and `app_burn_cap_reached` (also HTTP 429) are no longer retried immediately. This also applies to `login()` and `validateLicense()`.
- **One callback per heartbeat network failure.** Heartbeat network failures are reported once, as `heartbeat_failed` with code `network_error` or `timeout`; they no longer also fire `onFailure("network_error")`.
- **Unknown server codes are passed through** instead of being collapsed into `unknown_error`.
- **New exports:** `AuthForgeError`, `isTransientError(errorOrCode)`, `transientErrorCodes`, `definitiveErrorCodes`.
- **`http:` base URLs** are supported for `apiBaseUrl` (for example a local test server).
