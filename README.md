# AuthForge Node.js SDK

Official Node.js SDK for [AuthForge](https://authforge.cc): software licensing with license keys, HWID locking and Ed25519-verified responses.

**Zero dependencies.** Node.js built-ins only. Works on Node.js 18+.

## How licensing works

1. **Activate**: the SDK calls `POST /auth/validate` once. The server checks revocation, expiry, HWID binding, and credits, then returns an Ed25519-signed session with a TTL.
2. **Grace period (default)**: the app keeps running on that signed session without contacting AuthForge. The SDK periodically re-verifies the signature locally. The session lasts its TTL: default 24h, and the server clamps requests to 1h to 7d (`ttlSeconds`).
3. **Renewal (default)**: near the end of the session the SDK refreshes it with one check-in, and a session that lapsed anyway is renewed with `POST /auth/renew`, so a long-running process keeps its license without a new `login()` (`autoRenew`, see [Grace period, online check-ins and renewal](#grace-period-online-check-ins-and-renewal)).
4. **Online check-ins (optional)**: set `onlineHeartbeat: true` to have the SDK call `POST /auth/heartbeat` every `heartbeatInterval` seconds, so a revocation, an expiry or a device reset is picked up while the app runs. Check-ins do not detect two copies running on one device ID.

Separately, for machines that can **never** reach the internet, an operator can mint a signed **offline license file (`.authforge`)** in the AuthForge dashboard or Developer API. The SDK verifies it locally with your app public key: see [Offline license files](#offline-license-files-authforge).

For apps sold as a one-time purchase, **self-serve offline activation** lets the end user turn a license key into a lifetime `.authforge` file bound to their machine with one online call, after which the app runs from the file with no network: see [Self-serve offline activation](#self-serve-offline-activation).

## Features

Everything in this list ships in `authforge.mjs` today:

- **License validation** via `POST /auth/validate`, returning a signed session payload.
- **Ed25519 signature verification** on every `/auth/validate`, `/auth/heartbeat` and `/auth/renew` response; tampered or unsigned responses are rejected. `verifyPayloadSignatureEd25519()` is also exported for standalone use.
- **Key rotation**: `publicKey` accepts a single key, an array of keys, or a comma-separated string. The SDK trusts a signature that matches **any** key in the list, so you can roll the server-side signing key without breaking deployed clients.
- **Nonce anti-replay**: a fresh 128-bit nonce is sent on every request attempt, retries included, and the echoed nonce in the signed payload is checked before the response is accepted.
- **Response binding**: a signed login, check-in or renewal response that names an HWID or license key must name this client's, so a response issued for one device or license is rejected on another (`signature_mismatch`).
- **Session renewal** (`autoRenew`, on by default): sessions are refreshed before they end and renewed when they lapse, judged by the signed payload's own timestamps on the monotonic and wall clocks, so a wrong clock or setting it back does not stretch a session.
- **Never ends your process**: failures go to `onFailure` and `getLastFailure()`; `exitOnFailure: true` restores the 2.0.1 `process.exit(1)`.
- **HWID**: derived from the OS machine id (macOS `IOPlatformUUID`, Linux `/etc/machine-id`, Windows `MachineGuid`), identical across all AuthForge SDKs for the same app and machine.
- **`hwidOverride`**: bind to any identity instead of the machine (for example `tg:<id>`, `discord:<id>`).
- **Seat enforcement**: the server binds each HWID into a license's free slots up to `maxHwidSlots`; `hwidCount` / `maxHwidSlots` are surfaced on the result. A shared (unlimited-seat) key skips per-device binding.
- **Update windows**: `getUpdatesUntil()` reports the signed end of the license's update window, for apps that charge for major upgrades or sell a year of updates (see [Update windows](#update-windows)).
- **Remote messages and the minimum version**: `onMessage` and `getAppMessages()` hand your app the messages you write in the dashboard, and `isUpdateRequired()` says when a copy is older than the oldest version you support (see [Remote messages](#remote-messages-and-the-minimum-version)).
- **Grace period by default, optional online check-ins** (see [Grace period, online check-ins and renewal](#grace-period-online-check-ins-and-renewal)).
- **Offline license files (`.authforge`)**: `loginFromFile()` / `verifyLicenseFile()` verify a cloud-minted, Ed25519-signed file with zero network access for air-gapped machines.
- **Self-serve offline activation**: `activateOffline()` exchanges a license key for a lifetime, HWID-bound `.authforge` file in one call, verifies it locally and saves it atomically.
- **Self-ban** (`selfBan()`) for anti-tamper response, both pre-session and post-session.
- **Configurable grace period** (`ttlSeconds`) with server-side clamping to `[3600, 604800]`.
- **App variables / license variables** for feature flags and tiered licensing.
- **Automatic retries** for a rate limit and for a request that got no response at all, each with a fresh nonce (see [Failure Handling](#failure-handling)).

## Quick Start

Install from npm:

```bash
npm install @authforgecc/sdk
```

Then:

```js
import { AuthForgeClient } from "@authforgecc/sdk";

const client = new AuthForgeClient({
  appId: "YOUR_APP_ID", // from your AuthForge dashboard
  publicKey: "YOUR_PUBLIC_KEY", // from your AuthForge dashboard
});

const licenseKey = process.argv[2];

if (await client.login(licenseKey)) {
  console.log("Authenticated!");
  // Your app logic here. The app runs on the signed session; near its end
  // the SDK refreshes it in the background (autoRenew).
} else {
  const failure = client.getLastFailure(); // { reason, code, error }
  console.error(`License check failed: ${failure?.code}`); // invalid_key, expired, network_error, ...
  // The message, when it says more than the code: which rate limit was hit, why the request failed.
  const detail = failure?.error?.message;
  if (detail && detail !== failure.code) console.error(detail);
  process.exit(1);
}
```

If your app requires its app secret, add `appSecret: "YOUR_APP_SECRET"`: see [Without the app secret](#without-the-app-secret).

To enable online check-ins:

```js
const client = new AuthForgeClient({
  appId: "YOUR_APP_ID",
  appSecret: "YOUR_APP_SECRET",
  publicKey: "YOUR_PUBLIC_KEY",
  onlineHeartbeat: true,
  heartbeatInterval: 900, // seconds between check-ins
});
```

You can also copy `authforge.mjs` directly into your project if you prefer a single-file integration.

## Configuration

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `appId` | `string` | required | Your application ID from the AuthForge dashboard |
| `appSecret` | `string` | none | Optional. Needed only while your app requires its app secret; see [Without the app secret](#without-the-app-secret). Omit it (or pass `""`) for an app that does not require it, and for `loginFromFile`-only builds. |
| `publicKey` | `string \| readonly string[]` | required | App Ed25519 public key(s) (base64) from dashboard. Pass one key, an array, or a comma-separated string to trust multiple keys during rotation (see [Key rotation](#key-rotation)). |
| `onlineHeartbeat` | `boolean` | `false` | Enable online check-ins: periodic `/auth/heartbeat` calls that pick up a revocation, an expiry or a device reset while the app runs (they do not detect two copies on one device ID). When `false` (the default), the app runs on the signed session and contacts AuthForge only to refresh or renew it (`autoRenew`). |
| `heartbeatMode` | `string` | none | **Deprecated.** `"SERVER"` maps to `onlineHeartbeat: true`; `"LOCAL"` maps to the default. See [Migrating from heartbeatMode](#migrating-from-heartbeatmode). |
| `heartbeatInterval` | `number` | `900` | Seconds between background checks (online check-ins or local re-verification; minimum `10`; default 15 min). A value of at least half the session TTL writes a warning to stderr: a session could lapse between two checks. |
| `apiBaseUrl` | `string` | `https://auth.authforge.cc` | API endpoint. Must be `https`; plain `http` is refused at construction unless the host is `127.0.0.1`, `::1` or `localhost` (a local test server). |
| `onFailure` | `function` | `null` | Callback `(reason: string, error: Error \| null)` on auth failure; server and heartbeat errors are `AuthForgeError` with `code` / `transient`. Without one the SDK does not exit (see [Failure Handling](#failure-handling)). |
| `autoRenew` | `boolean` | `true` | Refresh the session with one check-in near its end (default mode) and renew a lapsed one with `POST /auth/renew` (1 credit). `false` keeps 2.0.1's behaviour: the session ends when its lifetime is over. |
| `exitOnFailure` | `boolean` | `false` | 2.0.1's `process.exit(1)` when a `login_failed` or a session-ending `heartbeat_failed` has no `onFailure`, or when `onFailure` throws. Off, the SDK never ends the process. |
| `requestTimeout` | `number` | `15` | HTTP request timeout in seconds |
| `ttlSeconds` | `number \| null` | `null` (server default: 86400) | Requested grace period duration (session TTL) in seconds. Server clamps to `[3600, 604800]` (1h to 7d); preserved across online check-ins. |
| `hwidOverride` | `string \| null` | `null` | Optional custom hardware/subject identifier. When set to a non-empty value, the SDK uses it instead of machine fingerprinting. |
| `appVersion` | `string \| null` | `null` | The version of your own app, for example `2.4.1`. Sent with `login()`, `validateLicense()`, a renewal and `activateOffline()`, and recorded in your app's auth log; AuthForge decides nothing from it. Up to 64 characters: ASCII letters, digits, spaces and `. _ + - ( )`, starting with a letter or a digit; the server ignores a value of another form. Left out, nothing is sent. |
| `onMessage` | `(message: AppMessage) => void \| null` | `null` | Receives each new message you wrote to your users in the dashboard. See [Remote messages](#remote-messages-and-the-minimum-version). |
| `messageStatePath` | `string \| null` | `null` | The file in which the SDK remembers which show-once messages were delivered. By default one file per app in the user's own data folder; `messageStatePath: ""` writes no file, and such a message then comes once per start. |

### Identity-based binding example (Telegram/Discord)

```js
const client = new AuthForgeClient({
  appId: "YOUR_APP_ID",
  appSecret: "YOUR_APP_SECRET",
  publicKey: "YOUR_PUBLIC_KEY",
  hwidOverride: `tg:${telegramUserId}`, // or `discord:${discordUserId}`
});
```

### Key rotation

`publicKey` is a trust list. To rotate the server-side signing key without a
flag-day, ship the **new** key alongside the **previous** one; the SDK accepts a
signature that matches any entry:

```js
const client = new AuthForgeClient({
  appId: "YOUR_APP_ID",
  appSecret: "YOUR_APP_SECRET",
  publicKey: ["NEW_PUBLIC_KEY", "PREVIOUS_PUBLIC_KEY"], // or "NEW,PREVIOUS"
});
```

`client.publicKeys` exposes the full trust list; `client.publicKey` is the first
(primary) entry.

## Grace period, online check-ins and renewal

**Grace period (default)**: after one successful online activate/validate, the app keeps running on the Ed25519-signed session without contacting AuthForge. The SDK re-verifies the stored signature locally at every `heartbeatInterval`. With `autoRenew` (the default), once the session is in the last fifth of its lifetime (or its last two intervals, if that is longer: the last 4.8 hours of a 24-hour session), the SDK refreshes it with one `/auth/heartbeat` check-in. A refresh that fails for a transient reason (network, `rate_limited`, `no_credits`, ...) is not reported and is tried again at the next tick; a definitive answer (`revoked`, `hwid_mismatch`, ...) ends the session. A session whose lifetime runs out anyway (offline for the whole window, asleep past the end, a rotated signing secret) is renewed at the next tick. With `autoRenew: false` the SDK makes no request after `login()` and the session ends with `session_expired` when its lifetime is over, as in 2.0.1. The session TTL is 24h by default; the server clamps `ttlSeconds` to 1h to 7d. This is session continuation, not persistent offline licensing: a mid-session revocation is picked up only by the next check-in or renewal.

**Online check-ins (`onlineHeartbeat: true`)**: the SDK calls `/auth/heartbeat` every `heartbeatInterval` seconds with a fresh nonce, verifies the signature, the nonce and the signed `hwid` / `licenseKey`, and refreshes the session. Check-ins pick up a revocation, an expiry or a device reset while the app runs; they do not detect two copies running on one device ID. A definitive rejection (`revoked`, `hwid_mismatch`, `blocked`, ...) clears the stored session immediately; every other failure (network, `rate_limited`, `system_error`, `no_credits`, unknown codes, unexpected responses) is transient and keeps it until the session's lifetime runs out. With `autoRenew`, a check-in answered `session_expired` (an expired token, a laptop that slept past the TTL, a rotated signing secret), or a transient failure once the lifetime is over, renews the session in the same tick instead of ending it. See [Background check failures](#background-check-failures). A check-in only refreshes the session (token, expiry, entitlements): `getAppVariables()` and `getLicenseVariables()` keep the values from `login()` or the last renewal.

**Renewal** (`POST /auth/renew`, 1 credit, like a login): sends the license key, the HWID, a fresh nonce and the session token it renews (and the app secret when the client has one, and `ttlSeconds` and `appVersion` when set). It never takes a seat, so it cannot undo an HWID reset. The answer is checked like a login response (signature, nonce, signed `hwid` and `licenseKey`) and replaces the session and both variable maps, so it also brings variables edited since login. A renewal refused with a definitive code ends the session with that code; a transient failure keeps the session while its lifetime lasts (reported as `heartbeat_failed` with online check-ins, silent in the default mode) and ends it with `session_expired` after.

**The clocks**: a session's lifetime comes from the signed payload itself (`expiresIn` minus its `timestamp`, cut short at the license's `licenseExpiresAt`), and the time since it was received is the larger of the monotonic clock and the wall clock. So a clock that is wrong by a constant amount does not matter, setting the clock back does not stretch a session, and time asleep still counts. `isAuthenticated()` applies this when you call it: it is `false` as soon as the lifetime is over (or an offline file's `expiresAt` has passed), without waiting for a background check, and it never calls `onFailure`. A login whose signed session has no lifetime left fails with `session_expired`.

## Offline license files (`.authforge`)

For machines that never connect to the internet, the operator mints a **signed offline license file** in the AuthForge dashboard (License page -> *Mint .authforge file*) or via `POST /v1/licenses/{licenseKey}/offline-files`. The file is a standalone Ed25519-signed document; the SDK verifies it with **only** your app public key and the machine HWID. It never contacts AuthForge and never starts online check-ins. Omit `appSecret` so the air-gapped binary does not contain the App Secret.

| | Grace period (default) | Offline license file |
| --- | --- | --- |
| Needs network | At `login()`, then once per session lifetime to refresh it (`autoRenew`) | Never on the end machine |
| What is verified | Signed *session* from `/auth/validate` | Signed *document* minted in the cloud |
| Lifetime | Session TTL: 1h to 7d | Operator-chosen expiry or lifetime (perpetual licenses only) |
| Revocation | Picked up at the next online validate / check-in | **Not** reachable: the file stays valid until its own expiry |
| Cost | 1 credit per `login()`; a refresh is a check-in (1/10 credit), a renewal 1 credit | 1 credit per mint; verifying is free |

```js
import { AuthForgeClient } from "@authforgecc/sdk";

const client = new AuthForgeClient({
  appId: "YOUR_APP_ID",
  publicKey: "YOUR_PUBLIC_KEY",
  onFailure: (reason, error) => console.error(reason, error?.message),
});

// 1. Write an activation request the operator drops into the mint dialog:
client.writeActivationRequest("./machine.authforge-request");

// 2. Later, authorize from the minted file (path or armored text). No network.
if (client.loginFromFile("./license.authforge")) {
  console.log("Offline license OK until", client.getOfflineLicense().expiresAt ?? "forever");
  console.log(client.getLicenseVariables());
}
```

Since 2.0 every AuthForge SDK derives the same HWID for the same app and machine, so the HWID can come from any SDK build of the same app (the exception is the legacy fallback on machines without an OS machine id; see [Hardware ID](#hardware-id)). After `loginFromFile()`, `getSessionKind()` returns `"offline"` (`"online"` after `login()`, `null` when logged out).

`verifyLicenseFile()` (module export and client method) performs the same checks without touching client state. Failure codes, in check order: `bad_armor`, `bad_signature`, `unsupported_version`, `malformed_payload`, `wrong_app`, `expired`, `hwid_mismatch`. `loginFromFile()` reports them through `onFailure("offline_login_failed", error)` and `getLastFailure()` (`code` is the reason, or `read_error` when the file could not be read) and returns `false`; it never calls `process.exit`, even with `exitOnFailure`.

File format (version 1): PEM-style armor with informational headers, a base64 JSON payload (`v`, `appId`, `licenseKey`, `jti`, `kid`, `issuedAt`, `expiresAt`, `hwid` policy, optional label/variable snapshots) and a detached Ed25519 signature over the UTF-8 bytes of the base64 payload string - the same contract as `/auth/validate`. See `offline_license_vectors.json` for conformance vectors.

## Without the app secret

Each app has a setting in the AuthForge dashboard, under the app's Settings, General, "App secret requirement":

- **The app requires its app secret** (an app created while new apps still required it, until its owner changes the setting; or an app whose owner chose to require it): pass `appSecret`. A request without it is answered `app_secret_required`.
- **The app does not require it** (every new app): leave `appSecret` out. The client then sends no secret on `login()`, `validateLicense()`, a renewal, `selfBan()` and `activateOffline()`, and the build contains nothing secret: the app ID and the public key are not secrets. The server admits a request once its license key is found to be one of the app's, and the SDK checks every answer with the public key as before.

```js
const client = new AuthForgeClient({
  appId: "YOUR_APP_ID",
  publicKey: "YOUR_PUBLIC_KEY",
});
```

A client that has an app secret sends it exactly as before, whatever the app's setting, so existing code needs no change.

`app_secret_required` is a definitive failure: retrying cannot help until the client is given the secret or the setting is changed. Its message says so: `app_secret_required: this app requires its app secret and the request sent none. Give the client the app secret, or stop requiring it in the AuthForge dashboard: the app's Settings, General, App secret requirement`. The code (`error.code`, `getLastFailure().code`, the `code` of a `validateLicense()` result) is exactly `app_secret_required`. An AuthForge backend from before this setting answers a request without the secret `bad_request`.

## Self-serve offline activation

For an app sold as a one-time purchase (for example a lifetime license from a Stripe checkout), the end user can turn their license key into a lifetime `.authforge` file bound to their machine with **one online call**. After that the app runs from the file with no network calls, exactly as with an operator-minted file.

This is a separate mode from [air-gapped offline files](#offline-license-files-authforge):

- **It is an online call.** It sends `appSecret` when the client has one; an app that requires its app secret refuses the call without it (`app_secret_required`, see [Without the app secret](#without-the-app-secret)). Air-gapped builds never need the secret.
- **The app owner must opt in** (the app's self-serve offline setting). Only **perpetual**, **seat-limited** licenses can self-serve.
- **2 credits per new machine**, charged to the app owner. The **same machine activating again is free** and gets the identical file back (a reinstall, a deleted file, a double click).
- **A license can produce files for at most `maxHwidSlots` machines, ever.** HWID resets do not free these slots; when they are used up the buyer gets `offline_activation_limit_reached` and has to contact you (you can release a machine, raise the seats, or mint a file by hand).
- **A refund, chargeback or revoke cannot reach files already issued.** The license is revoked online, but a lifetime file keeps working; the buyer keeps the app.

App pattern: run from the file if there is one; otherwise ask for the key and activate.

```js
import { existsSync } from "node:fs";
import { AuthForgeClient, AuthForgeError } from "@authforgecc/sdk";

const LICENSE_PATH = "./license.authforge"; // somewhere the app can write, e.g. its data dir

const client = new AuthForgeClient({
  appId: "YOUR_APP_ID",
  publicKey: "YOUR_PUBLIC_KEY",
  onFailure: () => {}, // loginFromFile() reports here; activateOffline() throws instead
});

if (!(existsSync(LICENSE_PATH) && client.loginFromFile(LICENSE_PATH))) {
  // No file yet, or it fails (e.g. hwid_mismatch after a hardware change).
  const key = await promptForKey(); // your UI
  try {
    await client.activateOffline(key, { path: LICENSE_PATH });
  } catch (error) {
    if (!(error instanceof AuthForgeError)) throw error;
    switch (error.code) {
      case "offline_activation_limit_reached":
        showError("This key has been activated on its maximum number of computers. Please contact the vendor.");
        break;
      case "invalid_key":
      case "revoked":
      case "expired":
        showError("That license key is not valid.");
        break;
      case "hwid_mismatch": // every seat is bound to another machine
        showError("This key is in use on other computers. Please contact the vendor.");
        break;
      default:
        // error.transient: network, rate_limited, no_credits, ... (try again later)
        // otherwise e.g. offline_activation_disabled / _requires_perpetual / _requires_seats
        showError(error.transient ? "Activation failed, please try again later." : `Activation refused (${error.code}).`);
    }
    process.exitCode = 1;
  }
}

if (client.isAuthenticated()) {
  // getSessionKind() === "offline"; getLicenseVariables(), getOfflineLicense() work as after loginFromFile().
}
```

If your app requires its app secret, add `appSecret: "YOUR_APP_SECRET"`: see [Without the app secret](#without-the-app-secret).

`activateOffline(licenseKey, { path })`:

1. Posts `{ appId, licenseKey, hwid, nonce }` (and `appSecret` and `appVersion` when the client has them) to `POST /auth/offline/activate`, with the same HWID `login()` sends and the same retries (`rate_limited` after 2s then 5s, one network retry).
2. Verifies the returned file locally (signature against your `publicKey` list, app id, this machine's HWID) **before** writing anything.
3. With `path`, writes the file atomically (temp file in the same directory, then rename) and creates parent directories. Without `path`, nothing is saved.
4. Starts an offline session exactly like `loginFromFile()`: `getSessionKind()` is `"offline"`, variables and `getOfflineLicense()` are set, no background checks start.

It resolves `true`. On failure it rejects with an `AuthForgeError`, never calls `onFailure` or `process.exit`, does not create or change the file at `path`, and does not authenticate the client.

| Code | Fatal | Meaning |
| --- | --- | --- |
| `offline_activation_disabled` | yes | The app has not opted in to self-serve activation |
| `offline_activation_requires_perpetual` | yes | The license has an expiry; only perpetual licenses can self-serve |
| `offline_activation_requires_seats` | yes | Shared (unlimited-seat) keys cannot self-serve |
| `offline_activation_limit_reached` | yes | Every machine slot on the license is used; HWID resets do not free them. Tell the user to contact the vendor |
| `offline_file_rejected` | yes | SDK code: the server's file failed local verification and was not written. The verifier's reason (`bad_signature`, `wrong_app`, `hwid_mismatch`, ...) is in `error.message` |
| `file_write_failed` | no | SDK code: the file verified but could not be saved to `path`. Activating again is free for this machine |
| `hwid_mismatch` | yes | From the server: no free seat for this machine |
| `invalid_key`, `revoked`, `expired`, `blocked`, `app_disabled`, `invalid_app`, `app_secret_required`, `no_credits`, `rate_limited`, ... | as usual | Same meaning and classification as for `login()` |

The server's `hwid_mismatch` (no free seat) and `offline_file_rejected` with `hwid_mismatch` in the message (a file for another machine) are deliberately different codes.

## Update windows

A license can carry `updatesUntil`: the date up to which the customer is entitled to new versions. You set it when you create the license, or a commerce mapping sets it from the purchase and moves it forward on each renewal. The SDK reports the date and decides nothing from it. A license whose window has ended logs in like any other, so what an out-of-window build does is your app's choice: compare the date with the build's own date.

```js
const BUILD_DATE = "2027-02-10T00:00:00Z"; // written into the app by your build

if (await client.login(licenseKey)) {
  const updatesUntil = client.getUpdatesUntil(); // ISO 8601 string, or null: the license has no window
  if (updatesUntil !== null && Date.parse(BUILD_DATE) > Date.parse(updatesUntil)) {
    // This build is newer than the customer's update window:
    // point them at the renewal, or at the last version they are entitled to.
  }
}
```

- `getUpdatesUntil()` reads the latest signed payload: the login, a renewal, and every check-in. With `onlineHeartbeat: true` a renewed subscription reaches a running app at its next check-in.
- `validateLicense()` returns it as `updatesUntil` on a successful result; the field is absent when the license has no window.
- In an offline file it is the value at the time the file was made (`getOfflineLicense().updatesUntil`, also `getUpdatesUntil()`). A later renewal reaches that machine only with a new file.
- `null` means the license has no window, not that it has ended. The usual reading is "no limit".

## Remote messages and the minimum version

Write a message to everyone who runs your app, and set the oldest version you still support, in the dashboard (the app's Settings, Messages) or with the Developer API. The app gets both in the signed answer, so nobody on the way can change them. The SDK only reports them: it shows nothing, blocks nothing and never opens a link. More on [Remote messages](https://docs.authforge.cc/features/remote-messages) and [Minimum version](https://docs.authforge.cc/features/minimum-version).

```js
const client = new AuthForgeClient({
  appId: "YOUR_APP_ID",
  publicKey: "YOUR_PUBLIC_KEY",
  appVersion: "2.4.1",
  onMessage: (message) => {
    console.log(message.severity, message.title, message.body, message.link);
  },
});

if ((await client.login(licenseKey)) && client.isUpdateRequired()) {
  console.log(`Please update to ${client.getLatestAppVersion() ?? client.getMinAppVersion()} or newer.`);
}
```

- **Show the text as plain text.** `title` and `body` are text, whatever they look like. Never render them as HTML or Markdown.
- `onMessage` receives each message once per client: during `login()`, `loginFromFile()` and `activateOffline()`, before they return, and from the background check that brings a new one. With `onlineHeartbeat: true` that is within one check-in interval. Editing a message does not deliver it again. If the callback throws, the SDK writes one line to stderr and goes on; a show-once message is then delivered again at the next start.
- **Show once.** A message marked **Show once** is delivered once on each computer (for each user of it). The SDK remembers its id in a file, which it creates when it delivers the first such message: `%LOCALAPPDATA%\AuthForge\messages` on Windows, `~/Library/Application Support/AuthForge/messages` on macOS, otherwise `$XDG_STATE_HOME/authforge/messages` or `~/.local/state/authforge/messages`, one file per app with nothing but ids in it. You can [choose another file or have none](#the-show-once-file). The SDK never overwrites a file it did not write. Copies of your app that start at the same moment can each receive the message.
- `getAppMessages()` lists the current messages, the delivered ones included, for example for a news page in your app. A message is left out once its end has passed.
- `isUpdateRequired()` compares `appVersion` with `getMinAppVersion()`, and `isUpdateAvailable()` with `getLatestAppVersion()`: `true` when your app is older, `false` when it is not, or when you set no such version. The answer is `null` without a session, or when you set one but the version your app gives is missing or is not one to four whole numbers joined by dots (`2.4.1` can be compared, `2.4.1-beta` cannot).
- `validateLicense()` delivers no message. An offline file holds the messages and versions from when it was made.

### The show-once file

You do not have to set anything up. To keep the file in your app's own folder, or to leave nothing on the computer, use one setting:

```js
// "options" are the settings you already pass. Your own file:
new AuthForgeClient({ ...options, messageStatePath: path.join(dataDir, "messages.json") });

// No file at all:
new AuthForgeClient({ ...options, messageStatePath: "" });
```

With your own file the SDK writes nothing in the default folder; it creates the file, and its folder if it is missing. Without a file, a show-once message is delivered once per start.

## Kill switch and sign out everywhere

Two things you do in the dashboard reach a running copy of your app as a refusal that AuthForge signs:

- **The kill switch** (the app's Settings, Danger zone; also the Developer API and the CLI) switches the app off for everyone who runs it, with an optional message of up to 200 characters for them. While it is on, every `login()`, `validateLicense()`, renewal, check-in and `activateOffline()` fails with the code `kill_switch`.
- **Sign out everywhere** on a license ends the sessions that were issued before it. Their next check-in or renewal fails with `signed_out`. The license stays active, and a new `login()` works.

```js
const client = new AuthForgeClient({
  appId: "YOUR_APP_ID",
  publicKey: "YOUR_PUBLIC_KEY",
  onFailure: (reason, error) => {
    if (error.code === "kill_switch") {
      // Your text from the dashboard, or null when you wrote none. Plain text.
      showNotice(error.killSwitchMessage ?? "This app is not available at the moment.");
      shutDown(); // your decision: the SDK does not end the process
      return;
    }
    if (error.code === "signed_out") {
      showLogin(); // the license is still active
      return;
    }
    // every other failure, as before
  },
});
```

Both codes are definitive (`error.fatal`): a check-in or a renewal that gets one clears the session before `onFailure` runs, and `isAuthenticated()` is `false`. A `login()` that is refused with one starts no session; if the same client still held an earlier session, that one is left as it is and ends at its own next check-in or renewal. **The SDK does not close your app**, as with every other failure; only `exitOnFailure: true` without a callback ends the process. `validateLicense()` returns the code in `code` and the error, with `killSwitchMessage`, in `error`; `activateOffline()` rejects with it; `getLastFailure().error` holds it after a failed `login()` or background check. `error.message` is `kill_switch`, followed by your text when there is one.

**When it arrives:**

| Mode | The app learns of it |
|---|---|
| Default (grace period) | At the next `login()`, or when the session is refreshed or renewed: at most one session lifetime later (24 hours by default, 1 hour to 7 days with `ttlSeconds`) |
| Online check-ins (`onlineHeartbeat: true`) | At the next check-in: within one `heartbeatInterval` (15 minutes by default) |
| Offline license file (`loginFromFile()`) | Never: the app makes no request |

**What the SDK checks.** It reports `kill_switch` and `signed_out` only from a refusal whose Ed25519 signature verifies with your public key and whose signed content names this app, this license, this device and the nonce of this very request. An answer that looks like one but does not pass (changed on the way, recorded from an earlier request or another device, or the bare code with no signature) is `unexpected_response`, a transient code: it is treated like a failed connection and ends no session. Other refusals (`revoked`, `app_disabled` for a paused app, ...) are not signed by the server yet and are taken as before.

A renewal sends the session token it renews, so that a device that logged in after a sign-out keeps renewing. SDKs before 3.2.0 see the two refusals as `app_disabled` and `session_expired`.

## Migrating from heartbeatMode

`heartbeatMode` is deprecated. It still works, but constructing a client with it emits a `DeprecationWarning`.

- `heartbeatMode: "LOCAL"` maps to the default: remove the option entirely.
- `heartbeatMode: "SERVER"` maps to `onlineHeartbeat: true`.
- If both options are set, either one enables online check-ins: `heartbeatMode: "SERVER"` is not overridden by `onlineHeartbeat: false`.

```js
// Before
new AuthForgeClient({ appId, appSecret, publicKey, heartbeatMode: "LOCAL" });
new AuthForgeClient({ appId, appSecret, publicKey, heartbeatMode: "SERVER" });

// After
new AuthForgeClient({ appId, appSecret, publicKey });
new AuthForgeClient({ appId, appSecret, publicKey, onlineHeartbeat: true });
```

The `client.heartbeatMode` property is also kept for compatibility: it reads `"SERVER"` when online check-ins are enabled and `"LOCAL"` otherwise. Prefer reading `client.onlineHeartbeat`.

## Billing

- **1 `login()` or `validateLicense()` call = 1 credit** (one `/auth/validate` debit each).
- **1 renewal = 1 credit** (`POST /auth/renew`, the price of a login). It happens only when a session lapsed: a check-in answered `session_expired`, or the lifetime ran out before a refresh could happen.
- **10 check-ins on the same license = 1 credit** (billed every 10th successful check-in). In the default mode with `autoRenew`, the refresh near the end of each session is one check-in (1/10 credit): with the 24-hour default TTL that is a refresh about every 19 hours (under 1 credit a week) instead of stopping after a day. With `autoRenew: false` the grace period costs nothing after the initial activate.
- **1 new self-serve offline activation (`activateOffline()`) = 2 credits**, charged to the app owner. Re-activating the same machine is free, refusals cost nothing, and `loginFromFile()` is free.

A desktop app running 6h/day with online check-ins at a 15-minute interval burns ~3-4 credits/day. `/auth/heartbeat` is limited to 6 requests/minute per license key, so keep intervals at 10 seconds or higher and pick cadence based on revocation speed needs (revocations always take effect on the **next** check-in).

## Methods

| Method | Returns | Description |
| --- | --- | --- |
| `login(licenseKey)` | `Promise<boolean>` | Activates online: validates the key and stores the signed session (`sessionToken`, `expiresIn`, `appVariables`, `licenseVariables`) |
| `validateLicense(licenseKey)` | `Promise<ValidateLicenseResult>` | Same `/auth/validate` + signatures as `login`; does not store session or start background checks; failures return `{ valid: false }` and never call `onFailure` or `process.exit` |
| `selfBan(options?)` | `Promise<Record<string, unknown>>` | Requests `/auth/selfban` to blacklist the HWID (the IP only with `blacklistIp: true`) and optionally revoke (session-authenticated only) |
| `loginFromFile(pathOrText)` | `boolean` | Authorizes from an offline `.authforge` file with no network; never starts background checks; failures go to `onFailure("offline_login_failed", …)` |
| `activateOffline(licenseKey, { path }?)` | `Promise<boolean>` | Self-serve offline activation: one online call returns a lifetime file bound to this HWID; verified locally, written atomically to `path`, then an offline session starts. Failures reject with `AuthForgeError`; never `onFailure` / `process.exit` |
| `verifyLicenseFile(pathOrText, options?)` | `VerifyLicenseFileResult` | Verifies a `.authforge` file with this client's app id / keys / HWID without changing state |
| `getOfflineLicense()` | `OfflineLicenseSummary \| null` | Metadata of the offline file in use (`jti`, `expiresAt`, `hwidPolicy`, …) |
| `getSessionKind()` | `"online" \| "offline" \| null` | Which kind of session the client holds (`null` when logged out) |
| `getHwid()` | `string` | The HWID this client sends (or `hwidOverride`); customers share it to receive a bound file |
| `getHwidSource()` | `"machine-id" \| "legacy" \| "override"` | Where the HWID comes from (see [Hardware ID](#hardware-id)) |
| `getLastFailure()` | `{ reason, code, error } \| null` | The last failure reported (`login_failed`, `heartbeat_failed`, `offline_login_failed`), with or without `onFailure`; cleared by a successful `login()` / `loginFromFile()`, not by `logout()` |
| `createActivationRequest(options?)` | `string` | Unsigned `.authforge-request` for this machine. No network, no secret. Hostname omitted unless `includeMachineName: true` |
| `writeActivationRequest(path, options?)` | `void` | Writes that file as UTF-8 |
| `logout()` | `void` | Stops background checks and clears all session/auth state |
| `isAuthenticated()` | `boolean` | `true` while the session is valid: an online one whose signed lifetime has not run out by the local clocks, or an offline file before its `expiresAt`. Checked when called; never calls `onFailure` |
| `getSessionData()` | `Record<string, unknown> \| null` | Latest decoded signed payload (login, renewal, or the last check-in, which carries no variables) |
| `getUpdatesUntil()` | `string \| null` | End of the license's update window (ISO 8601) from the latest signed payload or the offline file; `null` when the license has none. Informational: see [Update windows](#update-windows) |
| `getAppMessages()` | `AppMessage[]` | The current messages of the app's owner, in the dashboard's order, delivered ones included. See [Remote messages](#remote-messages-and-the-minimum-version). |
| `getMinAppVersion()`, `getLatestAppVersion()` | `string \| null` | The oldest version of the app still supported and the newest one, as its owner set them |
| `isUpdateRequired()`, `isUpdateAvailable()` | `boolean \| null` | Whether `appVersion` is older than the minimum and than the newest version; `null` when the SDK cannot tell. Only reported |
| `getAppVariables()` | `Record<string, unknown> \| null` | App-scoped variables map from login or the last renewal; kept across check-ins |
| `getLicenseVariables()` | `Record<string, unknown> \| null` | License-scoped variables map from login or the last renewal; kept across check-ins |

## Failure Handling

If authentication fails (login rejected, check-in fails, a session that could not be renewed, signature mismatch, etc.), the SDK calls your `onFailure` callback if one is provided, and records the failure for `getLastFailure()` (`{ reason, code, error }`) either way. **The SDK never ends your process** (2.0.1 did): without a callback, a failed `login()` returns `false` and writes nothing (read the reason from `getLastFailure()`); a transient background check failure (network outage, `rate_limited`, `system_error`, ...) writes `AuthForge: background check failed (<code>); retrying next interval` to stderr and checks continue; and a background failure that ends the session writes `AuthForge: session ended (<code>)`, after which `isAuthenticated()` is `false`. Your app decides what to do: check `isAuthenticated()` before licensed work, or pass `onFailure`. An exception thrown by `onFailure` is dropped. `exitOnFailure: true` restores 2.0.1's `process.exit(1)` when there is no callback (except for a transient background failure) or when the callback throws; `process.exit` does not wait for pending writes.

A failed `login()` reports once, as `onFailure("login_failed", error)`; when AuthForge is unreachable after the network retry, `error.code` is `network_error` or `timeout`. A failed `selfBan()`, network failures included, only rejects: it never calls `onFailure` or exits the process.

A correctly signed response whose `hwid` or `licenseKey` is not this client's fails like a bad signature: `login()` reports `login_failed` with `error.code` `signature_mismatch`, `validateLicense()` returns `code: "signature_mismatch"`, and a check-in or renewal ends the session with `heartbeat_failed` / `signature_mismatch`. This is what stops a proxy from answering many machines with the response for one license.

**`validateLicense()`** is different: it never starts background checks, does not mutate the client's stored session, and **never** invokes `onFailure` or exits the process. Inspect the returned `valid` / `code` fields instead. `code` is the server's error code or an SDK code; a request that got no complete answer is `network_error`, or `timeout` when the time ran out, and `error.message` says what the connection reported (`url_error: ...`). Up to 3.1.0 that text was in `code` as well.

Recognized server errors (`knownServerErrors`):
`invalid_app`, `app_secret_required`, `invalid_key`, `expired`, `revoked`, `hwid_mismatch`, `no_credits`, `app_burn_cap_reached`, `blocked`, `rate_limited`, `replay_detected`, `app_disabled`, `session_expired`, `revoke_requires_session`, `bad_request`, `malformed_request`, `demo_quota_exceeded`, `system_error`, `kill_switch` and `signed_out` (only from a signed refusal: see [Kill switch and sign out everywhere](#kill-switch-and-sign-out-everywhere)), and for [self-serve offline activation](#self-serve-offline-activation) `offline_activation_disabled`, `offline_activation_requires_perpetual`, `offline_activation_requires_seats`, `offline_activation_limit_reached` plus the SDK code `offline_file_rejected`. Codes added to the server later are passed through unchanged.

Request retries are automatic inside the internal HTTP layer:

- `rate_limited` (or HTTP 429 with no error code): retry after 2s, then 5s (max 3 attempts total)
- `no_credits`, `demo_quota_exceeded`, `app_burn_cap_reached` (also HTTP 429): never retried immediately; a background check tries again on the next interval
- no HTTP response at all (connection refused or reset, closed before the response was complete, timeout): retry once after 2s. Any HTTP response is final, except a rate limit
- every attempt carries a fresh nonce, so a retry whose first response was lost is not refused as a replay, and each answer is checked against the nonce that produced it

When the server says which limit was reached, a `rate_limited` failure's message says it after the code, for example `rate_limited: this license was checked more than 20 times in the last minute; retry in 37 seconds`. The code is unchanged: `error.code`, `getLastFailure().code` and the `code` of a `validateLicense()` result are still exactly `rate_limited`, and the failure is still transient. The server's answer is not signed, so the text is for display only: the SDK builds it from its own sentences and two numbers from the answer, copies no text from the server, never waits on it, and retries exactly as listed above. An older server gives the bare `rate_limited`.

Every request carries an `X-AuthForge-SDK: authforge-node/<version>` header that identifies the SDK build.

### Background check failures

Background check failures reach `onFailure("heartbeat_failed", error)`, where `error` is an `AuthForgeError`:

- `error.code`: the server's error code from the response body, whatever the HTTP status (`revoked`, `expired`, `hwid_mismatch`, `blocked`, `session_expired`, `rate_limited`, `no_credits`, `system_error`, `malformed_request`, ...; codes this SDK version doesn't know are passed through unchanged), or an SDK code: `network_error`, `timeout`, `http_error_<status>` (non-JSON error body), `unexpected_response`, `signature_mismatch`, `nonce_mismatch`. `error.message` is the code for server errors (for `rate_limited`, followed by the server's explanation when it gives one; for `app_secret_required`, followed by what to change), `url_error: ...` for network failures.
- `error.transient` / `error.fatal`: the classification. `isTransientError(errorOrCode)` is the same check as a function; `definitiveErrorCodes` is the allowlist and `transientErrorCodes` lists the named transient codes for reference.

A failed check-in only counts as an AuthForge verdict when its body is `{"status": "failed", "error": "<code>"}`. Any other failure body (for example `{"error": "revoked"}` with no status, or `{"status": "failed"}` with no error, typically from a proxy or captive portal) is reported as `unexpected_response`, with the raw `status`/`error` in `error.message`.

| Kind | Codes | What the SDK does |
|---|---|---|
| Definitive (`error.fatal`) | `revoked`, `expired`, `hwid_mismatch` (the HWID is no longer bound to the license, for example after an HWID reset), `blocked` (the HWID or IP is blacklisted, or not on the whitelist), `session_expired` (with `autoRenew`, only once a renewal could not replace the session; also raised locally when the session's lifetime runs out), `malformed_request`, `app_disabled`, `invalid_app`, `app_secret_required` (the app requires its app secret and the client has none), `signature_mismatch`, `kill_switch` and `signed_out` (see [Kill switch and sign out everywhere](#kill-switch-and-sign-out-everywhere)) | Clears the stored session (as `logout()` does) and stops background checks **before** calling `onFailure`, so the grace period cannot keep the app running on it. |
| Transient (`error.transient`) | Everything else: `network_error`, `timeout`, `rate_limited`, `system_error`, `no_credits`, `demo_quota_exceeded`, `app_burn_cap_reached`, `bad_request`, `invalid_key`, `unexpected_response`, every `http_error_<status>`, unparseable responses and any unrecognized code | Keeps the session and checks in again on the next `heartbeatInterval`. Once the signed session's lifetime is over, the SDK renews it (`autoRenew`); if that fails too, or with `autoRenew: false`, the failure is reported as a definitive `session_expired` instead. |

Without a callback, a transient failure prints `AuthForge: background check failed (<code>); retrying next interval` to stderr and check-ins continue; a fatal one, including the `session_expired` a transient failure becomes once the session's lifetime is over, ends the session and prints `AuthForge: session ended (<code>)` (with `exitOnFailure: true`, `process.exit(1)` instead, as in 2.0.1). In the default mode a refresh or renewal that fails for a transient reason is not reported at all (no callback, no stderr line, not in `getLastFailure()`): the next tick tries again. Heartbeat network failures are reported once, as `heartbeat_failed` with code `network_error` or `timeout`, not as a separate `network_error` reason.

`onFailure` may safely call `logout()`, `isAuthenticated()` or `login()`: after a definitive failure `isAuthenticated()` is already `false`. A check-in that is still in flight when you call `logout()` or `login()` is discarded, so a late response never brings the old session back.

To tolerate short outages but shut down on a definitive answer, have the callback signal the rest of your app and let it save and exit:

```js
import process from "node:process";
import { AuthForgeClient, AuthForgeError } from "@authforgecc/sdk";

const licenseLost = new AbortController();

const handleAuthFailure = (reason, error) => {
  if (reason === "heartbeat_failed" && error instanceof AuthForgeError && error.transient) {
    // No verdict on the license (outage, rate limit, credits, proxy): keep
    // running. The SDK retries every heartbeatInterval and reports
    // session_expired (fatal) once the session can be neither refreshed
    // nor renewed before its lifetime is over.
    console.warn(`AuthForge check-in failed (${error.code}), retrying`);
    return;
  }
  // Definitive: the session is already cleared (client.isAuthenticated() === false).
  console.error(`License check failed: ${reason} (${error?.code ?? error?.message})`);
  licenseLost.abort(error); // signal the app instead of exiting here
};

const client = new AuthForgeClient({
  appId: "YOUR_APP_ID",
  appSecret: "YOUR_APP_SECRET",
  publicKey: "YOUR_PUBLIC_KEY",
  onlineHeartbeat: true,
  ttlSeconds: 3600, // retry window for transient check-in failures
  onFailure: handleAuthFailure,
});

licenseLost.signal.addEventListener(
  "abort",
  async () => {
    await saveUserWork();
    server.close(); // close whatever keeps the event loop alive (servers, intervals, sockets)
    client.logout();
    process.exitCode = 1; // Node exits once nothing is left running
  },
  { once: true },
);
```

You can also pass `licenseLost.signal` to APIs that accept an `AbortSignal` (`fetch`, `setTimeout` from `node:timers/promises`, `events.once`, ...) so in-flight work stops with it. Calling `process.exit(1)` inside `onFailure` is a last resort: it ends the process without waiting for pending writes or `finally` blocks, so save the user's work first.

## Self-ban (tamper response)

Use `selfBan()` when your anti-tamper checks trip:

```js
// Post-session (authenticated): defaults to revoke + HWID blacklist (not the IP).
await client.selfBan();

// Pre-session: provide licenseKey, SDK automatically disables revokeLicense.
await client.selfBan({ licenseKey: "AF-XXXX-XXXX-XXXX" });

// Custom flags:
await client.selfBan({
  blacklistHwid: true,
  blacklistIp: true,
  revokeLicense: false,
});
```

`selfBan()` selects request mode automatically:
- Uses post-session mode when `sessionToken` is available (`options.sessionToken` or current SDK session).
- Falls back to pre-session mode with `licenseKey` + nonce (and the app secret when the client has one).
- In pre-session mode, revoke is always disabled client-side to avoid unsafe key revocations.
- Not available after `loginFromFile()`: offline sessions have no server session, so `selfBan()` with no explicit `licenseKey` / `sessionToken` rejects with `offline_session` without contacting the server.
- Never calls `onFailure` or `process.exit`: every failure rejects, including a network failure after the retry (an `AuthForgeError` with `error.code` `network_error` or `timeout`).
- `blacklistIp` defaults to `false` (only `true` turns it on): an IP is often shared by an office, a school or a carrier NAT, and blocking it locks out everyone behind it. The SDK always sends the field; the server, too, blocks the IP only when a request asks for it. SDK versions up to 2.0.1 send `blacklistIp: true` by default, so apps still on them keep blocking the IP until they upgrade.

## How It Works

1. **Activate** - Uses `hwidOverride` if provided; otherwise derives the HWID from the OS machine id (see [Hardware ID](#hardware-id)). It then generates a random nonce and sends everything to the AuthForge API via `/auth/validate`. The server validates the license key, binds the HWID, deducts a credit, and returns a signed payload with a TTL. The SDK verifies the Ed25519 signature and nonce to prevent replay attacks, and checks that the signed payload names the HWID and license key it sent.

2. **Background checks** - A background interval runs at the configured cadence. With online check-ins enabled, it calls `/auth/heartbeat` with a fresh nonce and verifies the response. Otherwise it re-verifies the stored signature locally and, with `autoRenew`, refreshes the session with one check-in near its end. A session that lapsed is renewed with `/auth/renew`.

3. **Crypto** - `/validate`, `/heartbeat` and `/renew` responses are signed by AuthForge with your app's Ed25519 private key. The SDK verifies every signed `payload` using your configured `publicKey` and rejects tampered responses.

## Hardware ID

The HWID (v2, since 2.0) is

`SHA256("authforge-hwid-v2|" + appId + "|" + machineId)` as lowercase hex,

where `machineId` is the operating system's own machine id, trimmed and lowercased:

| OS | Source |
| -- | ------ |
| macOS | `IOPlatformUUID` (`/usr/sbin/ioreg -rd1 -c IOPlatformExpertDevice`) |
| Linux | `/etc/machine-id`, then `/var/lib/dbus/machine-id` |
| Windows | `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` (64-bit registry view) |

These ids survive network changes, renames, disk usage and USB devices. Including the app id means two different apps on the same machine get unrelated HWIDs. Every AuthForge SDK computes the same value for the same app id and machine; `hwid_vectors.json` pins this.

On Windows the SDK runs `C:\Windows\System32\reg.exe` (the `SystemRoot` folder only when Windows is installed elsewhere, so the environment cannot point it at another `reg.exe`), and on macOS `/usr/sbin/ioreg`. A command that cannot start, does not answer within 2 s or exits with an error is run once more with 5 s.

**When the OS id cannot be read.** A client that could not read it at construction decides nothing then. The first call that needs the HWID (`login()`, `validateLicense()`, `getHwid()`, `getHwidSource()`, `createActivationRequest()`, a license file check, `activateOffline()`, `selfBan()`) reads it once more and uses the OS id when that read works: a slow start at logon no longer gives a computer a second HWID. That call can block for up to 5 s on Windows and macOS, where the id comes from a command (`reg.exe`, `ioreg`); on Linux it is a file and there is no wait. A computer on which 3.2.0 could not read the id at construction, or whose command failed once with an error, and on which this read works, was on its fallback HWID with 3.2.0 and moves to its machine-id HWID with 3.3.0, once: on a license with no free seat it is refused with `hwid_mismatch` until the license's HWIDs are reset (by you, or by the customer in the self-service portal, where your reset policy allows it). Only when that read fails too (for example a container without `/etc/machine-id`) does the SDK fall back to `legacy:<the pre-2.0 fingerprint of MAC, CPU and hostname>` as the machine id. Then `getHwidSource()` returns `"legacy"` (otherwise `"machine-id"`, or `"override"` with `hwidOverride`), and one line on stderr names the reason: `AuthForge: could not read the OS machine id (<reason>); using the legacy fingerprint as the HWID`. Once decided, the HWID stays the same for the life of the client. The legacy fingerprint changes with the host name and the network adapter, and it is new in every container, so give such machines a `hwidOverride`.

**What the SDK reports about the HWID.** `login()`, `validateLicense()`, a renewal and `activateOffline()` send, next to the HWID, where it came from: `hwidSource` (`machine-id`, `legacy` or `override`), and with it `hwidRead` (`first`, `retry` or `late`: which read gave the OS id) or `hwidFallbackReason` and `hwidFallbackAddress` (why the SDK fell back, as one word of a fixed list such as `timeout` or `no-file`, and whether the fingerprint has a network address: `found` or `none`). No text, path or address is sent. AuthForge records these words in the app's auth log, where the dashboard shows a device on a fallback ID, and decides nothing from them.

**Cloned machines share an id.** VMs or disk images cloned without regenerating the machine id, and containers built from one image with a baked-in `/etc/machine-id` (or the host's mounted in), all report the same HWID and so share one seat. Regenerate the id for each clone (Windows: generalize the image with sysprep; Linux: remove `/etc/machine-id` and run `systemd-machine-id-setup`; do not bake a machine id into container images or mount the host's), or pass a per-instance `hwidOverride` with an identifier you control.

For non-device identities (for example Telegram users), pass `hwidOverride` such as `tg:<user_id>`.

## Test Vectors

The shared `test_vectors.json` file validates cross-language Ed25519 verification behavior. `offline_license_vectors.json` (generated by `generate_offline_vectors.mjs` from a fixed test seed) is the cross-SDK conformance suite for `.authforge` offline license files: good files plus the `bad_signature`, wrong key, `wrong_app`, `expired`, `hwid_mismatch`, `unsupported_version` and `bad_armor` rejects. `self_serve_activation_vectors.json` (generated by `generate_self_serve_activation_vectors.mjs`) is the cross-SDK suite for `activateOffline()`: mocked `/auth/offline/activate` responses with the expected file bytes, session and error codes. `session_scenario_vectors.json` (generated by `generate_session_scenario_vectors.mjs`) holds the session scenarios every SDK runs against a local fake server: background checks, lost responses, the clocks and renewal. `app_messages_vectors.json` (from the AuthForge server's tests, copied unmodified into every SDK) holds signed answers and an offline file with messages and versions, and how versions compare.

## Requirements

- Node.js 18+
- No external packages

## License

MIT
