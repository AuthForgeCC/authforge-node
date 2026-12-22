/**
 * Generates `session_scenario_vectors.json`: the cross-SDK behavioural
 * scenarios. Every SDK runs them against a local fake server of its own and
 * must make the same requests and end in the same state.
 *
 * The crypto vectors pin bytes; these pin behaviour: login, a background check
 * in the default mode, a check-in whose response has no variables, a response
 * lost after the server processed the request, the clocks, session renewal
 * (`POST /auth/renew`), a client that has no app secret, and the refusals the
 * server signs (the kill switch, "sign out everywhere"). Copy the output
 * unmodified into all six SDK repos in the same change.
 *
 * The fake server signs its answers at run time with the Ed25519 key derived
 * from `signingSeed` (32 raw bytes, base64), because every request carries a
 * fresh random nonce that the signed payload must echo. `conventions` in the
 * output describes the server and the step format; every harness implements
 * exactly that.
 */
import { createHash, createPrivateKey, createPublicKey } from "node:crypto";
import { writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const SEED = createHash("sha256").update("authforge-session-scenario-signing-seed-v1", "utf8").digest();

function publicKeyFromSeed(seed) {
  // PKCS#8 wrapper for a raw Ed25519 seed (RFC 8410).
  const pkcs8 = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
  const privateKey = createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  const spki = createPublicKey(privateKey).export({ format: "der", type: "spki" });
  return Buffer.from(spki.subarray(spki.length - 32));
}

const VALIDATE_FIELDS = {
  appId: "$appId",
  appSecret: "$appSecret",
  licenseKey: "$licenseKey",
  hwid: "$hwid",
  nonce: "$nonce",
};
const HEARTBEAT_FIELDS = { appId: "$appId", sessionToken: "$token", hwid: "$hwid", nonce: "$nonce" };
// What a validation and a renewal say about the HWID they carry (see
// hwid_vectors.json, "report"). A check-in never carries any of it.
const HWID_REPORT_FIELDS = ["hwidSource", "hwidRead", "hwidFallbackReason", "hwidFallbackAddress"];
VALIDATE_FIELDS.hwidSource = "$hwidSource";

const validate = { path: "/auth/validate", fields: VALIDATE_FIELDS, absent: ["ttlSeconds", "sessionToken"] };
// A renewal shows the session it renews, expired or not: after "sign out
// everywhere" the server renews only for a session issued since then.
const renew = { path: "/auth/renew", fields: { ...VALIDATE_FIELDS, sessionToken: "$token" }, absent: ["ttlSeconds"] };
const heartbeat = { path: "/auth/heartbeat", fields: HEARTBEAT_FIELDS, absent: [...HWID_REPORT_FIELDS] };

// The same requests from a client that has no app secret: the field is not
// in the body at all (not empty, not null).
const { appSecret: _appSecret, ...KEY_ONLY_FIELDS } = VALIDATE_FIELDS;
const WITHOUT_SECRET = ["appSecret", "ttlSeconds", "sessionToken"];
const validateWithoutSecret = { path: "/auth/validate", fields: KEY_ONLY_FIELDS, absent: WITHOUT_SECRET };
const renewWithoutSecret = {
  path: "/auth/renew",
  fields: { ...KEY_ONLY_FIELDS, sessionToken: "$token" },
  absent: ["appSecret", "ttlSeconds"],
};
const heartbeatWithoutSecret = {
  path: "/auth/heartbeat",
  fields: HEARTBEAT_FIELDS,
  absent: ["appSecret", ...HWID_REPORT_FIELDS],
};

// What every SDK says after the code when the server answers
// app_secret_required: what to change, with the dashboard setting by name.
const APP_SECRET_REQUIRED_MESSAGE =
  "app_secret_required: this app requires its app secret and the request sent none. Give the client the app " +
  "secret, or stop requiring it in the AuthForge dashboard: the app's Settings, General, App secret requirement";

const success = (lifetimeSeconds, variables = {}) => ({ kind: "success", lifetimeSeconds, ...variables });
const error = (status, code) => ({ kind: "error", status, error: code });
const drop = () => ({ kind: "drop" });
// A refusal the server signed: `code` is the unsigned code beside the payload
// (the one older SDKs know), `signedError` the code inside it.
const refusal = (status, code, signedError, extra = {}) => ({ kind: "refusal", status, error: code, signedError, ...extra });
const KILL_SWITCH_MESSAGE = "This version has been withdrawn. Update from example.com/download.";
const killSwitch = (extra = {}) => refusal(403, "app_disabled", "kill_switch", { message: KILL_SWITCH_MESSAGE, ...extra });
const advance = (seconds, overrides = {}) => ({ wall: seconds, monotonic: seconds, server: seconds, ...overrides });

const PRO = { tier: "pro" };
const ALPHA = { seat: "alpha" };
// Ends of an update window (`updatesUntil`). The scenario clock starts in
// 2030, so the first lies ahead of it, the second is a renewal's later date
// and the third ended long ago.
const UPDATES_UNTIL = "2030-09-01T00:00:00.000Z";
const UPDATES_RENEWED = "2031-09-01T00:00:00.000Z";
const UPDATES_ENDED = "2020-01-01T00:00:00.000Z";

const scenarios = [
  {
    name: "default_mode_refresh_lost_response_and_renewal",
    description:
      "Default (grace) mode with autoRenew. A one-hour session is refreshed by one check-in once a fifth of it is " +
      "left; that check-in's first response is lost after the server recorded its nonce, so the retry needs a fresh " +
      "nonce; the check-in answer has no variables, so the login's are kept. A sleep past the end of the session " +
      "makes isAuthenticated() false before any tick; the next tick renews (the renewal's variables replace the old " +
      "ones). A renewal refused with a definitive code ends the session, and nothing is checked after that.",
    config: { onlineHeartbeat: false, heartbeatInterval: 60, autoRenew: true },
    steps: [
      {
        name: "login",
        advance: advance(0),
        action: "login",
        responses: [success(3600, { appVariables: PRO, licenseVariables: ALPHA })],
        expect: { login: true, requests: [validate], authenticated: true, appVariables: PRO, licenseVariables: ALPHA },
      },
      {
        name: "a tick early in the session sends nothing",
        advance: advance(60),
        action: "tick",
        responses: [],
        expect: { requests: [], authenticated: true, failures: [] },
      },
      {
        name: "a fifth of the session left: one check-in, its first response lost, variables kept",
        advance: advance(2840),
        action: "tick",
        responses: [drop(), success(3600)],
        expect: {
          requests: [heartbeat, heartbeat],
          authenticated: true,
          appVariables: PRO,
          licenseVariables: ALPHA,
          failures: [],
        },
      },
      {
        name: "the refreshed session is not due again",
        advance: advance(600),
        action: "tick",
        responses: [],
        expect: { requests: [], authenticated: true, failures: [] },
      },
      {
        name: "a sleep past the end of the session ends it before any tick",
        advance: advance(7200, { monotonic: 0 }),
        action: "none",
        responses: [],
        expect: { requests: [], authenticated: false, failures: [] },
      },
      {
        name: "the next tick renews; the renewal's variables replace the old ones",
        advance: advance(0),
        action: "tick",
        responses: [success(3600, { appVariables: { tier: "team" } })],
        expect: {
          requests: [renew],
          authenticated: true,
          appVariables: { tier: "team" },
          licenseVariables: null,
          failures: [],
        },
      },
      {
        name: "a renewal refused with a definitive code ends the session",
        advance: advance(3700),
        action: "tick",
        responses: [error(403, "hwid_mismatch")],
        expect: { requests: [renew], authenticated: false, failures: ["hwid_mismatch"] },
      },
      {
        name: "nothing is checked after the session ended",
        advance: advance(60),
        action: "tick",
        responses: [],
        expect: { requests: [], authenticated: false, failures: [] },
      },
    ],
  },
  {
    name: "online_check_ins_and_renewal",
    description:
      "Online check-ins with autoRenew. A check-in answered session_expired (an expired token, or one signed with " +
      "a rotated secret) renews in the same tick and later check-ins use the renewed token. A lost check-in " +
      "response is retried with a fresh nonce. A renewal that fails with a transient error keeps the session while " +
      "its lifetime lasts and is reported as a transient failure; a definitive check-in answer ends the session.",
    config: { onlineHeartbeat: true, heartbeatInterval: 60, autoRenew: true },
    steps: [
      {
        name: "login",
        advance: advance(0),
        action: "login",
        responses: [success(3600, { appVariables: PRO, licenseVariables: ALPHA })],
        expect: { login: true, requests: [validate], authenticated: true, appVariables: PRO, licenseVariables: ALPHA },
      },
      {
        name: "a check-in without variables keeps the login's",
        advance: advance(60),
        action: "tick",
        responses: [success(3600)],
        expect: { requests: [heartbeat], authenticated: true, appVariables: PRO, licenseVariables: ALPHA, failures: [] },
      },
      {
        name: "a check-in answered session_expired renews in the same tick",
        advance: advance(60),
        action: "tick",
        responses: [
          error(401, "session_expired"),
          success(3600, { appVariables: PRO, licenseVariables: { seat: "beta" } }),
        ],
        expect: {
          requests: [heartbeat, renew],
          authenticated: true,
          appVariables: PRO,
          licenseVariables: { seat: "beta" },
          failures: [],
        },
      },
      {
        name: "the next check-in sends the renewed token",
        advance: advance(60),
        action: "tick",
        responses: [success(3600)],
        expect: { requests: [heartbeat], authenticated: true, licenseVariables: { seat: "beta" }, failures: [] },
      },
      {
        name: "a lost check-in response is retried with a fresh nonce",
        advance: advance(60),
        action: "tick",
        responses: [drop(), success(3600)],
        expect: { requests: [heartbeat, heartbeat], authenticated: true, failures: [] },
      },
      {
        name: "a renewal failing with a transient error keeps the session while its lifetime lasts",
        advance: advance(60),
        action: "tick",
        responses: [error(401, "session_expired"), error(500, "system_error")],
        expect: { requests: [heartbeat, renew], authenticated: true, failures: ["system_error"] },
      },
      {
        name: "the next tick tries again",
        advance: advance(60),
        action: "tick",
        responses: [error(401, "session_expired"), success(3600)],
        expect: { requests: [heartbeat, renew], authenticated: true, failures: [] },
      },
      {
        name: "a definitive check-in answer ends the session",
        advance: advance(60),
        action: "tick",
        responses: [error(410, "revoked")],
        expect: { requests: [heartbeat], authenticated: false, failures: ["revoked"] },
      },
    ],
  },
  {
    name: "auto_renew_off_and_the_clocks",
    description:
      "autoRenew off: the default mode makes no request after login, as in 2.0.1. Setting the wall clock back does " +
      "not stretch the session, because the monotonic clock keeps counting; once either clock says the lifetime is " +
      "over, isAuthenticated() is false and the next tick reports session_expired.",
    config: { onlineHeartbeat: false, heartbeatInterval: 60, autoRenew: false },
    steps: [
      {
        name: "login",
        advance: advance(0),
        action: "login",
        responses: [success(3600)],
        expect: { login: true, requests: [validate], authenticated: true, appVariables: null, licenseVariables: null },
      },
      {
        name: "the wall clock set back a day; without autoRenew nothing is sent",
        advance: advance(3000, { wall: -86400 }),
        action: "tick",
        responses: [],
        expect: { requests: [], authenticated: true, failures: [] },
      },
      {
        name: "the monotonic clock still ends the session",
        advance: advance(700, { wall: 0 }),
        action: "none",
        responses: [],
        expect: { requests: [], authenticated: false, failures: [] },
      },
      {
        name: "the next tick reports session_expired",
        advance: advance(0),
        action: "tick",
        responses: [],
        expect: { requests: [], authenticated: false, failures: ["session_expired"] },
      },
    ],
  },
  {
    name: "update_window",
    description:
      "The end of the license's update window (updatesUntil) follows the latest signed payload. A login reports " +
      "it. A check-in that carries a later date replaces it, which is how a renewal reaches a running app. A " +
      "check-in without it means the license has no window any more. A window that ended long ago is reported " +
      "like any other and ends nothing: the SDK takes no decision from the date. Variables are not touched by " +
      "any of this.",
    config: { onlineHeartbeat: true, heartbeatInterval: 60, autoRenew: true },
    steps: [
      {
        name: "login reports the window",
        advance: advance(0),
        action: "login",
        responses: [success(3600, { appVariables: PRO, updatesUntil: UPDATES_UNTIL })],
        expect: { login: true, requests: [validate], authenticated: true, appVariables: PRO, updatesUntil: UPDATES_UNTIL },
      },
      {
        name: "a check-in with a later date replaces it",
        advance: advance(60),
        action: "tick",
        responses: [success(3600, { updatesUntil: UPDATES_RENEWED })],
        expect: { requests: [heartbeat], authenticated: true, appVariables: PRO, updatesUntil: UPDATES_RENEWED, failures: [] },
      },
      {
        name: "a check-in without it leaves no window",
        advance: advance(60),
        action: "tick",
        responses: [success(3600)],
        expect: { requests: [heartbeat], authenticated: true, appVariables: PRO, updatesUntil: null, failures: [] },
      },
      {
        name: "a window that has ended is reported and ends nothing",
        advance: advance(60),
        action: "tick",
        responses: [success(3600, { updatesUntil: UPDATES_ENDED })],
        expect: { requests: [heartbeat], authenticated: true, appVariables: PRO, updatesUntil: UPDATES_ENDED, failures: [] },
      },
    ],
  },
  {
    name: "login_responses",
    description:
      "A login whose signed session has no lifetime left is refused with session_expired. A login refused by the " +
      "server reports the server's code. A login whose validate response is lost is retried with a fresh nonce and " +
      "succeeds.",
    config: { onlineHeartbeat: false, heartbeatInterval: 60, autoRenew: true },
    steps: [
      {
        name: "a session that is already over is refused",
        advance: advance(0),
        action: "login",
        responses: [success(0)],
        expect: { login: { error: "session_expired" }, requests: [validate], authenticated: false },
      },
      {
        name: "a refused login reports the server's code",
        advance: advance(10),
        action: "login",
        responses: [error(401, "invalid_key")],
        expect: { login: { error: "invalid_key" }, requests: [validate], authenticated: false },
      },
      {
        name: "a lost validate response is retried with a fresh nonce",
        advance: advance(10),
        action: "login",
        responses: [drop(), success(3600)],
        expect: { login: true, requests: [validate, validate], authenticated: true, updatesUntil: null },
      },
    ],
  },
  {
    name: "no_app_secret",
    description:
      "A client that has no app secret, against an app that does not require one. Login, a check-in and a renewal " +
      "succeed, and none of the requests has an appSecret field. The seller then sets the app back to requiring " +
      "the secret: the next renewal is answered app_secret_required, which is definitive, so the session ends " +
      "with that code and nothing is retried. A login answered app_secret_required fails with that code after one " +
      "request, and its message says what to change.",
    config: { onlineHeartbeat: true, heartbeatInterval: 60, autoRenew: true, withoutAppSecret: true },
    steps: [
      {
        name: "login sends no app secret",
        advance: advance(0),
        action: "login",
        responses: [success(3600, { appVariables: PRO })],
        expect: { login: true, requests: [validateWithoutSecret], authenticated: true, appVariables: PRO },
      },
      {
        name: "a check-in",
        advance: advance(60),
        action: "tick",
        responses: [success(3600)],
        expect: { requests: [heartbeatWithoutSecret], authenticated: true, appVariables: PRO, failures: [] },
      },
      {
        name: "a renewal sends no app secret",
        advance: advance(60),
        action: "tick",
        responses: [error(401, "session_expired"), success(3600, { appVariables: PRO })],
        expect: {
          requests: [heartbeatWithoutSecret, renewWithoutSecret],
          authenticated: true,
          appVariables: PRO,
          failures: [],
        },
      },
      {
        name: "a renewal answered app_secret_required ends the session",
        advance: advance(60),
        action: "tick",
        responses: [error(401, "session_expired"), error(401, "app_secret_required")],
        expect: {
          requests: [heartbeatWithoutSecret, renewWithoutSecret],
          authenticated: false,
          failures: ["app_secret_required"],
        },
      },
      {
        name: "nothing is checked after the session ended",
        advance: advance(60),
        action: "tick",
        responses: [],
        expect: { requests: [], authenticated: false, failures: [] },
      },
      {
        name: "a login answered app_secret_required fails once, with a message that says what to change",
        advance: advance(10),
        action: "login",
        responses: [error(401, "app_secret_required")],
        expect: {
          login: { error: "app_secret_required", message: APP_SECRET_REQUIRED_MESSAGE },
          requests: [validateWithoutSecret],
          authenticated: false,
        },
      },
    ],
  },
  {
    name: "kill_switch_and_sign_out",
    description:
      "Online check-ins with autoRenew. A kill switch answer ends a session only when the server signed it for " +
      "this request: one whose message was changed after signing, a genuine one for an earlier request, and the " +
      "code kill_switch with no signed refusal are transient failures and the session goes on. The signed one ends " +
      "the session with the code kill_switch and the seller's message, and a login while the switch is on fails " +
      "the same way. A check-in refused with signed_out (sign out everywhere) ends the session and no renewal is " +
      "tried; the next login works. A renewal refused by the kill switch ends the session.",
    config: { onlineHeartbeat: true, heartbeatInterval: 60, autoRenew: true },
    steps: [
      {
        name: "login",
        advance: advance(0),
        action: "login",
        responses: [success(3600)],
        expect: { login: true, requests: [validate], authenticated: true },
      },
      {
        name: "a kill switch answer whose message was changed after signing ends nothing",
        advance: advance(60),
        action: "tick",
        responses: [killSwitch({ forge: "message" })],
        expect: { requests: [heartbeat], authenticated: true, failures: ["unexpected_response"], killSwitchMessage: null },
      },
      {
        name: "a genuine kill switch answer to an earlier request ends nothing",
        advance: advance(60),
        action: "tick",
        responses: [killSwitch({ forge: "nonce" })],
        expect: { requests: [heartbeat], authenticated: true, failures: ["unexpected_response"], killSwitchMessage: null },
      },
      {
        name: "the code kill_switch without a signed refusal ends nothing",
        advance: advance(60),
        action: "tick",
        responses: [error(403, "kill_switch")],
        expect: { requests: [heartbeat], authenticated: true, failures: ["unexpected_response"], killSwitchMessage: null },
      },
      {
        name: "the kill switch, signed for this request, ends the session with the seller's message",
        advance: advance(60),
        action: "tick",
        responses: [killSwitch()],
        expect: {
          requests: [heartbeat],
          authenticated: false,
          failures: ["kill_switch"],
          killSwitchMessage: KILL_SWITCH_MESSAGE,
        },
      },
      {
        name: "a login while the switch is on fails with the code and the message",
        advance: advance(10),
        action: "login",
        responses: [killSwitch()],
        expect: {
          login: { error: "kill_switch", message: KILL_SWITCH_MESSAGE },
          requests: [validate],
          authenticated: false,
          killSwitchMessage: KILL_SWITCH_MESSAGE,
        },
      },
      {
        name: "a login answered with a changed kill switch answer fails as a transient failure",
        advance: advance(10),
        action: "login",
        responses: [killSwitch({ forge: "message" })],
        expect: {
          login: { error: "unexpected_response" },
          requests: [validate],
          authenticated: false,
          killSwitchMessage: null,
        },
      },
      {
        name: "the switch is off again: login",
        advance: advance(10),
        action: "login",
        responses: [success(3600)],
        expect: { login: true, requests: [validate], authenticated: true },
      },
      {
        name: "sign out everywhere ends the session at its check-in, and no renewal is tried",
        advance: advance(60),
        action: "tick",
        responses: [refusal(401, "session_expired", "signed_out")],
        expect: { requests: [heartbeat], authenticated: false, failures: ["signed_out"], killSwitchMessage: null },
      },
      {
        name: "a login after the sign-out works",
        advance: advance(10),
        action: "login",
        responses: [success(3600)],
        expect: { login: true, requests: [validate], authenticated: true },
      },
      {
        name: "a renewal refused by the kill switch, with no message, ends the session",
        advance: advance(60),
        action: "tick",
        responses: [error(401, "session_expired"), refusal(403, "app_disabled", "kill_switch")],
        expect: { requests: [heartbeat, renew], authenticated: false, failures: ["kill_switch"], killSwitchMessage: null },
      },
    ],
  },
  {
    name: "kill_switch_in_the_default_mode",
    description:
      "Default (grace) mode with autoRenew: the kill switch lands at the session's refresh check-in. A transient " +
      "failure of that check-in is not reported in this mode, so a changed kill switch answer is neither reported " +
      "nor ends the session; the signed one ends it.",
    config: { onlineHeartbeat: false, heartbeatInterval: 60, autoRenew: true },
    steps: [
      {
        name: "login",
        advance: advance(0),
        action: "login",
        responses: [success(3600)],
        expect: { login: true, requests: [validate], authenticated: true },
      },
      {
        name: "a changed kill switch answer to the refresh check-in is not reported and ends nothing",
        advance: advance(2900),
        action: "tick",
        responses: [killSwitch({ forge: "message" })],
        expect: { requests: [heartbeat], authenticated: true, failures: [] },
      },
      {
        name: "the signed kill switch ends the session",
        advance: advance(60),
        action: "tick",
        responses: [killSwitch()],
        expect: {
          requests: [heartbeat],
          authenticated: false,
          failures: ["kill_switch"],
          killSwitchMessage: KILL_SWITCH_MESSAGE,
        },
      },
    ],
  },
];

const conventions = {
  client:
    "Configure the SDK with app.appId, app.appSecret, publicKey, an API base URL pointing at the fake server " +
    "(plain http on 127.0.0.1), the scenario's config (heartbeatInterval in seconds, onlineHeartbeat, autoRenew), no " +
    "ttlSeconds, no exit on failure, and a failure callback that records the code of each failure it receives. When " +
    "the scenario's config has withoutAppSecret: true, give the SDK no app secret instead (left out, null or the " +
    "empty string, whichever the SDK takes). Each scenario starts with a new client and a new server. Log in with " +
    "app.licenseKey.",
  clocks:
    "The SDK reads its wall clock and its monotonic clock (seconds) through a test hook. They start at " +
    "clockStart.wall and clockStart.monotonic, and the server's clock at clockStart.wall. Before a step's action, " +
    "add advance.wall to the SDK's wall clock, advance.monotonic to its monotonic clock and advance.server to the " +
    "server's clock. A negative wall advance is the user setting the clock back; a wall advance with no monotonic " +
    "advance is a machine asleep.",
  actions:
    "login: call the SDK's login with app.licenseKey and wait for it. tick: run one background check synchronously " +
    "(the code the SDK's timer runs) and wait for it to finish; the timer itself must not fire during the scenario. " +
    "none: nothing. A harness may shorten the SDK's retry delays through a test hook.",
  server:
    "Serves POST /auth/validate, /auth/heartbeat and /auth/renew. Each request is recorded (path and JSON body) and " +
    "answered with the next entry of the current step's responses; with none left it answers 500 " +
    "{status:'failed',error:'system_error'} and the step fails. Entries left over at the end of a step fail it too.",
  responses: {
    success:
      "HTTP 200 {status:'success', payload, signature, keyId}. payload is standard base64 (with padding) of the JSON " +
      "of {sessionToken, timestamp, expiresIn, sessionExpiresAt, nonce, requestId, hwid, licenseKey, " +
      "licenseExpiresAt: null, maxHwidSlots: 1, hwidCount: 1}, plus updatesUntil, appVariables and " +
      "licenseVariables when the entry lists them. timestamp: the server clock as ISO 8601 UTC with milliseconds (2030-03-17T17:46:40.000Z). " +
      "expiresIn: server clock + lifetimeSeconds, Unix seconds. sessionExpiresAt: expiresIn as ISO 8601. nonce and " +
      "hwid: the request's. licenseKey: app.licenseKey. requestId: any unique string. sessionToken: base64url without " +
      "padding of the JSON {appId, licenseKey, hwid, exp: expiresIn, n}, where n counts the scenario's success " +
      "responses from 1, followed by '.scenario'. signature: standard base64 of the Ed25519 signature, made with the " +
      "key whose seed is signingSeed, over the UTF-8 bytes of the payload string. keyId: keyId.",
    error: "HTTP <status> with the JSON body {status:'failed', error:<error>}.",
    refusal:
      "A refusal the server signed. HTTP <status> with the JSON body {status:'failed', error:<error>, payload, " +
      "signature, keyId}. payload is standard base64 (with padding) of the JSON of {status:'failed', " +
      "error:<signedError>, sessionToken, message, appId, licenseKey, hwid, nonce, timestamp, requestId}, in that " +
      "order. sessionToken: always the empty string; the server sends it for SDKs before 3.2.0 and no SDK reads it. " +
      "message: the entry's message; the member is left out when the entry has none. appId: app.appId. licenseKey: " +
      "app.licenseKey. hwid and nonce: the request's. timestamp, requestId, signature and keyId as in a success. " +
      "When the entry has forge: 'message', sign that payload, then send in its place the payload of the same JSON " +
      "with the message 'Install the update from attacker.example.', with the signature of the original. When it " +
      "has forge: 'nonce', the payload's nonce is '0123456789abcdeffedcba9876543210' in place of the request's, " +
      "and it is signed correctly. A refusal does not count as a success response.",
    drop: "Read the whole request, then close the connection without sending any response.",
  },
  expect: {
    requests:
      "Exactly these requests, in this order, during the step. path must match. Every key in fields must be in the " +
      "JSON body with the value described; no key in absent may be in it; other keys are not checked. $appId, " +
      "$appSecret, $licenseKey: the app values. $hwid: the hwid the SDK sent in the scenario's first request (every " +
      "later $hwid equals it). $nonce: a string of 8 to 128 characters that no earlier request of the scenario " +
      "carried, a dropped one included. $token: the sessionToken of the last success response the server sent before " +
      "this request. $hwidSource: one of machine-id, legacy and override, and the same word in every request of the " +
      "scenario that carries it.",
    login:
      "On login steps: true when login succeeded, or {error: code} when it failed with that code (taken from the " +
      "returned error, the failure callback or the SDK's last-failure accessor, whichever the SDK uses). When the " +
      "object also has message: the text of that failure as the SDK reports it (the error's message) contains " +
      "this text, unchanged.",
    authenticated: "isAuthenticated() after the action.",
    appVariables:
      "When present: the SDK's app variables after the action. null means none (null, nil, None or an empty map). " +
      "All values are strings.",
    licenseVariables: "As appVariables, for the license variables.",
    updatesUntil:
      "When present: what the SDK reports as the end of the license's update window after the action (its " +
      "getUpdatesUntil accessor, or the updatesUntil of its session data). null means it reports none.",
    failures:
      "On tick and none steps: the codes the failure callback received during the step, in order (the server's " +
      "error code, or the SDK's own code such as session_expired).",
    killSwitchMessage:
      "When present: the kill switch message of the failure the step reported, as the SDK exposes it on that " +
      "failure (the last one the failure callback received; on a login step, the login's failure). null means that " +
      "failure carries none (null, nil, None or an empty string).",
  },
};

const output = {
  description:
    "Cross-SDK behavioural scenarios for sessions: login, background checks, check-ins without variables, lost " +
    "responses, the clocks, renewal, the update window, a client without an app secret, and the signed refusals " +
    "of the kill switch and of sign out everywhere. Generated by " +
    "generate_session_scenario_vectors.mjs in the Node SDK; copy unmodified into every SDK repo.",
  version: 2,
  algorithm: "ed25519",
  signingSeed: SEED.toString("base64"),
  publicKey: publicKeyFromSeed(SEED).toString("base64"),
  keyId: "scenario-signing-key",
  app: { appId: "scenario-app", appSecret: "scenario-app-secret", licenseKey: "SCEN-ARIO-0001-KEYS" },
  clockStart: { wall: 1900000000, monotonic: 1000 },
  conventions,
  scenarios,
};

const here = path.dirname(fileURLToPath(import.meta.url));
await writeFile(path.join(here, "session_scenario_vectors.json"), `${JSON.stringify(output, null, 2)}\n`);
console.log("Wrote session_scenario_vectors.json");
