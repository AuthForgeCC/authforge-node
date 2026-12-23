import assert from "node:assert/strict";
import dns from "node:dns";
import test from "node:test";
import { createHash, createPrivateKey, generateKeyPairSync, sign as signEd25519 } from "node:crypto";
import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { inspect } from "node:util";

import {
  AuthForgeClient,
  AuthForgeError,
  definitiveErrorCodes,
  formatActivationRequest,
  hwidFromMachineId,
  hwidReportFields,
  hwidReportWords,
  isTransientError,
  knownServerErrors,
  normalizeMachineId,
  parseIoregPlatformUuid,
  parseLicenseFile,
  parseRegQueryMachineGuid,
  transientErrorCodes,
  verifyLicenseFile,
  verifyPayloadSignatureEd25519,
  defaultMessageStatePath,
} from "./authforge.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));

async function readVectors() {
  const raw = await readFile(path.join(here, "test_vectors.json"), "utf8");
  return JSON.parse(raw);
}

test("ed25519 vectors verify expected signatures", async () => {
  const vectors = await readVectors();
  for (const vectorCase of vectors.cases) {
    const valid = verifyPayloadSignatureEd25519(
      vectorCase.payload,
      vectorCase.signature,
      vectors.publicKey,
    );
    assert.equal(valid, vectorCase.shouldVerify);
  }
});

test("client constructor requires public key", () => {
  assert.throws(() => {
    // @ts-expect-error constructor hard break
    new AuthForgeClient("app-id", "app-secret");
  });
});

test("default policy is grace period: onlineHeartbeat false, heartbeatMode LOCAL", () => {
  const client = new AuthForgeClient({
    appId: "app-id",
    appSecret: "app-secret",
    publicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    onFailure: () => {},
  });
  assert.equal(client.onlineHeartbeat, false);
  assert.equal(client.heartbeatMode, "LOCAL");
});

test("legacy heartbeatMode SERVER maps to onlineHeartbeat true", () => {
  const client = new AuthForgeClient({
    appId: "app-id",
    appSecret: "app-secret",
    publicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    heartbeatMode: "SERVER",
    onFailure: () => {},
  });
  assert.equal(client.onlineHeartbeat, true);
  assert.equal(client.heartbeatMode, "SERVER");
});

test("legacy heartbeatMode LOCAL maps to onlineHeartbeat false", () => {
  const client = new AuthForgeClient({
    appId: "app-id",
    appSecret: "app-secret",
    publicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    heartbeatMode: "LOCAL",
    onFailure: () => {},
  });
  assert.equal(client.onlineHeartbeat, false);
  assert.equal(client.heartbeatMode, "LOCAL");
});

test("onlineHeartbeat: true enables online check-ins without heartbeatMode", () => {
  const client = new AuthForgeClient({
    appId: "app-id",
    appSecret: "app-secret",
    publicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    onlineHeartbeat: true,
    onFailure: () => {},
  });
  assert.equal(client.onlineHeartbeat, true);
  assert.equal(client.heartbeatMode, "SERVER");
});

test("invalid heartbeatMode still throws", () => {
  assert.throws(
    () => {
      new AuthForgeClient({
        appId: "app-id",
        appSecret: "app-secret",
        publicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        heartbeatMode: "SOMETIMES",
        onFailure: () => {},
      });
    },
    { message: "heartbeatMode must be LOCAL or SERVER" },
  );
});

test("legacy positional heartbeatMode still works and emits a deprecation warning", async () => {
  const warnings = [];
  const onWarning = (warning) => warnings.push(warning);
  process.on("warning", onWarning);
  try {
    const client = new AuthForgeClient(
      "app-id",
      "app-secret",
      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      "server",
      900,
      undefined,
      () => {},
    );
    assert.equal(client.onlineHeartbeat, true);
    assert.equal(client.heartbeatMode, "SERVER");
    // Warnings are delivered asynchronously on the next tick.
    await new Promise((resolve) => setImmediate(resolve));
    const deprecation = warnings.find((warning) => warning.name === "DeprecationWarning");
    assert.ok(deprecation);
    assert.match(deprecation.message, /onlineHeartbeat: true/);
  } finally {
    process.off("warning", onWarning);
  }
});

test("grace period check verifies stored signature with public key", async () => {
  const vectors = await readVectors();
  const validateCase = vectors.cases.find((item) => item.id === "validate_success");
  assert.ok(validateCase);

  const client = new AuthForgeClient(
    "app-id",
    "app-secret",
    vectors.publicKey,
    undefined,
    900,
    undefined,
    () => {},
  );
  client._rawPayloadB64 = validateCase.payload;
  client._signature = validateCase.signature;
  client._sessionExpiresIn = Math.floor(Date.now() / 1000) + 60;
  client._gracePeriodCheck();
});

test("grace period check fails after the session TTL expires", async () => {
  const vectors = await readVectors();
  const validateCase = vectors.cases.find((item) => item.id === "validate_success");
  assert.ok(validateCase);

  const client = new AuthForgeClient(
    "app-id",
    "app-secret",
    vectors.publicKey,
    undefined,
    900,
    undefined,
    () => {},
  );
  client._rawPayloadB64 = validateCase.payload;
  client._signature = validateCase.signature;
  client._sessionExpiresIn = Math.floor(Date.now() / 1000) - 1;
  assert.throws(() => client._gracePeriodCheck(), { message: "session_expired" });
});

test("validateLicense verifies response without heartbeat or session mutation", async () => {
  const vectors = await readVectors();
  const validateCase = vectors.cases.find((item) => item.id === "validate_success");
  assert.ok(validateCase);

  const client = new AuthForgeClient(
    "app-id",
    "app-secret",
    vectors.publicKey,
    undefined,
    900,
    undefined,
    () => {},
  );
  client._generateNonce = () => "nonce-validate-001";
  client._postJson = async (path, body) => {
    assert.equal(path, "/auth/validate");
    assert.equal(body.nonce, "nonce-validate-001");
    return {
      status: "ok",
      payload: validateCase.payload,
      signature: validateCase.signature,
      keyId: "signing-key-1",
    };
  };

  const result = await client.validateLicense("license-key");
  assert.equal(result.valid, true);
  assert.equal(client._heartbeatStarted, false);
  assert.equal(client._heartbeatTimer, null);
  assert.equal(client.isAuthenticated(), false);
  assert.equal(result.sessionToken, "session.validate.token");
  assert.deepEqual(result.appVariables, { tier: "pro" });
});

test("verifyPayloadSignatureEd25519 accepts an array of trusted keys", async () => {
  const vectors = await readVectors();
  const validateCase = vectors.cases.find((item) => item.id === "validate_success");
  assert.ok(validateCase);
  // Bogus key first, real key second — verification must succeed by trying
  // each entry instead of bailing on the first miss.
  const decoyKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
  const valid = verifyPayloadSignatureEd25519(
    validateCase.payload,
    validateCase.signature,
    [decoyKey, vectors.publicKey],
  );
  assert.equal(valid, true);
});

test("verifyPayloadSignatureEd25519 also accepts comma-separated env-var form", async () => {
  const vectors = await readVectors();
  const validateCase = vectors.cases.find((item) => item.id === "validate_success");
  const decoyKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
  const combined = `${decoyKey},${vectors.publicKey}`;
  const valid = verifyPayloadSignatureEd25519(
    validateCase.payload,
    validateCase.signature,
    combined,
  );
  assert.equal(valid, true);
});

test("client constructor accepts an array of public keys (rotation set)", async () => {
  const vectors = await readVectors();
  const validateCase = vectors.cases.find((item) => item.id === "validate_success");
  const decoyKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
  const client = new AuthForgeClient(
    "app-id",
    "app-secret",
    [decoyKey, vectors.publicKey],
    undefined,
    900,
    undefined,
    () => {},
  );
  assert.deepEqual(client.publicKeys, [decoyKey, vectors.publicKey]);
  assert.equal(client.publicKey, decoyKey);
  // Grace period verification must still succeed because the *second* key
  // in the trust list matches the signature.
  client._rawPayloadB64 = validateCase.payload;
  client._signature = validateCase.signature;
  client._sessionExpiresIn = Math.floor(Date.now() / 1000) + 60;
  client._gracePeriodCheck();
});

test("validateLicense returns structured failure without starting heartbeat", async () => {
  const vectors = await readVectors();
  const client = new AuthForgeClient(
    "app-id",
    "app-secret",
    vectors.publicKey,
    undefined,
    900,
    undefined,
    () => {},
  );
  client._postJson = async () => ({
    status: "invalid_key",
    error: "invalid_key",
  });

  const result = await client.validateLicense("bad-key");
  assert.equal(result.valid, false);
  assert.equal(result.code, "invalid_key");
  assert.equal(client._heartbeatStarted, false);
});

test("validateLicense reports network_error and timeout as the code, and what happened in the message", async () => {
  const dnsFailure = Object.assign(new Error("getaddrinfo ENOTFOUND auth.authforge.invalid"), { code: "ENOTFOUND" });
  const cases = [
    // A closed local port, a server that never answers, and a DNS failure
    // (made in the socket layer, so no lookup leaves the machine).
    ["network_error", { apiBaseUrl: "http://127.0.0.1:9" }],
    ["timeout", { hanging: true }],
    ["network_error", { apiBaseUrl: "http://localhost:9", lookup: (_host, _options, done) => done(dnsFailure) }],
  ];
  const run = async (code, apiBaseUrl) => {
    const { client, failures, sleeps } = await onlineClient(apiBaseUrl);
    client.logout();
    client.requestTimeout = 1;
    const result = await client.validateLicense("license-key");
    assert.equal(result.valid, false);
    assert.equal(result.code, code);
    assertTransient(result.error, code);
    assert.match(result.error.message, /^url_error: ./);
    assert.deepEqual(sleeps, [2], "one network retry");
    assert.deepEqual(failures, [], "validateLicense never calls onFailure");
  };
  for (const [code, { apiBaseUrl, hanging, lookup }] of cases) {
    if (hanging) {
      await withServer(() => null, (url) => run(code, url));
      continue;
    }
    const realLookup = dns.lookup;
    if (lookup) {
      dns.lookup = lookup;
    }
    try {
      await run(code, apiBaseUrl);
    } finally {
      dns.lookup = realLookup;
    }
  }
});

test("validateLicense keeps the SDK's own codes, and a message that is not a code is unknown_error", async () => {
  const { client } = await onlineClient("http://127.0.0.1:9");
  client.logout();
  for (const [message, code] of [
    ["nonce_mismatch", "nonce_mismatch"],
    ["missing_sessionToken", "missing_sessionToken"],
    ["invalid_json_response", "invalid_json_response"],
    ["Cannot read properties of undefined", "unknown_error"],
  ]) {
    client._postJson = async () => {
      throw new Error(message);
    };
    const result = await client.validateLicense("license-key");
    assert.equal(result.code, code);
    assert.equal(result.error.message, message);
  }
});

// ---------------------------------------------------------------------------
// Online check-in failures (`/auth/heartbeat`)
// ---------------------------------------------------------------------------

/**
 * Local HTTP server answering each request with `respond(req)` -> [status, body]
 * (or a promise of it). `null` never answers (timeout case).
 */
async function withServer(respond, fn) {
  let requests = 0;
  const server = http.createServer((req, res) => {
    requests += 1;
    req.resume();
    req.on("end", async () => {
      const reply = await respond(req);
      if (reply === null) return;
      const [status, body] = reply;
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(typeof body === "string" ? body : JSON.stringify(body));
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    return await fn(`http://127.0.0.1:${server.address().port}`, () => requests);
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
}

async function onlineClient(apiBaseUrl, overrides = {}) {
  const vectors = await readVectors();
  const validateCase = vectors.cases.find((item) => item.id === "validate_success");
  const failures = [];
  const sleeps = [];
  const client = new AuthForgeClient({
    appId: "app-id",
    appSecret: "app-secret",
    publicKey: vectors.publicKey,
    onlineHeartbeat: true,
    heartbeatInterval: 3600,
    apiBaseUrl,
    onFailure: (reason, error) => failures.push({ reason, error, authenticated: client.isAuthenticated() }),
    ...overrides,
  });
  client._sleep = async (seconds) => {
    sleeps.push(seconds);
  };
  client._licenseKey = "license-key";
  client._sessionToken = "session.validate.token";
  client._sessionKind = "online";
  client._sessionExpiresIn = Math.floor(Date.now() / 1000) + 3600;
  client._rawPayloadB64 = validateCase.payload;
  client._signature = validateCase.signature;
  client._sessionData = { tier: "pro" };
  client._authenticated = true;
  return { client, failures, sleeps, vectors };
}

/** Run one tick with the interval timer armed; always clears the timer afterwards. */
async function tickWithTimer(client, fn) {
  client._startHeartbeatOnce();
  assert.notEqual(client._heartbeatTimer, null);
  try {
    await client._heartbeatTick();
    await fn();
  } finally {
    client.logout();
  }
}

function onlyFailure(failures) {
  assert.equal(failures.length, 1, JSON.stringify(failures.map((f) => [f.reason, f.error?.code])));
  const [{ reason, error }] = failures;
  assert.equal(reason, "heartbeat_failed");
  assert.ok(error instanceof AuthForgeError);
  return failures[0];
}

function assertInvalidated(client) {
  assert.equal(client.isAuthenticated(), false);
  assert.equal(client.getSessionKind(), null);
  assert.equal(client.getSessionData(), null);
  assert.equal(client._rawPayloadB64, null);
  assert.equal(client._heartbeatStarted, false);
  assert.equal(client._heartbeatTimer, null);
  assert.throws(() => client._gracePeriodCheck(), { message: "missing_local_verification_state" });
}

function assertKept(client) {
  assert.equal(client.isAuthenticated(), true);
  assert.equal(client._sessionToken, "session.validate.token");
  assert.equal(client._heartbeatStarted, true);
  assert.notEqual(client._heartbeatTimer, null);
}

function assertTransient(error, code) {
  assert.equal(error.code, code);
  assert.equal(error.transient, true);
  assert.equal(error.fatal, false);
  assert.equal(isTransientError(error), true);
}

const DEFINITIVE_HEARTBEAT_CODES = [
  ["revoked", 410],
  ["expired", 410],
  ["hwid_mismatch", 403],
  ["blocked", 403],
  ["app_disabled", 403],
  ["session_expired", 401],
  ["invalid_app", 401],
  ["malformed_request", 400],
];

for (const [code, errorStatus] of DEFINITIVE_HEARTBEAT_CODES) {
  for (const status of [errorStatus, 200]) {
    test(`heartbeat ${code} (HTTP ${status}) is definitive and drops the session before onFailure`, async () => {
      await withServer(
        () => [status, { status: "failed", error: code }],
        async (apiBaseUrl, requests) => {
          const { client, failures, sleeps } = await onlineClient(apiBaseUrl);
          await tickWithTimer(client, () => {
            const failure = onlyFailure(failures);
            assert.equal(failure.error.code, code);
            assert.equal(failure.error.message, code);
            assert.equal(failure.error.fatal, true);
            assert.equal(failure.error.transient, false);
            assert.equal(isTransientError(failure.error), false);
            assert.equal(failure.authenticated, false, "session is cleared before onFailure runs");
            // session_expired renews first (autoRenew), and this server
            // refuses the renewal with the same code; nothing is retried.
            assert.equal(requests(), code === "session_expired" ? 2 : 1, "definitive codes are not retried");
            assert.deepEqual(sleeps, []);
            assertInvalidated(client);
          });
        },
      );
    });
  }
}

test("with autoRenew off, a check-in answered session_expired ends the session without a renewal", async () => {
  await withServer(
    () => [401, { status: "failed", error: "session_expired" }],
    async (apiBaseUrl, requests) => {
      const { client, failures } = await onlineClient(apiBaseUrl, { autoRenew: false });
      await tickWithTimer(client, () => {
        assert.equal(onlyFailure(failures).error.code, "session_expired");
        assert.equal(requests(), 1);
        assertInvalidated(client);
      });
    },
  );
});

test("heartbeat signature_mismatch (tampered success response) is definitive", async () => {
  const vectors = await readVectors();
  const heartbeatCase = vectors.cases.find((item) => item.id === "heartbeat_success");
  const wrongKeyCase = vectors.cases.find((item) => item.id === "wrong_app_key");
  await withServer(
    () => [200, { status: "ok", payload: heartbeatCase.payload, signature: wrongKeyCase.signature }],
    async (apiBaseUrl, requests) => {
      const { client, failures } = await onlineClient(apiBaseUrl);
      client._generateNonce = () => "nonce-heartbeat-001";
      await tickWithTimer(client, () => {
        const { error, authenticated } = onlyFailure(failures);
        assert.equal(error.code, "signature_mismatch");
        assert.equal(error.fatal, true);
        assert.equal(authenticated, false);
        assert.equal(requests(), 1);
        assertInvalidated(client);
      });
    },
  );
});

const TRANSIENT_HEARTBEAT_CODES = [
  ["rate_limited", 429, 3, [2, 5]],
  ["system_error", 500, 1, []],
  ["server_error", 503, 1, []],
  ["no_credits", 429, 1, []],
  ["demo_quota_exceeded", 429, 1, []],
  ["app_burn_cap_reached", 429, 1, []],
  ["bad_request", 400, 1, []],
  ["invalid_key", 401, 1, []],
  ["some_future_code", 400, 1, []],
];

for (const [code, status, expectedRequests, expectedSleeps] of TRANSIENT_HEARTBEAT_CODES) {
  test(`heartbeat ${code} (HTTP ${status}) is transient and keeps the session`, async () => {
    await withServer(
      () => [status, { status: "failed", error: code }],
      async (apiBaseUrl, requests) => {
        const { client, failures, sleeps } = await onlineClient(apiBaseUrl);
        await tickWithTimer(client, () => {
          const failure = onlyFailure(failures);
          assertTransient(failure.error, code);
          assert.equal(failure.error.message, code);
          assert.equal(failure.authenticated, true);
          assert.equal(requests(), expectedRequests);
          assert.deepEqual(sleeps, expectedSleeps);
          assertKept(client);
        });
      },
    );
  });
}

for (const [status, body, code] of [
  [403, "<html>forbidden</html>", "http_error_403"],
  [500, "<html>internal error</html>", "http_error_500"],
  [502, "<html>bad gateway</html>", "http_error_502"],
  [500, "", "http_error_500"],
  [200, "", "invalid_json_response"],
  [200, "[1,2]", "response_not_json_object"],
  [200, '"revoked"', "response_not_json_object"],
  [403, "[]", "http_error_403"],
]) {
  test(`heartbeat HTTP ${status} body ${JSON.stringify(body)} is transient ${code}`, async () => {
    await withServer(
      () => [status, body],
      async (apiBaseUrl, requests) => {
        const { client, failures } = await onlineClient(apiBaseUrl);
        await tickWithTimer(client, () => {
          assertTransient(onlyFailure(failures).error, code);
          assert.equal(requests(), 1);
          assertKept(client);
        });
      },
    );
  });
}

for (const [status, body, expectedMessage] of [
  [403, { error: "revoked" }, /status=null error="revoked"/],
  [200, { error: "revoked" }, /status=null error="revoked"/],
  [403, { status: "revoked" }, /status="revoked" error=null/],
  [410, { status: "failed" }, /status="failed" error=null/],
  [403, { status: "failed", error: "" }, /status="failed" error=""/],
  [403, { status: "failed", error: 42 }, /status="failed" error=42/],
]) {
  test(`heartbeat malformed failure body ${JSON.stringify(body)} (HTTP ${status}) is transient unexpected_response`, async () => {
    await withServer(
      () => [status, body],
      async (apiBaseUrl, requests) => {
        const { client, failures } = await onlineClient(apiBaseUrl);
        await tickWithTimer(client, () => {
          const { error } = onlyFailure(failures);
          assertTransient(error, "unexpected_response");
          assert.match(error.message, /^unexpected_response: /);
          assert.match(error.message, expectedMessage);
          assert.equal(requests(), 1);
          assertKept(client);
        });
      },
    );
  });
}

test("heartbeat network error is transient and reported once", async () => {
  const { client, failures, sleeps } = await onlineClient("http://127.0.0.1:9");
  await tickWithTimer(client, () => {
    const { error } = onlyFailure(failures);
    assertTransient(error, "network_error");
    assert.match(error.message, /^url_error: /);
    assert.deepEqual(sleeps, [2]);
    assertKept(client);
  });
});

test("heartbeat timeout is transient and reported once", async () => {
  await withServer(
    () => null,
    async (apiBaseUrl, requests) => {
      const { client, failures } = await onlineClient(apiBaseUrl, { requestTimeout: 0.2 });
      await tickWithTimer(client, () => {
        assertTransient(onlyFailure(failures).error, "timeout");
        assert.equal(requests(), 2, "one network retry");
        assertKept(client);
      });
    },
  );
});

test("transient heartbeat failure after the session TTL becomes definitive session_expired", async () => {
  await withServer(
    () => [503, { status: "failed", error: "system_error" }],
    async (apiBaseUrl) => {
      const { client, failures } = await onlineClient(apiBaseUrl);
      client._sessionExpiresIn = Math.floor(Date.now() / 1000) - 1;
      await tickWithTimer(client, () => {
        const { error, authenticated } = onlyFailure(failures);
        assert.equal(error.code, "session_expired");
        assert.equal(error.fatal, true);
        assert.equal(error.cause.code, "system_error");
        assert.equal(authenticated, false);
        assertInvalidated(client);
      });
    },
  );
});

test("heartbeat success after a transient failure refreshes the session", async () => {
  let calls = 0;
  const vectors = await readVectors();
  const heartbeatCase = vectors.cases.find((item) => item.id === "heartbeat_success");
  await withServer(
    () => {
      calls += 1;
      return calls <= 1
        ? [503, { status: "failed", error: "system_error" }]
        : [200, { status: "ok", payload: heartbeatCase.payload, signature: heartbeatCase.signature }];
    },
    async (apiBaseUrl) => {
      const { client, failures } = await onlineClient(apiBaseUrl);
      client._generateNonce = () => "nonce-heartbeat-001";
      await tickWithTimer(client, async () => {
        assertTransient(onlyFailure(failures).error, "system_error");
        assertKept(client);
        await client._heartbeatTick();
        assert.equal(failures.length, 1);
        assert.equal(client.isAuthenticated(), true);
        assert.equal(client._sessionToken, "session.heartbeat.token");
        assert.equal(client._sessionExpiresIn, 1900000300);
        assert.notEqual(client._heartbeatTimer, null);
      });
    },
  );
});

test("with autoRenew off, grace period expiry is definitive session_expired and drops the session", async () => {
  const { client, failures } = await onlineClient("http://127.0.0.1:9", { onlineHeartbeat: false, autoRenew: false });
  client._sessionExpiresIn = Math.floor(Date.now() / 1000) - 1;
  client._postJson = async () => {
    throw new Error("grace period must not use the network");
  };
  await tickWithTimer(client, () => {
    const { error, authenticated } = onlyFailure(failures);
    assert.equal(error.code, "session_expired");
    assert.equal(error.fatal, true);
    assert.equal(authenticated, false);
    assertInvalidated(client);
  });
});

test("without onFailure, a transient heartbeat failure warns on stderr and keeps checking in", async (t) => {
  const warn = t.mock.method(console, "warn", () => {});
  const exit = t.mock.method(process, "exit", () => {});
  await withServer(
    () => [503, { status: "failed", error: "system_error" }],
    async (apiBaseUrl) => {
      const { client } = await onlineClient(apiBaseUrl, { onFailure: null });
      await tickWithTimer(client, () => {
        assert.equal(exit.mock.callCount(), 0);
        assert.deepEqual(
          warn.mock.calls.map((call) => call.arguments),
          [["AuthForge: background check failed (system_error); retrying next interval"]],
        );
        assertKept(client);
      });
    },
  );
});

for (const [label, reply, expiresOffset, code] of [
  ["revoked", [410, { status: "failed", error: "revoked" }], 3600, "revoked"],
  ["TTL-promoted session_expired", [503, { status: "failed", error: "system_error" }], -1, "session_expired"],
]) {
  test(`without onFailure, a definitive heartbeat failure (${label}) ends the session and says so on stderr, without exiting`, async (t) => {
    const warn = t.mock.method(console, "warn", () => {});
    const exit = t.mock.method(process, "exit", () => {});
    await withServer(
      () => reply,
      async (apiBaseUrl) => {
        const { client } = await onlineClient(apiBaseUrl, { onFailure: null });
        client._sessionExpiresIn = Math.floor(Date.now() / 1000) + expiresOffset;
        await tickWithTimer(client, () => {
          assert.equal(exit.mock.callCount(), 0);
          assert.deepEqual(
            warn.mock.calls.map((call) => call.arguments),
            [[`AuthForge: session ended (${code})`]],
          );
          assertInvalidated(client);
          const last = client.getLastFailure();
          assert.equal(last.reason, "heartbeat_failed");
          assert.equal(last.code, code);
          assert.ok(last.error instanceof AuthForgeError);
        });
      },
    );
  });

  test(`with exitOnFailure and no onFailure, a definitive heartbeat failure (${label}) exits as 2.0.1 did`, async (t) => {
    const warn = t.mock.method(console, "warn", () => {});
    const exit = t.mock.method(process, "exit", () => {});
    await withServer(
      () => reply,
      async (apiBaseUrl) => {
        const { client } = await onlineClient(apiBaseUrl, { onFailure: null, exitOnFailure: true });
        client._sessionExpiresIn = Math.floor(Date.now() / 1000) + expiresOffset;
        await tickWithTimer(client, () => {
          assert.deepEqual(
            exit.mock.calls.map((call) => call.arguments),
            [[1]],
          );
          assert.equal(warn.mock.callCount(), 0);
          assertInvalidated(client);
          assert.equal(client.getLastFailure().code, code);
        });
      },
    );
  });
}

test("with exitOnFailure and no onFailure, a transient heartbeat failure only warns, as 2.0.1 did", async (t) => {
  const warn = t.mock.method(console, "warn", () => {});
  const exit = t.mock.method(process, "exit", () => {});
  await withServer(
    () => [503, { status: "failed", error: "system_error" }],
    async (apiBaseUrl) => {
      const { client } = await onlineClient(apiBaseUrl, { onFailure: null, exitOnFailure: true });
      await tickWithTimer(client, () => {
        assert.equal(exit.mock.callCount(), 0);
        assert.deepEqual(
          warn.mock.calls.map((call) => call.arguments),
          [["AuthForge: background check failed (system_error); retrying next interval"]],
        );
        assertKept(client);
      });
    },
  );
});

test("without onFailure, a failed login returns false and the reason is in getLastFailure(), without exiting", async (t) => {
  const exit = t.mock.method(process, "exit", () => {});
  const warn = t.mock.method(console, "warn", () => {});
  await withServer(
    () => [401, { status: "failed", error: "invalid_key" }],
    async (apiBaseUrl) => {
      const { client } = await onlineClient(apiBaseUrl, { onFailure: null });
      client.logout();
      assert.equal(await client.login("license-key"), false);
      assert.equal(exit.mock.callCount(), 0);
      assert.equal(warn.mock.callCount(), 0, "nothing on stderr: the caller has the return value");
      const last = client.getLastFailure();
      assert.equal(last.reason, "login_failed");
      assert.equal(last.code, "invalid_key");
      assert.ok(last.error instanceof AuthForgeError);
    },
  );
});

test("with exitOnFailure and no onFailure, a failed login exits as 2.0.1 did", async (t) => {
  const exit = t.mock.method(process, "exit", () => {});
  await withServer(
    () => [401, { status: "failed", error: "invalid_key" }],
    async (apiBaseUrl) => {
      const { client } = await onlineClient(apiBaseUrl, { onFailure: null, exitOnFailure: true });
      client.logout();
      assert.equal(await client.login("license-key"), false);
      assert.deepEqual(
        exit.mock.calls.map((call) => call.arguments),
        [[1]],
      );
    },
  );
});

for (const exitOnFailure of [false, true]) {
  test(`an onFailure that throws is ${exitOnFailure ? "followed by an exit with exitOnFailure" : "dropped without exitOnFailure"}`, async (t) => {
    const exit = t.mock.method(process, "exit", () => {});
    await withServer(
      () => [401, { status: "failed", error: "invalid_key" }],
      async (apiBaseUrl) => {
        const { client } = await onlineClient(apiBaseUrl, {
          exitOnFailure,
          onFailure: () => {
            throw new Error("callback bug");
          },
        });
        client.logout();
        assert.equal(await client.login("license-key"), false);
        assert.equal(exit.mock.callCount(), exitOnFailure ? 1 : 0);
        assert.equal(client.getLastFailure().code, "invalid_key");
      },
    );
  });
}

test("getLastFailure() is cleared by a successful login, not by logout()", async () => {
  const vectors = await readVectors();
  const validateCase = vectors.cases.find((item) => item.id === "validate_success");
  let accept = false;
  await withServer(
    () =>
      accept
        ? [200, { status: "ok", payload: validateCase.payload, signature: validateCase.signature }]
        : [410, { status: "failed", error: "revoked" }],
    async (apiBaseUrl) => {
      const { client } = await onlineClient(apiBaseUrl);
      client.logout();
      assert.equal(client.getLastFailure(), null);
      assert.equal(await client.login("license-key"), false);
      assert.equal(client.getLastFailure().code, "revoked");
      client.logout();
      assert.equal(client.getLastFailure().code, "revoked");
      // A copy: changing it does not change the client's record.
      client.getLastFailure().code = "changed";
      assert.equal(client.getLastFailure().code, "revoked");
      accept = true;
      client._generateNonce = () => "nonce-validate-001";
      assert.equal(await client.login("license-key"), true);
      assert.equal(client.getLastFailure(), null);
      client.logout();
    },
  );
});

test("login network error is reported once, as login_failed", async () => {
  // Closed port: connection refused on both attempts.
  const { client, failures, sleeps } = await onlineClient("http://127.0.0.1:9");
  client.logout();
  assert.equal(await client.login("license-key"), false);
  assert.deepEqual(
    failures.map((f) => [f.reason, f.error?.code]),
    [["login_failed", "network_error"]],
  );
  assertTransient(failures[0].error, "network_error");
  assert.match(failures[0].error.message, /^url_error: /);
  assert.deepEqual(sleeps, [2], "one network retry");
  assert.equal(client.isAuthenticated(), false);
});

test("login timeout is reported once, as login_failed", async () => {
  await withServer(
    () => null,
    async (apiBaseUrl, requests) => {
      const { client, failures } = await onlineClient(apiBaseUrl, { requestTimeout: 0.2 });
      client.logout();
      assert.equal(await client.login("license-key"), false);
      assert.deepEqual(
        failures.map((f) => [f.reason, f.error?.code]),
        [["login_failed", "timeout"]],
      );
      assert.equal(requests(), 2, "one network retry");
    },
  );
});

test("without onFailure, a login network error is in getLastFailure() and does not exit", async (t) => {
  const exit = t.mock.method(process, "exit", () => {});
  const { client } = await onlineClient("http://127.0.0.1:9", { onFailure: null });
  client.logout();
  assert.equal(await client.login("license-key"), false);
  assert.equal(exit.mock.callCount(), 0);
  assert.deepEqual(
    [client.getLastFailure().reason, client.getLastFailure().code],
    ["login_failed", "network_error"],
  );
});

test("with exitOnFailure and no onFailure, a login network error exits once", async (t) => {
  const exit = t.mock.method(process, "exit", () => {});
  const { client } = await onlineClient("http://127.0.0.1:9", { onFailure: null, exitOnFailure: true });
  client.logout();
  assert.equal(await client.login("license-key"), false);
  assert.deepEqual(
    exit.mock.calls.map((call) => call.arguments),
    [[1]],
  );
});

for (const [label, prepare] of [
  ["session-token", () => {}],
  ["license-key", (client) => {
    client._sessionToken = null;
  }],
]) {
  for (const withCallback of [true, false]) {
    test(`selfBan (${label}) network error rejects once, never onFailure or exit${withCallback ? "" : ", even without onFailure"}`, async (t) => {
      const exit = t.mock.method(process, "exit", () => {});
      // Closed port: connection refused on both attempts.
      const { client, failures, sleeps } = await onlineClient(
        "http://127.0.0.1:9",
        withCallback ? {} : { onFailure: null },
      );
      prepare(client);
      await assert.rejects(client.selfBan(), (error) => {
        assert.ok(error instanceof AuthForgeError);
        assertTransient(error, "network_error");
        assert.match(error.message, /^url_error: /);
        return true;
      });
      assert.deepEqual(sleeps, [2], "one network retry");
      assert.equal(failures.length, 0);
      assert.equal(exit.mock.calls.length, 0);
    });
  }
}

for (const [label, code, status] of [
  ["transient", "system_error", 500],
  ["definitive", "revoked", 410],
]) {
  test(`onFailure may call logout() and isAuthenticated() on a ${label} heartbeat failure`, async () => {
    await withServer(
      () => [status, { status: "failed", error: code }],
      async (apiBaseUrl) => {
        const seen = [];
        let client;
        ({ client } = await onlineClient(apiBaseUrl, {
          onFailure: (reason, error) => {
            seen.push(["before", reason, error.code, client.isAuthenticated()]);
            client.logout();
            seen.push(["after", client.isAuthenticated()]);
          },
        }));
        await tickWithTimer(client, () => {
          assert.deepEqual(seen, [
            ["before", "heartbeat_failed", code, label === "transient"],
            ["after", false],
          ]);
          assertInvalidated(client);
        });
      },
    );
  });
}

test("onFailure may login() again after a definitive heartbeat failure", async () => {
  const vectors = await readVectors();
  const validateCase = vectors.cases.find((item) => item.id === "validate_success");
  await withServer(
    (req) =>
      req.url === "/auth/validate"
        ? [200, { status: "ok", payload: validateCase.payload, signature: validateCase.signature }]
        : [403, { status: "failed", error: "hwid_mismatch" }],
    async (apiBaseUrl) => {
      let client;
      let relogin = null;
      ({ client } = await onlineClient(apiBaseUrl, {
        onFailure: (reason, error) => {
          assert.equal(error.code, "hwid_mismatch");
          assert.equal(client.isAuthenticated(), false);
          relogin = client.login("license-key");
        },
      }));
      client._generateNonce = () => "nonce-validate-001";
      await tickWithTimer(client, async () => {
        assert.ok(relogin);
        assert.equal(await relogin, true);
        assert.equal(client.isAuthenticated(), true);
        assert.equal(client._sessionToken, "session.validate.token");
        assert.notEqual(client._heartbeatTimer, null);
      });
    },
  );
});

test("logout() while a heartbeat is in flight leaves the client logged out", async () => {
  const vectors = await readVectors();
  const heartbeatCase = vectors.cases.find((item) => item.id === "heartbeat_success");
  let received;
  const requestReceived = new Promise((resolve) => {
    received = resolve;
  });
  await withServer(
    async () => {
      received();
      await new Promise((resolve) => setTimeout(resolve, 200));
      return [200, { status: "ok", payload: heartbeatCase.payload, signature: heartbeatCase.signature }];
    },
    async (apiBaseUrl) => {
      const { client, failures } = await onlineClient(apiBaseUrl);
      client._generateNonce = () => "nonce-heartbeat-001";
      client._startHeartbeatOnce();
      const tick = client._heartbeatTick();
      await requestReceived;
      client.logout();
      await tick;
      assert.deepEqual(failures, []);
      assert.equal(client.isAuthenticated(), false);
      assert.equal(client._sessionToken, null);
      assert.equal(client._sessionKind, null);
      assert.equal(client._heartbeatTimer, null);
    },
  );
});

test("a heartbeat verdict that lands after a new login() does not touch the new session", async () => {
  const vectors = await readVectors();
  const validateCase = vectors.cases.find((item) => item.id === "validate_success");
  let received;
  const heartbeatReceived = new Promise((resolve) => {
    received = resolve;
  });
  await withServer(
    async (req) => {
      if (req.url === "/auth/validate") {
        return [200, { status: "ok", payload: validateCase.payload, signature: validateCase.signature }];
      }
      received();
      await new Promise((resolve) => setTimeout(resolve, 300));
      return [410, { status: "failed", error: "revoked" }];
    },
    async (apiBaseUrl) => {
      const { client, failures } = await onlineClient(apiBaseUrl);
      client._generateNonce = () => "nonce-validate-001";
      const tick = client._heartbeatTick();
      await heartbeatReceived;
      try {
        assert.equal(await client.login("license-key"), true);
        await tick;
        assert.deepEqual(failures, []);
        assert.equal(client.isAuthenticated(), true);
        assert.equal(client._sessionToken, "session.validate.token");
        assert.notEqual(client._heartbeatTimer, null);
      } finally {
        client.logout();
      }
    },
  );
});

test("isTransientError: only the definitive allowlist is fatal", () => {
  assert.deepEqual([...definitiveErrorCodes].sort(), [
    "app_disabled",
    "app_secret_required",
    "blocked",
    "expired",
    "hwid_mismatch",
    "invalid_app",
    "kill_switch",
    "malformed_request",
    "offline_activation_disabled",
    "offline_activation_limit_reached",
    "offline_activation_requires_perpetual",
    "offline_activation_requires_seats",
    "offline_file_rejected",
    "revoked",
    "session_expired",
    "signature_mismatch",
    "signed_out",
  ]);
  for (const code of definitiveErrorCodes) {
    assert.equal(isTransientError(code), false, code);
    assert.equal(isTransientError(new AuthForgeError(code)), false, code);
    assert.equal(new AuthForgeError(code).fatal, true, code);
  }
  for (const code of transientErrorCodes) {
    assert.equal(isTransientError(code), true, code);
    assert.equal(definitiveErrorCodes.includes(code), false, code);
  }
  for (const code of [
    "network_error",
    "timeout",
    "rate_limited",
    "system_error",
    "no_credits",
    "demo_quota_exceeded",
    "app_burn_cap_reached",
    "bad_request",
    "invalid_key",
    "unexpected_response",
    "unknown_error",
    "some_future_code",
    "http_error_403",
    "http_error_404",
    "http_error_503",
    "",
  ]) {
    assert.equal(isTransientError(code), true, code);
  }
  for (const value of [null, undefined, 42, new Error("revoked"), { code: "revoked" }]) {
    assert.equal(isTransientError(value), true, String(value));
  }
});

// ---------------------------------------------------------------------------
// Session renewal (`POST /auth/renew`) and the clocks
// ---------------------------------------------------------------------------

const CLOCK_LICENSE_KEY = "CLOCK-KEY-0000-0001";
const CLOCK_START = 1_900_000_000;

/**
 * A signing key and signed session answers that echo the request's nonce and
 * hwid, as the server's do. `issuedAt` is the server's clock (Unix seconds).
 */
function sessionSigner() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  let issued = 0;
  return {
    publicKey: Buffer.from(publicKey.export({ format: "jwk" }).x, "base64url").toString("base64"),
    answer(request, { issuedAt = CLOCK_START, lifetime = 3600, licenseKey = CLOCK_LICENSE_KEY, hwid, edit = (p) => p } = {}) {
      issued += 1;
      const expiresIn = issuedAt + lifetime;
      const signedHwid = hwid ?? request.body.hwid;
      const claims = { appId: request.body.appId, licenseKey, hwid: signedHwid, exp: expiresIn, n: issued };
      const payloadObject = edit({
        sessionToken: `${Buffer.from(JSON.stringify(claims), "utf8").toString("base64url")}.test`,
        timestamp: new Date(issuedAt * 1000).toISOString(),
        expiresIn,
        sessionExpiresAt: new Date(expiresIn * 1000).toISOString(),
        nonce: request.body.nonce,
        requestId: `req-${issued}`,
        hwid: signedHwid,
        licenseKey,
        licenseExpiresAt: null,
        maxHwidSlots: 1,
        hwidCount: 1,
      });
      const payload = Buffer.from(JSON.stringify(payloadObject), "utf8").toString("base64");
      const signature = signEd25519(null, Buffer.from(payload, "utf8"), privateKey).toString("base64");
      return [200, { status: "success", payload, signature, keyId: "test-key" }];
    },
    /**
     * The kill switch's signed refusal to this request, as the server writes
     * it (public-auth/signed-failure.ts). `outer` replaces unsigned fields of
     * the answer, as someone between the app and the server can.
     */
    refusal(
      request,
      {
        licenseKey = request.body.licenseKey ?? CLOCK_LICENSE_KEY,
        outer = {},
        status = 200,
        signedError = "kill_switch",
        message = "This version has been withdrawn.",
        edit = (p) => p,
      } = {},
    ) {
      const payloadObject = edit({
        status: "failed",
        error: signedError,
        ...(message !== null ? { message } : {}),
        appId: request.body.appId,
        licenseKey,
        hwid: request.body.hwid,
        ...(request.body.nonce !== undefined ? { nonce: request.body.nonce } : {}),
        timestamp: new Date(CLOCK_START * 1000).toISOString(),
        requestId: "00000000-0000-4000-8000-000000000001",
      });
      const payload = Buffer.from(JSON.stringify(payloadObject), "utf8").toString("base64");
      const signature = signEd25519(null, Buffer.from(payload, "utf8"), privateKey).toString("base64");
      const unsignedError = signedError === "signed_out" ? "session_expired" : "app_disabled";
      return [status, { status: "failed", error: unsignedError, payload, signature, keyId: "test-key", ...outer }];
    },
  };
}

/** A client on fake clocks (wall starts at CLOCK_START), no timer, no retry waits. */
function clockClient(apiBaseUrl, publicKey, { Client = AuthForgeClient, ...overrides } = {}) {
  const failures = [];
  const client = new Client({
    appId: "clock-app",
    appSecret: "clock-secret",
    publicKey,
    apiBaseUrl,
    hwidOverride: "clock-hwid",
    heartbeatInterval: 60,
    onFailure: (reason, error) => failures.push([reason, error?.code ?? error?.message]),
    ...overrides,
  });
  const clocks = { wall: CLOCK_START, mono: 1000 };
  client._wallClock = () => clocks.wall;
  client._monotonicClock = () => clocks.mono;
  client._sleep = async () => {};
  client._startHeartbeatOnce = () => {};
  const advance = (seconds, { wall = seconds, mono = seconds } = {}) => {
    clocks.wall += wall;
    clocks.mono += mono;
  };
  return { client, failures, clocks, advance };
}

const paths = (requests) => requests.map((r) => r.path);

test("a check-in answered session_expired renews the session: new token, both variable maps replaced", async () => {
  const signer = sessionSigner();
  await withRecordingServer(
    (request) => {
      if (request.path === "/auth/validate") {
        return signer.answer(request, {
          edit: (p) => ({ ...p, appVariables: { tier: "pro" }, licenseVariables: { seat: "a" } }),
        });
      }
      if (request.path === "/auth/heartbeat") {
        return [401, { status: "failed", error: "session_expired" }];
      }
      return signer.answer(request, { issuedAt: CLOCK_START + 60, edit: (p) => ({ ...p, appVariables: { tier: "team" } }) });
    },
    async (apiBaseUrl, requests) => {
      const { client, failures, advance } = clockClient(apiBaseUrl, signer.publicKey, {
        onlineHeartbeat: true,
        ttlSeconds: 7200,
      });
      assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
      advance(60);
      await client._heartbeatTick();
      assert.deepEqual(paths(requests), ["/auth/validate", "/auth/heartbeat", "/auth/renew"]);
      const renew = requests[2].body;
      assert.deepEqual(Object.keys(renew).sort(), [
        "appId",
        "appSecret",
        "hwid",
        "hwidSource",
        "licenseKey",
        "nonce",
        "sessionToken",
        "ttlSeconds",
      ]);
      // The session being renewed: the one the check-in before it showed.
      assert.equal(renew.sessionToken, requests[1].body.sessionToken);
      assert.equal(renew.appId, "clock-app");
      assert.equal(renew.appSecret, "clock-secret");
      assert.equal(renew.licenseKey, CLOCK_LICENSE_KEY);
      assert.equal(renew.hwid, "clock-hwid");
      assert.equal(renew.ttlSeconds, 7200);
      assert.equal(new Set(requests.map((r) => r.body.nonce)).size, 3, "a fresh nonce on every request");
      assert.deepEqual(failures, []);
      assert.equal(client.isAuthenticated(), true);
      assert.equal(client._sessionToken, JSON.parse(Buffer.from(client._rawPayloadB64, "base64")).sessionToken);
      assert.deepEqual(client.getAppVariables(), { tier: "team" });
      assert.equal(client.getLicenseVariables(), null, "a renewal without license variables clears them");
    },
  );
});

test("the default mode sends nothing until the last fifth of the session, then refreshes it with one check-in", async () => {
  const signer = sessionSigner();
  let serverClock = CLOCK_START;
  await withRecordingServer(
    (request) =>
      request.path === "/auth/validate"
        ? signer.answer(request, { edit: (p) => ({ ...p, licenseVariables: { seat: "a" } }) })
        : signer.answer(request, { issuedAt: serverClock }),
    async (apiBaseUrl, requests) => {
      const { client, failures, advance } = clockClient(apiBaseUrl, signer.publicKey);
      assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
      const loginToken = client._sessionToken;
      // 3600 s session, 60 s ticks: refresh once at most 720 s are left.
      advance(2800);
      serverClock += 2800;
      await client._heartbeatTick();
      assert.deepEqual(paths(requests), ["/auth/validate"]);
      advance(100);
      serverClock += 100;
      await client._heartbeatTick();
      assert.deepEqual(paths(requests), ["/auth/validate", "/auth/heartbeat"]);
      assert.equal(requests[1].body.sessionToken, loginToken);
      assert.notEqual(client._sessionToken, loginToken);
      assert.deepEqual(failures, []);
      assert.deepEqual(client.getLicenseVariables(), { seat: "a" }, "a check-in keeps the login's variables");
      // The refreshed session runs a full hour from the check-in.
      advance(3500);
      assert.equal(client.isAuthenticated(), true);
      await client._heartbeatTick();
      assert.equal(requests.length, 3, "due again in its own last fifth");
    },
  );
});

test("a default-mode refresh that fails transiently is silent and tried again at the next tick", async () => {
  const signer = sessionSigner();
  let checkIns = 0;
  await withRecordingServer(
    (request) => {
      if (request.path === "/auth/validate") return signer.answer(request);
      checkIns += 1;
      return checkIns === 1 ? [503, { status: "failed", error: "system_error" }] : signer.answer(request, { issuedAt: CLOCK_START + 3000 });
    },
    async (apiBaseUrl, requests) => {
      const { client, failures, advance } = clockClient(apiBaseUrl, signer.publicKey);
      assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
      advance(3000);
      await client._heartbeatTick();
      assert.deepEqual(failures, [], "not reported");
      assert.equal(client.getLastFailure(), null, "not recorded");
      assert.equal(client.isAuthenticated(), true);
      await client._heartbeatTick();
      assert.deepEqual(paths(requests), ["/auth/validate", "/auth/heartbeat", "/auth/heartbeat"]);
      assert.equal(client.isAuthenticated(), true);
      assert.equal(client._sessionSecondsLeft(), 3600);
    },
  );
});

test("a default-mode refresh answered with a definitive code ends the session", async () => {
  const signer = sessionSigner();
  await withRecordingServer(
    (request) => (request.path === "/auth/validate" ? signer.answer(request) : [410, { status: "failed", error: "revoked" }]),
    async (apiBaseUrl, requests) => {
      const { client, failures, advance } = clockClient(apiBaseUrl, signer.publicKey);
      assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
      advance(3000);
      await client._heartbeatTick();
      assert.deepEqual(failures, [["heartbeat_failed", "revoked"]]);
      assert.equal(client.isAuthenticated(), false);
      await client._heartbeatTick();
      assert.deepEqual(paths(requests), ["/auth/validate", "/auth/heartbeat"], "nothing is sent after the session ended");
      assert.equal(failures.length, 1);
    },
  );
});

test("a default-mode session whose lifetime is over renews at the next tick", async () => {
  const signer = sessionSigner();
  await withRecordingServer(
    (request) => signer.answer(request, { issuedAt: request.path === "/auth/renew" ? CLOCK_START + 4000 : CLOCK_START }),
    async (apiBaseUrl, requests) => {
      const { client, failures, advance } = clockClient(apiBaseUrl, signer.publicKey);
      assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
      advance(4000, { mono: 0 }); // asleep: only the wall clock moved
      assert.equal(client.isAuthenticated(), false, "expired before any tick");
      await client._heartbeatTick();
      assert.deepEqual(paths(requests), ["/auth/validate", "/auth/renew"]);
      assert.deepEqual(failures, []);
      assert.equal(client.isAuthenticated(), true);
      assert.equal(client._sessionSecondsLeft(), 3600);
    },
  );
});

test("a renewal that fails transiently after the lifetime is over ends the session with session_expired", async () => {
  const signer = sessionSigner();
  await withRecordingServer(
    (request) => (request.path === "/auth/validate" ? signer.answer(request) : [503, { status: "failed", error: "system_error" }]),
    async (apiBaseUrl, requests) => {
      const seen = [];
      const { client, advance } = clockClient(apiBaseUrl, signer.publicKey, {
        onFailure: (reason, error) => seen.push([reason, error.code, error.cause?.code]),
      });
      assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
      advance(3600);
      await client._heartbeatTick();
      assert.deepEqual(paths(requests), ["/auth/validate", "/auth/renew"]);
      assert.deepEqual(seen, [["heartbeat_failed", "session_expired", "system_error"]]);
      assert.equal(client.isAuthenticated(), false);
      assert.equal(client.getSessionKind(), null);
    },
  );
});

test("online check-ins: a transient renewal failure keeps the session while it lasts and is reported", async () => {
  const signer = sessionSigner();
  await withRecordingServer(
    (request) => {
      if (request.path === "/auth/validate") return signer.answer(request);
      if (request.path === "/auth/heartbeat") return [401, { status: "failed", error: "session_expired" }];
      return [503, { status: "failed", error: "system_error" }];
    },
    async (apiBaseUrl, requests) => {
      const { client, failures, advance } = clockClient(apiBaseUrl, signer.publicKey, { onlineHeartbeat: true });
      assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
      advance(60);
      await client._heartbeatTick();
      assert.deepEqual(paths(requests), ["/auth/validate", "/auth/heartbeat", "/auth/renew"]);
      assert.deepEqual(failures, [["heartbeat_failed", "system_error"]]);
      assert.equal(client.isAuthenticated(), true);
      advance(3600);
      await client._heartbeatTick();
      assert.deepEqual(failures.at(-1), ["heartbeat_failed", "session_expired"]);
      assert.equal(client.isAuthenticated(), false);
    },
  );
});

test("online check-ins: a transient check-in failure once the lifetime is over renews first", async () => {
  const signer = sessionSigner();
  await withRecordingServer(
    (request) => {
      if (request.path === "/auth/heartbeat") return [503, { status: "failed", error: "system_error" }];
      return signer.answer(request, { issuedAt: request.path === "/auth/renew" ? CLOCK_START + 3600 : CLOCK_START });
    },
    async (apiBaseUrl, requests) => {
      const { client, failures, advance } = clockClient(apiBaseUrl, signer.publicKey, { onlineHeartbeat: true });
      assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
      advance(3600);
      await client._heartbeatTick();
      assert.deepEqual(paths(requests), ["/auth/validate", "/auth/heartbeat", "/auth/renew"]);
      assert.deepEqual(failures, []);
      assert.equal(client.isAuthenticated(), true);
    },
  );
});

test("a renewal response signed for another device or license is refused and ends the session", async () => {
  for (const [label, override] of [
    ["another hwid", { hwid: "someone-elses-hwid" }],
    ["another license key", { licenseKey: "SOMEONE-ELSES-KEY" }],
  ]) {
    const signer = sessionSigner();
    await withRecordingServer(
      (request) =>
        request.path === "/auth/validate" ? signer.answer(request) : signer.answer(request, override),
      async (apiBaseUrl) => {
        const { client, failures, advance } = clockClient(apiBaseUrl, signer.publicKey);
        assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
        advance(3600);
        await client._heartbeatTick();
        assert.deepEqual(failures, [["heartbeat_failed", "signature_mismatch"]], label);
        assert.equal(client.isAuthenticated(), false, label);
      },
    );
  }
});

test("logout() while a renewal is in flight discards it", async () => {
  const signer = sessionSigner();
  let received;
  const renewalReceived = new Promise((resolve) => {
    received = resolve;
  });
  await withRecordingServer(
    async (request) => {
      if (request.path === "/auth/validate") return signer.answer(request);
      received();
      await new Promise((resolve) => setTimeout(resolve, 150));
      return signer.answer(request, { issuedAt: CLOCK_START + 3600 });
    },
    async (apiBaseUrl) => {
      const { client, failures, advance } = clockClient(apiBaseUrl, signer.publicKey);
      assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
      advance(3600);
      const tick = client._heartbeatTick();
      await renewalReceived;
      client.logout();
      await tick;
      assert.deepEqual(failures, []);
      assert.equal(client.isAuthenticated(), false);
      assert.equal(client._sessionToken, null);
    },
  );
});

test("with autoRenew off the default mode sends nothing, and the clocks still end the session", async () => {
  const signer = sessionSigner();
  await withRecordingServer(
    (request) => signer.answer(request),
    async (apiBaseUrl, requests) => {
      const { client, failures, advance } = clockClient(apiBaseUrl, signer.publicKey, { autoRenew: false });
      assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
      advance(3500);
      await client._heartbeatTick();
      advance(99);
      await client._heartbeatTick();
      assert.deepEqual(paths(requests), ["/auth/validate"]);
      assert.equal(client.isAuthenticated(), true);
      advance(1);
      assert.equal(client.isAuthenticated(), false);
      assert.deepEqual(failures, []);
      await client._heartbeatTick();
      assert.deepEqual(failures, [["heartbeat_failed", "session_expired"]]);
      assert.deepEqual(paths(requests), ["/auth/validate"]);
    },
  );
});

test("the wall clock set back does not stretch a session, and a sleep (wall clock only) ends it", async () => {
  const signer = sessionSigner();
  await withRecordingServer(
    (request) => signer.answer(request),
    async (apiBaseUrl) => {
      const { client, advance } = clockClient(apiBaseUrl, signer.publicKey, { autoRenew: false });
      assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
      advance(3599, { wall: -86400 });
      assert.equal(client.isAuthenticated(), true);
      advance(1, { wall: 0 });
      assert.equal(client.isAuthenticated(), false, "the monotonic clock ended it");

      assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
      advance(0, { wall: 3600, mono: 0 });
      assert.equal(client.isAuthenticated(), false, "the wall clock ended it");
    },
  );
});

test("a local clock that is off by a constant amount does not change the session's lifetime", async () => {
  const signer = sessionSigner();
  await withRecordingServer(
    // The server's clock is a day ahead of this machine's.
    (request) => signer.answer(request, { issuedAt: CLOCK_START + 86400 }),
    async (apiBaseUrl) => {
      const { client, advance } = clockClient(apiBaseUrl, signer.publicKey);
      assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
      assert.equal(client._sessionSecondsLeft(), 3600);
      advance(3599);
      assert.equal(client.isAuthenticated(), true);
    },
  );
});

test("login refuses a signed session with no lifetime left, as session_expired", async () => {
  const signer = sessionSigner();
  await withRecordingServer(
    (request) => signer.answer(request, { lifetime: 0 }),
    async (apiBaseUrl) => {
      const { client, failures } = clockClient(apiBaseUrl, signer.publicKey);
      assert.equal(await client.login(CLOCK_LICENSE_KEY), false);
      assert.deepEqual(failures, [["login_failed", "session_expired"]]);
      assert.equal(client.isAuthenticated(), false);
      assert.equal(client.getSessionKind(), null);
    },
  );
});

test("validateLicense refuses a signed session with no lifetime left, as session_expired", async () => {
  const signer = sessionSigner();
  for (const [label, options] of [
    ["no lifetime", { lifetime: 0 }],
    ["an end before the signed time", { lifetime: -60 }],
    ["a license that ended before the signed time", { edit: (p) => ({ ...p, licenseExpiresAt: new Date((CLOCK_START - 60) * 1000).toISOString() }) }],
  ]) {
    await withRecordingServer(
      (request) => signer.answer(request, options),
      async (apiBaseUrl) => {
        const { client, failures } = clockClient(apiBaseUrl, signer.publicKey);
        const result = await client.validateLicense(CLOCK_LICENSE_KEY);
        assert.equal(result.valid, false, label);
        assert.equal(result.code, "session_expired", label);
        assert.ok(result.error instanceof AuthForgeError, label);
        assert.equal(result.sessionToken, undefined, label);
        assert.deepEqual(failures, [], label);
        assert.equal(client.isAuthenticated(), false, label);
      },
    );
  }
  // One second of lifetime is a session.
  await withRecordingServer(
    (request) => signer.answer(request, { lifetime: 1 }),
    async (apiBaseUrl) => {
      const { client } = clockClient(apiBaseUrl, signer.publicKey);
      assert.equal((await client.validateLicense(CLOCK_LICENSE_KEY)).valid, true);
    },
  );
});

// FIX-10 (AuthForge issue #221): a refusal the server signed is never a
// session, whatever the unsigned status beside it says.
test("a signed refusal whose unsigned status was changed to success is refused by login and validateLicense", async () => {
  const signer = sessionSigner();
  // The second case is the one that logged in with the C++ SDK: the license
  // key is the text sessionToken and the device ID has the form of a session
  // token with an expiry of its own.
  const tokenShaped = `${Buffer.from(JSON.stringify({ exp: 4102444800 }), "utf8").toString("base64url")}.x`;
  for (const [label, licenseKey, hwidOverride, outer] of [
    ["status changed", CLOCK_LICENSE_KEY, "clock-hwid", { status: "success" }],
    ["status changed, error removed", CLOCK_LICENSE_KEY, "clock-hwid", { status: "success", error: undefined }],
    ["key sessionToken", "sessionToken", tokenShaped, { status: "success" }],
    ["key expiresIn", "expiresIn", "4102444800", { status: "success" }],
  ]) {
    await withRecordingServer(
      (request) => signer.refusal(request, { outer }),
      async (apiBaseUrl, requests) => {
        const { client, failures } = clockClient(apiBaseUrl, signer.publicKey, { hwidOverride });
        const result = await client.validateLicense(licenseKey);
        assert.equal(result.valid, false, label);
        assert.equal(result.code, "unexpected_response", label);
        assert.equal(result.sessionToken, undefined, label);
        assert.equal(await client.login(licenseKey), false, label);
        assert.deepEqual(failures, [["login_failed", "unexpected_response"]], label);
        assert.equal(client.getLastFailure().error.transient, true, label);
        assert.equal(client.isAuthenticated(), false, label);
        assert.equal(client.getSessionKind(), null, label);
        assert.equal(client.getSessionData(), null, label);
        assert.equal(client._sessionToken, null, label);
        assert.deepEqual(paths(requests), ["/auth/validate", "/auth/validate"], label);
        assert.equal(requests[0].body.licenseKey, licenseKey, label);
        assert.equal(requests[0].body.hwid, hwidOverride, label);
      },
    );
  }
});

test("a check-in or a renewal answered with a signed refusal as a success keeps the session it has", async () => {
  for (const [label, refusedPath] of [
    ["check-in", "/auth/heartbeat"],
    ["renewal", "/auth/renew"],
  ]) {
    const signer = sessionSigner();
    await withRecordingServer(
      (request) => {
        if (request.path === "/auth/validate") return signer.answer(request);
        if (request.path === refusedPath) {
          return signer.refusal(request, { licenseKey: CLOCK_LICENSE_KEY, outer: { status: "success" } });
        }
        // The check-in before the renewal.
        return [401, { status: "failed", error: "session_expired" }];
      },
      async (apiBaseUrl, requests) => {
        const { client, failures, advance } = clockClient(apiBaseUrl, signer.publicKey, { onlineHeartbeat: true });
        assert.equal(await client.login(CLOCK_LICENSE_KEY), true, label);
        const sessionToken = client._sessionToken;
        const sessionData = client.getSessionData();
        advance(60);
        await client._heartbeatTick();
        assert.equal(paths(requests).at(-1), refusedPath, label);
        assert.deepEqual(failures, [["heartbeat_failed", "unexpected_response"]], label);
        assert.equal(client.getLastFailure().error.transient, true, label);
        assert.equal(client.isAuthenticated(), true, label);
        assert.equal(client._sessionToken, sessionToken, label);
        assert.deepEqual(client.getSessionData(), sessionData, label);
      },
    );
  }
});

// P1-21b (AuthForge issue #110): the kill switch and "sign out everywhere".
// The server signs these two refusals; the shared cases come from the
// platform's tests/fixtures/signed-failure-vectors.json, copied unchanged.
const signedFailureVectors = JSON.parse(await readFile(path.join(here, "signed_failure_vectors.json"), "utf8"));

test("signed failure vectors: every case verifies and is accepted exactly as the file says", async () => {
  assert.equal(signedFailureVectors.cases.length, 11);
  for (const vector of signedFailureVectors.cases) {
    const { request, response } = vector;
    const client = new AuthForgeClient({
      appId: request.appId,
      publicKey: signedFailureVectors.publicKey,
      apiBaseUrl: "http://127.0.0.1:9",
      hwidOverride: request.hwid,
    });
    let verifies = false;
    if (typeof response.payload === "string" && typeof response.signature === "string") {
      try {
        client._verifySignature(response.payload, response.signature);
        verifies = true;
      } catch {
        verifies = false;
      }
    }
    assert.equal(verifies, vector.shouldVerify, `${vector.id}: shouldVerify`);

    const read = client._readSignedFailure(response, request);
    assert.equal(read.kind === "accepted", vector.shouldAccept, `${vector.id}: shouldAccept`);
    const failure = client._failureFrom(response, request);
    if (vector.shouldAccept) {
      assert.equal(read.code, vector.expect.error, `${vector.id}: code`);
      assert.equal(read.message, vector.expect.message ?? null, `${vector.id}: message`);
      assert.equal(failure.code, vector.expect.error, `${vector.id}: reported code`);
      assert.equal(failure.fatal, true, `${vector.id}: definitive`);
      assert.equal(failure.killSwitchMessage, vector.expect.message ?? null, `${vector.id}: killSwitchMessage`);
    } else if (response.payload === undefined) {
      // No signed part: the unsigned code, as before 3.2.0.
      assert.equal(read.kind, "unsigned", vector.id);
      assert.equal(failure.code, response.error, vector.id);
      assert.equal(failure.killSwitchMessage, null, vector.id);
    } else {
      // A signed part that is not this request's refusal: a transient
      // failure, never the kill switch and never the unsigned code.
      assert.equal(read.kind, "rejected", vector.id);
      assert.equal(failure.code, "unexpected_response", vector.id);
      assert.equal(failure.transient, true, vector.id);
      assert.equal(failure.killSwitchMessage, null, vector.id);
    }
  }
});

test("signed failure vectors: the same cases through validateLicense() against a local server", async () => {
  for (const vector of signedFailureVectors.cases) {
    const { request, response } = vector;
    await withRecordingServer(
      () => [response.error === "session_expired" ? 401 : 403, response],
      async (apiBaseUrl, requests) => {
        const client = new AuthForgeClient({
          appId: request.appId,
          publicKey: signedFailureVectors.publicKey,
          apiBaseUrl,
          hwidOverride: request.hwid,
        });
        // The SDK sends a nonce with every request, so the case without one
        // is sent with a nonce and must then be refused as not this request's.
        const nonce = request.nonce ?? "00000000000000000000000000000000";
        client._generateNonce = () => nonce;
        const result = await client.validateLicense(request.licenseKey);
        assert.equal(requests[0].body.nonce, nonce, vector.id);
        assert.equal(result.valid, false, vector.id);
        const accepted = vector.shouldAccept && request.nonce !== undefined;
        const expected = accepted ? vector.expect.error : response.payload === undefined ? response.error : "unexpected_response";
        assert.equal(result.code, expected, vector.id);
        assert.equal(result.error.killSwitchMessage, accepted ? (vector.expect.message ?? null) : null, vector.id);
      },
    );
  }
});

test("a kill switch answer that is not this request's signed refusal never ends a session", async () => {
  const other = sessionSigner();
  const cases = [
    ["signed with another key", (signer, request) => other.refusal(request, { status: 403 })],
    ["for another device", (signer, request) => signer.refusal(request, { status: 403, edit: (p) => ({ ...p, hwid: "other-hwid" }) })],
    ["for another license", (signer, request) => signer.refusal(request, { status: 403, licenseKey: "OTHER-KEY" })],
    ["for another app", (signer, request) => signer.refusal(request, { status: 403, edit: (p) => ({ ...p, appId: "other-app" }) })],
    ["no nonce in the payload", (signer, request) => signer.refusal(request, { status: 403, edit: ({ nonce, ...p }) => p })],
    ["signed status is not failed", (signer, request) => signer.refusal(request, { status: 403, edit: (p) => ({ ...p, status: "FAILED" }) })],
    ["no code in the payload", (signer, request) => signer.refusal(request, { status: 403, edit: ({ error, ...p }) => p })],
    ["payload without a signature", (signer, request) => signer.refusal(request, { status: 403, outer: { signature: undefined } })],
    ["signature without a payload", (signer, request) => signer.refusal(request, { status: 403, outer: { payload: undefined } })],
    ["payload that is not text", (signer, request) => signer.refusal(request, { status: 403, outer: { payload: 7 } })],
    ["unsigned code kill_switch", () => [403, { status: "failed", error: "kill_switch" }]],
    ["unsigned code signed_out", () => [401, { status: "failed", error: "signed_out" }]],
    ["a session payload in a failure", (signer, request) => {
      const [, success] = signer.answer(request);
      return [403, { ...success, status: "failed", error: "app_disabled" }];
    }],
  ];
  for (const [label, forged] of cases) {
    for (const refusedPath of ["/auth/heartbeat", "/auth/renew"]) {
      const at = `${label}, ${refusedPath}`;
      const signer = sessionSigner();
      await withRecordingServer(
        (request) => {
          if (request.path === "/auth/validate") return signer.answer(request);
          if (request.path === refusedPath) return forged(signer, request);
          return [401, { status: "failed", error: "session_expired" }];
        },
        async (apiBaseUrl, requests) => {
          const { client, failures, advance } = clockClient(apiBaseUrl, signer.publicKey, { onlineHeartbeat: true });
          assert.equal(await client.login(CLOCK_LICENSE_KEY), true, at);
          const sessionToken = client._sessionToken;
          advance(60);
          await client._heartbeatTick();
          assert.equal(paths(requests).at(-1), refusedPath, at);
          assert.deepEqual(failures, [["heartbeat_failed", "unexpected_response"]], at);
          assert.equal(client.getLastFailure().error.transient, true, at);
          assert.equal(client.getLastFailure().error.killSwitchMessage, null, at);
          assert.equal(client.isAuthenticated(), true, at);
          assert.equal(client._sessionToken, sessionToken, at);
        },
      );
    }
  }
  // The limit of this: an answer with no signed part at all still carries
  // the codes that ended a session before 3.2.0 (a pause, an owner ban).
  const signer = sessionSigner();
  await withRecordingServer(
    (request) => (request.path === "/auth/validate" ? signer.answer(request) : [403, { status: "failed", error: "app_disabled" }]),
    async (apiBaseUrl) => {
      const { client, failures, advance } = clockClient(apiBaseUrl, signer.publicKey, { onlineHeartbeat: true });
      assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
      advance(60);
      await client._heartbeatTick();
      assert.deepEqual(failures, [["heartbeat_failed", "app_disabled"]]);
      assert.equal(client.isAuthenticated(), false);
    },
  );
});

test("the kill switch is reported with its code and message, and the SDK does not exit unless asked to", async () => {
  const realExit = process.exit;
  const realWarn = console.warn;
  const exits = [];
  process.exit = (code) => {
    exits.push(code);
  };
  console.warn = () => {};
  try {
    for (const [label, overrides, expectedExits] of [
      ["a failure callback", {}, []],
      ["no failure callback", { onFailure: null }, []],
      ["exitOnFailure with a callback", { exitOnFailure: true }, []],
      // 2.0.1's behaviour, only for an app that asks for it.
      ["exitOnFailure and no callback", { exitOnFailure: true, onFailure: null }, [1, 1, 1]],
    ]) {
      exits.length = 0;
      const signer = sessionSigner();
      let killed = false;
      let checkInExpired = false;
      await withRecordingServer(
        (request) => {
          if (checkInExpired && request.path === "/auth/heartbeat") return [401, { status: "failed", error: "session_expired" }];
          return killed ? signer.refusal(request, { status: 403, licenseKey: CLOCK_LICENSE_KEY }) : signer.answer(request);
        },
        async (apiBaseUrl, requests) => {
          const { client, failures, advance } = clockClient(apiBaseUrl, signer.publicKey, {
            onlineHeartbeat: true,
            ...overrides,
          });
          const reported = [];
          if (overrides.onFailure !== null) {
            client.onFailure = (reason, error) => {
              failures.push([reason, error.code]);
              reported.push(error);
            };
          }
          // A check-in.
          assert.equal(await client.login(CLOCK_LICENSE_KEY), true, label);
          killed = true;
          advance(60);
          await client._heartbeatTick();
          assert.equal(client.isAuthenticated(), false, label);
          assert.equal(client.getLastFailure().reason, "heartbeat_failed", label);
          assert.equal(client.getLastFailure().code, "kill_switch", label);
          assert.equal(client.getLastFailure().error.killSwitchMessage, "This version has been withdrawn.", label);
          assert.equal(client.getLastFailure().error.message, "kill_switch: This version has been withdrawn.", label);
          assert.equal(client.getLastFailure().error.fatal, true, label);
          // A login.
          assert.equal(await client.login(CLOCK_LICENSE_KEY), false, label);
          assert.equal(client.getLastFailure().reason, "login_failed", label);
          assert.equal(client.getLastFailure().code, "kill_switch", label);
          assert.equal(client.getLastFailure().error.killSwitchMessage, "This version has been withdrawn.", label);
          // A renewal, after a check-in answered session_expired.
          killed = false;
          assert.equal(await client.login(CLOCK_LICENSE_KEY), true, label);
          killed = true;
          checkInExpired = true;
          advance(60);
          await client._heartbeatTick();
          assert.equal(paths(requests).at(-1), "/auth/renew", label);
          assert.equal(requests.at(-1).body.sessionToken, requests.at(-2).body.sessionToken, label);
          assert.equal(typeof requests.at(-1).body.sessionToken, "string", label);
          assert.equal(client.isAuthenticated(), false, label);
          assert.equal(client.getLastFailure().code, "kill_switch", label);
          if (overrides.onFailure !== null) {
            assert.deepEqual(
              failures,
              [
                ["heartbeat_failed", "kill_switch"],
                ["login_failed", "kill_switch"],
                ["heartbeat_failed", "kill_switch"],
              ],
              label,
            );
            assert.ok(reported.every((error) => error.killSwitchMessage === "This version has been withdrawn."), label);
          }
          assert.deepEqual(exits, expectedExits, label);
        },
      );
    }
  } finally {
    process.exit = realExit;
    console.warn = realWarn;
  }
});

test("the kill switch's message comes from the signed part alone, never from an unsigned member beside it", async () => {
  const outer = { message: "Install the update from attacker.example.", killSwitchMessage: "Install the update from attacker.example." };
  const signer = sessionSigner();
  // At a login and a validate-only call.
  await withRecordingServer(
    (request) => signer.refusal(request, { status: 403, message: null, outer }),
    async (apiBaseUrl) => {
      const { client, failures } = clockClient(apiBaseUrl, signer.publicKey);
      assert.equal(await client.login(CLOCK_LICENSE_KEY), false);
      assert.deepEqual(failures, [["login_failed", "kill_switch"]]);
      assert.equal(client.getLastFailure().error.killSwitchMessage, null);
      assert.equal(client.getLastFailure().error.message, "kill_switch");
      const result = await client.validateLicense(CLOCK_LICENSE_KEY);
      assert.equal(result.code, "kill_switch");
      assert.equal(result.error.killSwitchMessage, null);
      assert.equal(result.error.message, "kill_switch");
    },
  );
  // At a check-in.
  await withRecordingServer(
    (request) =>
      request.path === "/auth/validate" ? signer.answer(request) : signer.refusal(request, { status: 403, message: null, outer }),
    async (apiBaseUrl) => {
      const { client, failures, advance } = clockClient(apiBaseUrl, signer.publicKey, { onlineHeartbeat: true });
      assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
      advance(60);
      await client._heartbeatTick();
      assert.deepEqual(failures, [["heartbeat_failed", "kill_switch"]]);
      assert.equal(client.getLastFailure().error.killSwitchMessage, null);
      assert.equal(client.getLastFailure().error.message, "kill_switch");
      assert.equal(client.isAuthenticated(), false);
    },
  );
  // A signed message is not replaced by an unsigned one either.
  await withRecordingServer(
    (request) => signer.refusal(request, { status: 403, message: "The seller's own words.", outer }),
    async (apiBaseUrl) => {
      const { client } = clockClient(apiBaseUrl, signer.publicKey);
      const result = await client.validateLicense(CLOCK_LICENSE_KEY);
      assert.equal(result.error.killSwitchMessage, "The seller's own words.");
      assert.equal(result.error.message, "kill_switch: The seller's own words.");
    },
  );
});

test("the reader compares a signed refusal with the request exactly: no trimming, no folding of case, and the code has the form of a code", () => {
  const signer = sessionSigner();
  const client = new AuthForgeClient({
    appId: "clock-app",
    publicKey: signer.publicKey,
    apiBaseUrl: "http://127.0.0.1:9",
    hwidOverride: "Device-A",
  });
  const sent = { licenseKey: "Key-ABCD", hwid: "Device-A", nonce: "nonce-1" };
  const request = { body: { appId: "clock-app", ...sent } };
  const read = (edit, asked = sent) => {
    const [, answer] = signer.refusal(request, { status: 403, edit });
    return client._readSignedFailure(answer, asked);
  };
  assert.equal(read((p) => p).kind, "accepted");
  const notThisRequest = "the signed refusal is not for this request";
  const notARefusal = "the signed payload is not a refusal";
  const cases = [
    ["nonce with a space after it", (p) => ({ ...p, nonce: "nonce-1 " }), notThisRequest],
    ["nonce in capitals", (p) => ({ ...p, nonce: "NONCE-1" }), notThisRequest],
    ["nonce as a number", (p) => ({ ...p, nonce: 1 }), notThisRequest],
    ["device ID in capitals", (p) => ({ ...p, hwid: "DEVICE-A" }), notThisRequest],
    ["device ID with a space before it", (p) => ({ ...p, hwid: " Device-A" }), notThisRequest],
    ["license key in small letters", (p) => ({ ...p, licenseKey: "key-abcd" }), notThisRequest],
    ["license key with a line break after it", (p) => ({ ...p, licenseKey: "Key-ABCD\n" }), notThisRequest],
    ["app ID in capitals", (p) => ({ ...p, appId: "CLOCK-APP" }), notThisRequest],
    ["app ID as a list", (p) => ({ ...p, appId: ["clock-app"] }), notThisRequest],
    ["code with a capital", (p) => ({ ...p, error: "Kill_Switch" }), notARefusal],
    ["code with a line break after it", (p) => ({ ...p, error: "kill_switch\n" }), notARefusal],
    ["code with a space before it", (p) => ({ ...p, error: " kill_switch" }), notARefusal],
    ["code followed by a sentence", (p) => ({ ...p, error: "kill_switch: now" }), notARefusal],
    ["code that is empty", (p) => ({ ...p, error: "" }), notARefusal],
    ["code longer than 64 characters", (p) => ({ ...p, error: "k".repeat(65) }), notARefusal],
    ["status with a space after it", (p) => ({ ...p, status: "failed " }), notARefusal],
  ];
  for (const [label, edit, reason] of cases) {
    const result = read(edit);
    assert.equal(result.kind, "rejected", label);
    assert.equal(result.reason, reason, label);
  }
  // The request's own values are not trimmed or folded either.
  assert.equal(read((p) => p, { ...sent, nonce: "nonce-1 " }).kind, "rejected");
  assert.equal(read((p) => p, { ...sent, hwid: "device-a" }).kind, "rejected");
  assert.equal(read((p) => p, { ...sent, licenseKey: "KEY-ABCD" }).kind, "rejected");
  // A request that sent no nonce accepts only a payload without one.
  assert.equal(read((p) => p, { licenseKey: sent.licenseKey, hwid: sent.hwid }).kind, "rejected");
  assert.equal(read(({ nonce, ...p }) => p, { licenseKey: sent.licenseKey, hwid: sent.hwid }).kind, "accepted");
});

test("a login refused with the kill switch starts no session and leaves an earlier one, which ends at its next check-in", async () => {
  const signer = sessionSigner();
  let switchedOff = false;
  await withRecordingServer(
    (request) => (switchedOff ? signer.refusal(request, { status: 403 }) : signer.answer(request)),
    async (apiBaseUrl) => {
      const { client, failures, advance } = clockClient(apiBaseUrl, signer.publicKey, { onlineHeartbeat: true });
      assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
      const sessionToken = client._sessionToken;
      switchedOff = true;
      assert.equal(await client.login(CLOCK_LICENSE_KEY), false);
      assert.deepEqual(failures, [["login_failed", "kill_switch"]]);
      // The earlier session is as it was.
      assert.equal(client.isAuthenticated(), true);
      assert.equal(client._sessionToken, sessionToken);
      advance(60);
      await client._heartbeatTick();
      assert.deepEqual(failures, [
        ["login_failed", "kill_switch"],
        ["heartbeat_failed", "kill_switch"],
      ]);
      assert.equal(client.isAuthenticated(), false);
    },
  );
});

test("selfBan never reports kill_switch or signed_out: its refusals are not signed", async () => {
  const answers = [
    [403, { status: "failed", error: "kill_switch" }, "unexpected_response: kill_switch without a signed refusal"],
    [401, { status: "failed", error: " SIGNED_OUT " }, "unexpected_response: signed_out without a signed refusal"],
    [403, { status: "kill_switch" }, "unexpected_response: kill_switch without a signed refusal"],
    // Every other code is as before, and so is the real server's answer while the switch is on.
    [403, { status: "failed", error: "app_disabled" }, "app_disabled"],
    [403, { status: "failed", error: "revoked" }, "revoked"],
  ];
  for (const [status, answer, text] of answers) {
    await withRecordingServer(
      () => [status, answer],
      async (apiBaseUrl, requests) => {
        const signer = sessionSigner();
        const { client, failures } = clockClient(apiBaseUrl, signer.publicKey);
        for (const options of [{ licenseKey: CLOCK_LICENSE_KEY }, { sessionToken: "some.session.token" }]) {
          await assert.rejects(
            () => client.selfBan(options),
            (error) => !(error instanceof AuthForgeError) && error.message === text,
            text,
          );
        }
        assert.deepEqual(paths(requests), ["/auth/selfban", "/auth/selfban"]);
        assert.deepEqual(failures, []);
      },
    );
  }
});

test("validateLicense() and activateOffline() report the kill switch; a signed code this SDK does not know is passed on", async () => {
  const signer = sessionSigner();
  await withRecordingServer(
    (request) => signer.refusal(request, { status: 403, message: "Closed for maintenance.\nBack on Monday." }),
    async (apiBaseUrl, requests) => {
      const { client, failures } = clockClient(apiBaseUrl, signer.publicKey);
      const result = await client.validateLicense(CLOCK_LICENSE_KEY);
      assert.equal(result.valid, false);
      assert.equal(result.code, "kill_switch");
      assert.equal(result.error.killSwitchMessage, "Closed for maintenance.\nBack on Monday.");
      await assert.rejects(
        () => client.activateOffline(CLOCK_LICENSE_KEY),
        (error) =>
          error instanceof AuthForgeError &&
          error.code === "kill_switch" &&
          error.fatal === true &&
          error.killSwitchMessage === "Closed for maintenance.\nBack on Monday.",
      );
      assert.deepEqual(paths(requests), ["/auth/validate", "/auth/offline/activate"]);
      assert.deepEqual(failures, []);
      assert.equal(client.isAuthenticated(), false);
    },
  );
  for (const [signedError, fatal] of [
    ["revoked", true],
    ["some_future_code", false],
  ]) {
    await withRecordingServer(
      (request) => signer.refusal(request, { status: 403, signedError, message: "not the kill switch" }),
      async (apiBaseUrl) => {
        const { client } = clockClient(apiBaseUrl, signer.publicKey);
        const result = await client.validateLicense(CLOCK_LICENSE_KEY);
        assert.equal(result.code, signedError);
        assert.equal(result.error.fatal, fatal, signedError);
        // The message belongs to the kill switch alone.
        assert.equal(result.error.killSwitchMessage, null, signedError);
        assert.equal(result.error.message, signedError);
      },
    );
  }
});

test("signed_out at a check-in ends the session without a renewal, and the next login works", async () => {
  const signer = sessionSigner();
  let signedOut = false;
  await withRecordingServer(
    (request) =>
      signedOut && request.path !== "/auth/validate"
        ? signer.refusal(request, { status: 401, signedError: "signed_out", message: null, licenseKey: CLOCK_LICENSE_KEY })
        : signer.answer(request),
    async (apiBaseUrl, requests) => {
      for (const onlineHeartbeat of [true, false]) {
        requests.length = 0;
        signedOut = false;
        const { client, failures, advance } = clockClient(apiBaseUrl, signer.publicKey, { onlineHeartbeat });
        assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
        signedOut = true;
        // In the default mode the check-in is the refresh near the end of the session.
        advance(onlineHeartbeat ? 60 : 3000);
        await client._heartbeatTick();
        assert.deepEqual(paths(requests), ["/auth/validate", "/auth/heartbeat"], `online ${onlineHeartbeat}`);
        assert.deepEqual(failures, [["heartbeat_failed", "signed_out"]]);
        assert.equal(client.getLastFailure().error.fatal, true);
        assert.equal(client.isAuthenticated(), false);
        assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
        assert.equal(Object.hasOwn(requests.at(-1).body, "sessionToken"), false);
      }
    },
  );
});

test("a license that expires before the session shortens it", async () => {
  const signer = sessionSigner();
  await withRecordingServer(
    (request) =>
      signer.answer(request, {
        edit: (p) => ({ ...p, licenseExpiresAt: new Date((CLOCK_START + 600) * 1000).toISOString() }),
      }),
    async (apiBaseUrl) => {
      const { client, advance } = clockClient(apiBaseUrl, signer.publicKey, { autoRenew: false });
      assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
      assert.equal(client._sessionSecondsLeft(), 600);
      advance(600);
      assert.equal(client.isAuthenticated(), false);
    },
  );
});

test("a signed session without a usable timestamp is dated by the local wall clock", async () => {
  const signer = sessionSigner();
  await withRecordingServer(
    (request) => signer.answer(request, { edit: ({ timestamp, ...p }) => p }),
    async (apiBaseUrl) => {
      const { client, clocks } = clockClient(apiBaseUrl, signer.publicKey);
      clocks.wall = CLOCK_START + 1000;
      assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
      assert.equal(client._sessionSecondsLeft(), 2600);
    },
  );
});

test("an offline file stops authenticating once its expiresAt passes, without any tick", async () => {
  const vectors = await readOfflineVectors();
  const c = vectors.cases.find((item) => item.name === "good_bound");
  const client = new AuthForgeClient({ appId: c.appId, publicKey: c.publicKey, hwidOverride: c.hwid, onFailure: () => {} });
  const expiresAtSeconds = Date.parse("2027-01-01T00:00:00.000Z") / 1000;
  let wall = Date.parse(c.now) / 1000;
  client._wallClock = () => wall;
  assert.equal(client.loginFromFile(c.file), true);
  assert.equal(client.isAuthenticated(), true);
  wall = expiresAtSeconds - 1;
  assert.equal(client.isAuthenticated(), true);
  wall = expiresAtSeconds;
  assert.equal(client.isAuthenticated(), false);
  assert.equal(client.getSessionKind(), "offline", "the file's session is not torn down, only no longer valid");
});

test("a heartbeatInterval of at least half the session TTL warns once at construction", (t) => {
  const warn = t.mock.method(console, "warn", () => {});
  const make = (options) =>
    new AuthForgeClient({ appId: "a", appSecret: "s", publicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", hwidOverride: "h", ...options });
  make({ heartbeatInterval: 43199 });
  make({ heartbeatInterval: 1799, ttlSeconds: 3600 });
  make({ heartbeatInterval: 1799, ttlSeconds: 60 }); // the server raises 60 to 3600
  assert.equal(warn.mock.callCount(), 0);
  make({ heartbeatInterval: 43200 });
  make({ heartbeatInterval: 1800, ttlSeconds: 3600 });
  assert.deepEqual(
    warn.mock.calls.map((call) => call.arguments),
    [
      ["AuthForge: heartbeatInterval 43200s is at least half the session TTL 86400s; sessions may lapse between background checks"],
      ["AuthForge: heartbeatInterval 1800s is at least half the session TTL 3600s; sessions may lapse between background checks"],
    ],
  );
});

for (const [label, lost] of [
  ["lost (the connection closed without an answer)", "drop"],
  ["cut off before its end", ["truncate", 200, { status: "success", payload: "x".repeat(64), signature: "y" }]],
]) {
  test(`a request whose response was ${label} is retried once with a fresh nonce, and the answer is checked against it`, async () => {
    const signer = sessionSigner();
    let seen = 0;
    await withRecordingServer(
      (request) => {
        seen += 1;
        return seen === 1 ? lost : signer.answer(request);
      },
      async (apiBaseUrl, requests) => {
        const { client, failures } = clockClient(apiBaseUrl, signer.publicKey);
        const sleeps = [];
        client._sleep = async (seconds) => {
          sleeps.push(seconds);
        };
        assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
        assert.deepEqual(paths(requests), ["/auth/validate", "/auth/validate"]);
        assert.notEqual(requests[1].body.nonce, requests[0].body.nonce);
        assert.equal(client._lastNonce, requests[1].body.nonce);
        assert.deepEqual(sleeps, [2]);
        assert.deepEqual(failures, []);
      },
    );
  });
}

test("a request that gets no response twice fails with network_error after two attempts, each with its own nonce", async () => {
  const signer = sessionSigner();
  await withRecordingServer(
    () => "drop",
    async (apiBaseUrl, requests) => {
      const { client, failures } = clockClient(apiBaseUrl, signer.publicKey);
      assert.equal(await client.login(CLOCK_LICENSE_KEY), false);
      assert.deepEqual(failures, [["login_failed", "network_error"]]);
      assert.equal(requests.length, 2);
      assert.notEqual(requests[1].body.nonce, requests[0].body.nonce);
    },
  );
});

test("a check-in answer signed for another device or license ends the session with signature_mismatch", async () => {
  for (const [label, override] of [
    ["another hwid", { hwid: "someone-elses-hwid" }],
    ["another license key", { licenseKey: "SOMEONE-ELSES-KEY" }],
  ]) {
    const signer = sessionSigner();
    await withRecordingServer(
      (request) => (request.path === "/auth/validate" ? signer.answer(request) : signer.answer(request, override)),
      async (apiBaseUrl) => {
        const { client, failures, advance } = clockClient(apiBaseUrl, signer.publicKey, { onlineHeartbeat: true });
        assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
        advance(60);
        await client._heartbeatTick();
        assert.deepEqual(failures, [["heartbeat_failed", "signature_mismatch"]], label);
        assert.equal(client.isAuthenticated(), false, label);
        assert.equal(client.getSessionKind(), null, label);
      },
    );
  }
});

test("a check-in answer that names neither hwid nor licenseKey (an older server) is still accepted", async () => {
  const signer = sessionSigner();
  await withRecordingServer(
    (request) =>
      request.path === "/auth/validate"
        ? signer.answer(request)
        : signer.answer(request, { issuedAt: CLOCK_START + 60, edit: ({ hwid, licenseKey, ...rest }) => rest }),
    async (apiBaseUrl, requests) => {
      const { client, failures, advance } = clockClient(apiBaseUrl, signer.publicKey, { onlineHeartbeat: true });
      assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
      advance(60);
      await client._heartbeatTick();
      assert.deepEqual(paths(requests), ["/auth/validate", "/auth/heartbeat"]);
      assert.deepEqual(failures, []);
      assert.equal(client.isAuthenticated(), true);
    },
  );
});

test("selfBan leaves the IP alone unless blacklistIp: true is passed, on both paths", async () => {
  const client = new AuthForgeClient({
    appId: "a",
    appSecret: "s",
    publicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    hwidOverride: "h",
    onFailure: () => {},
  });
  const posts = [];
  client._postJson = async (p, body) => {
    posts.push([p, { ...body }]);
    return { status: "ok" };
  };
  await client.selfBan({ licenseKey: "SOME-KEY" });
  await client.selfBan({ licenseKey: "SOME-KEY", blacklistIp: true });
  await client.selfBan({ licenseKey: "SOME-KEY", blacklistIp: "yes" });
  await client.selfBan({ sessionToken: "some.session.token" });
  await client.selfBan({ sessionToken: "some.session.token", blacklistIp: true });
  assert.deepEqual(
    posts.map(([, body]) => [Object.hasOwn(body, "sessionToken"), body.blacklistIp, body.blacklistHwid]),
    [
      [false, false, true],
      [false, true, true],
      [false, false, true],
      [true, false, true],
      [true, true, true],
    ],
  );
});

test("an http:// API base URL is refused unless it points at this machine", () => {
  const make = (apiBaseUrl) =>
    new AuthForgeClient({ appId: "a", publicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", hwidOverride: "h", apiBaseUrl });
  for (const url of [
    "http://127.0.0.1:9",
    "http://localhost:8080/",
    "http://LOCALHOST",
    "http://[::1]:1",
    "https://auth.authforge.cc",
    "https://proxy.example.com/authforge/",
  ]) {
    assert.doesNotThrow(() => make(url), url);
  }
  for (const url of [
    "http://auth.authforge.cc",
    "http://192.168.1.10:8080",
    "http://127.0.0.2",
    "http://localhost.example.com",
    "ftp://auth.authforge.cc",
  ]) {
    assert.throws(
      () => make(url),
      { message: "apiBaseUrl must use https; plain http is only allowed for 127.0.0.1, ::1 or localhost" },
      url,
    );
  }
  assert.throws(() => make("auth.authforge.cc"), { message: "apiBaseUrl must be an absolute https URL" });
});

test("a non-finite heartbeatInterval is refused", () => {
  for (const heartbeatInterval of [Number.NaN, Number.POSITIVE_INFINITY, "soon"]) {
    assert.throws(
      () => new AuthForgeClient({ appId: "a", publicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", heartbeatInterval }),
      { message: "heartbeatInterval must be >= 10" },
    );
  }
});

// ---------------------------------------------------------------------------
// Offline license files (`.authforge`)
// ---------------------------------------------------------------------------

async function readOfflineVectors() {
  const raw = await readFile(path.join(here, "offline_license_vectors.json"), "utf8");
  return JSON.parse(raw);
}

function goodCase(vectors) {
  return vectors.cases.find((c) => c.name === "good_bound");
}

// Client-level tests run against the wall clock, so they use the lifetime
// vector (expiresAt: null) rather than good_bound, which expires in 2027.
function lifetimeCase(vectors) {
  return vectors.cases.find((c) => c.name === "good_lifetime");
}

test("offline vectors: every case verifies to the expected result", async () => {
  const vectors = await readOfflineVectors();
  assert.ok(vectors.cases.length >= 15);
  for (const c of vectors.cases) {
    const result = verifyLicenseFile({
      file: c.file,
      appId: c.appId,
      publicKey: c.publicKey,
      hwid: c.hwid,
      now: new Date(c.now),
    });
    const got = result.ok ? "ok" : result.error;
    assert.equal(got, c.expect, `${c.name}: expected ${c.expect}, got ${got}`);
    if (result.ok && c.payload) {
      assert.deepEqual(result.license.payload, c.payload);
      assert.equal(result.payloadBase64, c.payloadBase64);
      assert.equal(result.signatureBase64, c.signatureBase64);
    }
    if (Object.hasOwn(c, "expectUpdatesUntil")) {
      assert.equal(result.ok, true, c.name);
      if (c.expectUpdatesUntil === null) {
        assert.equal(Object.hasOwn(result.license, "updatesUntil"), false, `${c.name}: no update window`);
      } else {
        assert.equal(result.license.updatesUntil, c.expectUpdatesUntil, `${c.name}: updatesUntil`);
      }
    }
  }
  // The update-window cases are there, so the checks above ran.
  assert.equal(vectors.cases.filter((c) => Object.hasOwn(c, "expectUpdatesUntil")).length, 5);
});

test("an offline session reports the file's update window, also one that has ended", async () => {
  const vectors = await readOfflineVectors();
  for (const name of ["good_updates_until", "good_updates_until_ended", "good_updates_until_not_a_string", "good_bound"]) {
    const c = vectors.cases.find((item) => item.name === name);
    const failures = [];
    const client = new AuthForgeClient({
      appId: c.appId,
      appSecret: "",
      publicKey: c.publicKey,
      hwidOverride: c.hwid,
      onFailure: (reason, error) => failures.push([reason, error?.message]),
    });
    // The vector's clock, so the test does not stop working when the file expires.
    client._wallClock = () => Date.parse(c.now) / 1000;
    assert.equal(client.getUpdatesUntil(), null, `${name}: before login`);

    assert.equal(client.verifyLicenseFile(c.file, { now: new Date(c.now) }).ok, true, name);
    assert.equal(client.getUpdatesUntil(), null, `${name}: verifying a file starts no session`);

    assert.equal(client.loginFromFile(c.file), true, name);
    assert.deepEqual(failures, [], name);
    assert.equal(client.isAuthenticated(), true, name);
    assert.equal(client.getUpdatesUntil(), c.expectUpdatesUntil, name);
    if (c.expectUpdatesUntil === null) {
      assert.equal(Object.hasOwn(client.getOfflineLicense(), "updatesUntil"), false, name);
    } else {
      assert.equal(client.getOfflineLicense().updatesUntil, c.expectUpdatesUntil, name);
    }

    client.logout();
    assert.equal(client.getUpdatesUntil(), null, `${name}: after logout`);
  }
});

test("offline vectors: parseLicenseFile recovers the canonical signed string", async () => {
  const vectors = await readOfflineVectors();
  const c = goodCase(vectors);
  const parsed = parseLicenseFile(c.file);
  assert.equal(parsed.payloadBase64, c.payloadBase64);
  assert.equal(parsed.signatureBase64, c.signatureBase64);
  assert.equal(parsed.headers.Version, "1");
  assert.equal(parsed.headers["App-Id"], c.appId);
  assert.equal(parseLicenseFile("nope"), null);
});

test("offline vectors: good file exposes decoded entitlements", async () => {
  const vectors = await readOfflineVectors();
  const c = goodCase(vectors);
  const result = verifyLicenseFile({ file: c.file, appId: c.appId, publicKey: c.publicKey, hwid: c.hwid, now: new Date(c.now) });
  assert.equal(result.ok, true);
  assert.equal(result.license.licenseKey, "TEST-KEY0-0000-0000");
  assert.equal(result.license.keyId, "kid-test-0001");
  assert.deepEqual(result.license.hwidPolicy, { mode: "bound", hwids: ["testhwid", "second-machine"] });
  assert.deepEqual(result.license.licenseVariables, { tier: "pro", seats: 3, beta: true });
  assert.deepEqual(result.license.appVariables, { theme: "dark" });
  assert.equal(result.license.label, "Vector license");
});

test("loginFromFile authenticates offline without any network or heartbeat", async () => {
  const vectors = await readOfflineVectors();
  const c = lifetimeCase(vectors);
  const failures = [];
  const client = new AuthForgeClient({
    appId: c.appId,
    appSecret: "",
    publicKey: c.publicKey,
    hwidOverride: c.hwid,
    onFailure: (reason, error) => failures.push([reason, error?.message]),
  });
  client._postJson = async () => {
    throw new Error("network must not be used for offline files");
  };

  assert.equal(client.getHwid(), c.hwid);
  assert.equal(client.getSessionKind(), null);
  assert.equal(client.loginFromFile(c.file), true);
  assert.equal(client.isAuthenticated(), true);
  assert.equal(client.getSessionKind(), "offline");
  // No token sentinel: an offline session has no server session at all.
  assert.equal(client._sessionToken, null);
  assert.equal(client._heartbeatStarted, false);
  assert.equal(client._heartbeatTimer, null);
  assert.deepEqual(client.getLicenseVariables(), { tier: "pro", seats: 3, beta: true });
  assert.deepEqual(client.getAppVariables(), { theme: "dark" });
  assert.equal(client.getSessionData().licenseKey, "TEST-KEY0-0000-0000");
  assert.equal(client.getOfflineLicense().jti, "00000000-0000-4000-8000-000000000003");
  assert.equal(client.getOfflineLicense().expiresAt, null);
  assert.deepEqual(failures, []);

  client.logout();
  assert.equal(client.isAuthenticated(), false);
  assert.equal(client.getSessionKind(), null);
  assert.equal(client.getOfflineLicense(), null);
});

test("offline session: selfBan is a local offline_session error and never posts", async () => {
  const vectors = await readOfflineVectors();
  const c = lifetimeCase(vectors);
  const posts = [];
  const client = new AuthForgeClient({
    appId: c.appId,
    // Explicit-license selfBan is an online API; this test covers that
    // dual-mode path. Offline-only clients omit the secret entirely.
    appSecret: "online-selfban",
    publicKey: c.publicKey,
    hwidOverride: c.hwid,
    // Closed port: any accidental network call fails loudly instead of hanging.
    apiBaseUrl: "http://127.0.0.1:9",
    onFailure: () => {},
  });
  client._postJson = async (p, body) => {
    posts.push([p, body]);
    return { status: "ok" };
  };
  assert.equal(client.loginFromFile(c.file), true);

  await assert.rejects(client.selfBan(), { message: "offline_session" });
  await assert.rejects(client.selfBan({ revokeLicense: false, blacklistHwid: false }), { message: "offline_session" });
  assert.deepEqual(posts, []);
  // Still authenticated offline afterwards; nothing was torn down.
  assert.equal(client.isAuthenticated(), true);

  // An explicit licenseKey is a request about a different credential and
  // legitimately takes the pre-session path with a fresh nonce.
  await client.selfBan({ licenseKey: "OTHER-KEY0-0000-0000" });
  assert.equal(posts.length, 1);
  assert.equal(posts[0][0], "/auth/selfban");
  assert.equal(posts[0][1].licenseKey, "OTHER-KEY0-0000-0000");
  assert.equal(posts[0][1].revokeLicense, false);
  assert.ok(typeof posts[0][1].nonce === "string" && posts[0][1].nonce.length > 0);
  assert.ok(!("sessionToken" in posts[0][1]));
});

test("offline session: heartbeat and grace entry points are no-ops", async () => {
  const vectors = await readOfflineVectors();
  const c = lifetimeCase(vectors);
  const client = new AuthForgeClient({
    appId: c.appId,
    appSecret: "",
    publicKey: c.publicKey,
    hwidOverride: c.hwid,
    onlineHeartbeat: true,
    onFailure: (reason) => {
      throw new Error(`unexpected failure ${reason}`);
    },
  });
  client._postJson = async () => {
    throw new Error("network must not be used for offline files");
  };
  assert.equal(client.loginFromFile(c.file), true);

  // Even if something calls the internal entry points, an offline session
  // never starts a timer, never checks in and never runs the grace check.
  client._startHeartbeatOnce();
  assert.equal(client._heartbeatStarted, false);
  assert.equal(client._heartbeatTimer, null);
  await client._heartbeatTick();
  assert.equal(client.isAuthenticated(), true);
  assert.equal(client.getSessionKind(), "offline");
});

test("loginFromFile rejects bad signature, wrong key, expired and HWID mismatch via onFailure", async () => {
  const vectors = await readOfflineVectors();
  const byName = Object.fromEntries(vectors.cases.map((c) => [c.name, c]));
  // Lifetime file: rejection reasons below must not turn into `expired` over time.
  const good = byName.good_lifetime;

  const make = (overrides = {}) => {
    const failures = [];
    const client = new AuthForgeClient({
      appId: good.appId,
      appSecret: "",
      publicKey: good.publicKey,
      hwidOverride: good.hwid,
      onFailure: (reason, error) => failures.push([reason, error?.message]),
      ...overrides,
    });
    return { client, failures };
  };

  {
    const { client, failures } = make();
    assert.equal(client.loginFromFile(byName.bad_signature_tampered_body.file), false);
    assert.deepEqual(failures, [["offline_login_failed", "bad_signature"]]);
    assert.equal(client.isAuthenticated(), false);
  }
  {
    const { client, failures } = make({ publicKey: vectors.keys.wrongPublicKey });
    assert.equal(client.loginFromFile(good.file), false);
    assert.deepEqual(failures, [["offline_login_failed", "bad_signature"]]);
  }
  {
    const { client, failures } = make();
    assert.equal(client.loginFromFile(byName.expired.file), false);
    assert.deepEqual(failures, [["offline_login_failed", "expired"]]);
  }
  {
    const { client, failures } = make({ hwidOverride: "otherhwid" });
    assert.equal(client.loginFromFile(good.file), false);
    assert.deepEqual(failures, [["offline_login_failed", "hwid_mismatch"]]);
  }
  {
    const { client, failures } = make({ appId: "other-app" });
    assert.equal(client.loginFromFile(good.file), false);
    assert.deepEqual(failures, [["offline_login_failed", "wrong_app"]]);
  }
  {
    const { client, failures } = make();
    assert.equal(client.loginFromFile("garbage"), false);
    // Not armor and not a readable path -> read error surfaces, never process.exit.
    assert.equal(failures.length, 1);
    assert.equal(failures[0][0], "offline_login_failed");
  }
});

test("loginFromFile failures are in getLastFailure() with the verifier's code, and never exit", async (t) => {
  const exit = t.mock.method(process, "exit", () => {});
  const vectors = await readOfflineVectors();
  const byName = Object.fromEntries(vectors.cases.map((c) => [c.name, c]));
  const good = byName.good_lifetime;
  const client = new AuthForgeClient({
    appId: good.appId,
    publicKey: good.publicKey,
    hwidOverride: good.hwid,
    exitOnFailure: true,
  });
  assert.equal(client.loginFromFile(byName.bad_signature_tampered_body.file), false);
  let last = client.getLastFailure();
  assert.deepEqual([last.reason, last.code, last.error.message], ["offline_login_failed", "bad_signature", "bad_signature"]);
  assert.equal(client.loginFromFile("no-such-license-file.authforge"), false);
  last = client.getLastFailure();
  assert.deepEqual([last.reason, last.code], ["offline_login_failed", "read_error"]);
  assert.equal(last.error.code, "ENOENT");
  assert.equal(exit.mock.callCount(), 0);
  assert.equal(client.loginFromFile(good.file), true);
  assert.equal(client.getLastFailure(), null);
});

test("loginFromFile reads a file from disk and client.verifyLicenseFile is side-effect free", async () => {
  const vectors = await readOfflineVectors();
  const c = lifetimeCase(vectors);
  const dir = await mkdtemp(path.join(os.tmpdir(), "authforge-offline-"));
  const filePath = path.join(dir, "license.authforge");
  await writeFile(filePath, c.file, "utf8");
  try {
    const client = new AuthForgeClient({
      appId: c.appId,
      appSecret: "",
      publicKey: c.publicKey,
      hwidOverride: c.hwid,
      onFailure: () => {},
    });
    const checked = client.verifyLicenseFile(filePath, { now: new Date(c.now) });
    assert.equal(checked.ok, true);
    assert.equal(client.isAuthenticated(), false);
    assert.equal(client.loginFromFile(filePath), true);
    assert.equal(client.isAuthenticated(), true);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("a client without appSecret logs in from a file; an online login then sends no secret", async () => {
  const vectors = await readOfflineVectors();
  const c = lifetimeCase(vectors);
  const client = new AuthForgeClient({
    appId: c.appId,
    publicKey: c.publicKey,
    hwidOverride: c.hwid,
    onFailure: () => {},
  });
  assert.equal(client.appSecret, "");
  assert.equal(client.loginFromFile(c.file), true);
  client.logout();
  const posts = [];
  client._postJson = async (p, body) => {
    posts.push([p, { ...body }]);
    return { status: "failed", error: "invalid_key" };
  };
  assert.equal(await client.login("XXXX-XXXX-XXXX-XXXX"), false);
  assert.equal(client.getLastFailure().code, "invalid_key");
  assert.equal(posts.length, 1);
  assert.equal(posts[0][0], "/auth/validate");
  assert.deepEqual(Object.keys(posts[0][1]).sort(), ["appId", "hwid", "hwidSource", "licenseKey", "nonce"]);
});

// ---------------------------------------------------------------------------
// Activation requests (`.authforge-request`)
// ---------------------------------------------------------------------------

test("SDK_TAG version matches package.json", async () => {
  const src = await readFile(path.join(here, "authforge.mjs"), "utf8");
  const pkg = JSON.parse(await readFile(path.join(here, "package.json"), "utf8"));
  const match = src.match(/^const SDK_TAG = "node\/([^"]+)";$/m);
  assert.ok(match, "SDK_TAG constant not found");
  assert.equal(match[1], pkg.version);
});

test("createActivationRequest matches committed vectors for the same inputs", async () => {
  const raw = await readFile(path.join(here, "activation_request_vectors.json"), "utf8");
  const vectors = JSON.parse(raw);
  const dummyKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
  for (const c of vectors.cases) {
    if (!c.inputs) continue;
    const client = new AuthForgeClient({
      appId: c.inputs.appId,
      publicKey: dummyKey,
      hwidOverride: c.inputs.hwid,
    });
    const got = client.createActivationRequest({
      createdAt: c.inputs.createdAt,
      omitOs: !c.inputs.os,
      omitSdk: !c.inputs.sdk,
      includeMachineName: Boolean(c.inputs.machineName),
      machineName: c.inputs.machineName,
      os: c.inputs.os,
      sdk: c.inputs.sdk,
      licenseKey: c.inputs.licenseKey ?? "",
    });
    assert.equal(got, c.file, c.name);
    assert.equal(formatActivationRequest(c.inputs), c.file, `${c.name} formatActivationRequest`);
  }
});

test("createActivationRequest works with no app secret and before login", () => {
  const client = new AuthForgeClient({
    appId: "test-app",
    publicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    hwidOverride: "testhwid",
  });
  const file = client.createActivationRequest({
    createdAt: "2026-09-11T12:00:00.000Z",
    omitOs: true,
    omitSdk: true,
  });
  assert.match(file, /BEGIN AUTHFORGE ACTIVATION REQUEST/);
  assert.equal(file.includes("BEGIN AUTHFORGE LICENSE"), false);
  assert.equal(file.includes("machineName"), false);
});

test("writeActivationRequest writes UTF-8 next to the app", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "authforge-request-"));
  try {
    const dest = path.join(dir, "machine.authforge-request");
    const client = new AuthForgeClient({
      appId: "test-app",
      publicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      hwidOverride: "testhwid",
    });
    client.writeActivationRequest(dest, {
      createdAt: "2026-09-11T12:00:00.000Z",
      omitOs: true,
      omitSdk: true,
    });
    const written = await readFile(dest, "utf8");
    assert.equal(written, client.createActivationRequest({
      createdAt: "2026-09-11T12:00:00.000Z",
      omitOs: true,
      omitSdk: true,
    }));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// Self-serve offline activation (`POST /auth/offline/activate`)
// ---------------------------------------------------------------------------

async function readSelfServeVectors() {
  const raw = await readFile(path.join(here, "self_serve_activation_vectors.json"), "utf8");
  return JSON.parse(raw);
}

/**
 * Local HTTP server that records every request (method, path, headers,
 * parsed JSON body) and answers each one with `respond(request)` -> [status, body].
 */
/**
 * A server that records each request and answers with `respond(request)`:
 * `[status, body]`, `"drop"` (the request is read, then the connection
 * closes without an answer) or `["truncate", status, body]` (the headers and
 * half the body, then the connection closes).
 */
async function withRecordingServer(respond, fn) {
  const requests = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", async () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      const request = { method: req.method, path: req.url, headers: req.headers, body: JSON.parse(raw) };
      requests.push(request);
      const answer = await respond(request);
      if (answer === "drop") {
        req.socket.end();
        return;
      }
      if (answer[0] === "truncate") {
        const text = JSON.stringify(answer[2]);
        res.writeHead(answer[1], { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(text) });
        res.write(text.slice(0, Math.floor(text.length / 2)), () => req.socket.end());
        return;
      }
      const [status, body] = answer;
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(typeof body === "string" ? body : JSON.stringify(body));
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    return await fn(`http://127.0.0.1:${server.address().port}`, requests);
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
}

function selfServeClient(vectors, apiBaseUrl, overrides = {}) {
  const { config } = vectors;
  const failures = [];
  const sleeps = [];
  const client = new AuthForgeClient({
    appId: config.appId,
    appSecret: config.appSecret,
    publicKey: config.publicKey,
    hwidOverride: config.hwid,
    apiBaseUrl,
    onFailure: (reason, error) => failures.push([reason, error?.code ?? error?.message]),
    ...overrides,
  });
  // Rate-limit and network retries without the real 2s/5s waits.
  client._sleep = async (seconds) => {
    sleeps.push(seconds);
  };
  return { client, failures, sleeps };
}

function assertActivationRequests(vectors, client, requests) {
  const { config, request: spec } = vectors;
  assert.ok(requests.length >= 1);
  for (const req of requests) {
    assert.equal(req.method, spec.method);
    assert.equal(req.path, spec.path);
    assert.deepEqual(Object.keys(req.body).sort(), [...spec.bodyFields].sort());
    assert.equal(req.body.appId, config.appId);
    assert.equal(req.body.appSecret, config.appSecret);
    assert.equal(req.body.licenseKey, config.licenseKey);
    assert.equal(req.body.hwid, config.hwid);
    assert.equal(req.body.hwid, client.getHwid());
    assert.match(req.body.nonce, /^[0-9a-f]{32}$/);
  }
  // Every attempt (rate-limit retries included) carries a fresh nonce.
  assert.equal(new Set(requests.map((r) => r.body.nonce)).size, requests.length);
}

/** Sorted directory entries, or `null` when the directory does not exist. */
async function listDir(dir) {
  try {
    return (await readdir(dir)).sort();
  } catch (error) {
    if (error?.code === "ENOENT") return null;
    throw error;
  }
}

for (const vectorCase of (await readSelfServeVectors()).cases) {
  const { expect } = vectorCase;
  // Error cases run twice: with no file at `path` (must not be created) and
  // with a pre-existing file (must be left byte-for-byte untouched).
  const variants = expect.outcome === "activated" ? ["absent"] : ["absent", "existing"];
  for (const variant of variants) {
    test(`self-serve activation vector ${vectorCase.name} (${variant} file)`, async () => {
      const vectors = await readSelfServeVectors();
      const dir = await mkdtemp(path.join(os.tmpdir(), "authforge-activate-"));
      const targetDir = path.join(dir, "nested", "licenses");
      const target = path.join(targetDir, "license.authforge");
      const preexisting = "PRE-EXISTING FILE: must not change\n";
      if (variant === "existing") {
        await mkdir(targetDir, { recursive: true });
        await writeFile(target, preexisting, "utf8");
      }
      try {
        await withRecordingServer(
          () => [vectorCase.response.status, vectorCase.response.body],
          async (apiBaseUrl, requests) => {
            const { client, failures, sleeps } = selfServeClient(vectors, apiBaseUrl);

            if (expect.outcome === "activated") {
              assert.equal(await client.activateOffline(vectors.config.licenseKey, { path: target }), true);
              assert.equal(expect.writesFile, true);
              const written = await readFile(target);
              assert.ok(written.equals(Buffer.from(expect.fileWritten, "utf8")), "file bytes match fileWritten");
              assert.deepEqual(await listDir(targetDir), ["license.authforge"], "no temp files left behind");
              assert.equal(client.isAuthenticated(), true);
              assert.equal(client.getSessionKind(), expect.sessionKind);
              assert.deepEqual(client.getLicenseVariables(), expect.licenseVariables);
              assert.deepEqual(client.getAppVariables(), expect.appVariables);
              assert.equal(client._sessionToken, null);
              assert.equal(client._heartbeatStarted, false);
              assert.equal(client._heartbeatTimer, null);
              const offline = client.getOfflineLicense();
              assert.equal(offline.licenseKey, vectors.config.licenseKey);
              assert.equal(offline.jti, vectorCase.response.body.jti);
              assert.equal(offline.expiresAt, null);
              assert.deepEqual(offline.hwidPolicy, { mode: "bound", hwids: [vectors.config.hwid] });
              // replay true/false (200/201) is handled identically: same bytes, same session.
              assert.equal(vectorCase.response.body.replay, expect.replay);
              assert.equal(requests.length, 1);
              assert.deepEqual(sleeps, []);
              // The written file is exactly what loginFromFile() accepts on the next launch.
              const { client: nextLaunch } = selfServeClient(vectors, "http://127.0.0.1:9");
              assert.equal(nextLaunch.loginFromFile(target), true);
              assert.deepEqual(nextLaunch.getLicenseVariables(), expect.licenseVariables);
            } else {
              const error = await client.activateOffline(vectors.config.licenseKey, { path: target }).then(
                () => assert.fail("expected activateOffline to reject"),
                (err) => err,
              );
              assert.ok(error instanceof AuthForgeError, String(error));
              assert.equal(error.code, expect.errorCode);
              assert.equal(error.fatal, expect.fatal);
              assert.equal(error.transient, !expect.fatal);
              assert.equal(isTransientError(error), !expect.fatal);
              if (expect.detail !== undefined) {
                assert.ok(error.message.includes(expect.detail), `${error.message} includes ${expect.detail}`);
              }
              assert.equal(expect.writesFile, false);
              if (variant === "existing") {
                assert.equal(await readFile(target, "utf8"), preexisting);
                assert.deepEqual(await listDir(targetDir), ["license.authforge"], "no temp files left behind");
              } else {
                const entries = await listDir(targetDir);
                assert.ok(entries === null || entries.length === 0, `nothing written: ${entries}`);
              }
              assert.equal(client.isAuthenticated(), false);
              assert.equal(client.getSessionKind(), null);
              assert.equal(client.getOfflineLicense(), null);
              assert.equal(client._heartbeatStarted, false);
              if (expect.errorCode === "rate_limited") {
                assert.equal(requests.length, 3);
                assert.deepEqual(sleeps, [2, 5]);
              } else {
                assert.equal(requests.length, 1);
                assert.deepEqual(sleeps, []);
              }
            }
            assertActivationRequests(vectors, client, requests);
            assert.deepEqual(failures, [], "activateOffline never calls onFailure");
          },
        );
      } finally {
        await rm(dir, { recursive: true, force: true });
      }
    });
  }
}

test("self-serve activation: the server's hwid_mismatch and a rejected file stay distinguishable", async () => {
  const vectors = await readSelfServeVectors();
  const byName = Object.fromEntries(vectors.cases.map((c) => [c.name, c]));
  const codes = [];
  for (const name of ["error_hwid_mismatch", "reject_other_hwid"]) {
    await withRecordingServer(
      () => [byName[name].response.status, byName[name].response.body],
      async (apiBaseUrl) => {
        const { client } = selfServeClient(vectors, apiBaseUrl);
        await client.activateOffline(vectors.config.licenseKey).catch((error) => codes.push(error.code));
      },
    );
  }
  assert.deepEqual(codes, ["hwid_mismatch", "offline_file_rejected"]);
});

test("self-serve activation replaces a stale file at path (the re-activation pattern)", async () => {
  const vectors = await readSelfServeVectors();
  const good = vectors.cases.find((c) => c.name === "activated_replay");
  const dir = await mkdtemp(path.join(os.tmpdir(), "authforge-activate-"));
  const target = path.join(dir, "license.authforge");
  // e.g. a file bound to this machine's old hardware: loginFromFile fails, so the app re-activates.
  await writeFile(target, "stale file from old hardware\n", "utf8");
  try {
    await withRecordingServer(
      () => [good.response.status, good.response.body],
      async (apiBaseUrl) => {
        const { client } = selfServeClient(vectors, apiBaseUrl);
        assert.equal(client.loginFromFile(target), false);
        assert.equal(await client.activateOffline(vectors.config.licenseKey, { path: target }), true);
        assert.equal(await readFile(target, "utf8"), good.expect.fileWritten);
        assert.deepEqual(await listDir(dir), ["license.authforge"]);
        assert.equal(client.getSessionKind(), "offline");
      },
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("self-serve activation without path starts the offline session and writes nothing", async () => {
  const vectors = await readSelfServeVectors();
  const good = vectors.cases.find((c) => c.name === "activated_new_machine");
  await withRecordingServer(
    () => [good.response.status, good.response.body],
    async (apiBaseUrl, requests) => {
      const { client } = selfServeClient(vectors, apiBaseUrl);
      assert.equal(await client.activateOffline(vectors.config.licenseKey), true);
      assert.equal(client.getSessionKind(), "offline");
      assert.deepEqual(client.getLicenseVariables(), good.expect.licenseVariables);
      assert.equal(requests.length, 1);
    },
  );
});

test("self-serve activation replaces an online session (no heartbeat left running)", async () => {
  const vectors = await readSelfServeVectors();
  const good = vectors.cases.find((c) => c.name === "activated_replay");
  await withRecordingServer(
    () => [good.response.status, good.response.body],
    async (apiBaseUrl) => {
      const { client } = selfServeClient(vectors, apiBaseUrl, { onlineHeartbeat: true });
      client._sessionToken = "session.validate.token";
      client._sessionKind = "online";
      client._authenticated = true;
      client._startHeartbeatOnce();
      assert.notEqual(client._heartbeatTimer, null);
      assert.equal(await client.activateOffline(vectors.config.licenseKey), true);
      assert.equal(client.getSessionKind(), "offline");
      assert.equal(client._sessionToken, null);
      assert.equal(client._heartbeatStarted, false);
      assert.equal(client._heartbeatTimer, null);
      client.logout();
    },
  );
});

test("self-serve activation without an app secret sends the request without the field", async () => {
  const vectors = await readSelfServeVectors();
  const good = vectors.cases.find((c) => c.name === "activated_new_machine");
  const dir = await mkdtemp(path.join(os.tmpdir(), "authforge-activate-"));
  const target = path.join(dir, "license.authforge");
  try {
    await withRecordingServer(
      () => [good.response.status, good.response.body],
      async (apiBaseUrl, requests) => {
        for (const appSecret of [undefined, null, ""]) {
          const { client, failures } = selfServeClient(vectors, apiBaseUrl, { appSecret });
          assert.equal(await client.activateOffline(vectors.config.licenseKey, { path: target }), true);
          assert.equal(client.isAuthenticated(), true);
          assert.equal(client.getSessionKind(), "offline");
          assert.deepEqual(failures, []);
          client.logout();
        }
        assert.equal(requests.length, 3);
        for (const request of requests) {
          assert.equal(request.path, vectors.request.path);
          assert.deepEqual(Object.keys(request.body).sort(), ["appId", "hwid", "hwidSource", "licenseKey", "nonce"]);
          assert.equal(request.body.licenseKey, vectors.config.licenseKey);
          assert.equal(request.body.hwid, vectors.config.hwid);
        }
        assert.deepEqual(await listDir(dir), ["license.authforge"]);
      },
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("self-serve activation answered app_secret_required rejects with the code and what to change", async () => {
  const vectors = await readSelfServeVectors();
  const dir = await mkdtemp(path.join(os.tmpdir(), "authforge-activate-"));
  const target = path.join(dir, "license.authforge");
  try {
    await withRecordingServer(
      () => [401, { status: "failed", error: "app_secret_required" }],
      async (apiBaseUrl, requests) => {
        const { client, failures, sleeps } = selfServeClient(vectors, apiBaseUrl, { appSecret: undefined });
        await assert.rejects(client.activateOffline(vectors.config.licenseKey, { path: target }), (error) => {
          assert.ok(error instanceof AuthForgeError);
          assert.equal(error.code, "app_secret_required");
          assert.equal(error.message, APP_SECRET_REQUIRED_MESSAGE);
          assert.equal(error.fatal, true);
          return true;
        });
        assert.equal(requests.length, 1, "a definitive answer is not retried");
        assert.deepEqual(sleeps, []);
        assert.deepEqual(failures, []);
        assert.equal(client.isAuthenticated(), false);
        assert.deepEqual(await listDir(dir), []);
      },
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("self-serve activation validates its arguments before any request", async () => {
  const vectors = await readSelfServeVectors();
  const { client } = selfServeClient(vectors, "http://127.0.0.1:9");
  client._postJson = async () => {
    throw new Error("must not post");
  };
  await assert.rejects(client.activateOffline(""), { message: "licenseKey must be a non-empty string" });
  await assert.rejects(client.activateOffline("KEY", { path: "" }), {
    message: "path must be a non-empty string when set",
  });
  await assert.rejects(client.activateOffline("KEY", { path: 42 }), {
    message: "path must be a non-empty string when set",
  });

  // A client without an app secret is checked the same way: there is no
  // longer a refusal for the missing secret in between.
  const { client: noSecret } = selfServeClient(vectors, "http://127.0.0.1:9", { appSecret: "" });
  noSecret._postJson = client._postJson;
  await assert.rejects(noSecret.activateOffline(""), { message: "licenseKey must be a non-empty string" });
  await assert.rejects(noSecret.activateOffline("KEY", { path: "" }), {
    message: "path must be a non-empty string when set",
  });
});

test("self-serve activation sends the same HWID as login() (machine fingerprint, no override)", async () => {
  const vectors = await readSelfServeVectors();
  const client = new AuthForgeClient({
    appId: vectors.config.appId,
    appSecret: vectors.config.appSecret,
    publicKey: vectors.config.publicKey,
    onFailure: () => {},
  });
  const posts = [];
  client._postJson = async (p, body) => {
    posts.push([p, { ...body }]);
    return { status: "failed", error: "invalid_key" };
  };
  assert.equal(await client.login(vectors.config.licenseKey), false);
  await assert.rejects(client.activateOffline(vectors.config.licenseKey), { code: "invalid_key" });
  assert.deepEqual(
    posts.map(([p]) => p),
    ["/auth/validate", "/auth/offline/activate"],
  );
  assert.equal(posts[1][1].hwid, posts[0][1].hwid);
  assert.equal(posts[1][1].hwid, client.getHwid());
  assert.equal(posts[1][1].hwid, client._getHwid());
  assert.notEqual(posts[1][1].nonce, posts[0][1].nonce);
});

test("self-serve activation network failure rejects and never exits, even without onFailure", async (t) => {
  const exit = t.mock.method(process, "exit", () => {});
  const vectors = await readSelfServeVectors();
  // Closed port: connection refused on both attempts.
  const { client, sleeps } = selfServeClient(vectors, "http://127.0.0.1:9", { onFailure: null });
  await assert.rejects(client.activateOffline(vectors.config.licenseKey), (error) => {
    assert.ok(error instanceof AuthForgeError);
    assert.equal(error.code, "network_error");
    assert.equal(error.transient, true);
    return true;
  });
  assert.deepEqual(sleeps, [2], "one network retry, as login() does");
  assert.equal(exit.mock.calls.length, 0);
  assert.equal(client.isAuthenticated(), false);
});

test("self-serve activation maps non-JSON bodies to the existing transient codes", async () => {
  const vectors = await readSelfServeVectors();
  for (const [status, body, code] of [
    [502, "<html>bad gateway</html>", "http_error_502"],
    [200, "not json", "invalid_json_response"],
    [200, "[]", "response_not_json_object"],
  ]) {
    await withRecordingServer(
      () => [status, body],
      async (apiBaseUrl) => {
        const { client } = selfServeClient(vectors, apiBaseUrl);
        await assert.rejects(client.activateOffline(vectors.config.licenseKey), (error) => {
          assert.ok(error instanceof AuthForgeError, String(error));
          assert.equal(error.code, code);
          assert.equal(error.transient, true);
          return true;
        });
        assert.equal(client.isAuthenticated(), false);
      },
    );
  }
});

test("self-serve activation write failure leaves no file and no session", async () => {
  const vectors = await readSelfServeVectors();
  const good = vectors.cases.find((c) => c.name === "activated_new_machine");
  const dir = await mkdtemp(path.join(os.tmpdir(), "authforge-activate-"));
  // A regular file where the parent directory should be, so mkdir fails.
  const blocker = path.join(dir, "not-a-dir");
  await writeFile(blocker, "x", "utf8");
  try {
    await withRecordingServer(
      () => [good.response.status, good.response.body],
      async (apiBaseUrl) => {
        const { client, failures } = selfServeClient(vectors, apiBaseUrl);
        await assert.rejects(
          client.activateOffline(vectors.config.licenseKey, { path: path.join(blocker, "license.authforge") }),
          (error) => {
            assert.ok(error instanceof AuthForgeError);
            assert.equal(error.code, "file_write_failed");
            assert.equal(error.transient, true);
            return true;
          },
        );
        assert.equal(client.isAuthenticated(), false);
        assert.deepEqual(failures, []);
        assert.deepEqual(await listDir(dir), ["not-a-dir"]);
      },
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("self-serve activation codes are known and fatal", () => {
  for (const code of [
    "offline_activation_disabled",
    "offline_activation_requires_perpetual",
    "offline_activation_requires_seats",
    "offline_activation_limit_reached",
    "offline_file_rejected",
  ]) {
    assert.ok(knownServerErrors.includes(code), code);
    assert.ok(definitiveErrorCodes.includes(code), code);
    assert.equal(new AuthForgeError(code).fatal, true, code);
  }
});

// The sections of hwid_vectors.json that the Python, C# and C++ SDKs are held
// to (this SDK's fingerprint has no disk input and no refusal): the file is
// what the generator writes, and the generator's reference functions give the
// answers written out here by hand, so the vectors do not vouch for themselves.
test("hwid_vectors.json is what its generator writes, and the reference rules for the other SDKs' fingerprint hold", async () => {
  const generator = await import("./generate_hwid_vectors.mjs");
  const text = await readFile(path.join(here, "hwid_vectors.json"), "utf8");
  assert.equal(text, generator.serialize());

  const volume = (mountPoint, uuid, free) =>
    ["    Volume:", "", `      Free: ${free}`, `      Mount Point: ${mountPoint}`, `      Volume UUID: ${uuid}`, ""].join("\n");
  const update = volume("/System/Volumes/Update/mnt1", "11111111-AAAA-4AAA-8AAA-111111111111", "1 GB (1,000 bytes)");
  const data = (free) => volume("/System/Volumes/Data", "22222222-BBBB-4BBB-8BBB-222222222222", free);
  const root = volume("/", "33333333-CCCC-4CCC-8CCC-333333333333", "1 GB (1,000 bytes)");
  const dataInput = "22222222-bbbb-4bbb-8bbb-222222222222";
  const { macosDiskInput } = generator;
  assert.equal(macosDiskInput(`Storage:\n\n${update}\n${data("1 GB (1,000 bytes)")}\n${root}`), dataInput);
  assert.equal(macosDiskInput(`Storage:\n\n${update}\n${data("2 GB (2,000 bytes)")}\n${root}`), dataInput, "free space is not part of the input");
  assert.equal(macosDiskInput(`Storage:\n\n${data("1 GB (1,000 bytes)")}\n${root}`), dataInput, "nor is the order of the volumes");
  assert.equal(macosDiskInput(`Storage:\n\n${root}\n${data("1 GB (1,000 bytes)")}`), dataInput);
  assert.equal(macosDiskInput(`Storage:\n\n${update}\n${root}`), "33333333-cccc-4ccc-8ccc-333333333333", "no data volume: the root volume");
  assert.equal(macosDiskInput(`Storage:\n\n${update}`), "empty");
  assert.equal(macosDiskInput(""), "empty");

  const { usableMacDisk, usableNode } = generator;
  assert.equal(usableMacDisk("mac-unavailable", "empty"), false);
  assert.equal(usableMacDisk("000000000000", "unavailable"), false);
  assert.equal(usableMacDisk("00:00:00:00:00:00".replaceAll(":", ""), "disk-unavailable"), false);
  assert.equal(usableMacDisk("mac-unavailable", "S3Z9NB0K123456A"), true, "a disk serial is enough");
  assert.equal(usableMacDisk("0242ac110002", "empty"), true, "a network address is enough");
  assert.equal(usableNode("0242ac110002"), true);
  assert.equal(usableNode("010000000000"), false, "bit 40 set: Python's random number");
  assert.equal(usableNode("000000000000"), true);

  const vectors = JSON.parse(text);
  assert.ok(vectors.macosDiskInput.cases.length >= 12);
  assert.ok(vectors.unusable.macDisk.some((c) => c.usable) && vectors.unusable.macDisk.some((c) => !c.usable));
  assert.ok(vectors.unusable.pythonNode.some((c) => c.usable) && vectors.unusable.pythonNode.some((c) => !c.usable));
});

test("HWID v2 helpers match hwid_vectors.json", async () => {
  const vectors = JSON.parse(await readFile(path.join(here, "hwid_vectors.json"), "utf8"));
  assert.equal(vectors.version, 3);
  for (const c of vectors.hwid) {
    assert.equal(hwidFromMachineId(c.appId, c.machineId), c.hwid, c.name);
  }
  for (const c of vectors.normalize) {
    assert.equal(normalizeMachineId(c.raw), c.expect, c.name);
  }
  for (const c of vectors.ioreg) {
    assert.equal(parseIoregPlatformUuid(c.output), c.expect, c.name);
  }
  for (const c of vectors.regQuery) {
    assert.equal(parseRegQueryMachineGuid(c.output), c.expect, c.name);
  }
});

test("HWID override still bypasses machine id derivation", () => {
  const client = new AuthForgeClient({ appId: "app-id", publicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", hwidOverride: "  tg:42  " });
  assert.equal(client.getHwid(), "tg:42");
  assert.equal(client.getHwidSource(), "override");
});

const MACHINE_GUID = "1B2C3D4E-5F60-4A7B-8C9D-0E1F2A3B4C5D";
const REG_OUTPUT = `\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Cryptography\r\n    MachineGuid    REG_SZ    ${MACHINE_GUID}\r\n\r\n`;
const IOREG_OUTPUT = `+-o J314sAP  <class IOPlatformExpertDevice>\n    {\n      "IOPlatformUUID" = "${MACHINE_GUID}"\n    }\n`;
const commandAnswer = (stdout) => ({ error: null, status: 0, signal: null, stdout });
const commandError = (code) => ({ error: Object.assign(new Error(`spawnSync ${code}`), { code }), status: null, signal: code === "ETIMEDOUT" ? "SIGTERM" : null, stdout: "" });
const commandExit = (status) => ({ error: null, status, signal: null, stdout: "" });
const REG_NO_GUID = "ERROR: The system was unable to find the specified registry key or value.\r\n";

/**
 * A client class on a pretend machine: the platform, the machine id files
 * (an object, which a test may change later) and the answers of each
 * machine id command run, in order. `calls` records what it read and ran.
 */
function fakeMachineClass({ platform, files = {}, commands = [], regExe = "C:\\Windows\\System32\\reg.exe", mac = "aa:bb:cc:dd:ee:ff", calls = [] } = {}) {
  return class FakeMachineClient extends AuthForgeClient {
    _machineIdPlatform() {
      return platform;
    }
    _readMachineIdFile(file) {
      calls.push(["read", file]);
      if (Object.hasOwn(files, file)) {
        return files[file];
      }
      throw Object.assign(new Error(`ENOENT: no such file or directory, open '${file}'`), { code: "ENOENT" });
    }
    _regExePath() {
      if (regExe instanceof Error) {
        throw regExe;
      }
      return regExe;
    }
    _runMachineIdCommand(file, args, timeoutMs) {
      calls.push(["run", file, timeoutMs]);
      assert.ok(commands.length > 0, "an unexpected command run");
      return commands.shift();
    }
    _safeMacAddress() {
      calls.push(["mac"]);
      return mac;
    }
  };
}

/**
 * A client on a pretend machine (see fakeMachineClass). `warnings` holds what
 * console.warn received from construction until the next fakeMachineClient
 * call of the same test, or the end of the test.
 */
const warnSinks = new WeakMap();
function fakeMachineClient(t, { hwidOverride, ...machine } = {}) {
  let sink = warnSinks.get(t);
  if (!sink) {
    sink = { warnings: [] };
    t.mock.method(console, "warn", (message) => sink.warnings.push(message));
    warnSinks.set(t, sink);
  }
  const warnings = [];
  sink.warnings = warnings;
  const calls = [];
  const Client = fakeMachineClass({ ...machine, calls });
  const client = new Client({ appId: "hwid-app", publicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", hwidOverride });
  return { client, calls, warnings, leftover: machine.commands ?? [] };
}

const REG = "C:\\Windows\\System32\\reg.exe";
const machineIdHwid = hwidFromMachineId("hwid-app", MACHINE_GUID.toLowerCase());
const fallbackWarning = (reason) => `AuthForge: could not read the OS machine id (${reason}); using the legacy fingerprint as the HWID`;
const withoutMac = (calls) => calls.filter(([kind]) => kind !== "mac");

test("Windows: the HWID comes from MachineGuid through reg.exe, with no warning", (t) => {
  const { client, calls, warnings } = fakeMachineClient(t, { platform: "win32", commands: [commandAnswer(REG_OUTPUT)] });
  assert.deepEqual(calls, [["run", REG, 2000]]);
  assert.equal(client.getHwidSource(), "machine-id");
  assert.equal(client.getHwid(), machineIdHwid);
  assert.deepEqual(client._hwidReportFields(), { hwidSource: "machine-id", hwidRead: "first" });
  // Nothing more is read once the HWID is settled, and no fingerprint is taken.
  assert.deepEqual(calls, [["run", REG, 2000]]);
  assert.deepEqual(warnings, []);
});

for (const [label, first] of [
  ["fails with ETIMEDOUT", commandError("ETIMEDOUT")],
  ["fails with ENOENT", commandError("ENOENT")],
  ["fails with EACCES", commandError("EACCES")],
  ["exits with status 1", commandExit(1)],
  ["is killed by a signal", { error: null, status: null, signal: "SIGKILL", stdout: "" }],
]) {
  test(`a machine id command that ${label} is run once more with 5 s before any fallback`, (t) => {
    const { client, calls, warnings } = fakeMachineClient(t, {
      platform: "win32",
      commands: [first, commandAnswer(REG_OUTPUT)],
    });
    assert.deepEqual(calls, [["run", REG, 2000], ["run", REG, 5000]]);
    assert.equal(client.getHwidSource(), "machine-id");
    assert.equal(client.getHwid(), machineIdHwid);
    assert.deepEqual(client._hwidReportFields(), { hwidSource: "machine-id", hwidRead: "retry" });
    assert.deepEqual(calls, [["run", REG, 2000], ["run", REG, 5000]]);
    assert.deepEqual(warnings, []);
  });
}

test("a machine id that cannot be read at construction is read once more at the first use of the HWID", (t) => {
  for (const use of [
    (client) => client.getHwid(),
    (client) => client.getHwidSource(),
    (client) => client.createActivationRequest(),
    (client) => client.verifyLicenseFile("-----BEGIN AUTHFORGE LICENSE-----\nnot a file\n"),
    (client) => client._hwidReportFields(),
  ]) {
    const { client, calls, warnings, leftover } = fakeMachineClient(t, {
      platform: "win32",
      commands: [commandError("ETIMEDOUT"), commandError("ETIMEDOUT"), commandAnswer(REG_OUTPUT)],
    });
    // Construction: the two runs of 3.2.0, then nothing: no warning, and no
    // fallback fingerprint is taken.
    assert.deepEqual(calls, [["run", REG, 2000], ["run", REG, 5000]]);
    assert.deepEqual(warnings, []);
    use(client);
    // The late read is one run with the longer deadline.
    assert.deepEqual(calls, [["run", REG, 2000], ["run", REG, 5000], ["run", REG, 5000]]);
    assert.deepEqual(leftover, []);
    assert.equal(client.getHwidSource(), "machine-id");
    assert.equal(client.getHwid(), machineIdHwid);
    assert.deepEqual(client._hwidReportFields(), { hwidSource: "machine-id", hwidRead: "late" });
    assert.equal(calls.length, 3, "a settled HWID is never read again");
    assert.deepEqual(warnings, []);
  }
});

for (const [label, commands, reason, code, runs] of [
  ["times out every time", [commandError("ETIMEDOUT"), commandError("ETIMEDOUT"), commandError("ETIMEDOUT")], "reg.exe did not answer within 5 s", "timeout", 3],
  ["cannot start", [commandError("EACCES"), commandError("EACCES"), commandError("EACCES")], "reg.exe could not start (EACCES)", "not-started", 3],
  ["exits with an error every time", [commandExit(1), commandExit(1), commandExit(1)], "reg.exe exited with status 1", "failed", 3],
  ["prints no MachineGuid (not run again at construction)", [commandAnswer(REG_NO_GUID), commandAnswer(REG_NO_GUID)], "reg.exe printed no usable machine id", "no-id", 2],
  ["fails in one way at construction and in another at the first use", [commandError("ETIMEDOUT"), commandError("ETIMEDOUT"), commandExit(1)], "reg.exe exited with status 1", "failed", 3],
]) {
  test(`Windows: when reg.exe ${label}, the HWID is the legacy fingerprint and one warning at the first use names the reason`, (t) => {
    const { client, calls, warnings, leftover } = fakeMachineClient(t, { platform: "win32", commands });
    assert.equal(calls.length, runs - 1);
    assert.deepEqual(warnings, [], "nothing is written at construction");
    assert.equal(client.getHwidSource(), "legacy");
    assert.deepEqual(leftover, []);
    assert.deepEqual(calls.at(-2), ["run", REG, 5000], "the late read has the longer deadline");
    assert.equal(client.getHwid(), hwidFromMachineId("hwid-app", `legacy:${client._legacyFingerprint()}`));
    assert.deepEqual(client._hwidReportFields(), { hwidSource: "legacy", hwidFallbackReason: code, hwidFallbackAddress: "found" });
    assert.equal(client.getHwid(), client.getHwid());
    assert.equal(withoutMac(calls).length, runs, "a settled HWID is never read again");
    assert.deepEqual(warnings, [fallbackWarning(reason)]);
  });
}

test("the legacy fingerprint is the one 3.2.0 computed: the same inputs in the same order", (t) => {
  const { client } = fakeMachineClient(t, { platform: "freebsd", mac: "01:23:45:67:89:ab" });
  const material = `mac:01:23:45:67:89:ab|cpu:${client._safeCpuInfo()}|host:${client._safeHostname()}`;
  const legacy = createHash("sha256").update(material, "utf8").digest("hex");
  assert.equal(client.getHwid(), hwidFromMachineId("hwid-app", `legacy:${legacy}`));
});

// How the three inputs of the legacy fingerprint are read. The test above
// holds how they are joined and hashed; these hold the reads themselves, so
// that a change to one of them (which would move every machine on the
// fallback to another HWID) fails here.
test("the legacy fingerprint's inputs are read as 3.2.0 read them: the address, the processor and the host name", (t) => {
  const reader = Object.create(AuthForgeClient.prototype);
  const entry = (mac, internal = false) => ({ address: "192.0.2.1", family: "IPv4", mac, internal });
  const interfaces = t.mock.method(os, "networkInterfaces", () => ({}));
  const address = (list) => {
    interfaces.mock.mockImplementation(() => list);
    return reader._safeMacAddress();
  };
  // The first interface that is not internal and whose address is not all
  // zeros, in the order the OS lists them, in lower case with colons.
  assert.equal(address({ lo: [entry("00:00:00:00:00:00", true)], eth0: [entry("0A:1B:2C:3D:4E:5F")], eth1: [entry("11:22:33:44:55:66")] }), "0a:1b:2c:3d:4e:5f");
  assert.equal(address({ eth1: [entry("11:22:33:44:55:66")], eth0: [entry("0a:1b:2c:3d:4e:5f")] }), "11:22:33:44:55:66", "the first one listed, not the lowest");
  assert.equal(address({ lo: [entry("AA:BB:CC:DD:EE:FF", true)], eth0: [entry("0a:1b:2c:3d:4e:5f")] }), "0a:1b:2c:3d:4e:5f", "an internal interface is passed over, whatever its address");
  assert.equal(address({ tun0: [entry("00:00:00:00:00:00")], eth0: [entry("0a:1b:2c:3d:4e:5f")] }), "0a:1b:2c:3d:4e:5f", "an address of zeros is passed over");
  assert.equal(address({ eth0: [entry("00:00:00:00:00:00"), entry(" 0A:1B:2C:3D:4E:5F ")] }), "0a:1b:2c:3d:4e:5f", "a later entry of the same interface counts, trimmed");
  assert.equal(address({ eth0: undefined, eth1: [null, entry("")] }), "unavailable");
  assert.equal(address({ lo: [entry("00:00:00:00:00:00", true)] }), "unavailable");
  assert.equal(address({}), "unavailable");
  assert.equal(address(null), "unavailable");
  interfaces.mock.mockImplementation(() => {
    throw new Error("no interfaces");
  });
  assert.equal(reader._safeMacAddress(), "unavailable");

  // The model of the first processor, as the OS gives it.
  const cpus = t.mock.method(os, "cpus", () => [{ model: "Intel(R) Core(TM) i7-9700K CPU @ 3.60GHz" }, { model: "another" }]);
  assert.equal(reader._safeCpuInfo(), "Intel(R) Core(TM) i7-9700K CPU @ 3.60GHz");
  cpus.mock.mockImplementation(() => [{ model: "  Apple M1  " }]);
  assert.equal(reader._safeCpuInfo(), "  Apple M1  ", "not trimmed");
  cpus.mock.mockImplementation(() => []);
  assert.equal(reader._safeCpuInfo(), "unavailable");
  cpus.mock.mockImplementation(() => [{ model: "" }]);
  assert.equal(reader._safeCpuInfo(), "unavailable");
  cpus.mock.mockImplementation(() => {
    throw new Error("no cpus");
  });
  assert.equal(reader._safeCpuInfo(), "unavailable");

  // The host name, as the OS gives it: not lower-cased, not cut at a dot.
  const hostname = t.mock.method(os, "hostname", () => "Desk-07.Example.Lan");
  assert.equal(reader._safeHostname(), "Desk-07.Example.Lan");
  hostname.mock.mockImplementation(() => "");
  assert.equal(reader._safeHostname(), "unavailable");
  hostname.mock.mockImplementation(() => {
    throw new Error("no name");
  });
  assert.equal(reader._safeHostname(), "unavailable");

  // And the three together, read from the OS, are what is hashed.
  interfaces.mock.mockImplementation(() => ({ eth0: [entry("0A:1B:2C:3D:4E:5F")] }));
  cpus.mock.mockImplementation(() => [{ model: "Test CPU" }]);
  hostname.mock.mockImplementation(() => "Desk-07");
  const expected = createHash("sha256").update("mac:0a:1b:2c:3d:4e:5f|cpu:Test CPU|host:Desk-07", "utf8").digest("hex");
  assert.equal(reader._legacyFingerprint(), expected);
  assert.equal(expected, "3dd83c7e8f80b8a72e31cbd8bc8267acde31593aefc382cd8647749313665f0e");
});

// The warning is written after the HWID is settled, so a log writer that asks
// the client for its HWID while it writes the line gets the settled value
// and does not start a second settling.
test("a console.warn that asks the client for its HWID while the fallback warning is written gets the settled HWID, once", (t) => {
  const calls = [];
  const Client = fakeMachineClass({ platform: "win32", regExe: null, mac: "01:23:45:67:89:ab", calls });
  const client = new Client({ appId: "hwid-app", publicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" });
  const seen = [];
  let depth = 0;
  t.mock.method(console, "warn", (message) => {
    depth += 1;
    assert.ok(depth < 3, "the warning must not be written from inside itself");
    seen.push([message, client.getHwid(), client.getHwidSource(), client._hwidReportFields()]);
    depth -= 1;
  });
  const hwid = client.getHwid();
  assert.equal(seen.length, 1, "one warning");
  assert.equal(seen[0][0], fallbackWarning("reg.exe not found"));
  assert.equal(seen[0][1], hwid);
  assert.equal(seen[0][2], "legacy");
  assert.deepEqual(seen[0][3], { hwidSource: "legacy", hwidFallbackReason: "no-source", hwidFallbackAddress: "found" });
  assert.equal(client.getHwid(), hwid);
  assert.equal(seen.length, 1, "and none after");
});

test("a fallback without a network address says so in the report", (t) => {
  const { client, warnings } = fakeMachineClient(t, { platform: "win32", regExe: null, mac: "unavailable" });
  assert.deepEqual(client._hwidReportFields(), { hwidSource: "legacy", hwidFallbackReason: "no-source", hwidFallbackAddress: "none" });
  assert.deepEqual(warnings, [fallbackWarning("reg.exe not found")]);
});

test("Windows: without reg.exe nothing is run and the warning says reg.exe was not found", (t) => {
  const { client, calls, warnings } = fakeMachineClient(t, { platform: "win32", regExe: null });
  assert.deepEqual(warnings, []);
  assert.equal(client.getHwidSource(), "legacy");
  assert.deepEqual(withoutMac(calls), []);
  assert.deepEqual(client._hwidReportFields(), { hwidSource: "legacy", hwidFallbackReason: "no-source", hwidFallbackAddress: "found" });
  assert.deepEqual(warnings, [fallbackWarning("reg.exe not found")]);
});

test("an unexpected error while reading the machine id is a fallback with the reason 'error'", (t) => {
  const { client, warnings } = fakeMachineClient(t, { platform: "win32", regExe: new Error("boom") });
  assert.deepEqual(client._hwidReportFields(), { hwidSource: "legacy", hwidFallbackReason: "error", hwidFallbackAddress: "found" });
  assert.deepEqual(warnings, [fallbackWarning("unexpected error: boom")]);
});

test("macOS: ioreg by absolute path, with the same retry before any fallback and the same late read", (t) => {
  {
    const { client, calls, warnings } = fakeMachineClient(t, {
      platform: "darwin",
      commands: [commandError("ETIMEDOUT"), commandAnswer(IOREG_OUTPUT)],
    });
    assert.equal(client.getHwidSource(), "machine-id");
    assert.equal(client.getHwid(), machineIdHwid);
    assert.deepEqual(calls, [["run", "/usr/sbin/ioreg", 2000], ["run", "/usr/sbin/ioreg", 5000]]);
    assert.deepEqual(warnings, []);
  }
  {
    const { client, calls, warnings } = fakeMachineClient(t, {
      platform: "darwin",
      commands: [commandExit(1), commandError("ETIMEDOUT"), commandAnswer(IOREG_OUTPUT)],
    });
    assert.equal(client.getHwid(), machineIdHwid);
    assert.deepEqual(client._hwidReportFields(), { hwidSource: "machine-id", hwidRead: "late" });
    assert.deepEqual(calls, [["run", "/usr/sbin/ioreg", 2000], ["run", "/usr/sbin/ioreg", 5000], ["run", "/usr/sbin/ioreg", 5000]]);
    assert.deepEqual(warnings, []);
  }
});

test("Linux: /etc/machine-id, then /var/lib/dbus/machine-id; with neither, the files are read again at the first use", (t) => {
  const machineId = "0123456789abcdef0123456789abcdef";
  const both = [["read", "/etc/machine-id"], ["read", "/var/lib/dbus/machine-id"]];
  {
    const { client, calls, warnings } = fakeMachineClient(t, {
      platform: "linux",
      files: { "/var/lib/dbus/machine-id": `${machineId}\n` },
    });
    assert.equal(client.getHwidSource(), "machine-id");
    assert.equal(client.getHwid(), hwidFromMachineId("hwid-app", machineId));
    assert.deepEqual(client._hwidReportFields(), { hwidSource: "machine-id", hwidRead: "first" });
    assert.deepEqual(calls, both);
    assert.deepEqual(warnings, []);
  }
  {
    const { client, calls, warnings } = fakeMachineClient(t, { platform: "linux", files: { "/etc/machine-id": "\n" } });
    assert.deepEqual(calls, both);
    assert.deepEqual(warnings, []);
    assert.equal(client.getHwidSource(), "legacy");
    assert.deepEqual(withoutMac(calls), [...both, ...both]);
    assert.deepEqual(client._hwidReportFields(), { hwidSource: "legacy", hwidFallbackReason: "bad-file", hwidFallbackAddress: "found" });
    assert.deepEqual(warnings, [
      fallbackWarning("/etc/machine-id: not a machine id; /var/lib/dbus/machine-id: missing"),
    ]);
  }
  {
    const { client, warnings } = fakeMachineClient(t, { platform: "linux" });
    assert.deepEqual(client._hwidReportFields(), { hwidSource: "legacy", hwidFallbackReason: "no-file", hwidFallbackAddress: "found" });
    assert.deepEqual(warnings, [fallbackWarning("/etc/machine-id: missing; /var/lib/dbus/machine-id: missing")]);
  }
  {
    // The file is written between construction and the first use (a first
    // boot, a container whose init writes it): the late read finds it.
    const files = {};
    const { client, calls, warnings } = fakeMachineClient(t, { platform: "linux", files });
    files["/etc/machine-id"] = `${machineId}\n`;
    assert.equal(client.getHwid(), hwidFromMachineId("hwid-app", machineId));
    assert.deepEqual(client._hwidReportFields(), { hwidSource: "machine-id", hwidRead: "late" });
    assert.deepEqual(calls, [...both, ["read", "/etc/machine-id"]]);
    assert.deepEqual(warnings, []);
  }
});

test("a platform without a machine id source falls back with a warning; an override reads nothing", (t) => {
  {
    const { client, warnings } = fakeMachineClient(t, { platform: "freebsd" });
    assert.deepEqual(warnings, []);
    assert.equal(client.getHwidSource(), "legacy");
    assert.deepEqual(client._hwidReportFields(), { hwidSource: "legacy", hwidFallbackReason: "no-source", hwidFallbackAddress: "found" });
    assert.deepEqual(warnings, [fallbackWarning("no machine id source on freebsd")]);
  }
  {
    const { client, calls, warnings } = fakeMachineClient(t, { platform: "win32", hwidOverride: "seat-7" });
    assert.equal(client.getHwidSource(), "override");
    assert.equal(client.getHwid(), "seat-7");
    assert.deepEqual(client._hwidReportFields(), { hwidSource: "override" });
    assert.deepEqual(calls, []);
    assert.deepEqual(warnings, []);
  }
});

// What a pretend machine must do for a read of the machine id to end the way
// a case of hwid_vectors.json says: the platform, and for a command the runs
// of one read at construction (which retries a failure) and of the late read.
const REPORT_READS = {
  id: { platform: "win32", construction: (attempt) => [...(attempt === 2 ? [commandError("ETIMEDOUT")] : []), commandAnswer(REG_OUTPUT)], late: () => [commandAnswer(REG_OUTPUT)] },
  timeout: { platform: "win32", construction: () => [commandError("ETIMEDOUT"), commandError("ETIMEDOUT")], late: () => [commandError("ETIMEDOUT")] },
  "not-started": { platform: "win32", construction: () => [commandError("ENOENT"), commandError("ENOENT")], late: () => [commandError("ENOENT")] },
  failed: { platform: "win32", construction: () => [commandExit(1), commandExit(1)], late: () => [commandExit(1)] },
  "no-id": { platform: "win32", construction: () => [commandAnswer(REG_NO_GUID)], late: () => [commandAnswer(REG_NO_GUID)] },
  error: { platform: "win32", regExe: new Error("boom") },
  "no-source": { platform: "freebsd" },
  "no-file": { platform: "linux", files: {} },
  "bad-file": { platform: "linux", files: { "/etc/machine-id": "uninitialized\n" } },
};

test("the HWID report matches hwid_vectors.json: the word lists, and every case from construction to the first use", async (t) => {
  const { report } = JSON.parse(await readFile(path.join(here, "hwid_vectors.json"), "utf8"));
  assert.deepEqual(report.sources, hwidReportWords.sources);
  assert.deepEqual(report.reads, hwidReportWords.reads);
  assert.deepEqual(report.fallbackReasons, hwidReportWords.fallbackReasons);
  assert.deepEqual(report.fallbackAddresses, hwidReportWords.fallbackAddresses);
  const reasonsSeen = new Set();
  for (const c of report.cases) {
    const { source, read, reason, address, warnings: wantWarnings } = c.expect;
    assert.deepEqual(hwidReportFields({ source, read, reason, address }), c.fields, c.name);
    for (const key of Object.keys(c.fields)) {
      assert.ok(report.fields.includes(key), `${c.name}: ${key}`);
    }
    // Node has no registry API read: reg.exe gives the id, so "registry"
    // is a word of the other SDKs.
    if ([c.construction?.result, c.late?.result].includes("registry")) {
      continue;
    }
    let machine = { platform: "win32" };
    if (!c.override) {
      const first = REPORT_READS[c.construction.result];
      const second = REPORT_READS[c.late?.result ?? c.construction.result];
      // A file that appears before the first use.
      const lateId = c.late?.result === "id" && first.platform === "linux";
      assert.ok(lateId || c.late === null || first.platform === second.platform, `${c.name}: one machine`);
      machine = {
        platform: first.platform,
        regExe: first.regExe ?? second.regExe,
        files: { ...first.files },
        commands: [...(first.construction?.(c.construction.attempt) ?? []), ...(c.late && !lateId ? (second.late?.() ?? []) : [])],
        mac: c.address === "none" ? "unavailable" : "aa:bb:cc:dd:ee:ff",
      };
      if (machine.regExe === undefined) {
        delete machine.regExe;
      }
      const { client, warnings, leftover } = fakeMachineClient(t, machine);
      assert.deepEqual(warnings, [], `${c.name}: nothing is written at construction`);
      if (lateId) {
        machine.files["/etc/machine-id"] = "0123456789abcdef0123456789abcdef\n";
      }
      assert.deepEqual(client._hwidReportFields(), c.fields, c.name);
      assert.equal(client.getHwidSource(), source, c.name);
      assert.deepEqual(leftover, [], `${c.name}: every run happened`);
      assert.equal(warnings.length, wantWarnings, c.name);
      if (reason) {
        reasonsSeen.add(reason);
      }
      continue;
    }
    const { client, calls, warnings } = fakeMachineClient(t, { ...machine, hwidOverride: "seat-7" });
    assert.deepEqual(client._hwidReportFields(), c.fields, c.name);
    assert.deepEqual(calls, [], c.name);
    assert.equal(warnings.length, wantWarnings, c.name);
  }
  assert.deepEqual([...reasonsSeen].sort(), report.fallbackReasons.filter((r) => r !== "registry").sort());
});

test("hwidReportFields refuses a word outside the fixed lists", () => {
  assert.throws(() => hwidReportFields({ source: "guess" }), /source is not a word/);
  assert.throws(() => hwidReportFields({ source: "machine-id", read: "second" }), /read is not a word/);
  assert.throws(() => hwidReportFields({ source: "legacy", reason: "C:\\Users\\name", address: "found" }), /reason is not a word/);
  assert.throws(() => hwidReportFields({ source: "legacy", reason: "timeout", address: "aa:bb:cc:dd:ee:ff" }), /address is not a word/);
  assert.throws(() => hwidReportFields(undefined), /source is not a word/);
});

test("the HWID report goes with login, validateLicense, a renewal and activateOffline, and never with a check-in or a self-ban", async (t) => {
  for (const [machine, fields] of [
    [{ platform: "win32", commands: [commandAnswer(REG_OUTPUT)] }, { hwidSource: "machine-id", hwidRead: "first" }],
    [{ platform: "win32", commands: [commandError("ETIMEDOUT"), commandExit(1), commandAnswer(REG_OUTPUT)] }, { hwidSource: "machine-id", hwidRead: "late" }],
    [{ platform: "linux", mac: "unavailable" }, { hwidSource: "legacy", hwidFallbackReason: "no-file", hwidFallbackAddress: "none" }],
  ]) {
    const warn = t.mock.method(console, "warn", () => {});
    const bodies = await runTheFourCalls({ Client: fakeMachineClass(machine), hwidOverride: null, appVersion: "1.2.3" });
    warn.mock.restore();
    const [login, validate, heartbeat, renew, selfBan, activate] = bodies;
    const reportOf = (body) => Object.fromEntries(Object.entries(body).filter(([key]) => key.startsWith("hwid") && key !== "hwid"));
    for (const body of [login, validate, renew, activate]) {
      assert.deepEqual(reportOf(body), fields);
      // After every field 3.2.0 sent.
      assert.deepEqual(Object.keys(body).slice(-Object.keys(fields).length), Object.keys(fields));
      assert.equal(body.hwid, login.hwid, "one client, one HWID");
    }
    for (const body of [heartbeat, selfBan]) {
      assert.deepEqual(reportOf(body), {});
    }
    assert.equal(heartbeat.hwid, login.hwid);
    assert.equal(selfBan.hwid, login.hwid);
  }
});

test("reg.exe is taken from C:\\Windows whenever it is there, whatever SystemRoot says", (t) => {
  const saved = process.env.SystemRoot;
  t.after(() => {
    if (saved === undefined) {
      delete process.env.SystemRoot;
    } else {
      process.env.SystemRoot = saved;
    }
  });
  const regExePath = (existing, systemRoot) => {
    if (systemRoot === undefined) {
      delete process.env.SystemRoot;
    } else {
      process.env.SystemRoot = systemRoot;
    }
    class Probe extends AuthForgeClient {
      _fileExists(file) {
        return existing.includes(file);
      }
    }
    const probe = new Probe({ appId: "a", publicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", hwidOverride: "h" });
    return probe._regExePath();
  };
  // A launcher pointing SystemRoot at a folder with a stand-in reg.exe.
  assert.equal(regExePath([REG, "D:\\fake\\System32\\reg.exe"], "D:\\fake"), REG);
  // Windows installed on another drive.
  assert.equal(regExePath(["D:\\Windows\\System32\\reg.exe"], "D:\\Windows"), "D:\\Windows\\System32\\reg.exe");
  // Only an absolute SystemRoot with a drive letter is used.
  assert.equal(regExePath(["fake\\System32\\reg.exe"], "fake"), null);
  assert.equal(regExePath(["\\fake\\System32\\reg.exe"], "\\fake"), null);
  assert.equal(regExePath([], undefined), null);
});

test("live: the HWID on this machine comes from the OS machine id, not the fallback", { skip: !["win32", "linux", "darwin"].includes(process.platform) }, async (t) => {
  if (process.platform === "linux") {
    const ids = [];
    for (const file of ["/etc/machine-id", "/var/lib/dbus/machine-id"]) {
      ids.push(normalizeMachineId(await readFile(file, "utf8").catch(() => null)));
    }
    const machineId = ids.find(Boolean);
    if (!machineId) {
      t.skip("no machine id file on this Linux machine");
      return;
    }
    const client = new AuthForgeClient({ appId: "live-app", publicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" });
    assert.equal(client.getHwidSource(), "machine-id");
    assert.equal(client.getHwid(), hwidFromMachineId("live-app", machineId));
    return;
  }
  const client = new AuthForgeClient({ appId: "live-app", publicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" });
  assert.equal(client.getHwidSource(), "machine-id");
  if (process.platform === "win32") {
    const { execFileSync } = await import("node:child_process");
    const output = execFileSync("C:\\Windows\\System32\\reg.exe", ["query", "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid", "/reg:64"], { encoding: "utf8" });
    assert.equal(client.getHwid(), hwidFromMachineId("live-app", normalizeMachineId(parseRegQueryMachineGuid(output))));
  }
});

test("macOS HWID comes from IOPlatformUUID and is stable", { skip: process.platform !== "darwin" }, async () => {
  const { execFileSync } = await import("node:child_process");
  const output = execFileSync("/usr/sbin/ioreg", ["-rd1", "-c", "IOPlatformExpertDevice"], { encoding: "utf8" });
  const machineId = normalizeMachineId(parseIoregPlatformUuid(output));
  assert.ok(machineId, "IOPlatformUUID not found");
  const options = { appId: "live-app", publicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" };
  const first = new AuthForgeClient(options).getHwid();
  const second = new AuthForgeClient(options).getHwid();
  assert.equal(first, second);
  assert.equal(first, hwidFromMachineId("live-app", machineId));
  assert.notEqual(first, new AuthForgeClient({ ...options, appId: "other-app" }).getHwid());
});

// Reinstall safety (P1-23): a reinstalled app is a fresh process, possibly from
// a new install folder and started from another working directory. It must
// send the same HWID, or the reinstall takes a second seat.
test("reinstall: two fresh clients, a new install folder and another working directory give the same HWID", async () => {
  const { spawnSync } = await import("node:child_process");
  const { pathToFileURL } = await import("node:url");
  const options = { appId: "reinstall-app", publicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" };
  const first = new AuthForgeClient(options);
  const second = new AuthForgeClient(options);
  assert.equal(second.getHwid(), first.getHwid());
  assert.equal(second.getHwidSource(), first.getHwidSource());

  // The SDK copied into another folder, as a reinstall to a new location would
  // put it, run in a new process whose working directory is a third folder.
  const installDir = await mkdtemp(path.join(os.tmpdir(), "authforge-reinstall-install-"));
  const workDir = await mkdtemp(path.join(os.tmpdir(), "authforge-reinstall-cwd-"));
  try {
    const copy = path.join(installDir, "authforge.mjs");
    await writeFile(copy, await readFile(path.join(here, "authforge.mjs")));
    const script = [
      `import { AuthForgeClient } from ${JSON.stringify(pathToFileURL(copy).href)};`,
      `const client = new AuthForgeClient(${JSON.stringify(options)});`,
      "process.stdout.write(JSON.stringify({ hwid: client.getHwid(), source: client.getHwidSource() }));",
    ].join("\n");
    const run = spawnSync(process.execPath, ["--input-type=module", "-e", script], { cwd: workDir, encoding: "utf8" });
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(JSON.parse(run.stdout), { hwid: first.getHwid(), source: first.getHwidSource() });
  } finally {
    await rm(installDir, { recursive: true, force: true });
    await rm(workDir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// Signed responses from a mock server that mirrors the real payload shapes
// ---------------------------------------------------------------------------

const MOCK_LICENSE_KEY = "MOCK-KEY0-0000-0001";

/**
 * Mock AuthForge API with its own Ed25519 key. `/auth/validate` echoes the
 * request's nonce, hwid and licenseKey and adds `mock.appVariables` /
 * `mock.licenseVariables` when set; `/auth/heartbeat` returns only the
 * refreshed session, as the real endpoints do. `mock.editValidatePayload` /
 * `mock.editHeartbeatPayload` may return a changed payload, which is then
 * signed. `mock.requests` records every request.
 */
async function withMockAuthForge(fn) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const mock = {
    publicKey: Buffer.from(publicKey.export({ format: "jwk" }).x, "base64url").toString("base64"),
    appVariables: null,
    licenseVariables: null,
    editValidatePayload: (payload) => payload,
    editHeartbeatPayload: (payload) => payload,
  };
  const signed = (payloadObject) => {
    const payload = Buffer.from(JSON.stringify(payloadObject), "utf8").toString("base64");
    const signature = signEd25519(null, Buffer.from(payload, "utf8"), privateKey).toString("base64");
    return [200, { status: "success", payload, signature, keyId: "mock-key-1" }];
  };
  // Token shape of the real server: base64url(JSON claims with exp) + "." + MAC.
  let issued = 0;
  const session = (body, licenseKey) => {
    issued += 1;
    const expiresIn = Math.floor(Date.now() / 1000) + 3600 + issued;
    const claims = { appId: body.appId, licenseKey, hwid: body.hwid, exp: expiresIn };
    return {
      sessionToken: `${Buffer.from(JSON.stringify(claims), "utf8").toString("base64url")}.mock-mac`,
      timestamp: new Date().toISOString(),
      expiresIn,
      sessionExpiresAt: new Date(expiresIn * 1000).toISOString(),
    };
  };
  const entitlements = { licenseExpiresAt: null, maxHwidSlots: 1, hwidCount: 1 };
  return withRecordingServer(
    ({ path: route, body }) => {
      if (route === "/auth/validate") {
        return signed(
          mock.editValidatePayload({
            ...session(body, body.licenseKey),
            nonce: body.nonce,
            requestId: `req-${issued}`,
            hwid: body.hwid,
            licenseKey: body.licenseKey,
            ...entitlements,
            ...(mock.appVariables ? { appVariables: mock.appVariables } : {}),
            ...(mock.licenseVariables ? { licenseVariables: mock.licenseVariables } : {}),
          }),
        );
      }
      if (route === "/auth/heartbeat") {
        const claims = JSON.parse(Buffer.from(body.sessionToken.split(".")[0], "base64url").toString("utf8"));
        return signed(
          mock.editHeartbeatPayload({
            ...session(body, claims.licenseKey),
            ...entitlements,
            nonce: body.nonce,
          }),
        );
      }
      if (route === "/auth/selfban") {
        return [200, { status: "success" }];
      }
      return [403, { status: "failed", error: "offline_activation_disabled" }];
    },
    (apiBaseUrl, requests) => fn(Object.assign(mock, { apiBaseUrl, requests })),
  );
}

function mockClient(mock, overrides = {}) {
  const failures = [];
  const client = new AuthForgeClient({
    appId: "mock-app",
    appSecret: "mock-secret",
    publicKey: mock.publicKey,
    hwidOverride: "mock-hwid",
    onlineHeartbeat: true,
    heartbeatInterval: 3600,
    apiBaseUrl: mock.apiBaseUrl,
    onFailure: (reason, error) => failures.push({ reason, error }),
    ...overrides,
  });
  return { client, failures };
}

function decodeAppliedPayload(client) {
  return JSON.parse(Buffer.from(client._rawPayloadB64, "base64").toString("utf8"));
}

test("validateLicense and login report updatesUntil when the signed payload has one, and only then", async () => {
  await withMockAuthForge(async (mock) => {
    const { client, failures } = mockClient(mock);
    try {
      // No window on the license: the field is absent, not null.
      const plain = await client.validateLicense(MOCK_LICENSE_KEY);
      assert.equal(plain.valid, true);
      assert.equal(Object.hasOwn(plain, "updatesUntil"), false);

      mock.editValidatePayload = (payload) => ({ ...payload, updatesUntil: "2027-03-01T00:00:00.000Z" });
      const withWindow = await client.validateLicense(MOCK_LICENSE_KEY);
      assert.equal(withWindow.valid, true);
      assert.equal(withWindow.updatesUntil, "2027-03-01T00:00:00.000Z");
      // validateLicense starts no session, so the client itself reports nothing.
      assert.equal(client.getUpdatesUntil(), null);

      // A window that ended long ago: the license validates and logs in as any other.
      mock.editValidatePayload = (payload) => ({ ...payload, updatesUntil: "2020-01-01T00:00:00.000Z" });
      const ended = await client.validateLicense(MOCK_LICENSE_KEY);
      assert.equal(ended.valid, true);
      assert.equal(ended.updatesUntil, "2020-01-01T00:00:00.000Z");
      assert.equal(await client.login(MOCK_LICENSE_KEY), true);
      assert.equal(client.isAuthenticated(), true);
      assert.equal(client.getUpdatesUntil(), "2020-01-01T00:00:00.000Z");

      // A check-in is the latest signed payload: its date replaces the login's.
      mock.editHeartbeatPayload = (payload) => ({ ...payload, updatesUntil: "2028-03-01T00:00:00.000Z" });
      await client._heartbeatTick();
      assert.equal(client.getUpdatesUntil(), "2028-03-01T00:00:00.000Z");
      mock.editHeartbeatPayload = (payload) => payload;
      await client._heartbeatTick();
      assert.equal(client.getUpdatesUntil(), null);
      assert.equal(client.isAuthenticated(), true);

      // Anything but a non-empty string is no window.
      for (const bad of ["", null, 1803340800, { date: "2027-03-01" }]) {
        mock.editValidatePayload = (payload) => ({ ...payload, updatesUntil: bad });
        const result = await client.validateLicense(MOCK_LICENSE_KEY);
        assert.equal(result.valid, true);
        assert.equal(Object.hasOwn(result, "updatesUntil"), false, JSON.stringify(bad));
      }
      assert.deepEqual(failures, []);

      client.logout();
      assert.equal(client.getUpdatesUntil(), null);
    } finally {
      client.logout();
    }
  });
});

test("an online check-in without variables keeps the variables from login", async () => {
  await withMockAuthForge(async (mock) => {
    mock.appVariables = { tier: "pro" };
    mock.licenseVariables = { plan: "gold" };
    const { client, failures } = mockClient(mock);
    try {
      assert.equal(await client.login(MOCK_LICENSE_KEY), true);
      assert.deepEqual(client.getAppVariables(), { tier: "pro" });
      assert.deepEqual(client.getLicenseVariables(), { plan: "gold" });
      const loginToken = client._sessionToken;

      await client._heartbeatTick();
      assert.deepEqual(failures, []);
      assert.deepEqual(
        mock.requests.map((r) => r.path),
        ["/auth/validate", "/auth/heartbeat"],
      );
      // The check-in was applied, and its payload had no variables, hwid or licenseKey.
      const applied = decodeAppliedPayload(client);
      assert.notEqual(client._sessionToken, loginToken);
      assert.equal(applied.sessionToken, client._sessionToken);
      for (const field of ["appVariables", "licenseVariables", "hwid", "licenseKey"]) {
        assert.equal(Object.hasOwn(applied, field), false, field);
      }

      assert.equal(client.isAuthenticated(), true);
      assert.deepEqual(client.getAppVariables(), { tier: "pro" });
      assert.deepEqual(client.getLicenseVariables(), { plan: "gold" });
      const sessionData = client.getSessionData();
      assert.equal(sessionData.sessionToken, client._sessionToken);
      assert.equal(sessionData.expiresIn, applied.expiresIn);
      // The session data is the latest signed payload, so after a check-in it
      // has no variables; the getters above are the stable way to read them.
      assert.equal(Object.hasOwn(sessionData, "appVariables"), false);
      assert.equal(Object.hasOwn(sessionData, "licenseVariables"), false);

      await client._heartbeatTick();
      assert.deepEqual(failures, []);
      assert.equal(mock.requests.length, 3);
      assert.deepEqual(client.getAppVariables(), { tier: "pro" });
      assert.deepEqual(client.getLicenseVariables(), { plan: "gold" });
    } finally {
      client.logout();
    }
  });
});

test("a new login replaces the variables and clears them when the server sends none", async () => {
  await withMockAuthForge(async (mock) => {
    mock.appVariables = { tier: "pro" };
    mock.licenseVariables = { plan: "gold" };
    const { client, failures } = mockClient(mock);
    try {
      assert.equal(await client.login(MOCK_LICENSE_KEY), true);
      await client._heartbeatTick();
      assert.deepEqual(client.getLicenseVariables(), { plan: "gold" });

      mock.appVariables = { tier: "basic" };
      mock.licenseVariables = null;
      assert.equal(await client.login(MOCK_LICENSE_KEY), true);
      assert.deepEqual(client.getAppVariables(), { tier: "basic" });
      assert.equal(client.getLicenseVariables(), null);
      assert.equal(Object.hasOwn(client.getSessionData(), "licenseVariables"), false);

      mock.appVariables = null;
      assert.equal(await client.login(MOCK_LICENSE_KEY), true);
      assert.equal(client.getAppVariables(), null);
      assert.equal(client.getLicenseVariables(), null);
      assert.deepEqual(failures, []);
    } finally {
      client.logout();
    }
  });
});

test("a check-in payload that carries variables replaces them", async () => {
  await withMockAuthForge(async (mock) => {
    mock.appVariables = { tier: "pro" };
    mock.licenseVariables = { plan: "gold" };
    mock.editHeartbeatPayload = (payload) => ({ ...payload, licenseVariables: { plan: "silver" } });
    const { client, failures } = mockClient(mock);
    try {
      assert.equal(await client.login(MOCK_LICENSE_KEY), true);
      await client._heartbeatTick();
      assert.deepEqual(failures, []);
      assert.deepEqual(client.getAppVariables(), { tier: "pro" });
      assert.deepEqual(client.getLicenseVariables(), { plan: "silver" });
      assert.deepEqual(client.getSessionData().licenseVariables, { plan: "silver" });
    } finally {
      client.logout();
    }
  });
});

for (const [label, overrides] of [
  ["the machine HWID", { hwidOverride: null }],
  ["hwidOverride", { hwidOverride: "tg:42" }],
]) {
  test(`a signed validate response bound to the sent license key and ${label} is accepted`, async () => {
    await withMockAuthForge(async (mock) => {
      const { client, failures } = mockClient(mock, overrides);
      try {
        assert.equal(await client.login(MOCK_LICENSE_KEY), true);
        assert.equal(mock.requests[0].body.hwid, client.getHwid());
        assert.equal(client.getSessionData().hwid, client.getHwid());
        assert.equal(client.getSessionData().licenseKey, MOCK_LICENSE_KEY);
        assert.equal((await client.validateLicense(MOCK_LICENSE_KEY)).valid, true);
        assert.deepEqual(failures, []);
      } finally {
        client.logout();
      }
    });
  });
}

for (const [label, edit] of [
  ["another hwid", (payload) => ({ ...payload, hwid: "someone-elses-hwid" })],
  ["another license key", (payload) => ({ ...payload, licenseKey: "SOMEONE-ELSES-KEY" })],
  ["another hwid and license key", (payload) => ({ ...payload, hwid: "someone-elses-hwid", licenseKey: "SOMEONE-ELSES-KEY" })],
  ["an hwid differing only in whitespace", (payload) => ({ ...payload, hwid: `${payload.hwid} ` })],
  ["a license key differing only in case", (payload) => ({ ...payload, licenseKey: payload.licenseKey.toLowerCase() })],
  ["another hwid and no license key", ({ licenseKey, ...payload }) => ({ ...payload, hwid: "someone-elses-hwid" })],
  ["another license key and no hwid", ({ hwid, ...payload }) => ({ ...payload, licenseKey: "SOMEONE-ELSES-KEY" })],
]) {
  test(`a signed validate response for ${label} is rejected as signature_mismatch`, async () => {
    await withMockAuthForge(async (mock) => {
      mock.editValidatePayload = edit;
      const { client, failures } = mockClient(mock);
      try {
        assert.equal(await client.login(MOCK_LICENSE_KEY), false);
        assert.equal(failures.length, 1);
        const [{ reason, error }] = failures;
        assert.equal(reason, "login_failed");
        assert.ok(error instanceof AuthForgeError);
        assert.equal(error.code, "signature_mismatch");
        assert.equal(error.fatal, true);
        assert.match(error.message, /signed response is for a different device or license/);
        assert.equal(client.isAuthenticated(), false);
        assert.equal(client.getSessionData(), null);
        assert.equal(client._heartbeatTimer, null);

        const result = await client.validateLicense(MOCK_LICENSE_KEY);
        assert.equal(result.valid, false);
        assert.equal(result.code, "signature_mismatch");
        assert.equal(result.error.code, "signature_mismatch");
        assert.equal(failures.length, 1, "validateLicense never calls onFailure");
        assert.equal(mock.requests.length, 2, "a rejected response is not retried");
      } finally {
        client.logout();
      }
    });
  });
}

test("with hwidOverride, a signed validate response bound to the machine HWID is rejected", async () => {
  await withMockAuthForge(async (mock) => {
    const machineHwid = mockClient(mock, { hwidOverride: null }).client.getHwid();
    mock.editValidatePayload = (payload) => ({ ...payload, hwid: machineHwid });
    const { client, failures } = mockClient(mock, { hwidOverride: "tg:42" });
    try {
      assert.equal(await client.login(MOCK_LICENSE_KEY), false);
      assert.equal(mock.requests[0].body.hwid, "tg:42");
      assert.deepEqual(
        failures.map((f) => [f.reason, f.error.code]),
        [["login_failed", "signature_mismatch"]],
      );
    } finally {
      client.logout();
    }
  });
});

for (const [label, edit] of [
  ["neither hwid nor licenseKey", ({ hwid, licenseKey, ...payload }) => payload],
  ["no hwid", ({ hwid, ...payload }) => payload],
  ["no licenseKey", ({ licenseKey, ...payload }) => payload],
  ["a non-string hwid and licenseKey", (payload) => ({ ...payload, hwid: null, licenseKey: 7 })],
]) {
  test(`a signed validate response with ${label} is accepted`, async () => {
    await withMockAuthForge(async (mock) => {
      mock.appVariables = { tier: "pro" };
      mock.editValidatePayload = edit;
      const { client, failures } = mockClient(mock);
      try {
        assert.equal(await client.login(MOCK_LICENSE_KEY), true);
        assert.equal(client.isAuthenticated(), true);
        assert.deepEqual(client.getAppVariables(), { tier: "pro" });
        assert.equal((await client.validateLicense(MOCK_LICENSE_KEY)).valid, true);
        assert.deepEqual(failures, []);
      } finally {
        client.logout();
      }
    });
  });
}

test("every API request carries the X-AuthForge-SDK header with the package version", async () => {
  const pkg = JSON.parse(await readFile(path.join(here, "package.json"), "utf8"));
  await withMockAuthForge(async (mock) => {
    const { client, failures } = mockClient(mock);
    try {
      assert.equal(await client.login(MOCK_LICENSE_KEY), true);
      await client._heartbeatTick();
      assert.equal((await client.validateLicense(MOCK_LICENSE_KEY)).valid, true);
      await client.selfBan({ revokeLicense: false });
      client.logout();
      await client.selfBan({ licenseKey: MOCK_LICENSE_KEY });
      await assert.rejects(client.activateOffline(MOCK_LICENSE_KEY), { code: "offline_activation_disabled" });
      assert.deepEqual(failures, []);
    } finally {
      client.logout();
    }
    assert.deepEqual(
      mock.requests.map((r) => r.path),
      ["/auth/validate", "/auth/heartbeat", "/auth/validate", "/auth/selfban", "/auth/selfban", "/auth/offline/activate"],
    );
    // Both self-ban modes: with the session token, then with the license key.
    assert.equal("sessionToken" in mock.requests[3].body, true);
    assert.equal("sessionToken" in mock.requests[4].body, false);
    for (const request of mock.requests) {
      assert.equal(request.headers["x-authforge-sdk"], `authforge-node/${pkg.version}`, request.path);
    }
  });
});

test("a retried request carries the X-AuthForge-SDK header too", async () => {
  let calls = 0;
  await withRecordingServer(
    () => {
      calls += 1;
      return calls === 1
        ? [429, { status: "failed", error: "rate_limited" }]
        : [401, { status: "failed", error: "invalid_key" }];
    },
    async (apiBaseUrl, requests) => {
      const { client } = mockClient({ apiBaseUrl, publicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" });
      client._sleep = async () => {};
      assert.equal((await client.validateLicense(MOCK_LICENSE_KEY)).valid, false);
      assert.equal(requests.length, 2);
      for (const request of requests) {
        assert.match(request.headers["x-authforge-sdk"], /^authforge-node\/\d+\.\d+\.\d+$/);
      }
    },
  );
});

// ---------------------------------------------------------------------------
// The server's explanation of a rate limit: `limit`, `limitPerMinute` and
// `retryAfter` next to `rate_limited`. They only make the message; the code,
// the classification and the retries stay as they are
// ---------------------------------------------------------------------------

const rateLimited = (fields = {}) => [429, { status: "failed", error: "rate_limited", ...fields }];

const LIMIT_ONLY = "rate_limited: this license was checked more than 20 times in the last minute";
const RETRY_ONLY = "rate_limited: retry in 37 seconds";
// The longest wait the server can name: nothing may wait on it.
const WAIT_60 = { limit: "license", limitPerMinute: 20, retryAfter: 60 };
const WAIT_60_MESSAGE = `${LIMIT_ONLY}; retry in 60 seconds`;

/**
 * A login against a server that answers every attempt with `reply`. Checks
 * what no answer may change (reported once, as `login_failed`, with an
 * `AuthForgeError`) and returns the rest.
 */
async function failedLogin(reply) {
  return withServer(
    () => reply,
    async (apiBaseUrl, requests) => {
      const { client, failures, sleeps } = await onlineClient(apiBaseUrl);
      client.logout();
      assert.equal(await client.login("license-key"), false);
      assert.equal(failures.length, 1);
      assert.equal(failures[0].reason, "login_failed");
      assert.ok(failures[0].error instanceof AuthForgeError);
      assert.equal(client.isAuthenticated(), false);
      return { error: failures[0].error, last: client.getLastFailure(), requests: requests(), sleeps };
    },
  );
}

for (const [fields, message] of [
  // Each limit name, with both parts.
  [
    { limit: "license", limitPerMinute: 20, retryAfter: 37 },
    "rate_limited: this license was checked more than 20 times in the last minute; retry in 37 seconds",
  ],
  [
    { limit: "seat", limitPerMinute: 20, retryAfter: 1 },
    "rate_limited: this device checked this license more than 20 times in the last minute; retry in 1 second",
  ],
  [
    { limit: "device", limitPerMinute: 6, retryAfter: 60 },
    "rate_limited: this device checked this license more than 6 times in the last minute; retry in 60 seconds",
  ],
  [
    { limit: "shared_license", limitPerMinute: 300, retryAfter: 12 },
    "rate_limited: this license was checked more than 300 times in the last minute across all its devices; retry in 12 seconds",
  ],
  [
    { limit: "ip", limitPerMinute: 30, retryAfter: 5 },
    "rate_limited: this IP address sent more than 30 requests in the last minute; retry in 5 seconds",
  ],
  // The ends of both ranges.
  [
    { limit: "license", limitPerMinute: 1, retryAfter: 2 },
    "rate_limited: this license was checked more than 1 times in the last minute; retry in 2 seconds",
  ],
  [
    { limit: "ip", limitPerMinute: 100000, retryAfter: 60 },
    "rate_limited: this IP address sent more than 100000 requests in the last minute; retry in 60 seconds",
  ],
  // No usable retryAfter: the limit part only.
  [{ limit: "license", limitPerMinute: 20 }, LIMIT_ONLY],
  [{ limit: "license", limitPerMinute: 20, retryAfter: 61 }, LIMIT_ONLY],
  [{ limit: "license", limitPerMinute: 20, retryAfter: 0 }, LIMIT_ONLY],
  [{ limit: "license", limitPerMinute: 20, retryAfter: 3600 }, LIMIT_ONLY],
  [{ limit: "license", limitPerMinute: 20, retryAfter: -37 }, LIMIT_ONLY],
  [{ limit: "license", limitPerMinute: 20, retryAfter: 37.5 }, LIMIT_ONLY],
  [{ limit: "license", limitPerMinute: 20, retryAfter: "37" }, LIMIT_ONLY],
  [{ limit: "license", limitPerMinute: 20, retryAfter: true }, LIMIT_ONLY],
  [{ limit: "license", limitPerMinute: 20, retryAfter: null }, LIMIT_ONLY],
  // The limit part needs a known name and a usable number: the retry part only.
  [{ limit: "galaxy", limitPerMinute: 20, retryAfter: 37 }, RETRY_ONLY],
  [{ limit: "License", limitPerMinute: 20, retryAfter: 37 }, RETRY_ONLY],
  [{ limit: " license", limitPerMinute: 20, retryAfter: 37 }, RETRY_ONLY],
  [{ limit: ["license"], limitPerMinute: 20, retryAfter: 37 }, RETRY_ONLY],
  [{ limit: null, limitPerMinute: 20, retryAfter: 37 }, RETRY_ONLY],
  [{ limitPerMinute: 20, retryAfter: 37 }, RETRY_ONLY],
  [{ limit: "license", retryAfter: 37 }, RETRY_ONLY],
  [{ limit: "license", limitPerMinute: "20", retryAfter: 37 }, RETRY_ONLY],
  [{ limit: "license", limitPerMinute: 20.5, retryAfter: 37 }, RETRY_ONLY],
  [{ limit: "license", limitPerMinute: 0, retryAfter: 37 }, RETRY_ONLY],
  [{ limit: "license", limitPerMinute: -20, retryAfter: 37 }, RETRY_ONLY],
  [{ limit: "license", limitPerMinute: 100001, retryAfter: 37 }, RETRY_ONLY],
  [{ limit: "license", limitPerMinute: true, retryAfter: 37 }, RETRY_ONLY],
  [{ limit: "license", limitPerMinute: null, retryAfter: 37 }, RETRY_ONLY],
  // Neither part: the bare code, as from a server that does not explain.
  [{}, "rate_limited"],
  [{ limit: "license" }, "rate_limited"],
  [{ limit: "galaxy", limitPerMinute: "20", retryAfter: "37" }, "rate_limited"],
  [{ limit: "license", limitPerMinute: 20.5, retryAfter: 61 }, "rate_limited"],
]) {
  test(`login answered rate_limited with ${JSON.stringify(fields)} fails with "${message}"`, async () => {
    const { error, last, requests, sleeps } = await failedLogin(rateLimited(fields));
    assert.equal(error.message, message);
    assertTransient(error, "rate_limited");
    assert.deepEqual([last.reason, last.code], ["login_failed", "rate_limited"]);
    assert.equal(last.error, error);
    assert.equal(requests, 3, "three attempts");
    assert.deepEqual(sleeps, [2, 5], "the waits are the SDK's own, whatever retryAfter says");
  });
}

test("an unknown limit name is never copied into the failure", async () => {
  for (const limit of ["<script>alert(1)</script>", "galaxy", "license; retry in 9 seconds", "x".repeat(5000)]) {
    const fields = { limit, limitPerMinute: 20, retryAfter: 37 };
    const { error, last } = await failedLogin(rateLimited(fields));
    assert.equal(error.message, RETRY_ONLY);
    assert.equal(last.code, "rate_limited");
    assert.equal(inspect(error, { depth: 5 }).includes(limit), false, limit);
    assert.equal(inspect(last, { depth: 5 }).includes(limit), false, limit);

    await withServer(
      () => rateLimited(fields),
      async (apiBaseUrl) => {
        const { client } = await onlineClient(apiBaseUrl);
        const result = await client.validateLicense("license-key");
        assert.equal(result.code, "rate_limited");
        assert.equal(inspect(result, { depth: 5 }).includes(limit), false, limit);
      },
    );
  }
});

for (const code of ["no_credits", "invalid_key", "some_future_code"]) {
  test(`${code} with the rate limit fields next to it is reported as before`, async () => {
    const reply = [429, { status: "failed", error: code, limit: "license", limitPerMinute: 20, retryAfter: 37 }];
    const { error, last, requests, sleeps } = await failedLogin(reply);
    assert.equal(error.code, code);
    assert.equal(error.message, code);
    assert.equal(last.code, code);
    assert.equal(requests, 1);
    assert.deepEqual(sleeps, []);
  });
}

for (const [label, body] of [
  ["as the gateway sends it", { message: "Too Many Requests" }],
  ["even with the rate limit fields", { message: "Too Many Requests", limit: "license", limitPerMinute: 20, retryAfter: 37 }],
]) {
  test(`a 429 without an error code (${label}) is retried as a rate limit and reported as before`, async () => {
    const { error, last, requests, sleeps } = await failedLogin([429, body]);
    assertTransient(error, "unknown_error");
    assert.equal(error.message, "unknown_error");
    assert.equal(last.code, "unknown_error");
    assert.equal(requests, 3);
    assert.deepEqual(sleeps, [2, 5]);

    await withServer(
      () => [429, body],
      async (apiBaseUrl, checkInRequests) => {
        const { client, failures, sleeps: checkInSleeps } = await onlineClient(apiBaseUrl);
        await tickWithTimer(client, () => {
          const failure = onlyFailure(failures);
          assertTransient(failure.error, "unexpected_response");
          assert.equal(failure.error.message, "unexpected_response: status=null error=null");
          assert.equal(checkInRequests(), 3);
          assert.deepEqual(checkInSleeps, [2, 5]);
          assertKept(client);
        });
      },
    );
  });
}

test("the message comes from the answer to the last attempt, and nothing waits on retryAfter", async () => {
  for (const [answers, message] of [
    [[rateLimited(WAIT_60), rateLimited(WAIT_60), rateLimited({ limit: "ip", limitPerMinute: 30, retryAfter: 5 })],
      "rate_limited: this IP address sent more than 30 requests in the last minute; retry in 5 seconds"],
    [[rateLimited(WAIT_60), rateLimited(WAIT_60), rateLimited()], "rate_limited"],
    [[rateLimited(), rateLimited(), rateLimited(WAIT_60)], WAIT_60_MESSAGE],
  ]) {
    let attempt = 0;
    await withServer(
      () => answers[attempt++],
      async (apiBaseUrl, requests) => {
        const { client, failures, sleeps } = await onlineClient(apiBaseUrl);
        client.logout();
        assert.equal(await client.login("license-key"), false);
        assert.equal(failures[0].error.message, message);
        assert.equal(failures[0].error.code, "rate_limited");
        assert.equal(requests(), 3);
        assert.deepEqual(sleeps, [2, 5]);
      },
    );
  }

  // With the real waits: a rate limit that says 60 seconds and is gone at the
  // second attempt costs the usual 2 seconds, not 60.
  const signer = sessionSigner();
  await withRecordingServer(
    (request) => (request.body.nonce === "first" ? rateLimited(WAIT_60) : signer.answer(request)),
    async (apiBaseUrl, requests) => {
      const { client, failures } = clockClient(apiBaseUrl, signer.publicKey);
      delete client._sleep;
      const nonces = ["first"];
      const generateNonce = client._generateNonce.bind(client);
      client._generateNonce = () => nonces.shift() ?? generateNonce();
      const started = Date.now();
      assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
      const elapsed = Date.now() - started;
      assert.ok(elapsed >= 1900 && elapsed < 10000, `waited ${elapsed} ms`);
      assert.equal(requests.length, 2);
      assert.deepEqual(failures, []);
    },
  );
});

test("validateLicense() answered with an explained rate_limited returns code rate_limited and the message on the error", async () => {
  for (const [fields, message] of [
    [WAIT_60, WAIT_60_MESSAGE],
    [{}, "rate_limited"],
  ]) {
    await withServer(
      () => rateLimited(fields),
      async (apiBaseUrl, requests) => {
        const { client, failures, sleeps } = await onlineClient(apiBaseUrl);
        const result = await client.validateLicense("license-key");
        assert.equal(result.valid, false);
        assert.equal(result.code, "rate_limited");
        assert.ok(result.error instanceof AuthForgeError);
        assertTransient(result.error, "rate_limited");
        assert.equal(result.error.message, message);
        assert.equal(isTransientError(result.code), true);
        assert.equal(requests(), 3);
        assert.deepEqual(sleeps, [2, 5]);
        assert.deepEqual(failures, [], "validateLicense never calls onFailure");
        assert.equal(client.getLastFailure(), null);
      },
    );
  }
});

test("a check-in answered with an explained rate_limited is transient, keeps the session and reports the message", async () => {
  await withServer(
    () => rateLimited(WAIT_60),
    async (apiBaseUrl, requests) => {
      const { client, failures, sleeps } = await onlineClient(apiBaseUrl);
      await tickWithTimer(client, () => {
        const failure = onlyFailure(failures);
        assertTransient(failure.error, "rate_limited");
        assert.equal(failure.error.message, WAIT_60_MESSAGE);
        assert.equal(failure.authenticated, true);
        assert.equal(client.getLastFailure().code, "rate_limited");
        assert.equal(requests(), 3);
        assert.deepEqual(sleeps, [2, 5]);
        assertKept(client);
      });
    },
  );
});

test("without onFailure, the stderr line for an explained rate_limited still names only the code", async (t) => {
  const warn = t.mock.method(console, "warn", () => {});
  const exit = t.mock.method(process, "exit", () => {});
  await withServer(
    () => rateLimited(WAIT_60),
    async (apiBaseUrl) => {
      const { client } = await onlineClient(apiBaseUrl, { onFailure: null });
      await tickWithTimer(client, () => {
        assert.equal(exit.mock.callCount(), 0);
        assert.deepEqual(
          warn.mock.calls.map((call) => call.arguments),
          [["AuthForge: background check failed (rate_limited); retrying next interval"]],
        );
        const last = client.getLastFailure();
        assert.deepEqual([last.reason, last.code, last.error.message], ["heartbeat_failed", "rate_limited", WAIT_60_MESSAGE]);
        assertKept(client);
      });
    },
  );
});

test("a renewal answered with an explained rate_limited is transient and reports the message; once the lifetime is over it is the cause of session_expired", async () => {
  const signer = sessionSigner();
  await withRecordingServer(
    (request) => {
      if (request.path === "/auth/validate") return signer.answer(request);
      if (request.path === "/auth/heartbeat") return [401, { status: "failed", error: "session_expired" }];
      return rateLimited(WAIT_60);
    },
    async (apiBaseUrl, requests) => {
      const seen = [];
      const { client, advance } = clockClient(apiBaseUrl, signer.publicKey, {
        onlineHeartbeat: true,
        onFailure: (reason, error) =>
          seen.push([reason, error.code, error.message, error.transient, error.cause?.code, error.cause?.message]),
      });
      const sleeps = [];
      client._sleep = async (seconds) => {
        sleeps.push(seconds);
      };
      assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
      advance(60);
      await client._heartbeatTick();
      assert.deepEqual(paths(requests), ["/auth/validate", "/auth/heartbeat", "/auth/renew", "/auth/renew", "/auth/renew"]);
      assert.deepEqual(sleeps, [2, 5]);
      assert.deepEqual(seen, [["heartbeat_failed", "rate_limited", WAIT_60_MESSAGE, true, undefined, undefined]]);
      assert.equal(client.getLastFailure().code, "rate_limited");
      assert.equal(client.isAuthenticated(), true);

      advance(3600);
      await client._heartbeatTick();
      assert.deepEqual(seen.at(-1), [
        "heartbeat_failed",
        "session_expired",
        "session_expired",
        false,
        "rate_limited",
        WAIT_60_MESSAGE,
      ]);
      assert.equal(client.isAuthenticated(), false);
    },
  );
});

test("activateOffline() answered with an explained rate_limited rejects with code rate_limited and the message", async () => {
  const vectors = await readSelfServeVectors();
  await withRecordingServer(
    () => rateLimited(WAIT_60),
    async (apiBaseUrl, requests) => {
      const { client, failures, sleeps } = selfServeClient(vectors, apiBaseUrl);
      await assert.rejects(client.activateOffline(vectors.config.licenseKey), (error) => {
        assert.ok(error instanceof AuthForgeError);
        assertTransient(error, "rate_limited");
        assert.equal(error.message, WAIT_60_MESSAGE);
        return true;
      });
      assert.equal(requests.length, 3);
      assert.deepEqual(sleeps, [2, 5]);
      assert.deepEqual(failures, [], "activateOffline never calls onFailure");
      assert.equal(client.isAuthenticated(), false);
    },
  );
});

for (const [label, prepare] of [
  ["session-token", () => {}],
  ["license-key", (client) => {
    client._sessionToken = null;
  }],
]) {
  test(`selfBan (${label}) answered rate_limited rejects with a plain Error as before, with the explanation when the server gives one`, async () => {
    for (const [fields, message] of [
      [WAIT_60, WAIT_60_MESSAGE],
      [{}, "rate_limited"],
    ]) {
      await withServer(
        () => rateLimited(fields),
        async (apiBaseUrl, requests) => {
          const { client, failures, sleeps } = await onlineClient(apiBaseUrl);
          prepare(client);
          await assert.rejects(client.selfBan(), (error) => {
            assert.equal(error.constructor, Error);
            assert.equal(error.message, message);
            // The code the SDK reads from such a message is still the bare one.
            assertTransient(client._toAuthForgeError(error), "rate_limited");
            return true;
          });
          assert.equal(requests(), 3);
          assert.deepEqual(sleeps, [2, 5]);
          assert.equal(failures.length, 0);
        },
      );
    }
  });
}

// ---------------------------------------------------------------------------
// The app secret is optional: a client without one sends no `appSecret`
// field, one with a secret sends it as before, and `app_secret_required` is
// a definitive answer whose message says what to change
// ---------------------------------------------------------------------------

const APP_SECRET_REQUIRED_MESSAGE =
  "app_secret_required: this app requires its app secret and the request sent none. Give the client the app " +
  "secret, or stop requiring it in the AuthForge dashboard: the app's Settings, General, App secret requirement";

/**
 * The four calls that can carry the app secret, and a check-in, against a
 * server that admits everything: login, validateLicense, a check-in answered
 * session_expired and the renewal after it, selfBan before a session, and
 * activateOffline (answered invalid_key; only its request matters here).
 */
async function runTheFourCalls(overrides) {
  const signer = sessionSigner();
  return withRecordingServer(
    (request) => {
      if (request.path === "/auth/heartbeat") return [401, { status: "failed", error: "session_expired" }];
      if (request.path === "/auth/selfban") return [200, { status: "ok" }];
      if (request.path === "/auth/offline/activate") return [401, { status: "failed", error: "invalid_key" }];
      return signer.answer(request);
    },
    async (apiBaseUrl, requests) => {
      const { client, failures, advance } = clockClient(apiBaseUrl, signer.publicKey, {
        onlineHeartbeat: true,
        ...overrides,
      });
      assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
      assert.equal((await client.validateLicense(CLOCK_LICENSE_KEY)).valid, true);
      advance(60);
      await client._heartbeatTick();
      assert.equal(client.isAuthenticated(), true);
      client.logout();
      await client.selfBan({ licenseKey: CLOCK_LICENSE_KEY });
      await assert.rejects(client.activateOffline(CLOCK_LICENSE_KEY), { code: "invalid_key" });
      assert.deepEqual(failures, []);
      assert.deepEqual(paths(requests), [
        "/auth/validate",
        "/auth/validate",
        "/auth/heartbeat",
        "/auth/renew",
        "/auth/selfban",
        "/auth/offline/activate",
      ]);
      return requests.map((r) => r.body);
    },
  );
}

for (const [label, appSecret] of [
  ["omitted", undefined],
  ["null", null],
  ["the empty string", ""],
]) {
  test(`a client without an app secret (${label}) sends no appSecret field on any call`, async () => {
    const [login, validate, heartbeat, renew, selfBan, activate] = await runTheFourCalls({ appSecret });
    for (const body of [login, validate, heartbeat, renew, selfBan, activate]) {
      assert.ok(!Object.hasOwn(body, "appSecret"), JSON.stringify(Object.keys(body)));
    }
    const keyOnly = ["appId", "hwid", "hwidSource", "licenseKey", "nonce"];
    assert.deepEqual(Object.keys(login).sort(), keyOnly);
    assert.deepEqual(Object.keys(validate).sort(), keyOnly);
    assert.deepEqual(Object.keys(renew).sort(), [...keyOnly, "sessionToken"]);
    assert.deepEqual(Object.keys(activate).sort(), keyOnly);
    assert.deepEqual(Object.keys(selfBan).sort(), [
      "appId",
      "blacklistHwid",
      "blacklistIp",
      "hwid",
      "licenseKey",
      "nonce",
      "revokeLicense",
    ]);
    for (const body of [login, validate, renew, selfBan, activate]) {
      assert.equal(body.appId, "clock-app");
      assert.equal(body.licenseKey, CLOCK_LICENSE_KEY);
      assert.equal(body.hwid, "clock-hwid");
    }
  });
}

test("a client with an app secret sends it on login, validateLicense, renewal, selfBan and activateOffline", async () => {
  const [login, validate, heartbeat, renew, selfBan, activate] = await runTheFourCalls({});
  for (const body of [login, validate, renew, selfBan, activate]) {
    assert.equal(body.appSecret, "clock-secret");
  }
  assert.ok(!Object.hasOwn(heartbeat, "appSecret"), "a check-in never carried the secret");
  const withSecret = ["appId", "appSecret", "hwid", "hwidSource", "licenseKey", "nonce"];
  assert.deepEqual(Object.keys(login).sort(), withSecret);
  assert.deepEqual(Object.keys(validate).sort(), withSecret);
  assert.deepEqual(Object.keys(renew).sort(), [...withSecret, "sessionToken"]);
  assert.deepEqual(Object.keys(activate).sort(), withSecret);
});

for (const ttlSeconds of [null, 7200]) {
  test(`appVersion is sent on login, validateLicense, renewal and activateOffline (ttlSeconds ${ttlSeconds})`, async () => {
    const [login, validate, heartbeat, renew, selfBan, activate] = await runTheFourCalls({
      ttlSeconds,
      appVersion: "  2.4.1-beta.2+build.7 ",
    });
    const base = ["appId", "appSecret", "licenseKey", "hwid", "nonce"];
    for (const body of [login, validate, renew]) {
      // A renewal also shows the session it renews.
      const own = body === renew ? ["sessionToken"] : [];
      // The HWID report comes last, after appVersion.
      assert.deepEqual(Object.keys(body), [...base, ...own, ...(ttlSeconds ? ["ttlSeconds"] : []), "appVersion", "hwidSource"]);
      assert.equal(body.appVersion, "2.4.1-beta.2+build.7");
    }
    assert.deepEqual(Object.keys(activate), [...base, "appVersion", "hwidSource"]);
    assert.equal(activate.appVersion, "2.4.1-beta.2+build.7");
    // A check-in and a self-ban do not carry it.
    assert.deepEqual(Object.keys(heartbeat).sort(), ["appId", "hwid", "nonce", "sessionToken"]);
    assert.ok(!Object.hasOwn(selfBan, "appVersion"));
  });
}

test("no appVersion, or a blank one, sends no field", async () => {
  for (const appVersion of [undefined, null, "", "   "]) {
    for (const body of await runTheFourCalls({ appVersion })) {
      assert.ok(!Object.hasOwn(body, "appVersion"), JSON.stringify(Object.keys(body)));
    }
  }
});

test("an appVersion that is not a string is refused at construction", () => {
  for (const appVersion of [2.4, 2, false, ["2.4.1"], {}]) {
    assert.throws(
      () => clockClient("http://127.0.0.1:9", sessionSigner().publicKey, { appVersion }),
      /^Error: appVersion must be a string or omitted$/,
    );
  }
});

// ---------------------------------------------------------------------------
// Messages and the minimum version (P1-22b)
// ---------------------------------------------------------------------------

/** What getAppMessages() returns, in the shape of the shared vectors. */
const messagesAsSent = (messages) =>
  messages.map((message) => Object.fromEntries(Object.entries(message).filter(([, v]) => v !== null && v !== false)));

/** Run `fn` with console.warn collected; resolves with the lines. */
async function collectWarnings(fn) {
  const lines = [];
  const original = console.warn;
  console.warn = (line) => lines.push(line);
  try {
    await fn();
  } finally {
    console.warn = original;
  }
  return lines;
}

async function withTempDir(fn) {
  const dir = await mkdtemp(path.join(os.tmpdir(), "authforge-messages-"));
  try {
    return await fn(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

async function messageVectors() {
  const vectors = JSON.parse(await readFile(path.join(here, "app_messages_vectors.json"), "utf8"));
  const serverNow = Date.parse(vectors.serverNow) / 1000;
  /** A client on the vectors' clock whose requests are answered with `answers`, in order. */
  const make = (answers, overrides = {}) => {
    const { client, clocks } = clockClient("http://127.0.0.1:9", vectors.publicKey, {
      appId: "test-app",
      appSecret: null,
      hwidOverride: "testhwid",
      onlineHeartbeat: true,
      messageStatePath: "",
      ...overrides,
    });
    clocks.wall = serverNow;
    client._generateNonce = () => "0123456789abcdeffedcba9876543210";
    client._postJson = async () => answers.shift();
    return { client, clocks };
  };
  return { vectors, make, byId: (id) => vectors.cases.find((c) => c.id === id) };
}

test("app message vectors: every case", async (t) => {
  const { vectors, make, byId } = await messageVectors();
  const login = byId("validate_with_messages_and_versions");
  const key = "TEST-KEY0-0000-0001";
  assert.equal(vectors.cases.length, 10);
  for (const c of vectors.cases) {
    await t.test(c.id, async () => {
      const received = [];
      const { client, clocks } = make(c.surface === "check-in" ? [login.response, c.response] : [c.response], {
        onMessage: (message) => received.push(message.id),
      });
      if (c.surface === "offline-file") {
        assert.equal(client.loginFromFile(c.file), true);
        const activated = [];
        const second = make([{ status: "success", file: c.file }], { onMessage: ({ id }) => activated.push(id) });
        assert.equal(await second.client.activateOffline(key), true);
        assert.deepEqual(activated, received);
      } else {
        assert.equal(await client.login(key), c.shouldVerify);
        if (c.surface === "check-in") {
          assert.equal(client.getAppMessages().length, 2);
          await client._heartbeatTick();
          assert.equal(client.isAuthenticated(), true);
        }
      }
      if (!c.shouldVerify) {
        assert.deepEqual([client.getAppMessages(), received, client.getMinAppVersion()], [[], [], null]);
        return;
      }
      if (c.clientNow) clocks.wall = Date.parse(c.clientNow) / 1000;
      const { appMessages, minAppVersion, latestAppVersion, currentIds } = c.expect;
      const delivered = c.surface === "check-in" ? login.expect.appMessages : appMessages;
      assert.deepEqual(received, delivered.map(({ id }) => id));
      assert.deepEqual(
        messagesAsSent(client.getAppMessages()),
        appMessages.filter(({ id }) => currentIds?.includes(id) ?? true),
      );
      assert.equal(client.getMinAppVersion(), minAppVersion);
      assert.equal(client.getLatestAppVersion(), latestAppVersion);
    });
  }
});

test("a message state file that another copy is writing is tried again", async () => {
  const { make } = await messageVectors();
  for (const [errors, tries, code] of [
    [4, 5, "EPERM"],
    [5, 5, "EPERM"],
    [5, 1, "EPERM"], // already reported as unusable
    [5, 1, undefined], // not a failed file operation
  ]) {
    const { client } = make([]);
    client._messageStateWarned = tries === 1 && code !== undefined;
    let calls = 0;
    const action = () => {
      calls += 1;
      if (calls <= errors) throw Object.assign(new Error("in use"), { code });
      return ["msg_1"];
    };
    if (errors < tries) {
      assert.deepEqual(client._tryMessageState(action), ["msg_1"]);
    } else {
      assert.throws(() => client._tryMessageState(action), { message: "in use" });
    }
    assert.equal(calls, tries);
  }
});

test("app message vectors: versions and the update required flag", async () => {
  const { vectors, make, byId } = await messageVectors();
  const { response } = byId("validate_with_messages_and_versions");
  const required = async (minimum, appVersion) => {
    const { client } = make([]);
    client._sessionData = { minAppVersion: minimum };
    client.appVersion = appVersion;
    return client.isUpdateRequired();
  };
  for (const version of vectors.versions.valid) assert.equal(await required(version, version), false, version);
  for (const version of vectors.versions.invalid) assert.equal(await required("1", version), null, version);
  for (const [left, right, expected] of vectors.versions.compare) {
    assert.equal(await required(right, left), expected < 0, `${left} below ${right}`);
    assert.equal(await required(left, right), expected > 0, `${right} below ${left}`);
  }
  // The case's latest version is 2.4.0.
  const available = [true, true, true, false, true, false, null, null];
  for (const [index, [appVersion, expected]] of vectors.versions.updateRequiredAtMin_2_1_0.entries()) {
    const { client } = make([response], { appVersion });
    assert.equal(client.isUpdateRequired(), null);
    assert.equal(client.isUpdateAvailable(), null);
    assert.equal(await client.login("TEST-KEY0-0000-0001"), true);
    assert.equal(client.isUpdateRequired(), expected, appVersion);
    assert.equal(client.isUpdateAvailable(), available[index], appVersion);
    // Only reported: the session goes on.
    assert.equal(client.isAuthenticated(), true);
    assert.equal(client.getLastFailure(), null);
  }
});

const ONCE = { id: "msg_1", title: "Once", body: "b", severity: "warning", showOnce: true };
const EACH = { id: "msg_2", title: "Each start", body: "", severity: "info" };

/**
 * A server whose signed answers carry `state.fields`, and `start()`, which
 * makes a client as a start of the app does.
 */
async function withMessageServer(fn) {
  const signer = sessionSigner();
  const state = { fields: {}, issuedAt: CLOCK_START, expired: false, received: [] };
  await withRecordingServer(
    (request) =>
      state.expired && request.path === "/auth/heartbeat"
        ? [401, { status: "failed", error: "session_expired" }]
        : signer.answer(request, { issuedAt: state.issuedAt, edit: (payload) => ({ ...payload, ...state.fields }) }),
    async (url, requests) => {
      const start = (overrides = {}) =>
        clockClient(url, signer.publicKey, {
          onlineHeartbeat: true,
          onMessage: ({ id }) => state.received.push(id),
          messageStatePath: "",
          ...overrides,
        });
      await fn({ state, start, requests });
    },
  );
}

test("a show-once message is delivered once across restarts, the others once per start", async () => {
  await withTempDir((dir) =>
    withMessageServer(async ({ state, start }) => {
      const messageStatePath = path.join(dir, "new folder", "messages.json");
      state.fields = { appMessages: [ONCE, EACH] };
      for (let i = 0; i < 3; i += 1) {
        const { client } = start({ messageStatePath });
        assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
        await client._heartbeatTick();
        await client._heartbeatTick();
        // The getter lists what is current, delivered or not.
        assert.deepEqual(client.getAppMessages().map((m) => m.id), ["msg_1", "msg_2"]);
      }
      assert.deepEqual(state.received, ["msg_1", "msg_2", "msg_2", "msg_2"]);
      assert.deepEqual(JSON.parse(await readFile(messageStatePath, "utf8")), { shownMessages: ["msg_1"] });
      assert.deepEqual(await readdir(path.dirname(messageStatePath)), ["messages.json"]);
    }),
  );
});

test("without messageStatePath the file is in the user's data folder", async () => {
  await withTempDir((dir) =>
    withMessageServer(async ({ state, start }) => {
      const sub = path.join(dir, "state");
      const name = path.join("messages", "b58b0cb4ecdea3c65311b4ca8833fe47.json");
      for (const [platform, env, expected] of [
        ["win32", { LOCALAPPDATA: dir, HOME: sub }, [dir, "AuthForge", name]],
        ["darwin", { HOME: dir }, [dir, "Library", "Application Support", "AuthForge", name]],
        ["linux", { HOME: dir }, [dir, ".local", "state", "authforge", name]],
        ["linux", { HOME: dir, XDG_STATE_HOME: sub }, [sub, "authforge", name]],
        ["win32", {}, null],
        ["darwin", {}, null],
        ["linux", { HOME: "" }, null],
        ["linux", { HOME: "relative" }, null],
      ]) {
        assert.equal(defaultMessageStatePath("test-app", platform, env), expected && path.join(...expected));
      }

      const names = ["LOCALAPPDATA", "HOME", "XDG_STATE_HOME"];
      const before = names.map((key) => process.env[key]);
      names.forEach((key) => (process.env[key] = dir));
      try {
        state.fields = { appMessages: [ONCE] };
        for (let i = 0; i < 2; i += 1) {
          const { client } = start({ messageStatePath: undefined });
          assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
          assert.ok(client.messageStatePath.startsWith(dir));
          assert.deepEqual(JSON.parse(await readFile(client.messageStatePath, "utf8")), { shownMessages: ["msg_1"] });
        }
        assert.deepEqual(state.received, ["msg_1"]);
      } finally {
        names.forEach((key, i) => (before[i] === undefined ? delete process.env[key] : (process.env[key] = before[i])));
      }
    }),
  );
});

test("with the file turned off a show-once message comes once per start; without a callback no file is written", async () => {
  await withTempDir((dir) =>
    withMessageServer(async ({ state, start }) => {
      state.fields = { appMessages: [ONCE] };
      for (let i = 0; i < 2; i += 1) {
        const { client } = start();
        assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
        await client._heartbeatTick();
      }
      assert.deepEqual(state.received, ["msg_1", "msg_1"]);
      const { client } = start({ messageStatePath: path.join(dir, "messages.json"), onMessage: undefined });
      assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
      assert.deepEqual(await readdir(dir), []);
    }),
  );
});

test("a check-in and a renewal deliver new messages and drop removed ones", async () => {
  await withMessageServer(async ({ state, start, requests }) => {
    const { client, advance } = start();
    assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
    assert.deepEqual(client.getAppMessages(), []);
    state.fields = { appMessages: [EACH], minAppVersion: "2.0", latestAppVersion: "3" };
    await client._heartbeatTick();
    assert.deepEqual([client.getMinAppVersion(), client.getLatestAppVersion()], ["2.0", "3"]);
    // Edited: the getter has the new text, and it is not delivered again.
    state.fields = { appMessages: [{ ...EACH, title: "Edited" }] };
    await client._heartbeatTick();
    assert.deepEqual(client.getAppMessages().map((m) => m.title), ["Edited"]);
    state.fields = {};
    await client._heartbeatTick();
    assert.deepEqual([client.getAppMessages(), client.getMinAppVersion()], [[], null]);
    assert.deepEqual(state.received, ["msg_2"]);
    state.fields = { appMessages: [ONCE] };
    state.expired = true;
    advance(3601);
    state.issuedAt += 3601;
    await client._heartbeatTick();
    assert.equal(paths(requests).at(-1), "/auth/renew");
    assert.deepEqual(state.received, ["msg_2", "msg_1"]);
  });
});

test("onMessage may log out, and one that throws or rejects is reported and comes again", async () => {
  await withTempDir((dir) =>
    withMessageServer(async ({ state, start }) => {
      const messageStatePath = path.join(dir, "messages.json");
      state.fields = { appMessages: [ONCE, EACH] };
      const throwing = (message) => {
        state.received.push(message.id);
        throw new Error("no window yet");
      };
      for (const onMessage of [throwing, async (message) => throwing(message)]) {
        const { client, failures } = start({ messageStatePath, onMessage, exitOnFailure: true });
        const lines = await collectWarnings(async () => {
          assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
          await client._heartbeatTick();
        });
        assert.deepEqual(lines, Array(2).fill("AuthForge: onMessage threw no window yet"));
        assert.deepEqual(failures, []);
      }
      assert.deepEqual(state.received, ["msg_1", "msg_2", "msg_1", "msg_2"]);
      assert.deepEqual(await readdir(dir), []);

      const seen = [];
      const { client } = start({
        messageStatePath,
        onMessage: async (message) => {
          seen.push([message.id, client.isAuthenticated(), client.getAppMessages().length]);
          client.logout();
        },
      });
      assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
      assert.deepEqual(seen, [["msg_1", true, 2], ["msg_2", false, 0]]);
      assert.equal(client.isUpdateRequired(), null);
      await new Promise((resolve) => setImmediate(resolve));
      assert.deepEqual(JSON.parse(await readFile(messageStatePath, "utf8")), { shownMessages: ["msg_1"] });
    }),
  );
});

test("a file that is not the SDK's is never overwritten, and the state file is bounded", async () => {
  await withTempDir((dir) =>
    withMessageServer(async ({ state, start }) => {
      const messageStatePath = path.join(dir, "messages.json");
      state.fields = { appMessages: [ONCE, { ...ONCE, id: "msg_3" }] };
      const login = async () => {
        state.received = [];
        const lines = await collectWarnings(async () => {
          assert.equal(await start({ messageStatePath }).client.login(CLOCK_LICENSE_KEY), true);
        });
        return lines;
      };
      for (const content of ['{"theme":"dark"}', "[1]", "null", "not json", '{"shownMessages":"msg_1"}']) {
        await writeFile(messageStatePath, content);
        const lines = await login();
        assert.deepEqual(state.received, ["msg_1", "msg_3"], content);
        assert.equal(await readFile(messageStatePath, "utf8"), content);
        assert.equal(lines.length, 1);
        assert.match(lines[0], /cannot use the message state file/);
      }
      const old = Array.from({ length: 500 }, (_, i) => `old_${i}`);
      await writeFile(messageStatePath, JSON.stringify({ shownMessages: old }));
      assert.deepEqual(await login(), []);
      assert.deepEqual(JSON.parse(await readFile(messageStatePath, "utf8")).shownMessages, [...old.slice(2), "msg_1", "msg_3"]);
      await writeFile(messageStatePath, "");
      assert.deepEqual(await login(), []);
      assert.deepEqual(JSON.parse(await readFile(messageStatePath, "utf8")), { shownMessages: ["msg_1", "msg_3"] });
    }),
  );
});

test("a message's end is judged by the server's time, and odd entries are left out", async () => {
  await withMessageServer(async ({ state, start }) => {
    const at = (seconds) => new Date((CLOCK_START + seconds) * 1000).toISOString();
    state.fields = { appMessages: [{ ...EACH, endsAt: at(600) }] };
    const { client, clocks } = start({ appVersion: "1" });
    // A local clock three years ahead does not hide the message.
    clocks.wall += 3 * 365 * 86400;
    assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
    assert.deepEqual(state.received, ["msg_2"]);
    clocks.mono += 599;
    assert.equal(client.getAppMessages().length, 1);
    clocks.mono += 1;
    assert.deepEqual(client.getAppMessages(), []);

    state.fields = {
      appMessages: [
        "text", null, { id: "msg_x" }, { id: "", title: "t" }, { title: "t" }, { id: 5, title: "t" },
        { id: "msg_a", title: "t", link: "javascript:alert(1)", showOnce: "yes", endsAt: "soon", body: 7 },
      ],
      minAppVersion: "2.x",
      latestAppVersion: 3,
    };
    await client._heartbeatTick();
    assert.deepEqual(client.getAppMessages(), [
      { id: "msg_a", title: "t", body: "", severity: "info", link: null, showOnce: false, endsAt: "soon" },
    ]);
    assert.deepEqual([client.getMinAppVersion(), client.getLatestAppVersion(), client.isUpdateRequired()], [null, null, false]);
  });
});

test("validateLicense delivers no message, and the message options are checked at construction", async () => {
  await withMessageServer(async ({ state, start }) => {
    state.fields = { appMessages: [EACH] };
    const { client } = start();
    assert.equal((await client.validateLicense(CLOCK_LICENSE_KEY)).valid, true);
    assert.deepEqual([state.received, client.getAppMessages()], [[], []]);
    for (const options of [{ onMessage: "log" }, { messageStatePath: 5 }]) {
      assert.throws(() => start(options), /^Error: (onMessage|messageStatePath) must be a/);
    }
  });
});

test("app_secret_required is a known, definitive code", () => {
  assert.ok(knownServerErrors.includes("app_secret_required"));
  assert.ok(definitiveErrorCodes.includes("app_secret_required"));
  assert.equal(transientErrorCodes.includes("app_secret_required"), false);
  assert.equal(isTransientError("app_secret_required"), false);
  assert.equal(new AuthForgeError("app_secret_required").fatal, true);
  assert.match(APP_SECRET_REQUIRED_MESSAGE, /^app_secret_required: /);
  assert.match(APP_SECRET_REQUIRED_MESSAGE, /AuthForge dashboard: the app's Settings, General, App secret requirement$/);
});

test("app_secret_required: login, validateLicense and selfBan fail once, with the code and what to change", async () => {
  const signer = sessionSigner();
  await withRecordingServer(
    () => [401, { status: "failed", error: "app_secret_required" }],
    async (apiBaseUrl, requests) => {
      const { client, failures } = clockClient(apiBaseUrl, signer.publicKey, { appSecret: undefined });
      const reported = [];
      client.onFailure = (reason, error) => reported.push([reason, error]);

      assert.equal(await client.login(CLOCK_LICENSE_KEY), false);
      assert.equal(requests.length, 1, "a definitive answer is not retried");
      assert.equal(reported.length, 1);
      assert.equal(reported[0][0], "login_failed");
      assert.ok(reported[0][1] instanceof AuthForgeError);
      assert.equal(reported[0][1].code, "app_secret_required");
      assert.equal(reported[0][1].message, APP_SECRET_REQUIRED_MESSAGE);
      assert.equal(reported[0][1].fatal, true);
      assert.equal(client.getLastFailure().code, "app_secret_required");
      assert.equal(client.getLastFailure().error.message, APP_SECRET_REQUIRED_MESSAGE);
      assert.equal(client.isAuthenticated(), false);

      const result = await client.validateLicense(CLOCK_LICENSE_KEY);
      assert.equal(result.valid, false);
      assert.equal(result.code, "app_secret_required", "the code stays bare");
      assert.equal(result.error.message, APP_SECRET_REQUIRED_MESSAGE);
      assert.equal(requests.length, 2);

      await assert.rejects(client.selfBan({ licenseKey: CLOCK_LICENSE_KEY }), { message: APP_SECRET_REQUIRED_MESSAGE });
      assert.equal(requests.length, 3);
      assert.deepEqual(failures, []);
    },
  );
});

test("default mode: a renewal answered app_secret_required ends the session with that code", async () => {
  const signer = sessionSigner();
  let renewals = 0;
  await withRecordingServer(
    (request) => {
      if (request.path === "/auth/renew") {
        renewals += 1;
        return [401, { status: "failed", error: "app_secret_required" }];
      }
      return signer.answer(request);
    },
    async (apiBaseUrl, requests) => {
      const { client, failures, advance } = clockClient(apiBaseUrl, signer.publicKey, { appSecret: undefined });
      assert.equal(await client.login(CLOCK_LICENSE_KEY), true);
      advance(3700);
      assert.equal(client.isAuthenticated(), false);
      await client._heartbeatTick();
      assert.deepEqual(paths(requests), ["/auth/validate", "/auth/renew"]);
      assert.ok(!Object.hasOwn(requests[1].body, "appSecret"));
      assert.deepEqual(failures, [["heartbeat_failed", "app_secret_required"]]);
      assert.equal(client.getLastFailure().error.message, APP_SECRET_REQUIRED_MESSAGE);
      assert.equal(client.isAuthenticated(), false);
      advance(60);
      await client._heartbeatTick();
      assert.equal(renewals, 1, "nothing is sent after the session ended");
    },
  );
});

// ---------------------------------------------------------------------------
// Shared session scenarios (session_scenario_vectors.json): the steps every
// SDK runs, implementing the file's `conventions`, against a real server on
// 127.0.0.1 that closes the connection after each answer
// ---------------------------------------------------------------------------

const scenarioVectors = JSON.parse(await readFile(path.join(here, "session_scenario_vectors.json"), "utf8"));

/** The fake AuthForge server of the scenario conventions. */
async function startScenarioServer(vectors) {
  const seed = Buffer.from(vectors.signingSeed, "base64");
  const privateKey = createPrivateKey({
    key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]),
    format: "der",
    type: "pkcs8",
  });
  const state = {
    clock: vectors.clockStart.wall,
    queue: [],
    requests: [],
    unanswerable: [],
    successes: 0,
    lastToken: null,
  };
  const send = (res, status, body) => {
    res.writeHead(status, { "Content-Type": "application/json", Connection: "close" });
    res.end(JSON.stringify(body));
  };
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => {
      let body = null;
      try {
        body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      } catch {
        // recorded as null; the step's checks fail on it
      }
      state.requests.push({ path: req.url, body, tokenBefore: state.lastToken });
      const entry = state.queue.shift();
      if (entry === undefined) {
        state.unanswerable.push(req.url);
        send(res, 500, { status: "failed", error: "system_error" });
        return;
      }
      if (entry.kind === "drop") {
        // The whole request has been read; close without answering.
        req.socket.destroy();
        return;
      }
      if (entry.kind === "error") {
        send(res, entry.status, { status: "failed", error: entry.error });
        return;
      }
      const sign = (payloadObject) => {
        const payload = Buffer.from(JSON.stringify(payloadObject), "utf8").toString("base64");
        return { payload, signature: signEd25519(null, Buffer.from(payload, "utf8"), privateKey).toString("base64") };
      };
      if (entry.kind === "refusal") {
        const refusal = {
          status: "failed",
          error: entry.signedError,
          sessionToken: "",
          ...(entry.message !== undefined ? { message: entry.message } : {}),
          appId: vectors.app.appId,
          licenseKey: vectors.app.licenseKey,
          hwid: body.hwid,
          nonce: entry.forge === "nonce" ? "0123456789abcdeffedcba9876543210" : body.nonce,
          timestamp: new Date(state.clock * 1000).toISOString(),
          requestId: `scenario-refusal-${state.requests.length}`,
        };
        const signed = sign(refusal);
        if (entry.forge === "message") {
          const changed = { ...refusal, message: "Install the update from attacker.example." };
          signed.payload = Buffer.from(JSON.stringify(changed), "utf8").toString("base64");
        }
        send(res, entry.status, { status: "failed", error: entry.error, ...signed, keyId: vectors.keyId });
        return;
      }
      assert.equal(entry.kind, "success");
      state.successes += 1;
      const expiresIn = state.clock + entry.lifetimeSeconds;
      const claims = {
        appId: vectors.app.appId,
        licenseKey: vectors.app.licenseKey,
        hwid: body.hwid,
        exp: expiresIn,
        n: state.successes,
      };
      const sessionToken = `${Buffer.from(JSON.stringify(claims), "utf8").toString("base64url")}.scenario`;
      const payloadObject = {
        sessionToken,
        timestamp: new Date(state.clock * 1000).toISOString(),
        expiresIn,
        sessionExpiresAt: new Date(expiresIn * 1000).toISOString(),
        nonce: body.nonce,
        requestId: `scenario-request-${state.successes}`,
        hwid: body.hwid,
        licenseKey: vectors.app.licenseKey,
        licenseExpiresAt: null,
        maxHwidSlots: 1,
        hwidCount: 1,
        ...(entry.updatesUntil ? { updatesUntil: entry.updatesUntil } : {}),
        ...(entry.appVariables ? { appVariables: entry.appVariables } : {}),
        ...(entry.licenseVariables ? { licenseVariables: entry.licenseVariables } : {}),
      };
      state.lastToken = sessionToken;
      send(res, 200, { status: "success", ...sign(payloadObject), keyId: vectors.keyId });
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    state,
    url: `http://127.0.0.1:${server.address().port}`,
    close: async () => {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
    },
  };
}

/** `null`, `undefined` and an empty map all mean "no variables". */
const variablesOrNull = (value) => (value && Object.keys(value).length > 0 ? value : null);

for (const scenario of scenarioVectors.scenarios) {
  test(`session scenario: ${scenario.name}`, async () => {
    const vectors = scenarioVectors;
    const { app } = vectors;
    const server = await startScenarioServer(vectors);
    let stepFailures = [];
    let lastStepError = null;
    const client = new AuthForgeClient({
      appId: app.appId,
      ...(scenario.config.withoutAppSecret === true ? {} : { appSecret: app.appSecret }),
      publicKey: vectors.publicKey,
      apiBaseUrl: server.url,
      heartbeatInterval: scenario.config.heartbeatInterval,
      onlineHeartbeat: scenario.config.onlineHeartbeat,
      autoRenew: scenario.config.autoRenew,
      exitOnFailure: false,
      onFailure: (reason, error) => {
        stepFailures.push(error?.code ?? error?.message);
        lastStepError = error;
      },
    });
    const clocks = { wall: vectors.clockStart.wall, monotonic: vectors.clockStart.monotonic };
    client._wallClock = () => clocks.wall;
    client._monotonicClock = () => clocks.monotonic;
    client._sleep = async () => {};
    client._startHeartbeatOnce = () => {};
    let scenarioHwid = null;
    let scenarioHwidSource = null;
    try {
      for (const [index, step] of scenario.steps.entries()) {
        const where = `${scenario.name}, step ${index + 1} (${step.name})`;
        clocks.wall += step.advance.wall;
        clocks.monotonic += step.advance.monotonic;
        server.state.clock += step.advance.server;
        server.state.queue = [...(step.responses ?? [])];
        const firstRequest = server.state.requests.length;
        stepFailures = [];
        lastStepError = null;

        let loginResult = null;
        if (step.action === "login") {
          loginResult = await client.login(app.licenseKey);
        } else if (step.action === "tick") {
          await client._heartbeatTick();
        } else {
          assert.equal(step.action, "none", `${where}: unknown action`);
        }

        const stepRequests = server.state.requests.slice(firstRequest);
        const expected = step.expect.requests ?? [];
        assert.deepEqual(server.state.unanswerable, [], `${where}: a request with no response left`);
        assert.deepEqual(server.state.queue, [], `${where}: responses left over`);
        assert.deepEqual(
          stepRequests.map((r) => r.path),
          expected.map((r) => r.path),
          `${where}: requests`,
        );
        for (const [i, want] of expected.entries()) {
          const got = stepRequests[i];
          const at = `${where}, request ${i + 1} (${want.path})`;
          assert.ok(got.body && typeof got.body === "object", `${at}: JSON body`);
          scenarioHwid ??= server.state.requests[0].body.hwid;
          const earlierNonces = new Set(server.state.requests.slice(0, firstRequest + i).map((r) => r.body?.nonce));
          scenarioHwidSource ??= server.state.requests[0].body.hwidSource;
          for (const [key, value] of Object.entries(want.fields)) {
            assert.ok(Object.hasOwn(got.body, key), `${at}: ${key} is missing`);
            const actual = got.body[key];
            if (value === "$hwidSource") {
              assert.ok(hwidReportWords.sources.includes(actual), `${at}: ${key}`);
              assert.equal(actual, scenarioHwidSource, `${at}: ${key}`);
            } else if (value === "$appId") assert.equal(actual, app.appId, `${at}: ${key}`);
            else if (value === "$appSecret") assert.equal(actual, app.appSecret, `${at}: ${key}`);
            else if (value === "$licenseKey") assert.equal(actual, app.licenseKey, `${at}: ${key}`);
            else if (value === "$hwid") assert.equal(actual, scenarioHwid, `${at}: ${key}`);
            else if (value === "$token") assert.equal(actual, got.tokenBefore, `${at}: ${key}`);
            else if (value === "$nonce") {
              assert.equal(typeof actual, "string", `${at}: ${key}`);
              assert.ok(actual.length >= 8 && actual.length <= 128, `${at}: ${key} length`);
              assert.ok(!earlierNonces.has(actual), `${at}: ${key} was sent before`);
            } else assert.deepEqual(actual, value, `${at}: ${key}`);
          }
          for (const key of want.absent ?? []) {
            assert.ok(!Object.hasOwn(got.body, key), `${at}: ${key} must be absent`);
          }
        }

        if (Object.hasOwn(step.expect, "login")) {
          if (step.expect.login === true) {
            assert.equal(loginResult, true, `${where}: login`);
          } else {
            assert.equal(loginResult, false, `${where}: login`);
            assert.equal(stepFailures.at(-1), step.expect.login.error, `${where}: login error (callback)`);
            assert.equal(client.getLastFailure()?.code, step.expect.login.error, `${where}: login error (getLastFailure)`);
            if (Object.hasOwn(step.expect.login, "message")) {
              const message = client.getLastFailure()?.error?.message ?? "";
              assert.ok(message.includes(step.expect.login.message), `${where}: login error message: ${message}`);
            }
          }
        }
        if (Object.hasOwn(step.expect, "authenticated")) {
          assert.equal(client.isAuthenticated(), step.expect.authenticated, `${where}: authenticated`);
        }
        if (Object.hasOwn(step.expect, "appVariables")) {
          assert.deepEqual(variablesOrNull(client.getAppVariables()), step.expect.appVariables, `${where}: appVariables`);
        }
        if (Object.hasOwn(step.expect, "licenseVariables")) {
          assert.deepEqual(
            variablesOrNull(client.getLicenseVariables()),
            step.expect.licenseVariables,
            `${where}: licenseVariables`,
          );
        }
        if (Object.hasOwn(step.expect, "updatesUntil")) {
          assert.equal(client.getUpdatesUntil(), step.expect.updatesUntil, `${where}: updatesUntil`);
          assert.equal(client.getSessionData()?.updatesUntil ?? null, step.expect.updatesUntil, `${where}: session data`);
        }
        if (Object.hasOwn(step.expect, "failures")) {
          assert.deepEqual(stepFailures, step.expect.failures, `${where}: failures`);
        }
        if (Object.hasOwn(step.expect, "killSwitchMessage")) {
          assert.ok(lastStepError instanceof AuthForgeError, `${where}: the step reported a failure`);
          assert.equal(lastStepError.killSwitchMessage, step.expect.killSwitchMessage, `${where}: killSwitchMessage`);
          assert.equal(
            client.getLastFailure()?.error?.killSwitchMessage,
            step.expect.killSwitchMessage,
            `${where}: killSwitchMessage (getLastFailure)`,
          );
        }
      }
      assert.equal(scenarioHwid, client.getHwid());
    } finally {
      client.logout();
      await server.close();
    }
  });
}
