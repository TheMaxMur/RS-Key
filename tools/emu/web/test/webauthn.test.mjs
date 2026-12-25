// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

import assert from "node:assert/strict";
import { beforeEach, test } from "node:test";

import { b64url, install, rpIdFor } from "../static/webauthn.js";

const refuses = (name) => (error) => error instanceof DOMException && error.name === name;

test("an RP ID is this host or a parent domain with a dot of its own", () => {
  assert.equal(rpIdFor(undefined, "localhost"), "localhost");
  assert.equal(rpIdFor("example.org", "login.example.org"), "example.org");
  for (const [id, host] of [
    ["example.org", "example.com"],
    ["ample.org", "example.org"],
    ["org", "example.org"],
    ["login.example.org", "example.org"],
    [undefined, "127.0.0.1"],
    [undefined, "[::1]"],
  ]) {
    assert.throws(() => rpIdFor(id, host), refuses("SecurityError"), `${id} on ${host}`);
  }
});

test("base64url has no padding and no reserved characters", () => {
  assert.equal(b64url(new Uint8Array([0xfb, 0xff, 0xfe, 1])), "-__-AQ");
});

let sent;
let cancelled;
let answer;
let native;
let credentials;

beforeEach(() => {
  sent = [];
  cancelled = [];
  native = [];
  credentials = { create: (o) => native.push(o), get: (o) => native.push(o) };
  Object.defineProperty(globalThis, "navigator", { value: { credentials }, configurable: true });
  globalThis.location = { hostname: "localhost", origin: "http://localhost:1" };
  const key = {
    call: (call) => {
      sent.push(call);
      return typeof answer === "function" ? answer() : Promise.resolve(answer);
    },
    cancel: (id) => cancelled.push(id),
  };
  install(key, async (names) => names.indexOf("bob"));
});

const creation = (more = {}) => ({
  publicKey: {
    challenge: new Uint8Array(32),
    rp: { name: "Demo" },
    user: { id: new Uint8Array(16), name: "alice", displayName: "Alice" },
    pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    ...more,
  },
});
const assertion = (userName, id) => ({
  id: new Uint8Array([id]),
  authData: new Uint8Array(37),
  signature: new Uint8Array(70),
  user: new Uint8Array([id]),
  userName,
});

test("a create passes the site's choices and shapes the key's answer", async () => {
  const created = {
    id: new Uint8Array([1, 2]),
    authData: new Uint8Array(200),
    algorithm: -7,
    publicKey: new Uint8Array(91),
    attestationObject: new Uint8Array([0xa3]),
  };
  answer = { created };
  const made = await navigator.credentials.create(
    creation({
      excludeCredentials: [{ type: "public-key", id: new Uint8Array([9]) }],
      authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
      extensions: { credProps: true },
    }),
  );
  const [call] = sent;
  assert.equal(call.rpId, "localhost");
  assert.equal(call.verification, "Required");
  assert.equal(call.attested, false);
  assert.deepEqual(call.credentials, [new Uint8Array([9])]);
  assert.equal(call.create.discoverable, true);
  assert.equal(made.id, "AQI");
  assert.deepEqual(made.getClientExtensionResults(), { credProps: { rk: true } });
  const client = JSON.parse(new TextDecoder().decode(made.response.clientDataJSON));
  assert.equal(client.type, "webauthn.create");
  assert.equal(client.origin, "http://localhost:1");
  const digest = await crypto.subtle.digest("SHA-256", made.response.clientDataJSON);
  assert.deepEqual(call.hash, new Uint8Array(digest));
});

test("the key's refusals become the exceptions a site expects", async () => {
  for (const [outcome, name] of [
    [{ status: 0x19 }, "InvalidStateError"],
    [{ status: 0x26 }, "NotSupportedError"],
    [{ status: 0x27 }, "NotAllowedError"],
    [{ status: 0x7f }, "NotAllowedError"],
    [{ noVerification: true }, "NotAllowedError"],
    [{ tooLarge: true }, "NotAllowedError"],
    [{ lost: "the key restarted" }, "NotAllowedError"],
  ]) {
    answer = outcome;
    await assert.rejects(navigator.credentials.create(creation()), refuses(name));
  }
});

test("what the page's key cannot be is refused before the key is asked", async () => {
  const platform = { authenticatorSelection: { authenticatorAttachment: "platform" } };
  await assert.rejects(navigator.credentials.create(creation(platform)), refuses("NotAllowedError"));
  const foreign = creation({ pubKeyCredParams: [{ type: "other", alg: -7 }] });
  await assert.rejects(navigator.credentials.create(foreign), refuses("NotSupportedError"));
  const conditional = { mediation: "conditional", publicKey: { challenge: new Uint8Array(32) } };
  await assert.rejects(navigator.credentials.get(conditional), refuses("NotSupportedError"));
  const unknown = {
    publicKey: { challenge: new Uint8Array(32), allowCredentials: [{ type: "other", id: new Uint8Array(1) }] },
  };
  await assert.rejects(navigator.credentials.get(unknown), refuses("NotAllowedError"));
  assert.equal(sent.length, 0);
});

test("the person picks among several accounts", async () => {
  answer = { assertions: [assertion("alice", 1), assertion("bob", 2)] };
  const given = await navigator.credentials.get({ publicKey: { challenge: new Uint8Array(32) } });
  assert.equal(given.id, "Ag");
  assert.deepEqual(new Uint8Array(given.response.userHandle), new Uint8Array([2]));
});

test("an abort cancels on the key and frees it for the next request", async () => {
  answer = () => new Promise(() => {});
  const stop = new AbortController();
  const waiting = navigator.credentials.create({ ...creation(), signal: stop.signal });
  await new Promise((r) => setTimeout(r, 10));
  await assert.rejects(navigator.credentials.create(creation()), refuses("NotAllowedError"));
  stop.abort();
  await assert.rejects(waiting, refuses("AbortError"));
  assert.deepEqual(cancelled, [sent[0].id]);
  answer = { status: 0x27 };
  await assert.rejects(navigator.credentials.create(creation()), /denied on the key/);
  await assert.rejects(
    navigator.credentials.create({ ...creation(), signal: AbortSignal.abort() }),
    refuses("AbortError"),
  );
  assert.equal(sent.length, 2);
});

test("a request that is not for a public key goes to the browser", async () => {
  await navigator.credentials.get({ password: true });
  assert.deepEqual(native, [{ password: true }]);
  assert.equal(sent.length, 0);
});
