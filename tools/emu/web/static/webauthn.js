// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

// navigator.credentials for this page alone, answered by the emulated key instead
// of the browser. Extensions other than credProps are left out of the results,
// which is how WebAuthn says that a client does not support them.

const MIN_TIMEOUT_MS = 120_000; // The key thinks slower here than on a desk.
const DEFAULT_TIMEOUT_MS = 300_000;
const ES256 = -7;
const RS256 = -257;

const STATUS = {
  0x19: ["InvalidStateError", "This key already holds a passkey for the account."],
  0x26: ["NotSupportedError", "The key supports none of the requested algorithms."],
  0x27: ["NotAllowedError", "The request was denied on the key."],
  0x28: ["NotAllowedError", "The key has no room for another passkey."],
  0x2d: ["NotAllowedError", "The request was cancelled."],
  0x2e: ["NotAllowedError", "The key holds no passkey for this site."],
  0x2f: ["NotAllowedError", "Nobody confirmed on the key in time."],
  0x31: ["NotAllowedError", "The PIN was wrong."],
  0x32: ["NotAllowedError", "The PIN is blocked. Only a reset of the key clears that."],
  0x34: ["NotAllowedError", "Too many wrong PINs. Replug the key and try again."],
  0x35: ["NotAllowedError", "The key has no FIDO PIN. Set a FIDO PIN on its screen: Settings, Security, Set FIDO PIN."],
  0x36: ["NotAllowedError", "The key wants its PIN for this request."],
  0x3c: ["NotAllowedError", "Too many wrong PINs. Replug the key and try again."],
  0x3f: ["NotAllowedError", "The PIN was wrong."],
};

export function b64url(bytes) {
  let text = "";
  for (const b of new Uint8Array(bytes)) text += String.fromCharCode(b);
  return btoa(text).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

function bytes(source, what) {
  if (source instanceof ArrayBuffer) return new Uint8Array(source.slice(0));
  if (ArrayBuffer.isView(source)) {
    return new Uint8Array(source.buffer, source.byteOffset, source.byteLength).slice();
  }
  throw new TypeError(`${what} is not a buffer`);
}

// WebAuthn's "effective domain" rule, without the public suffix list: a parent
// domain needs at least two labels.
export function rpIdFor(asked, host) {
  if (/^[\d.]+$|:/.test(host)) {
    throw new DOMException("WebAuthn needs a domain name; use localhost.", "SecurityError");
  }
  const id = asked ?? host;
  if (id !== host && !(id.includes(".") && host.endsWith(`.${id}`))) {
    throw new DOMException(`${id} is not this page's domain.`, "SecurityError");
  }
  return id;
}

async function clientData(type, challenge) {
  const json = JSON.stringify({
    type,
    challenge: b64url(bytes(challenge, "challenge")),
    origin: location.origin,
    crossOrigin: false,
  });
  const data = new TextEncoder().encode(json);
  return { data, hash: new Uint8Array(await crypto.subtle.digest("SHA-256", data)) };
}

function listed(descriptors = []) {
  return descriptors.filter((d) => d.type === "public-key").map((d) => bytes(d.id, "id"));
}

function verification(asked) {
  return { required: "Required", discouraged: "Discouraged" }[asked] ?? "Preferred";
}

function refusal(outcome) {
  if (outcome.noVerification) {
    return new DOMException(
      "The site wants the key's FIDO PIN, and it has none. Set a FIDO PIN on its screen: Settings, Security, Set FIDO PIN.",
      "NotAllowedError",
    );
  }
  if (outcome.tooLarge) {
    return new DOMException("The request is too long for the key.", "NotAllowedError");
  }
  if (outcome.status === undefined) {
    return new DOMException(`The key did not finish: ${outcome.lost}.`, "NotAllowedError");
  }
  const code = `0x${outcome.status.toString(16).padStart(2, "0")}`;
  const [name, text] = STATUS[outcome.status] ?? ["NotAllowedError", "The key refused."];
  return new DOMException(`${text} (CTAP ${code})`, name);
}

// Objects a site can test with instanceof, whose own properties are the answer.
function shaped(type, fields) {
  const properties = Object.entries(fields).map(([k, value]) => [k, { value, enumerable: true }]);
  return Object.create(globalThis[type]?.prototype ?? null, Object.fromEntries(properties));
}

function credential(id, response, json, extensions) {
  return shaped("PublicKeyCredential", {
    id: b64url(id),
    rawId: id.buffer,
    type: "public-key",
    authenticatorAttachment: "cross-platform",
    response,
    getClientExtensionResults: () => extensions,
    toJSON: () => ({
      id: b64url(id),
      rawId: b64url(id),
      type: "public-key",
      authenticatorAttachment: "cross-platform",
      response: json,
      clientExtensionResults: extensions,
    }),
  });
}

function made(client, c, extensions) {
  const response = shaped("AuthenticatorAttestationResponse", {
    clientDataJSON: client.data.buffer,
    attestationObject: c.attestationObject.buffer,
    getAuthenticatorData: () => c.authData.slice().buffer,
    getPublicKey: () => c.publicKey?.slice().buffer ?? null,
    getPublicKeyAlgorithm: () => c.algorithm,
    getTransports: () => ["usb"],
  });
  const json = {
    clientDataJSON: b64url(client.data),
    attestationObject: b64url(c.attestationObject),
    authenticatorData: b64url(c.authData),
    publicKey: c.publicKey ? b64url(c.publicKey) : undefined,
    publicKeyAlgorithm: c.algorithm,
    transports: ["usb"],
  };
  return credential(c.id, response, json, extensions);
}

function signed(client, a) {
  const response = shaped("AuthenticatorAssertionResponse", {
    clientDataJSON: client.data.buffer,
    authenticatorData: a.authData.buffer,
    signature: a.signature.buffer,
    userHandle: a.user?.buffer ?? null,
  });
  const json = {
    clientDataJSON: b64url(client.data),
    authenticatorData: b64url(a.authData),
    signature: b64url(a.signature),
    userHandle: a.user ? b64url(a.user) : undefined,
  };
  return credential(a.id, response, json, {});
}

// `key.call(call)` sends one request and resolves with the worker's outcome;
// `key.cancel(id)` stops it; `choose(accounts)` resolves with an index or null.
export function install(key, choose) {
  const native = navigator.credentials;
  const passOn = (name) => native[name].bind(native);
  const original = { create: passOn("create"), get: passOn("get") };
  let busy = false;
  let nextId = 1;

  async function run(call, { signal, timeout }) {
    signal?.throwIfAborted();
    if (busy) throw new DOMException("Another request is waiting on the key.", "NotAllowedError");
    busy = true;
    const id = nextId++;
    let timer;
    let abort;
    try {
      const stopped = new Promise((_, reject) => {
        abort = () => reject(signal.reason);
        signal?.addEventListener("abort", abort, { once: true });
        const ms = Math.max(timeout ?? DEFAULT_TIMEOUT_MS, MIN_TIMEOUT_MS);
        timer = setTimeout(
          () => reject(new DOMException("The request timed out.", "NotAllowedError")),
          ms,
        );
      });
      return await Promise.race([key.call({ id, ...call }), stopped]);
    } catch (error) {
      key.cancel(id);
      throw error;
    } finally {
      busy = false;
      clearTimeout(timer);
      signal?.removeEventListener("abort", abort);
    }
  }

  async function create(options = {}) {
    const o = options.publicKey;
    if (!o) return original.create(options);
    const user = {
      id: bytes(o.user.id, "user.id"),
      name: String(o.user.name),
      displayName: String(o.user.displayName),
    };
    if (user.id.length < 1 || user.id.length > 64) {
      throw new TypeError("user.id is not 1 to 64 bytes");
    }
    const rpId = rpIdFor(o.rp.id, location.hostname);
    let algorithms = o.pubKeyCredParams.filter((p) => p.type === "public-key").map((p) => p.alg);
    if (!o.pubKeyCredParams.length) algorithms = [ES256, RS256];
    if (!algorithms.length) {
      throw new DOMException("No supported credential type.", "NotSupportedError");
    }
    const selection = o.authenticatorSelection ?? {};
    if (selection.authenticatorAttachment === "platform") {
      throw new DOMException("This page has a security key only.", "NotAllowedError");
    }
    const resident =
      selection.residentKey ?? (selection.requireResidentKey ? "required" : "discouraged");
    const discoverable = resident === "required" || resident === "preferred";
    const client = await clientData("webauthn.create", o.challenge);
    const call = {
      hash: client.hash,
      rpId,
      credentials: listed(o.excludeCredentials),
      verification: verification(selection.userVerification),
      attested: (o.attestation ?? "none") !== "none",
      create: { rpName: String(o.rp.name), user, algorithms, discoverable },
    };
    const outcome = await run(call, { signal: options.signal, timeout: o.timeout });
    if (!outcome.created) throw refusal(outcome);
    const extensions = o.extensions?.credProps ? { credProps: { rk: discoverable } } : {};
    return made(client, outcome.created, extensions);
  }

  async function get(options = {}) {
    const o = options.publicKey;
    if (!o) return original.get(options);
    if (options.mediation === "silent") return null;
    if (options.mediation === "conditional") {
      throw new DOMException("This page has no passkey autofill.", "NotSupportedError");
    }
    const rpId = rpIdFor(o.rpId, location.hostname);
    const credentials = listed(o.allowCredentials);
    if (o.allowCredentials?.length && !credentials.length) {
      throw new DOMException("No supported credential type.", "NotAllowedError");
    }
    const client = await clientData("webauthn.get", o.challenge);
    const call = {
      hash: client.hash,
      rpId,
      credentials,
      verification: verification(o.userVerification),
    };
    const outcome = await run(call, { signal: options.signal, timeout: o.timeout });
    if (!outcome.assertions) throw refusal(outcome);
    const { assertions } = outcome;
    const pick = assertions.length > 1 ? await choose(assertions.map((a) => a.userName)) : 0;
    if (pick === null) throw new DOMException("No account was chosen.", "NotAllowedError");
    return signed(client, assertions[pick]);
  }

  Object.defineProperties(native, {
    create: { value: create, configurable: true },
    get: { value: get, configurable: true },
  });
  globalThis.PublicKeyCredential ??= class PublicKeyCredential {};
  const no = { value: async () => false, configurable: true };
  Object.defineProperties(PublicKeyCredential, {
    isUserVerifyingPlatformAuthenticatorAvailable: no,
    isConditionalMediationAvailable: no,
  });
}
