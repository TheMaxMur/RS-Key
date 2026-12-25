// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

// A small site to sign in to. It uses only the WebAuthn API, as any other site
// would, and checks every answer itself. Its records are apart from the key's.

const RECORDS = "rsk-emu-site";
const ES256 = -7;
const UP = 0x01;
const UV = 0x04;
const COORDINATE = 32;

export const accounts = () => JSON.parse(localStorage.getItem(RECORDS) ?? "[]");
const keep = (list) => localStorage.setItem(RECORDS, JSON.stringify(list));
export const forget = () => localStorage.removeItem(RECORDS);

const hex = (buffer) => [...new Uint8Array(buffer)].map((b) => b.toString(16).padStart(2, "0")).join("");
const unhex = (text) => Uint8Array.from(text.match(/../g) ?? [], (h) => parseInt(h, 16));

function check(ok, what) {
  if (!ok) throw new Error(`The site rejected the answer: ${what}.`);
}

async function checkCommon(response, authData, type, challenge, needsPin) {
  const client = JSON.parse(new TextDecoder().decode(response.clientDataJSON));
  const sent = Uint8Array.fromBase64
    ? Uint8Array.fromBase64(client.challenge, { alphabet: "base64url" })
    : Uint8Array.from(atob(client.challenge.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));
  check(client.type === type, "wrong type");
  check(client.origin === location.origin, "wrong origin");
  check(hex(sent) === hex(challenge), "wrong challenge");
  const rp = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(location.hostname));
  check(hex(authData.slice(0, 32)) === hex(rp), "wrong site hash");
  check(authData[32] & UP, "nobody was present");
  check(!needsPin || authData[32] & UV, "the PIN was not checked");
}

// WebCrypto takes r ‖ s; WebAuthn carries an ASN.1 SEQUENCE of two INTEGERs.
function rawSignature(der) {
  const out = new Uint8Array(2 * COORDINATE);
  let at = 2;
  for (const end of [COORDINATE, 2 * COORDINATE]) {
    const length = der[at + 1];
    const value = der.slice(at + 2, at + 2 + length).slice(-COORDINATE);
    out.set(value, end - value.length);
    at += 2 + length;
  }
  return out;
}

export async function register(name, { passkey, pin, signal }) {
  const challenge = crypto.getRandomValues(new Uint8Array(32));
  const list = accounts();
  const user = crypto.getRandomValues(new Uint8Array(16));
  const made = await navigator.credentials.create({
    signal,
    publicKey: {
      challenge,
      rp: { name: "RS-Key demo" },
      user: { id: user, name, displayName: name },
      pubKeyCredParams: [{ type: "public-key", alg: ES256 }],
      excludeCredentials: list
        .filter((a) => a.name === name)
        .map((a) => ({ type: "public-key", id: unhex(a.id) })),
      authenticatorSelection: {
        residentKey: passkey ? "required" : "discouraged",
        userVerification: pin ? "required" : "discouraged",
      },
    },
  });
  const authData = new Uint8Array(made.response.getAuthenticatorData());
  await checkCommon(made.response, authData, "webauthn.create", challenge, pin);
  check(made.response.getPublicKeyAlgorithm() === ES256, "wrong algorithm");
  const publicKey = hex(made.response.getPublicKey());
  keep([...list, { name, id: hex(made.rawId), user: hex(user), publicKey, passkey }]);
}

export async function signIn({ passkey, pin, signal }) {
  const challenge = crypto.getRandomValues(new Uint8Array(32));
  const list = accounts();
  const given = await navigator.credentials.get({
    signal,
    publicKey: {
      challenge,
      allowCredentials: passkey ? [] : list.map((a) => ({ type: "public-key", id: unhex(a.id) })),
      userVerification: pin ? "required" : "discouraged",
    },
  });
  const { response } = given;
  const account = list.find((a) => a.id === hex(given.rawId));
  check(account, "this site has no such account");
  const authData = new Uint8Array(response.authenticatorData);
  await checkCommon(response, authData, "webauthn.get", challenge, pin);
  check(!response.userHandle || hex(response.userHandle) === account.user, "wrong user");
  const algorithm = { name: "ECDSA", namedCurve: "P-256" };
  const key = await crypto.subtle.importKey("spki", unhex(account.publicKey), algorithm, false, ["verify"]);
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", response.clientDataJSON));
  const message = new Uint8Array(authData.length + hash.length);
  message.set(authData);
  message.set(hash, authData.length);
  const signature = rawSignature(new Uint8Array(response.signature));
  const valid = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, signature, message);
  check(valid, "bad signature");
  return account.name;
}
