// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

// Boot a display UF2 in the built page's module, register with a PIN by touch, move the
// board to a second session from what the page would have saved, and sign in there.
//
//   node tools/emu/web/test/boot.mjs target/web target/trustzone/combined.uf2

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const [web, uf2] = process.argv.slice(2).map((path) => resolve(path));
const read = (name) => readFileSync(resolve(web, name));
const wasm = await import(pathToFileURL(resolve(web, "rsk_emu.js")));
await wasm.default({ module_or_path: read("rsk_emu_bg.wasm") });
const { Board, Call, State, Verdict, Verification } = wasm;

const RP = "localhost";
const ES256 = -7;
const UV = 4;
const BLACK = 0xff000000;
const CONTINUE_WITHOUT_PIN = [120, 272];
const SET_FIDO_PIN = [[210, 300], [120, 120], [120, 120]]; // Settings, Security.
const PIN = [[120, 108], [120, 163], [120, 218], [120, 273], [191, 273]]; // 2580, OK.
const APPROVE = [170, 272];
const random = (n) => crypto.getRandomValues(new Uint8Array(n));

class Session {
  constructor(flash, fuses) {
    const image = readFileSync(uf2);
    this.board = new Board(read("bootrom.bin"), image, random(32), random(8), flash, fuses);
    this.drawn = false;
  }

  // Run the board's own milliseconds, or until `done`.
  run(ms, done) {
    let ran = 0;
    while (ran < ms) {
      const step = this.board.run(10, 100_000);
      assert.ok(step > 0, `the board stopped: ${this.board.reason}`);
      ran += step;
      const pixels = this.board.frame();
      this.drawn ||= !!pixels && new Uint32Array(pixels.buffer).some((p) => p !== BLACK);
      if (done?.()) return true;
    }
    return !done;
  }

  tap([x, y], ms) {
    this.board.press(x, y);
    this.run(ms);
    this.board.release();
  }

  boot() {
    assert.ok(this.run(20_000, () => this.board.state === State.Ready), "USB never came up");
    this.run(1000);
    assert.ok(this.drawn, "the screen stayed black; is this a display build?");
  }

  type(points, pause) {
    for (const point of points) {
      this.tap(point, 80);
      this.run(pause);
    }
  }

  // `verify` is a request that asks for access and the PIN before the user's word.
  approve(call, verify = false) {
    this.board.start(call, random(32));
    assert.ok(this.run(10_000, () => this.board.state === State.Asking), "the key never asked");
    this.run(700);
    if (verify) {
      this.tap(APPROVE, 1500);
      this.run(700);
      this.type(PIN, 350);
      this.run(700);
    }
    this.board.press(...APPROVE);
    let outcome;
    this.run(20_000, () => (outcome = this.board.outcome()));
    this.board.release();
    assert.ok(outcome, "the ceremony never ended");
    return outcome;
  }
}

function raw(der) {
  const out = new Uint8Array(64);
  let at = 2;
  for (const end of [32, 64]) {
    const value = der.slice(at + 2, at + 2 + der[at + 1]).slice(-32);
    out.set(value, end - value.length);
    at += 2 + der[at + 1];
  }
  return out;
}

const started = performance.now();
try {
  const first = new Session();
  first.boot();
  first.type([CONTINUE_WITHOUT_PIN, ...SET_FIDO_PIN], 800);
  first.type([...PIN, ...PIN], 350);
  first.run(500);
  const user = [random(16), "alice", "Alice"];
  const create = Call.create(random(32), RP, "Demo", ...user, new Int32Array([ES256]), false, Verification.Required);
  const made = first.approve(create, true);
  assert.equal(made.verdict, Verdict.Created, `status ${made.status} ${made.message}`);
  const credential = made.created();
  assert.equal(credential.algorithm, ES256);
  assert.ok(credential.auth_data[32] & UV, "the PIN did not reach the key's answer");

  const flash = new Uint8Array(wasm.flash_size()).fill(0xff);
  for (const i of first.board.take_dirty()) flash.set(first.board.sector(i), i * wasm.sector_size());
  const second = new Session(flash, first.board.fuses());
  second.boot();
  const hash = random(32);
  const get = Call.get(hash, RP, Verification.Discouraged);
  get.list(credential.id);
  const given = second.approve(get);
  assert.equal(given.verdict, Verdict.Asserted, `status ${given.status} ${given.message}`);
  const { signature, auth_data } = given.assertion(0);
  const ecdsa = { name: "ECDSA", namedCurve: "P-256" };
  const key = await crypto.subtle.importKey("spki", credential.public_key, ecdsa, false, ["verify"]);
  const signed = new Uint8Array([...auth_data, ...hash]);
  const sha256 = { name: "ECDSA", hash: "SHA-256" };
  assert.ok(await crypto.subtle.verify(sha256, key, raw(signature), signed), "bad signature");
} catch (error) {
  console.error(wasm.last_panic());
  throw error;
}
console.log(`${uf2}: registered, kept and signed in, ${((performance.now() - started) / 1000).toFixed(0)} s`);
