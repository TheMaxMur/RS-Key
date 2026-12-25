// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

// The page: draws what the worker sends and turns the pointer into touches.

import { accounts, forget, register, signIn } from "./relying-party.js";
import { install } from "./webauthn.js";

const $ = (id) => document.getElementById(id);
const MAX_FILE = 64 * 1024 * 1024;
// A board with a picture has drawn it by now, even at a fraction of real speed.
const BLANK_MS = 40_000;

const screen = $("screen");
const context = screen.getContext("2d", { alpha: false });
let worker;
let opened = false;
let running = false;
let drawn = false;
let openedAt = 0;
let wanted = 0;
const outcomes = new Map();

const send = (type, data = {}, transfer = []) => worker.postMessage({ type, ...data }, transfer);

function status(kind, text, detail = "") {
  $("status").dataset.state = kind;
  // The live region speaks only when its text changes.
  if ($("status-text").textContent !== text) $("status-text").textContent = text;
  $("detail").textContent = detail;
  $("detail").hidden = !detail;
  $("speed").hidden = true;
}

function empty(title, text, action, run) {
  $("empty").hidden = false;
  $("empty-title").textContent = title;
  $("empty-text").textContent = text;
  $("empty-action").hidden = !action;
  $("empty-action").textContent = action ?? "";
  $("empty-action").onclick = run ?? null;
}

const pick = () => $("file").click();
const askFirmware = () => {
  empty("No firmware", "Choose a display .uf2 file, or drop it here.", "Choose a file", pick);
  status("off", "No firmware");
};

function controls() {
  for (const id of ["replug", "erase"]) $(id).disabled = !opened;
  $("change").disabled = !opened;
  const busy = !$("stop").hidden;
  $("register").disabled = $("signin").disabled = !running || busy;
  const known = accounts();
  $("signin").disabled ||= !known.length && !$("passkey").checked;
  $("accounts").hidden = !known.length;
  $("accounts-text").textContent =
    `This site knows ${known.length} ${known.length === 1 ? "account" : "accounts"}: ${known.map((a) => a.name).join(", ")}.`;
}

const STATES = {
  Starting: ["busy", "Starting"],
  Ready: ["ready", "Connected"],
  Asking: ["ask", "Answer on the key's screen"],
  Offline: ["bad", "Running without USB"],
  Bootloader: ["bad", "In the USB bootloader"],
  Dead: ["bad", "The firmware stopped"],
};

function showState({ state, reason, speed }) {
  running = state !== "Dead" && state !== "Bootloader";
  const [kind, text] = STATES[state];
  let detail = reason;
  if (state === "Bootloader") detail += ". Replug the board to start the firmware again.";
  if (running && !drawn && performance.now() - openedAt > BLANK_MS) {
    detail = "Nothing is on the screen yet. The firmware must be a -display build.";
  }
  status(kind, text, detail);
  // A board that keeps up runs at real speed; say so only when it does not.
  $("speed").hidden = !running || speed >= 0.9;
  $("speed").textContent = `${Math.max(1, Math.round(speed * 100))}% speed`;
  controls();
}

const events = {
  ready({ width, height }) {
    screen.width = width;
    screen.height = height;
    askFirmware();
  },
  opened({ name }) {
    opened = true;
    drawn = false;
    openedAt = performance.now();
    context.fillRect(0, 0, screen.width, screen.height);
    $("empty").hidden = true;
    $("firmware").textContent = `Running ${name}. A new file keeps the passkeys and the PIN of this key.`;
    status("busy", "Starting");
    controls();
  },
  frame({ pixels }) {
    const data = new Uint8ClampedArray(pixels);
    context.putImageData(new ImageData(data, screen.width, screen.height), 0, 0);
    drawn ||= new Uint32Array(pixels).some((p) => p !== 0xff000000);
  },
  state: showState,
  outcome({ id, outcome }) {
    outcomes.get(id)?.(outcome);
    outcomes.delete(id);
  },
  refused({ message }) {
    const text = `This file does not run: ${message}.`;
    if (opened) report("bad", text);
    else empty("This file does not run", `${message}.`, "Choose another file", pick);
  },
  unsaved: ({ message }) => report("bad", `The key was not saved in this browser: ${message}`),
  erased: () => location.reload(),
  taken() {
    empty("Open in another tab", "One tab at a time can run this key.", "Try again", () => location.reload());
    status("off", "Not running");
  },
  crashed({ message }) {
    stopped("The emulator stopped", message);
  },
  failed({ message }) {
    stopped("The emulator did not start", message);
  },
};

function stopped(title, message) {
  running = false;
  for (const answer of outcomes.values()) answer({ lost: "the emulator stopped" });
  outcomes.clear();
  empty(title, "The key as last saved is still in this browser.", "Start again", () => location.reload());
  status("bad", title, message);
  $("register").disabled = $("signin").disabled = true;
}

function report(kind, text) {
  $("result").hidden = false;
  $("result").dataset.kind = kind;
  $("result").textContent = text;
}

async function open(file) {
  if (!file || !worker) return;
  if (file.size > MAX_FILE) return events.refused({ message: "it is too large to be firmware" });
  const mine = ++wanted;
  const image = await file.arrayBuffer();
  if (mine === wanted) send("open", { image, name: file.name }, [image]);
}

// Touches.

const inside = (value, size) => Math.min(size - 1, Math.max(0, Math.floor(value)));
function touch(event) {
  const box = screen.getBoundingClientRect();
  send("press", {
    x: inside(((event.clientX - box.left) / box.width) * screen.width, screen.width),
    y: inside(((event.clientY - box.top) / box.height) * screen.height, screen.height),
  });
}
let finger = null;
screen.addEventListener("pointerdown", (event) => {
  if (finger !== null || event.button !== 0) return;
  finger = event.pointerId;
  screen.setPointerCapture(finger);
  touch(event);
});
screen.addEventListener("pointermove", (event) => event.pointerId === finger && touch(event));
screen.addEventListener("lostpointercapture", (event) => {
  if (event.pointerId !== finger) return;
  finger = null;
  send("release");
});
screen.addEventListener("contextmenu", (event) => event.preventDefault());

// The power button, by pointer or by Space on the board.

const button = $("button");
let held = false;
function power(down) {
  if (held === down) return;
  held = down;
  button.classList.toggle("down", down);
  send("button", { down });
}
button.addEventListener("pointerdown", (event) => {
  button.setPointerCapture(event.pointerId);
  power(true);
});
button.addEventListener("lostpointercapture", () => power(false));
$("board").addEventListener("keydown", (event) => {
  if (event.key !== " " || !$("empty").hidden) return;
  event.preventDefault();
  power(true);
});
$("board").addEventListener("keyup", (event) => event.key === " " && power(false));
$("board").addEventListener("focusout", () => power(false));

// Firmware.

$("change").onclick = pick;
$("file").onchange = () => {
  open($("file").files[0]);
  $("file").value = "";
};
let over = 0;
const carriesFile = (event) => event.dataTransfer?.types.includes("Files");
addEventListener("dragenter", (event) => {
  if (carriesFile(event)) $("board").classList.toggle("dropping", ++over > 0);
});
addEventListener("dragleave", (event) => {
  if (carriesFile(event)) $("board").classList.toggle("dropping", --over > 0);
});
addEventListener("dragover", (event) => carriesFile(event) && event.preventDefault());
addEventListener("drop", (event) => {
  if (!carriesFile(event)) return;
  event.preventDefault();
  over = 0;
  $("board").classList.remove("dropping");
  open(event.dataTransfer.files[0]);
});

$("replug").onclick = () => send("power");
$("erase").onclick = () => $("erase-dialog").showModal();
$("erase-dialog").onclose = () => {
  if ($("erase-dialog").returnValue === "erase") send("erase");
  $("erase-dialog").returnValue = "";
};
addEventListener("visibilitychange", () => document.hidden && worker && send("flush"));

// The demo site.

function choose(names) {
  const dialog = $("choose-dialog");
  const items = names.map((name, index) => {
    const item = document.createElement("button");
    item.value = String(index);
    item.textContent = name || `Account ${index + 1}`;
    return item;
  });
  $("choices").replaceChildren(...items);
  dialog.returnValue = "";
  dialog.showModal();
  return new Promise((resolve) => {
    dialog.onclose = () => resolve(dialog.returnValue === "" ? null : Number(dialog.returnValue));
  });
}

let stop;
async function ceremony(run, success) {
  stop = new AbortController();
  $("stop").hidden = false;
  controls();
  report("", "Waiting for the key. Confirm on its screen.");
  try {
    report("good", success(await run()));
  } catch (error) {
    report("bad", error.name === "AbortError" ? "You cancelled the request." : error.message);
  } finally {
    $("stop").hidden = true;
    controls();
  }
}
const options = () => ({ passkey: $("passkey").checked, pin: $("pin").checked, signal: stop.signal });
$("account").onsubmit = (event) => {
  event.preventDefault();
  const name = $("name").value.trim();
  if (name) ceremony(() => register(name, options()), () => `Registered ${name}. Now sign in.`);
};
$("signin").onclick = () =>
  ceremony(() => signIn(options()), (name) => `Signed in as ${name}. The signature is valid.`);
$("stop").onclick = () => stop.abort();
$("passkey").onchange = controls;
$("forget").onclick = () => {
  forget();
  controls();
};

if (isSecureContext && navigator.locks) {
  worker = new Worker(new URL("worker.js", import.meta.url), { type: "module" });
  worker.onmessage = ({ data }) => events[data.type](data);
  worker.onerror = (event) => events.failed({ message: event.message || "a script did not load" });
  install(
    {
      call(call) {
        return new Promise((resolve, reject) => {
          if (!running) {
            reject(new DOMException("The page has no running key.", "NotAllowedError"));
            return;
          }
          outcomes.set(call.id, resolve);
          send("call", { call });
        });
      },
      cancel(id) {
        outcomes.delete(id);
        send("cancel", { id });
      },
    },
    choose,
  );
} else {
  empty("This page needs HTTPS", "Open it over HTTPS, or on localhost.");
  status("off", "Not running");
}
controls();
