// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

// What a board keeps between visits: its flash sectors, its fuses and the UF2 it
// runs. One transaction per save, so a visit always finds the flash of one moment.

const NAME = "rsk-emu";
const SECTORS = "sectors";
const BOARD = "board";

function done(request) {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

function committed(tx) {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onabort = tx.onerror = () => reject(tx.error);
  });
}

// Two tabs on one key would overwrite each other's flash. The lock lasts as long
// as the worker does.
export function holdBoard() {
  return new Promise((resolve) => {
    navigator.locks.request(NAME, { ifAvailable: true }, (lock) => {
      resolve(lock !== null);
      return lock && new Promise(() => {});
    });
  });
}

export async function open() {
  const request = indexedDB.open(NAME, 1);
  request.onupgradeneeded = () => {
    request.result.createObjectStore(SECTORS);
    request.result.createObjectStore(BOARD);
  };
  const db = await done(request);
  return {
    async load(flashSize, sectorSize) {
      const tx = db.transaction([SECTORS, BOARD]);
      const [keys, sectors, fuses, image] = await Promise.all([
        done(tx.objectStore(SECTORS).getAllKeys()),
        done(tx.objectStore(SECTORS).getAll()),
        done(tx.objectStore(BOARD).get("fuses")),
        done(tx.objectStore(BOARD).get("image")),
      ]);
      if (!fuses) return { image };
      const flash = new Uint8Array(flashSize).fill(0xff);
      keys.forEach((index, i) => flash.set(sectors[i], index * sectorSize));
      return { image, flash, fuses };
    },

    save({ sectors, fuses, image }) {
      const tx = db.transaction([SECTORS, BOARD], "readwrite", { durability: "strict" });
      for (const [index, bytes] of sectors) {
        const store = tx.objectStore(SECTORS);
        if (bytes.every((b) => b === 0xff)) store.delete(index);
        else store.put(bytes, index);
      }
      if (fuses) tx.objectStore(BOARD).put(fuses, "fuses");
      if (image) tx.objectStore(BOARD).put(image, "image");
      return committed(tx);
    },

    erase() {
      const tx = db.transaction([SECTORS, BOARD], "readwrite");
      tx.objectStore(SECTORS).clear();
      tx.objectStore(BOARD).clear();
      return committed(tx);
    },
  };
}
