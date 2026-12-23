// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

// Follow one session without claiming input or requesting raw device traffic.
import {execFileSync} from "node:child_process"
import {readFileSync} from "node:fs"
import {createConnection} from "node:net"

const limit = 65536

function endpoint(control) {
  if (process.platform !== "win32") return control
  const pipe = readFileSync(control, "utf8")
  if (!/^\\\\\.\\pipe\\rsk-emu-[a-f0-9]{32}$/.test(pipe)) {
    throw new Error("Unexpected local endpoint")
  }
  return pipe
}

async function poll(path, session, after, id) {
  const socket = createConnection(path)
  const timer = setTimeout(() => socket.destroy(new Error("Reply timed out")), 8000)
  try {
    const request = {v: 1, id, action: "events", session, after, timeout: 3}
    socket.write(JSON.stringify(request) + "\n")
    let data = Buffer.alloc(0)
    for await (const part of socket) {
      if (data.length + part.length > limit) throw new Error("Oversized reply")
      data = Buffer.concat([data, part])
      if (!data.includes(10)) continue
      if (data.indexOf(10) !== data.length - 1) throw new Error("Extra response data")
      const reply = JSON.parse(new TextDecoder("utf-8", {fatal: true}).decode(data))
      if (reply.v !== 1 || reply.id !== id || ("result" in reply) === ("error" in reply)) {
        throw new Error("Unexpected reply")
      }
      if ("error" in reply) throw new Error(reply.error.code + ": " + reply.error.message)
      if (!Array.isArray(reply.result)) throw new Error("Expected an event page")
      return reply.result
    }
    throw new Error("Incomplete reply")
  } finally {
    clearTimeout(timer)
    socket.destroy()
  }
}

async function watch(name) {
  if (!name) throw new Error("Usage: node watch.mjs NAME")
  const state = JSON.parse(execFileSync("rsk-emu", ["status", name], {timeout: 5000}))
  if (!state.actions.includes("events")) throw new Error("Events unavailable")
  const path = endpoint(state.control)
  let cursor = state.seq
  console.log("Watching", state.name, "after", cursor)
  for (let id = 1; ; id++) {
    const page = await poll(path, state.session, cursor, id)
    for (const row of page) {
      if (row.session !== state.session || row.seq !== cursor + 1) {
        throw new Error("Incomplete history")
      }
      const parts = ["#" + row.seq, row.event]
      if (row.operation) parts.push(row.operation)
      if (row.request_seq != null) parts.push("reply to #" + row.request_seq)
      if (row.status_code != null) parts.push("status", row.status_code)
      console.log(parts.join(" "))
      cursor = row.seq
    }
  }
}

watch(process.argv[2]).catch(error => {
  console.error(error.message)
  process.exitCode = 1
})
