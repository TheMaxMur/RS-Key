// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

import { spawn, type ChildProcess } from "node:child_process"

export class Owner {
  child: ChildProcess
  done: Promise<number>
  ended = false
  constructor(args: string[], env?: NodeJS.ProcessEnv) {
    this.child = spawn(args[0], args.slice(1), {env, stdio: env ? "inherit" : "ignore"})
    this.done = new Promise((resolve, reject) => {
      this.child.once("error", reject)
      this.child.once("close", code => resolve(code ?? 130))
    })
    this.done.then(() => this.ended = true, () => this.ended = true)
  }

  async cancel() {
    if (this.ended) {
      await this.done
      return
    }
    this.child.kill("SIGTERM")
    const timer = setTimeout(() => this.child.kill("SIGKILL"), 10000)
    try { await this.done }
    finally { clearTimeout(timer) }
  }
}
