// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

import { execFileSync } from "node:child_process"
import { copyFile, mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"

const dir = await mkdtemp(join(tmpdir(), "rsk-package-"))
try {
  const {version, license, type, engines} = JSON.parse(await readFile("package.json", "utf8"))
  const metadata = {name:"@rs-key/emu", version, license, type, engines,
    exports:{".":{types:"./emulator.d.ts", import:"./emulator.js"}}}
  await writeFile(join(dir, "package.json"), JSON.stringify(metadata, null, 2))
  for (const file of ["device.js", "device.d.ts", "emulator.js", "emulator.d.ts"])
    await copyFile(join("dist", file), join(dir, file))
  execFileSync(process.execPath, [process.env.npm_execpath, "pack", "--ignore-scripts", dir], {stdio:"inherit"})
} finally {
  await rm(dir, {recursive:true, force:true})
}
