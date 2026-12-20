// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

// Old import paths must resolve to the installed SDK's actual Device constructor.
import { execFileSync } from "node:child_process"
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"

const sdk = JSON.parse(await readFile("package.json", "utf8"))
const {version, license, type, engines} = sdk
for (const name of ["@rs-key/emu", "@rs-key/lab"]) {
  const dir = await mkdtemp(join(tmpdir(), "rsk-compat-"))
  try {
    const metadata = {name, version, license, type, engines, dependencies:{[sdk.name]:version}, exports:{}}
    const paths = name === "@rs-key/emu" ? {".":"./emulator"} : {".":".", "./emulator":"./emulator", "./playwright":"./playwright"}
    for (const [path, target] of Object.entries(paths)) {
      const base = path === "." ? "index" : path.slice(2)
      const source = sdk.name + target.slice(1)
      const content = `// SPDX-License-Identifier: AGPL-3.0-only\n// Copyright (C) 2026 RS-Key contributors\nexport * from "${source}"\n`
      metadata.exports[path] = {types:`./${base}.d.ts`, import:`./${base}.js`}
      for (const ext of [".js", ".d.ts"]) await writeFile(join(dir, base + ext), content)
    }
    await writeFile(join(dir, "package.json"), JSON.stringify(metadata, null, 2))
    execFileSync(process.execPath, [process.env.npm_execpath, "pack", "--ignore-scripts", dir], {stdio:"inherit"})
  } finally {
    await rm(dir, {recursive:true, force:true})
  }
}
