// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

import { Environment } from "./environment.js"
import { Session, type Settings } from "./session.js"

export class Lab {
  constructor(readonly launcher = "rs-key-lab") {}
  session(settings: Settings = {}) { return Session.create({...settings,launcher:this.launcher}) }
  environment() { return new Environment(this.launcher) }
}
