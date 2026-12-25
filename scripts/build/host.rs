// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! Host entry point for scripts/build.sh. Keep Cargo arguments as separate OS strings.
mod compose;
use std::env;
use std::io::{self, Error};
use std::path::Path;
use std::process::Command;

fn main() -> io::Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [out, work, features, partition, defaults, count, rest @ ..] = args.as_slice() else {
        return Err(Error::other("expected arguments from scripts/build.sh"));
    };
    let split = count
        .to_str()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n <= rest.len())
        .ok_or_else(|| Error::other("invalid Cargo argument count"))?;
    let (build, resolve) = rest.split_at(split);
    let mut ns_probes = vec![];
    if env::var("CFBK_TZ_GATEWAY_PROBES").as_deref() == Ok("1") {
        ns_probes.push("test-gateway-probes");
    }
    if env::var_os("CFBK_TZ_PROBE_ADDRESS").is_some_and(|s| !s.is_empty()) {
        ns_probes.push("test-hostile-access");
    }
    let plan = compose::Plan {
        out: Path::new(out),
        work: Path::new(work),
        secure_features: features
            .to_str()
            .ok_or_else(|| Error::other("invalid feature list"))?,
        ns_probes,
        partition: partition == "1",
    };
    compose::compose(plan, |query| {
        let mut cmd = Command::new("cargo");
        if query {
            cmd.arg("tree").args(resolve);
        } else {
            cmd.arg("build").args(build);
        }
        if defaults == "0" {
            cmd.arg("--no-default-features");
        }
        cmd
    })?;
    Ok(())
}
