# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors
"""Materialize a private TLC workspace and identify the bytes used by a run."""

import hashlib
from pathlib import Path
import shutil
import subprocess
import sys


def fingerprint(work):
    """Include input names and bytes. Shard scheduling costs in runs.toml are outputs."""
    inputs = [*work.glob("*.cfg"), *work.glob("*.tla"), *work.glob("traces/*.jsonl")]
    for name in ("floors.txt", "run-tlc.sh", "gen-configs.sh", "tla-lint.py", "tlc_inputs.py"):
        inputs.append(work / name)
    digest = hashlib.sha256()
    for path in sorted(inputs):
        digest.update(path.relative_to(work).as_posix().encode() + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def generate(work):
    result = subprocess.run(
        [str(work / "gen-configs.sh"), str(work)], capture_output=True, text=True
    )
    if result.returncode:
        raise ValueError(f"gen-configs.sh exited {result.returncode}: {result.stderr.strip()}")
    if not any(work.glob("*.cfg")):
        raise ValueError("gen-configs.sh generated no configurations")
    if (work / "TokenExport.cfg").exists():
        raise ValueError("gen-configs.sh overwrote the hand-written TokenExport.cfg")


def render_traces(work):
    """The negative seam trace is a hand-written control."""
    scripts = str(Path(__file__).resolve().parents[1] / "formal")
    if scripts not in sys.path:
        sys.path.insert(0, scripts)
    import security_trace
    import trace_map

    traces = work / "traces"
    records, issues = trace_map.map_events(trace_map.load_events(traces / "seams-session.jsonl"))
    if issues or not records:
        raise ValueError(f"seam trace cannot be mapped: {issues}")
    (work / "TraceSeamsData.tla").write_text(trace_map.render(records))
    security_trace.generate(
        security_trace.load_events([traces / "security-phase4.jsonl"]),
        work / "TraceSecurityData.tla", config=work / "TraceSecurity.cfg",
    )


def prepare(formal, work):
    """Copy the sources before running the generator so later edits cannot mix runs."""
    work = work.resolve()
    work.mkdir(exist_ok=True)
    if any(work.iterdir()):
        raise ValueError(f"{work} is not empty")
    for path in formal.glob("*.tla"):
        if path.name not in ("TraceSeamsData.tla", "TraceSecurityData.tla"):
            shutil.copyfile(path, work / path.name)
    for name in ("floors.txt", "run-tlc.sh", "gen-configs.sh", "tla-lint.py", "runs.toml"):
        shutil.copy(formal / name, work / name)
    shutil.copyfile(__file__, work / "tlc_inputs.py")
    shutil.copytree(formal / "traces", work / "traces")
    generate(work)
    shutil.copyfile(formal / "TokenExport.cfg", work / "TokenExport.cfg")
    render_traces(work)
    return fingerprint(work)


if __name__ == "__main__":
    try:
        print(prepare(Path.cwd(), Path(sys.argv[1])))
    except (OSError, ValueError) as error:
        sys.exit(f"run-tlc: {error}")
