# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Run two independent sign-in trials with the asyncio SDK."""

import argparse
import asyncio
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from rs_key.async_api import Library

here = Path(__file__).resolve().parent


async def run_client(key, registration, *args):
    status = await key.wait("hid", timeout=30)
    app = None
    try:
        async with key.expect_prompt("presence", purpose="button", timeout=30) as seen:
            app = await asyncio.create_subprocess_exec(
                sys.executable, here / "fido_counter.py", status.hid, registration, *args
            )
        if not seen.value.request:
            raise RuntimeError("Missing request token")
        await key.presence().touch(request=seen.value.request, timeout=5)
        code = await asyncio.wait_for(app.wait(), timeout=30)
        if code:
            raise RuntimeError(f"FIDO client exited with {code}")
    finally:
        if app is not None and app.returncode is None:
            app.kill()
            await app.wait()


async def test_forks(backend, registration):
    async with Library.temporary() as library:
        saved = await library.create("alice", backend=backend, profile=here / "usb.toml")
        async with saved.start() as key:
            await run_client(key, registration, "--register")

        snapshot = await saved.snapshot("enrolled")
        for label, counters in [("A", [1, 2]), ("B", [1])]:
            async with snapshot.fork() as key:
                if (await key.status()).capabilities.backend != backend:
                    raise RuntimeError("Unexpected backend")
                print("Fork", label, flush=True)
                for counter in counters:
                    await run_client(key, registration, "--expect", str(counter))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backend", choices=["native", "picoem"])
    with TemporaryDirectory() as folder:
        asyncio.run(test_forks(parser.parse_args().backend, Path(folder) / "alice.bin"))
