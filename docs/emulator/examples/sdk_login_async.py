# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Run a FIDO client and answer its two button prompts concurrently."""

import argparse
import asyncio
from pathlib import Path
import sys

from rs_key.async_api import Emulator


async def answer(key):
    await key.presence().touch(timeout=30)  # Registration
    await key.presence().touch(timeout=30)  # Sign-in


async def check_exit(app):
    code = await asyncio.wait_for(app.wait(), timeout=90)
    if code:
        raise RuntimeError(f"FIDO client exited with {code}")


async def login(backend):
    client = Path(__file__).with_name("check_key.py")
    async with Emulator(backend=backend, record="runs") as key:
        status = await key.wait("hid", timeout=30)
        print(backend, "attachment", status.attachment, flush=True)
        await key.step()
        app = await asyncio.create_subprocess_exec(sys.executable, client, status.hid)
        tasks = [asyncio.create_task(answer(key)), asyncio.create_task(check_exit(app))]
        try:
            await asyncio.gather(*tasks)
        finally:
            for task in tasks:
                task.cancel()
            if app.returncode is None:
                app.kill()
            await asyncio.gather(*tasks, return_exceptions=True)
            await app.wait()
    print("Recording:", status.record)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backend", choices=["native", "picoem"])
    asyncio.run(login(parser.parse_args().backend))
