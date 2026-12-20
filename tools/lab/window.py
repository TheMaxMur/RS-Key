# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Optional host-only window. All input goes through the public controller."""

import base64
import os
import struct
import sys
import time

import rskey


def python():
    return os.environ.get("RSK_LAB_TK", sys.executable)


def available():
    if sys.platform != "darwin" and not os.getenv("DISPLAY"):
        raise ValueError("no graphical display, use --control without --ui")
    if python() != sys.executable and not os.getenv("RSK_LAB_WINDOW_CHILD"):
        return None
    try:
        import tkinter
    except ImportError:
        raise ValueError("install the Lab window or use --control without --ui") from None
    return tkinter


def picture(api):
    raw = bytearray()
    identity = None
    while len(raw) < 153600:
        chunk = api.request("frame", offset=len(raw), frame=identity)
        identity = identity or chunk["frame"]
        data = base64.b64decode(chunk["data"], validate=True)
        if (chunk["offset"] != len(raw) or chunk["frame"] != identity or not data
                or chunk["size"] != 153600 or len(raw) + len(data) > 153600):
            raise RuntimeError("stale frame")
        raw.extend(data)
    rgb = bytes(channel for pixel, in struct.iter_unpack(">H", raw)
                for channel in ((pixel >> 11) * 255 // 31, ((pixel >> 5) & 63) * 255 // 63,
                                (pixel & 31) * 255 // 31))
    return b"P6\n240 320\n255\n" + rgb


def waiting_for_sample(first, sensor, elapsed):
    # A click can fall entirely between two polls of the emulated I²C sensor.
    # Stop at the first sample, even if the host is much faster than the chip.
    return (sensor["sleeping"] == "false" and sensor["touch_reports"] == first["touch_reports"]
            and 0 <= int(sensor["emulated_ns"]) - int(first["emulated_ns"]) < 150_000_000
            and elapsed < 2)


def show(api, *, inspect=False):
    if inspect and os.getenv("CI"):
        raise ValueError("interactive inspection is disabled in CI, use show-trace")
    tk = available()
    if tk is None:
        os.environ["RSK_LAB_WINDOW_CHILD"] = "1"
        os.execv(python(), [python(), "-B", __file__, str(api.socket)] + (["inspect"] if inspect else []))
    try:
        root = tk.Tk()
    except tk.TclError:
        raise RuntimeError("cannot open a display, use --control without --ui") from None
    root.title("RS-Key Lab · Inspector" if inspect else "RS-Key Lab")
    root.resizable(False, False)
    heading = tk.Label(root, pady=10)
    heading.pack()
    status = tk.Label(root, pady=8)
    status.pack(side="bottom")
    if inspect:
        detail = tk.Label(root, pady=6, justify="left")
        detail.pack()
        selectors = tk.Listbox(root, height=2, width=76, exportselection=False)
        selectors.pack(fill="x")

        def copy_selector():
            selected = selectors.curselection()
            if selected:
                root.clipboard_clear()
                root.clipboard_append(selectors.get(selected[0]))

        tk.Button(root, text="Copy selected locator or command", command=copy_selector).pack(fill="x")
        tk.Label(root, text="Client and key deadlines continue during inspection.").pack()
    state = api.status()
    actions = state["actions"]
    display = "frame" in actions
    if not display and "touch" not in actions:
        root.destroy()
        raise ValueError("start the key with --manual or a display board")
    token = api.request("claim")["lease"]
    renew_at = time.monotonic() + 0.5
    held = False
    current = None
    updated = 0.0
    reports = None
    contact = None

    def send(action, **fields):
        try:
            return api.request(action, lease=token, **fields)
        except (OSError, RuntimeError) as error:
            status.config(text=str(error))
            return None

    def release(event=None):
        nonlocal held, contact
        if held:
            send("release")
        contact = None
        held = False

    def finish(click):
        if not held or click is not contact:
            return
        if click:
            first, started = click
            sensor = send("panel")
            if sensor and waiting_for_sample(first, sensor, time.monotonic() - started):
                root.after(40, lambda: finish(click))
                return
        release()

    def press(event):
        nonlocal held, contact
        if token and not held and time.monotonic() - updated < 2:
            if state["backend"] == "picoem":
                sensor = send("panel")
                if not sensor or sensor["sleeping"] == "true":
                    return
                contact = (sensor, time.monotonic())
            held = bool(send("press", x=event.x // 2, y=event.y // 2, duration=5000))

    def toggle():
        nonlocal token
        if token:
            release()
            send("yield")
            token = None
        else:
            try:
                answer = api.request("claim")
            except (OSError, RuntimeError) as error:
                status.config(text=str(error))
                return
            token = answer["lease"]
        transfer.config(text="Return control" if token else "Take control")

    if display:
        screen = tk.Label(root, borderwidth=0, highlightthickness=0, padx=0, pady=0)
        screen.pack()
        screen.bind("<ButtonPress-1>", press)
        screen.bind("<ButtonRelease-1>", lambda event: finish(contact))
        screen.bind("<Leave>", release)
        root.bind("<FocusOut>", release)
        tk.Button(root, text="Wake", command=lambda: token and send("wake")).pack(fill="x")
    else:
        buttons = []
        for action in ("touch", "deny"):
            if action in actions:
                button = tk.Button(root, text=action.capitalize(), width=24, height=2, state="disabled",
                                   command=lambda verb=action: send(verb, request=current))
                button.pack()
                buttons.append(button)
    transfer = tk.Button(root, text="Return control", command=toggle)
    transfer.pack(fill="x")

    def refresh():
        nonlocal current, updated, token, renew_at, held, reports
        try:
            if token and time.monotonic() >= renew_at:
                if not send("claim"):
                    token, held = None, False
                    transfer.config(text="Take control")
                renew_at = time.monotonic() + 0.5
            row = api.status()
            heading.config(text=f"{row['backend']} · {row['transport']} · " +
                           ("USB connected" if row["usb"] else "USB disconnected"))
            if inspect:
                prompt = api.request("prompt")
                description = f"Attachment {row['attachment']} · event {row['seq']} · HID {bool(row['hid'])} · PC/SC {bool(row['reader'])}"
                items = ()
                if prompt:
                    kind, purpose = prompt["kind"], prompt["purpose"]
                    selector = "presence()" if kind == "presence" else f'{kind}("{purpose}")'
                    description += f"\nkey.{selector}  ·  " + ", ".join(prompt["actions"])
                    items = (f"key.{selector}", f"rs-key-lab --kind {kind} --purpose {purpose} device wait-for-prompt")
                if selectors.get(0, "end") != items:
                    selectors.delete(0, "end")
                    if items:
                        selectors.insert("end", *items)
                        selectors.selection_set(0)
                detail.config(text=description)
            if display:
                screen.image = tk.PhotoImage(data=picture(api), format="PPM").zoom(2)
                screen.config(image=screen.image)
                sensor = api.request("panel")
                count = int(sensor["touch_reports"])
                if (not sensor.get("input_ready", True) or sensor["sleeping"] == "true"
                        or reports is None or count < reports):
                    updated = 0.0
                elif count > reports:
                    updated = time.monotonic()
                reports = count
                status.config(text="Touch sensor ready" if time.monotonic() - updated < 2
                              else "Waiting for touch sensor")
            else:
                current = row["request"]
                for button in buttons:
                    button.config(state="normal" if token and current else "disabled")
                status.config(text="Waiting for touch" if row["waiting"] else "Connected to controller")
        except (OSError, RuntimeError, ValueError):
            updated = 0
            reports = None
            if inspect:
                selectors.delete(0, "end")
                detail.config(text="Prompt unavailable")
            status.config(text="Device unavailable · stale view")
            release()
        root.after(100, refresh)

    def close():
        if token:
            toggle()
        root.destroy()

    if inspect:
        tk.Button(root, text="Continue test", command=close).pack(fill="x")
    root.protocol("WM_DELETE_WINDOW", close)
    refresh()
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(show(rskey.Device(sys.argv[1]), inspect=sys.argv[2:] == ["inspect"]))
