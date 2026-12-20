# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Optional host-only window. All input goes through the public controller."""

import base64
import os
from pathlib import Path
import struct
import sys
import time

import rskey


def python():
    return os.environ.get("RSK_LAB_TK", sys.executable)


def available():
    if sys.platform not in ("darwin", "win32") and not os.getenv("DISPLAY"):
        raise ValueError("no graphical display, use --control without --ui")
    if python() != sys.executable and not os.getenv("RSK_LAB_WINDOW_CHILD"):
        return None
    try:
        import tkinter
    except ImportError:
        raise ValueError("install the graphical package with Tk or use a terminal") from None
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


def launcher(args, argv):
    from emulator import start
    tk = available()
    if not tk:
        raise ValueError("use the graphical rsk-emu-ui package")
    if len(argv) == 1:
        from tkinter import filedialog, messagebox, ttk
        root = tk.Tk()
        root.title("RS-Key Emulator")
        pane = ttk.Frame(root, padding=22)
        pane.pack()
        backend = tk.StringVar(value="native")
        board = tk.StringVar(value="default")
        profile, store, restore, secret = (tk.StringVar() for _ in range(4))
        free = tk.BooleanVar()
        options = []
        ttk.Label(pane, text="Connect a USB key", font=("TkDefaultFont", 17, "bold")).grid(
            row=0, columnspan=3, sticky="w", pady=(0, 14))
        for index, (title, var, choices) in enumerate((
                ("Backend", backend, ("native", "picoem")), ("Board", board, ("default", "display"))), 1):
            ttk.Label(pane, text=title).grid(row=index, column=0, sticky="w")
            ttk.Combobox(pane, values=choices, textvariable=var, state="readonly").grid(
                row=index, column=1, sticky="ew", pady=4)
        for index, (title, var) in enumerate((("Profile", profile), ("Test secrets", secret),
                                              ("Restore copy", restore), ("Save changes in", store)), 3):
            choose = filedialog.askdirectory if index > 4 else filedialog.askopenfilename
            ttk.Label(pane, text=title).grid(row=index, column=0, sticky="w", padx=(0, 10))
            ttk.Entry(pane, textvariable=var, width=34).grid(row=index, column=1)
            ttk.Button(pane, text="Browse", command=lambda v=var, pick=choose: v.set(pick() or v.get())).grid(
                row=index, column=2)
        ttk.Label(pane, text="Leave paths blank for a temporary key. A profile or snapshot selects its board.").grid(
            row=7, columnspan=3, pady=10)
        ttk.Checkbutton(pane, text="Allow free button presses (keyboard output off)", variable=free).grid(
            row=8, columnspan=3, sticky="w")

        def connect():
            if profile.get() and restore.get() or secret.get() and not profile.get():
                messagebox.showerror("Choose a starting state", "Use a profile with optional test secrets, or a snapshot.")
                return
            existing = store.get() and (Path(store.get()) / ".build.json").is_file()
            if free.get() and board.get() == "display" and not (profile.get() or restore.get() or existing):
                messagebox.showerror("Display board", "Turn off free button presses for a touchscreen.")
                return
            options.extend(["--backend", backend.get()])
            if not (profile.get() or restore.get() or existing):
                options.extend(["--board", board.get()])
            for flag, var in (("profile", profile), ("secrets", secret), ("store", store), ("restore", restore)):
                if var.get():
                    options.extend(["--" + flag, var.get()])
            if free.get():
                options.append("--free-button")
            root.destroy()

        ttk.Button(pane, text="Connect", command=connect).grid(row=9, columnspan=3, sticky="ew", pady=(18, 0))
        root.mainloop()
        if not options:
            return 0
        from emulator import parse
        argv = ["gui", *options]
        args = parse(argv)
    try:
        initial = start(args, argv)
    except (OSError, RuntimeError, ValueError) as error:
        from tkinter import messagebox
        messagebox.showerror("Cannot connect RS-Key", str(error))
        raise
    api = rskey.Device(args.control)
    try:
        return show(api, owns=True)
    finally:
        if args.control.exists() and api.status()["session"] == initial["session"]:
            api.request("stop", session=initial["session"], attachment=api.status()["attachment"])


def bind_space(root, press, release, abandon):
    active = False
    pending = None

    def down(event):
        nonlocal pending, active
        # X11 can repeat Space as a release and press in the same event batch.
        if pending is not None:
            root.after_cancel(pending)
            pending = None
        if not active:
            active = True
            press(event)

    def finish():
        nonlocal pending, active
        pending, active = None, False
        release()

    def up(event):
        nonlocal pending
        if active and pending is None:
            pending = root.after_idle(finish)

    def blur(event):
        nonlocal pending, active
        if pending is not None:
            root.after_cancel(pending)
        pending, active = None, False
        abandon()

    root.bind("<KeyPress-space>", down)
    root.bind("<KeyRelease-space>", up)
    root.bind("<FocusOut>", blur)


def show(api, *, inspect=False, owns=False):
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
    root.title("RS-Key Lab · Inspector" if inspect else "RS-Key Emulator")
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
    if not inspect:
        lifetime = "Closing this window stops the key" if owns else "Attached window · Closing leaves the key running"
        tk.Label(root, text=lifetime, padx=12, pady=6).pack(side="bottom")
        interfaces = tk.Label(root, pady=3)
        interfaces.pack()
    actions = state["actions"]
    display = "frame" in actions
    if not display and "touch" not in actions:
        root.destroy()
        raise ValueError("start the key with --manual or a display board")
    physical = "button" in actions
    try:
        token = api.request("claim")["lease"]
    except RuntimeError:
        token = None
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
            if physical:
                send("button", gesture="up", session=state["session"], attachment=state["attachment"])
            else:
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
        nonlocal token, held, contact
        if token:
            # Yield cancels an uncompleted gesture. A normal up can select an OTP slot.
            held, contact = False, None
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
        if physical:
            pad = tk.Label(root, width=28, height=6, text="Hold to press", relief="raised")
            pad.pack(fill="x")

            def down(event):
                nonlocal held
                if token and not held and state["usb"]:
                    held = bool(send("button", gesture="down", session=state["session"],
                                     attachment=state["attachment"]))

            pad.bind("<ButtonPress-1>", down)
            pad.bind("<ButtonRelease-1>", release)
            def abandon(event=None):
                if held and token:
                    toggle()

            pad.bind("<Leave>", abandon)
            bind_space(root, down, release, abandon)
        else:
            bind_space(root, lambda event: token and current and send("touch", request=current),
                       lambda: None, lambda: None)
        for action in ("touch", "deny"):
            if action in actions:
                button = tk.Button(root, text=action.capitalize(), width=24, height=2, state="disabled",
                                   command=lambda verb=action: send(verb, request=current))
                button.pack()
                buttons.append(button)
    transport = tk.Frame(root)
    transport.pack(fill="x")
    for action, title in (("connect", "Connect"), ("disconnect", "Disconnect"), ("power-cycle", "Restart")):
        if action in actions:
            tk.Button(transport, text=title, command=lambda verb=action: token and send(verb)).pack(
                side="left", fill="x", expand=True)
    transfer = tk.Button(root, text="Return control" if token else "Take control", command=toggle)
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
            if row["session"] != state["session"]:
                raise RuntimeError("owner changed")
            state.update(row)
            if not inspect:
                available_now = [name for name, field in (("FIDO HID", "hid"), ("OTP HID", "otp_hid"),
                                                           ("PC/SC", "reader")) if row.get(field)]
                interfaces.config(text=" · ".join(available_now) or "No observed interfaces")
            if physical:
                pad.config(text="Pressed" if row["button"] else "Hold to press · Space",
                           relief="sunken" if row["button"] else "raised")
            heading.config(text=f"{row['backend']} · {row['transport']} · " +
                           ("USB connected" if row["usb"] else "USB disconnected") +
                           (" · Keyboard output ON" if row.get("keyboard") else ""))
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
                status.config(text="●  Touch requested" if row["waiting"] else "○  No presence request")
        except (OSError, RuntimeError, ValueError):
            updated = 0
            reports = None
            if inspect:
                selectors.delete(0, "end")
                detail.config(text="Prompt unavailable")
            status.config(text="Device unavailable · stale view")
            if physical:
                abandon()
            else:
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
