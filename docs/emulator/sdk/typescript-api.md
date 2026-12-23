<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# TypeScript declarations

Import values and types from `@rs-key/sdk`. This index follows the
installed package. A Promise resolves to the stated type or rejects.
See [launch and ownership](node.md), [input and cancellation](input.md),
[library lifetimes](state.md) and [error codes](reference.md).
Types without an export modifier describe arguments or returned objects.

[Call examples](operations.md) · [Option values and result fields](fields.md)

## EmulatorOptions

See the [launch options](reference.md) before combining settings.

```text
export interface EmulatorOptions {
    home?: string;
    device?: string;
    snapshot?: string;
    launcher?: string;
    backend?: Backend;
    profile?: string;
    board?: "default" | "display";
    store?: string;
    restore?: string;
    secrets?: string;
    features?: string[];
    revision?: string;
    buildId?: string;
    cache?: string;
    offline?: boolean;
    auto?: boolean;
    autoTouchMs?: number;
    pcsc?: boolean;
    freeButton?: boolean;
    image?: string;
    record?: string;
    usbredir?: string;
    exportOnly?: boolean;
    sudoUsbip?: boolean;
    /** Startup and device preparation budget, in whole seconds. */
    timeoutSeconds?: number;
}
```

## Emulator

Start returns an owned session. Attach returns a borrowed one. Close both in finally.

```text
export class Emulator {
    recording?: string;
    static start(settings?: EmulatorOptions): Promise<Emulator>;
    static attach(control: string | (LibraryOptions & {
        name: string;
    })): Promise<Emulator>;
    static createSaved(name: string, settings: EmulatorOptions): Promise<any>;
    static doctor(settings?: Omit<EmulatorOptions, "backend"> & {
        backend?: Backend | "both";
        build?: boolean;
        source?: string;
    }): Promise<any>;
    static build(settings?: Omit<EmulatorOptions, "backend"> & {
        backend?: Backend | "both";
    }, source?: string): Promise<any>;
    static prepare(destination: string, settings: EmulatorOptions): Promise<any>;
    snapshot(destination: string): Promise<void>;
    get device(): Device;
    close(): Promise<void>;
}
```

## LibraryOptions

Use an absolute home and an executable on PATH.

```text
type LibraryOptions = {
    home?: string;
    launcher?: string;
};
```

## Entry

Library inventory and metadata. Stable ID survives rename.

```text
type Entry = {
    id: string;
    name: string;
    kind: string;
    description?: string;
    process?: boolean;
    backend?: Backend;
};
```

## Library

A private home groups saved keys and snapshots. Close all owned sessions before temporary cleanup.

```text
export class Library {
    readonly options: LibraryOptions;
    constructor(options?: LibraryOptions);
    static temporary(options?: LibraryOptions): Promise<Library>;
    command(...args: string[]): Promise<any>;
    list(): Promise<Entry[]>;
    profiles(): Promise<Entry[]>;
    snapshots(): Promise<Entry[]>;
    importProfile(file: string, name: string): Promise<any>;
    deleteProfile(name: string, confirm: boolean): Promise<any>;
    importState(file: string, name: string): Promise<any>;
    create(name: string, options?: EmulatorOptions): Promise<SavedDevice>;
    get(name: string): Promise<SavedDevice>;
    snapshot(name: string): Promise<Snapshot>;
    start(options?: EmulatorOptions): Promise<Emulator>;
    close(): Promise<void>;
}
```

## Reference

Base methods inherited by both saved object types. Export writes a private archive.

```text
class Reference {
    readonly library: Library;
    info: Entry;
    constructor(library: Library, info: Entry);
    get id(): string;
    rename(name: string): Promise<void>;
    delete(confirm: boolean): Promise<any>;
    export(file: string): Promise<any>;
}
```

## SavedDevice

Start the saved device or copy its current state. Confirm restore explicitly.

```text
export class SavedDevice extends Reference {
    start(options?: EmulatorOptions): Promise<Emulator>;
    snapshot(name: string): Promise<Snapshot>;
    clone(name: string): Promise<SavedDevice>;
    restore(name: string, confirm: boolean): Promise<any>;
}
```

## Snapshot

Fork for one trial or create a permanent copy.

```text
export class Snapshot extends Reference {
    describe(text: string): Promise<void>;
    fork(options?: EmulatorOptions): Promise<Emulator>;
    create(name: string): Promise<SavedDevice>;
}
```

## Backend

Choose one implementation at startup.

```text
export type Backend = "native" | "picoem";
```

## Transport

The device transport in this session.

```text
export type Transport = "usbip" | "usbredir";
```

## Options

Observation deadline in milliseconds and optional cancellation signal.

```text
export type Options = {
    timeout?: number;
    signal?: AbortSignal;
};
```

## TransportAction

Check the running owner’s action list first.

```text
type TransportAction = "disconnect" | "connect" | "power-cycle" | "host-reset" | "reset" | "cancel";
```

## Schedule

A delay in milliseconds after an observed event.

```text
type Schedule = {
    action: TransportAction;
    delay: number;
};
```

## Status

Read these properties from a [live observation](../reference/events.md).

```text
export interface Status {
    session: string;
    seq: number;
    attachment: number;
    backend: Backend;
    transport: Transport;
    process: boolean;
    listening: boolean;
    usb: boolean;
    hid: string | null;
    reader: string | null;
    request: string | null;
    actions: string[];
    interfaces?: string[];
    button?: boolean | null;
    keyboard?: boolean;
    otp_hid?: string | null;
    build?: Record<string, unknown>;
    name?: string;
    ready?: boolean;
    record?: string | null;
    export_port?: number | null;
    controller?: string | null;
    control?: string;
    paused?: boolean;
    pause_id?: number | null;
    control_epoch?: number;
    fault?: boolean;
    interrupted?: boolean;
    touch_pending?: boolean;
    device_id?: string | null;
    panel?: boolean;
}
```

## Event

Read these properties from a [live observation](../reference/events.md).

```text
export interface Event {
    session: string;
    seq: number;
    attachment: number;
    event: string;
    step?: number;
    down?: boolean;
    attempt?: number;
    controller?: string | null;
    control_epoch?: number;
    fault?: boolean;
    kind?: string;
    purpose?: string;
    request?: string;
    hid?: string | null;
    reader?: string | null;
}
```

## Prompt

Read these properties from a [live observation](../reference/events.md).

```text
export interface Prompt {
    session: string;
    attachment: number;
    kind: string;
    purpose: string;
    request: string;
    choices?: string[];
    actions: string[];
}
```

## DeviceError

Read code on rejection. Preserve the original error during cleanup.

```text
export class DeviceError extends Error {
    code: string;
    constructor(code: string, message: string);
}
```

## deadline

Combine an observation timeout with cancellation.

```text
export function deadline(options: Options): AbortSignal;
```

## Device

Use owner.device. Status and prompt read the active key. Control reserves mutations. See [input](input.md).

```text
export class Device {
    readonly socket: string;
    readonly button: Button;
    constructor(socket: string, ownerAlive?: () => boolean);
    bind(session: string, recording?: string): void;
    control<T>(fn: (key: Device) => Promise<T>, signal?: AbortSignal): Promise<T>;
    takeControl(signal?: AbortSignal): Promise<Status>;
    resume(signal?: AbortSignal): Promise<Status>;
    pause(options?: Options): Promise<void>;
    frame(safe?: boolean, signal?: AbortSignal): Promise<Buffer<ArrayBuffer>>;
    compareScreen(path: string, options?: {
        update?: boolean;
        diff?: string;
        masks?: number[][];
        signal?: AbortSignal;
    }): Promise<void>;
    request<T>(action: string, fields?: Record<string, unknown>, signal?: AbortSignal): Promise<T>;
    step(signal?: AbortSignal): Promise<number>;
    status(signal?: AbortSignal): Promise<Status>;
    prompt(signal?: AbortSignal): Promise<Prompt | null>;
    pin(purpose: string): Locator;
    confirmation(purpose: string): Locator;
    selection(purpose: string): Locator;
    presence(): Locator;
    disconnect(signal?: AbortSignal): Promise<Status>;
    connect(signal?: AbortSignal): Promise<Status>;
    startRecording(directory: string, signal?: AbortSignal): Promise<string>;
    stopRecording(signal?: AbortSignal): Promise<string>;
    cancelCycle(signal?: AbortSignal): Promise<Status>;
    cycle(count?: number, signal?: AbortSignal, intervalMs?: number, timeoutSeconds?: number): Promise<Status>;
    restore(signal?: AbortSignal): Promise<Status>;
    powerCycle(signal?: AbortSignal): Promise<Status>;
    ready(options?: Options): Promise<Status>;
    events(from: Status, options?: Options): AsyncGenerator<Event>;
    expectEvent(name: string, action: (signal: AbortSignal) => unknown, options?: Options & {
        kind?: string;
        purpose?: string;
    }, schedule?: Schedule): Promise<Event>;
}
```

## after

Register the listener before triggering the application. Reject unsupported transport actions.

```text
export function after(key: Device, event: string, action: TransportAction, trigger: (signal: AbortSignal) => unknown, options?: Options & {
    delay?: number;
}): Promise<Event>;
```

## Locator

Create a locator on the device. Wait returns the matching prompt. Other methods act on it.

```text
export class Locator {
    readonly kind: string;
    readonly purpose: string;
    constructor(key: Device, kind: string, purpose: string);
    wait(options?: Options): Promise<Prompt>;
    enter(pin: string, options?: Options): Promise<void>;
    choose(choice: string, options?: Options): Promise<void>;
    hold(options?: Options): Promise<void>;
    approve(options?: Options): Promise<void>;
    deny(options?: Options): Promise<void>;
    touch(options?: Options): Promise<void>;
}
```

## Button

Use device.button for physical gestures. Durations use milliseconds.

```text
export class Button {
    constructor(key: Device);
    pressed(signal?: AbortSignal): Promise<boolean>;
    down(signal?: AbortSignal): Promise<void>;
    up(signal?: AbortSignal): Promise<void>;
    close(): Promise<void>;
    click(options?: {
        count?: number;
        duration?: number;
        interval?: number;
        signal?: AbortSignal;
    }): Promise<void>;
    hold(duration: number, signal?: AbortSignal): Promise<void>;
}
```
