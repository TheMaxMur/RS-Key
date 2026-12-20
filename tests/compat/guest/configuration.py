# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Select a compatible build and acquire the device's writable state."""

from contextlib import contextmanager

import builds
from device import check_image, snapshot, storage
import preparation
from profiles import Profile


def select(args, resources, backends):
    profile = Profile.load(args)
    if args.store and preparation.prepared(args.store):
        raise ValueError("prepared state is immutable, use --restore")
    if not args.profile:
        profile = preparation.build_profile(args, profile)
    restored = preparation.restored(args.restore, backends)
    if restored:
        if args.features is not None:
            raise ValueError("prepared snapshots select their own features")
        profile, original = restored
    if args.image:
        check_image(args.image)
    resources = builds.resolve(args, resources, profile, backends)
    if args.emulator:
        from device import native_binary
        native_binary(args.emulator, display=args.display)
    if restored:
        for name in backends:
            if original[name].get("sha256") != args.builds[name].get("sha256"):
                raise ValueError(f"{name}: incompatible prepared build")
    return profile, resources, restored


@contextmanager
def writable(args, resources, profile, backends, root, session, restored):
    store = args.store
    if args.profile:
        store = store or root / "store"
        if store.exists() and any(store.iterdir()):
            raise ValueError("profile needs a new, empty store")
        if profile.settings:
            preparation.prepare(resources, args, profile, backends, store, session)
    if args.restore:
        store = store or root / "store"
        snapshot(args.restore, store)
        if restored and preparation.restored(store, backends) != restored:
            raise ValueError("prepared state changed during restore")
    with storage(store) as state:
        if getattr(args, "standalone", False):
            preparation.bind_store(state, profile, args)
        preparation.activate(state, profile, args)
        yield state
