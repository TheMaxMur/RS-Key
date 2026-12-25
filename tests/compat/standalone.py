# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Host USB acceptance. Point python-fido2 at this owner's HID interface only."""

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import os
import sys
from threading import Event

from fido2.ctap2 import ClientPin, Ctap2
from fido2.hid import CtapHidDevice, get_descriptor, open_connection, open_device

RP = "virtual.example"


class SharedHid:
    """IOHID delivers other clients' reports to the same reader on macOS."""

    INIT = bytes.fromhex("ffffffff860011")

    def __init__(self, connection):
        self.connection = connection
        self.nonce = None
        self.channel = None
        self.other = set()

    def write_packet(self, packet):
        if packet.startswith(bytes.fromhex("ffffffff860008")):
            self.nonce = packet[7:15]
        self.connection.write_packet(packet)

    def read_packet(self):
        # Only filter channels observed in a distinct broadcast allocation.
        # python-fido2 still checks our nonce, channel, sequence and response.
        for _ in range(256):
            packet = self.connection.read_packet()
            if packet.startswith(self.INIT) and len(packet) >= 24:
                assigned = packet[15:19]
                if packet[7:15] == self.nonce:
                    self.channel = assigned
                elif self.channel and assigned != self.channel and assigned not in (
                        bytes(4), bytes.fromhex("ffffffff")):
                    self.other.add(assigned)
                    continue
            if packet[:4] not in self.other:
                return packet
        raise OSError("no reply on our HID channel after 256 other reports")

    def close(self):
        self.connection.close()


def client(path):
    if sys.platform != "darwin":
        return open_device(path.encode() if os.name == "nt" else path)
    descriptor = get_descriptor(path)
    connection = SharedHid(open_connection(descriptor))
    try:
        return CtapHidDevice(descriptor, connection)
    except BaseException:
        connection.close()
        raise


def transaction(path, pin=None):
    """Use one ordinary client through the exact OS path advertised by the key."""
    with client(path) as hid:
        ctap = Ctap2(hid)

        def authorize(permission, challenge):
            if pin is None:
                return {}
            client = ClientPin(ctap)
            token = client.get_pin_token(pin, permission, RP)
            return dict(pin_uv_protocol=client.protocol.VERSION,
                        pin_uv_param=client.protocol.authenticate(token, challenge))

        nonce = os.urandom(32)
        result = ctap.make_credential(nonce, {"id": RP}, {"id": os.urandom(16)},
                                      [{"type": "public-key", "alg": -7}],
                                      **authorize(ClientPin.PERMISSION.MAKE_CREDENTIAL, nonce))
        cred = result.auth_data.credential_data
        assert cred is not None
        challenge = os.urandom(32)
        assertion = ctap.get_assertion(RP, challenge, [{"type": "public-key", "id": cred.credential_id}],
                                       **authorize(ClientPin.PERMISSION.GET_ASSERTION, challenge))
        for auth_data in (result.auth_data, assertion.auth_data):
            assert auth_data.rp_id_hash == sha256(RP.encode()).digest()
            assert auth_data.is_user_present()
            if pin is not None:
                assert auth_data.is_user_verified()
        cred.public_key.verify(assertion.auth_data + challenge, assertion.signature)


def manual(key):
    cancel = Event()

    def confirm():
        for _ in range(2):
            key.touch(key.wait_for_touch(timeout=90, cancel=cancel))

    # Keep HID on the calling thread. Propagate a failed open immediately
    # instead of waiting for a touch that the client never requested.
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(confirm)
        try:
            transaction(key.wait().hid)
            future.result(timeout=90)
        finally:
            cancel.set()
