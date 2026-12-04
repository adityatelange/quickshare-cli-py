"""Receiver tests that need no phone and no network: run with

    uv run python -m unittest discover -s tests -v

The peer side ("the phone") is played by a second SecureChannel holding the
mirror-image keys, so every frame the receiver writes is decrypted and
checked exactly as a real peer would read it.
"""

from __future__ import annotations

import socket
import tempfile
import threading
import unittest
from pathlib import Path

from quickshare import crypto, framing
from quickshare.proto import device_to_device_messages_pb2 as d2d_pb2
from quickshare.proto import offline_wire_formats_pb2 as off_pb2
from quickshare.proto import securemessage_pb2
from quickshare.receive import ReceiveSession, build_payload_received_ack
from quickshare.secure_frame import SecureChannel

# A deadline for the test to fail by, never a pause it waits out.
DEADLINE_SECONDS = 10.0


def channel_pair() -> tuple[SecureChannel, SecureChannel]:
    """(receiver, phone): what one encrypts the other decrypts."""
    keys = [crypto.random_bytes(32) for _ in range(4)]
    receiver = SecureChannel(encrypt_key=keys[0], decrypt_key=keys[1], send_hmac_key=keys[2], recv_hmac_key=keys[3])
    phone = SecureChannel(encrypt_key=keys[1], decrypt_key=keys[0], send_hmac_key=keys[3], recv_hmac_key=keys[2])
    return receiver, phone


def open_as_phone(phone: SecureChannel, secure_message_bytes: bytes) -> tuple[int, off_pb2.OfflineFrame]:
    """Decrypt one message the receiver wrote: (sequence number, OfflineFrame).
    SecureChannel.decrypt drops the sequence number, which these tests check."""
    secure_message = securemessage_pb2.SecureMessage()
    secure_message.ParseFromString(secure_message_bytes)
    if not crypto.hmac_verify(phone.recv_hmac_key, secure_message.header_and_body, secure_message.signature):
        raise AssertionError("HMAC mismatch: a frame was corrupted or interleaved on the wire")
    header_and_body = securemessage_pb2.HeaderAndBody()
    header_and_body.ParseFromString(secure_message.header_and_body)
    d2d_msg = d2d_pb2.DeviceToDeviceMessage()
    d2d_msg.ParseFromString(crypto.aes_cbc_decrypt(phone.decrypt_key, header_and_body.header.iv, header_and_body.body))
    frame = off_pb2.OfflineFrame()
    frame.ParseFromString(d2d_msg.message)
    return d2d_msg.sequence_number, frame


def read_all_frames(sock: socket.socket) -> list[bytes]:
    frames = []
    while True:
        try:
            frames.append(framing.recv_frame(sock))
        except framing.FrameError:
            return frames


class SendOfflineFrameTest(unittest.TestCase):
    def test_concurrent_senders_write_whole_frames_in_sequence(self):
        receiver_channel, phone_channel = channel_pair()
        receiver_sock, phone_sock = socket.socketpair()
        session = ReceiveSession(
            channel=receiver_channel,
            output_dir=Path(tempfile.mkdtemp()),
            pin="0000",
            channel_send=lambda payload: framing.send_frame(receiver_sock, payload),
        )
        per_thread = 200
        start = threading.Barrier(2)

        def send_many(payload_id: int) -> None:
            start.wait(DEADLINE_SECONDS)
            for offset in range(per_thread):
                session.send_offline_frame(build_payload_received_ack(payload_id, offset))

        reader_result: list[list[bytes]] = []
        reader = threading.Thread(target=lambda: reader_result.append(read_all_frames(phone_sock)))
        reader.start()
        senders = [threading.Thread(target=send_many, args=(payload_id,)) for payload_id in (1, 2)]
        for t in senders:
            t.start()
        for t in senders:
            t.join(DEADLINE_SECONDS)
        receiver_sock.close()
        reader.join(DEADLINE_SECONDS)
        phone_sock.close()

        opened = [open_as_phone(phone_channel, raw) for raw in reader_result[0]]
        self.assertEqual([seq for seq, _ in opened], list(range(1, 2 * per_thread + 1)))
        for payload_id in (1, 2):
            offsets = [
                f.v1.payload_transfer.control_message.offset
                for _, f in opened
                if f.v1.payload_transfer.payload_header.id == payload_id
            ]
            self.assertEqual(offsets, list(range(per_thread)))


if __name__ == "__main__":
    unittest.main()
