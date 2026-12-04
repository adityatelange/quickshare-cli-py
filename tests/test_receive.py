"""Receiver tests that need no phone and no network: run with

    uv run python -m unittest discover -s tests -v

The peer side ("the phone") is played by a second SecureChannel holding the
mirror-image keys, so every frame the receiver writes is decrypted and
checked exactly as a real peer would read it.
"""

from __future__ import annotations

import contextlib
import io
import queue
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from quickshare import crypto, framing, server
from quickshare.proto import device_to_device_messages_pb2 as d2d_pb2
from quickshare.proto import offline_wire_formats_pb2 as off_pb2
from quickshare.proto import securemessage_pb2
from quickshare.proto import wire_format_pb2 as wf_pb2
from quickshare.receive import ReceiveSession, build_payload_received_ack, wrap_offline_bytes_payload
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


KEEP_ALIVE = off_pb2.V1Frame.FrameType.KEEP_ALIVE
# Short enough to keep the tests fast; the real default is 5 s.
TEST_INTERVAL_SECONDS = 0.05


class FakePhone:
    """The far end of a socketpair, speaking through the peer SecureChannel.
    A reader thread decrypts everything the receiver writes into a queue;
    None marks the receiver closing the connection."""

    def __init__(self, sock: socket.socket, channel: SecureChannel) -> None:
        self.sock = sock
        self.channel = channel
        self.frames: queue.Queue = queue.Queue()
        self.received: list[tuple[int, off_pb2.OfflineFrame]] = []
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()

    def _read(self) -> None:
        while True:
            try:
                raw = framing.recv_frame(self.sock)
            except (framing.FrameError, OSError):
                self.frames.put(None)
                return
            opened = open_as_phone(self.channel, raw)
            self.received.append(opened)
            self.frames.put(opened[1])

    def send(self, offline_frame_bytes: bytes) -> None:
        framing.send_frame(self.sock, self.channel.encrypt(offline_frame_bytes))

    def offer_file(self, payload_id: int, name: str, size: int) -> None:
        intro = wf_pb2.Frame(
            version=wf_pb2.Frame.Version.V1,
            v1=wf_pb2.V1Frame(
                type=wf_pb2.V1Frame.FrameType.INTRODUCTION,
                introduction=wf_pb2.IntroductionFrame(
                    file_metadata=[wf_pb2.FileMetadata(name=name, size=size, payload_id=payload_id)],
                ),
            ),
        )
        for frame_bytes in wrap_offline_bytes_payload(intro.SerializeToString()):
            self.send(frame_bytes)

    def send_file_chunk(self, payload_id: int, size: int, offset: int, body: bytes) -> None:
        last = offset + len(body) >= size
        self.send(
            off_pb2.OfflineFrame(
                version=off_pb2.OfflineFrame.Version.V1,
                v1=off_pb2.V1Frame(
                    type=off_pb2.V1Frame.FrameType.PAYLOAD_TRANSFER,
                    payload_transfer=off_pb2.PayloadTransferFrame(
                        packet_type=off_pb2.PayloadTransferFrame.PacketType.DATA,
                        payload_header=off_pb2.PayloadTransferFrame.PayloadHeader(
                            id=payload_id,
                            type=off_pb2.PayloadTransferFrame.PayloadHeader.PayloadType.FILE,
                            total_size=size,
                        ),
                        payload_chunk=off_pb2.PayloadTransferFrame.PayloadChunk(
                            flags=off_pb2.PayloadTransferFrame.PayloadChunk.Flags.LAST_CHUNK if last else 0,
                            offset=offset,
                            body=body,
                        ),
                    ),
                ),
            ).SerializeToString()
        )

    def wait_for_keep_alives(self, count: int) -> None:
        """Block until `count` more KEEP_ALIVE frames arrive: the pacing
        signal that makes this phone 'slow', instead of a sleep."""
        seen = 0
        while seen < count:
            frame = self.frames.get(timeout=DEADLINE_SECONDS)
            if frame is None:
                raise AssertionError("receiver closed the connection while the phone waited for KEEP_ALIVE")
            if frame.v1.type == KEEP_ALIVE:
                seen += 1

    def wait_for_close(self) -> None:
        self._reader.join(DEADLINE_SECONDS)
        if self._reader.is_alive():
            raise AssertionError("receiver never closed the connection")


def keep_alive_threads() -> list[threading.Thread]:
    return [t for t in threading.enumerate() if t.name == "quickshare-keepalive"]


class KeepAliveTest(unittest.TestCase):
    def setUp(self):
        receiver_channel, phone_channel = channel_pair()
        self.receiver_sock, phone_sock = socket.socketpair()
        self.phone = FakePhone(phone_sock, phone_channel)
        self.addCleanup(phone_sock.close)
        self.output_dir = Path(tempfile.mkdtemp())
        # The UKEY2 handshake is not under test here: it is replaced by the
        # channel pair, with a short keep-alive interval.
        patcher = mock.patch.object(
            server, "_run_handshake", return_value=(receiver_channel, "0000", TEST_INTERVAL_SECONDS)
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_receiver_connection(self) -> tuple[threading.Thread, list]:
        result: list = []

        def target():
            with contextlib.redirect_stderr(io.StringIO()):
                result.append(
                    server._handle_connection(
                        self.receiver_sock, "127.0.0.1", self.output_dir, True, None, None, None
                    )
                )

        thread = threading.Thread(target=target, daemon=True)
        thread.start()
        return thread, result

    def test_keep_alives_flow_during_a_slow_payload_and_stop_at_the_end(self):
        chunks = [bytes([i]) * 1000 for i in range(5)]
        size = sum(len(c) for c in chunks)
        thread, result = self.run_receiver_connection()

        self.phone.offer_file(payload_id=42, name="video.mkv", size=size)
        offset = 0
        for i, chunk in enumerate(chunks):
            if i:
                # The phone sends nothing more until the receiver has sent
                # two keep-alives, so they must flow while the read is idle.
                self.phone.wait_for_keep_alives(2)
            self.phone.send_file_chunk(42, size, offset, chunk)
            offset += len(chunk)

        thread.join(DEADLINE_SECONDS)
        self.assertFalse(thread.is_alive(), "receiver did not finish")
        outcome, paths = result[0]
        self.assertEqual(outcome, server.TransferOutcome.COMPLETED)
        self.assertEqual(paths[0].read_bytes(), b"".join(chunks))

        # Stopped at the end: the thread is gone and nothing follows.
        self.assertEqual(keep_alive_threads(), [])
        self.phone.wait_for_close()
        keep_alives = [f.v1.keep_alive for _, f in self.phone.received if f.v1.type == KEEP_ALIVE]
        self.assertGreaterEqual(len(keep_alives), 2 * (len(chunks) - 1))
        self.assertEqual([k.seq_num for k in keep_alives], list(range(1, len(keep_alives) + 1)))
        self.assertFalse(any(k.ack for k in keep_alives))

        # Interleaved with the receiver's other frames, nothing was out of order.
        self.assertEqual([seq for seq, _ in self.phone.received], list(range(1, len(self.phone.received) + 1)))

    def test_a_failed_keep_alive_write_does_not_hang_the_receiver(self):
        size = 4000
        thread, result = self.run_receiver_connection()
        self.phone.offer_file(payload_id=7, name="video.mkv", size=size)
        self.phone.send_file_chunk(7, size, 0, b"x" * 1000)
        self.phone.wait_for_keep_alives(1)

        # The phone stops reading: the receiver's next write fails (EPIPE).
        # The keep-alive thread must end on that error by itself...
        self.phone.sock.shutdown(socket.SHUT_RD)
        for t in keep_alive_threads():
            t.join(DEADLINE_SECONDS)
        self.assertEqual(keep_alive_threads(), [])
        self.assertTrue(thread.is_alive(), "the receiver should still be reading")

        # ...and the receiver still sees the hang-up and cleans up.
        self.phone.sock.close()
        thread.join(DEADLINE_SECONDS)
        self.assertFalse(thread.is_alive(), "receiver hung after the keep-alive write failed")
        self.assertEqual(result[0], (server.TransferOutcome.SENDER_DISCONNECTED, None))
        self.assertEqual(list(self.output_dir.iterdir()), [])


class KeepAliveIntervalTest(unittest.TestCase):
    def test_uses_the_interval_the_peer_announced(self):
        request = off_pb2.ConnectionRequestFrame(keep_alive_interval_millis=3000, keep_alive_timeout_millis=20000)
        self.assertEqual(server.keep_alive_interval_seconds(request), 3.0)

    def test_falls_back_to_5_seconds_when_none_is_announced(self):
        self.assertEqual(server.keep_alive_interval_seconds(off_pb2.ConnectionRequestFrame()), 5.0)


if __name__ == "__main__":
    unittest.main()
