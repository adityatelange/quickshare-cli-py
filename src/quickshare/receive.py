"""Post-handshake receive flow: connection response, paired-key exchange,
file introduction/consent, payload transfer, and file writing to disk.

Frame layering: location.nearby.connections.OfflineFrame (transport control,
offline_wire_formats.proto) carries payload_transfer chunks whose bodies,
once reassembled, are sharing.nearby.Frame messages (wire_format.proto) --
the application-level protocol (introduction, accept/reject, paired-key).
"""

from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from quickshare import color, crypto, debug
from quickshare.proto import offline_wire_formats_pb2 as off_pb2
from quickshare.proto import wire_format_pb2 as wf_pb2
from quickshare.secure_frame import SecureChannel


class ReceiveError(Exception):
    pass


def build_connection_response_accept() -> bytes:
    """Plaintext OfflineFrame -- sent BEFORE the secure channel is used for reads."""
    frame = off_pb2.OfflineFrame(
        version=off_pb2.OfflineFrame.Version.V1,
        v1=off_pb2.V1Frame(
            type=off_pb2.V1Frame.FrameType.CONNECTION_RESPONSE,
            connection_response=off_pb2.ConnectionResponseFrame(
                response=off_pb2.ConnectionResponseFrame.ResponseStatus.ACCEPT,
                os_info=off_pb2.OsInfo(type=off_pb2.OsInfo.OsType.LINUX),
            ),
        ),
    )
    return frame.SerializeToString()


def parse_offline_frame(data: bytes) -> off_pb2.OfflineFrame:
    frame = off_pb2.OfflineFrame()
    frame.ParseFromString(data)
    return frame


def build_paired_key_encryption_frame() -> list[bytes]:
    """Random secret_id_hash/signed_data -- receiver doesn't verify these, and since
    we always report PairedKeyResult.UNABLE, our own random values are never checked either."""
    inner = wf_pb2.Frame(
        version=wf_pb2.Frame.Version.V1,
        v1=wf_pb2.V1Frame(
            type=wf_pb2.V1Frame.FrameType.PAIRED_KEY_ENCRYPTION,
            paired_key_encryption=wf_pb2.PairedKeyEncryptionFrame(
                secret_id_hash=crypto.random_bytes(6),
                signed_data=crypto.random_bytes(72),
            ),
        ),
    )
    return wrap_offline_bytes_payload(inner.SerializeToString())


def build_paired_key_result_frame() -> list[bytes]:
    inner = wf_pb2.Frame(
        version=wf_pb2.Frame.Version.V1,
        v1=wf_pb2.V1Frame(
            type=wf_pb2.V1Frame.FrameType.PAIRED_KEY_RESULT,
            paired_key_result=wf_pb2.PairedKeyResultFrame(
                status=wf_pb2.PairedKeyResultFrame.Status.UNABLE,
            ),
        ),
    )
    return wrap_offline_bytes_payload(inner.SerializeToString())


def build_payload_canceled(payload_id: int) -> bytes:
    """OfflineFrame carrying a PayloadTransferFrame CONTROL message with
    PAYLOAD_CANCELED, so the sender learns we aborted rather than just
    silently dropping the connection."""
    return off_pb2.OfflineFrame(
        version=off_pb2.OfflineFrame.Version.V1,
        v1=off_pb2.V1Frame(
            type=off_pb2.V1Frame.FrameType.PAYLOAD_TRANSFER,
            payload_transfer=off_pb2.PayloadTransferFrame(
                packet_type=off_pb2.PayloadTransferFrame.PacketType.CONTROL,
                payload_header=off_pb2.PayloadTransferFrame.PayloadHeader(id=payload_id),
                control_message=off_pb2.PayloadTransferFrame.ControlMessage(
                    event=off_pb2.PayloadTransferFrame.ControlMessage.EventType.PAYLOAD_CANCELED,
                ),
            ),
        ),
    ).SerializeToString()


def build_payload_received_ack(payload_id: int, offset: int) -> bytes:
    """OfflineFrame carrying a PayloadTransferFrame CONTROL message with
    PAYLOAD_RECEIVED_ACK -- sent once a FILE payload is fully written, so the
    sender knows the transfer genuinely completed rather than timing out and
    reporting it declined."""
    return off_pb2.OfflineFrame(
        version=off_pb2.OfflineFrame.Version.V1,
        v1=off_pb2.V1Frame(
            type=off_pb2.V1Frame.FrameType.PAYLOAD_TRANSFER,
            payload_transfer=off_pb2.PayloadTransferFrame(
                packet_type=off_pb2.PayloadTransferFrame.PacketType.CONTROL,
                payload_header=off_pb2.PayloadTransferFrame.PayloadHeader(id=payload_id),
                control_message=off_pb2.PayloadTransferFrame.ControlMessage(
                    event=off_pb2.PayloadTransferFrame.ControlMessage.EventType.PAYLOAD_RECEIVED_ACK,
                    offset=offset,
                ),
            ),
        ),
    ).SerializeToString()


def build_keep_alive(seq_num: int) -> bytes:
    """An OfflineFrame KEEP_ALIVE. Android closes a connection after 30 s
    without a frame from the receiver, and a long file sends none."""
    return off_pb2.OfflineFrame(
        version=off_pb2.OfflineFrame.Version.V1,
        v1=off_pb2.V1Frame(
            type=off_pb2.V1Frame.FrameType.KEEP_ALIVE,
            keep_alive=off_pb2.KeepAliveFrame(ack=False, seq_num=seq_num),
        ),
    ).SerializeToString()


def build_connection_response_frame(accept: bool) -> list[bytes]:
    """The sharing_nearby (application-level) accept/reject response -- distinct from
    build_connection_response_accept, which is the earlier transport-level ConnectionResponse."""
    status = wf_pb2.ConnectionResponseFrame.Status.ACCEPT if accept else wf_pb2.ConnectionResponseFrame.Status.REJECT
    inner = wf_pb2.Frame(
        version=wf_pb2.Frame.Version.V1,
        v1=wf_pb2.V1Frame(
            type=wf_pb2.V1Frame.FrameType.RESPONSE,
            connection_response=wf_pb2.ConnectionResponseFrame(status=status),
        ),
    )
    return wrap_offline_bytes_payload(inner.SerializeToString())


def _next_bytes_payload_id() -> int:
    """Random positive id, matching real devices' random positive payload ids.
    An earlier revision used a sequential counter starting at -1 "to avoid
    colliding with the sender's file payload ids" -- Android tolerated that,
    but the Windows Quick Share app rejects it outright: it answered our
    first frame (the paired-key encryption, wrapped as payload id -1) with
    CONTROL PAYLOAD_CANCELED payload_id=-1 and aborted the whole transfer,
    -1 being a common invalid-id sentinel in the C++ stack. Random 63-bit
    ids make sender collisions vanishingly unlikely without special-casing."""
    return int.from_bytes(crypto.random_bytes(8), "big") >> 1 or 1


def wrap_offline_bytes_payload(sharing_frame_bytes: bytes) -> list[bytes]:
    """Wrap a serialized sharing_nearby.Frame as a one-shot BYTES PayloadTransferFrame.

    Returns two separately-serialized OfflineFrame byte-strings -- a data chunk and an
    empty LAST_CHUNK terminator -- each of which the caller must encrypt (SecureChannel.encrypt)
    and send as its own framed message, matching how the sender emits two PayloadTransferFrames
    per logical control frame.
    """
    payload_id = _next_bytes_payload_id()

    data_frame = off_pb2.OfflineFrame(
        version=off_pb2.OfflineFrame.Version.V1,
        v1=off_pb2.V1Frame(
            type=off_pb2.V1Frame.FrameType.PAYLOAD_TRANSFER,
            payload_transfer=off_pb2.PayloadTransferFrame(
                packet_type=off_pb2.PayloadTransferFrame.PacketType.DATA,
                payload_header=off_pb2.PayloadTransferFrame.PayloadHeader(
                    id=payload_id,
                    type=off_pb2.PayloadTransferFrame.PayloadHeader.PayloadType.BYTES,
                    total_size=len(sharing_frame_bytes),
                ),
                payload_chunk=off_pb2.PayloadTransferFrame.PayloadChunk(
                    flags=0,
                    offset=0,
                    body=sharing_frame_bytes,
                ),
            ),
        ),
    )
    terminator = off_pb2.OfflineFrame(
        version=off_pb2.OfflineFrame.Version.V1,
        v1=off_pb2.V1Frame(
            type=off_pb2.V1Frame.FrameType.PAYLOAD_TRANSFER,
            payload_transfer=off_pb2.PayloadTransferFrame(
                packet_type=off_pb2.PayloadTransferFrame.PacketType.DATA,
                payload_header=off_pb2.PayloadTransferFrame.PayloadHeader(
                    id=payload_id,
                    type=off_pb2.PayloadTransferFrame.PayloadHeader.PayloadType.BYTES,
                    total_size=len(sharing_frame_bytes),
                ),
                payload_chunk=off_pb2.PayloadTransferFrame.PayloadChunk(
                    flags=off_pb2.PayloadTransferFrame.PayloadChunk.Flags.LAST_CHUNK,
                    offset=len(sharing_frame_bytes),
                    body=b"",
                ),
            ),
        ),
    )
    return [data_frame.SerializeToString(), terminator.SerializeToString()]


class KeepAliveSender:
    """Sends a KEEP_ALIVE every interval_seconds on its own thread, so they
    flow while the reading thread is busy, from start() until stop()."""

    def __init__(self, session: "ReceiveSession", interval_seconds: float) -> None:
        self._session = session
        self._interval = interval_seconds
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="quickshare-keepalive", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        seq_num = 0
        while not self._stop_event.wait(self._interval):
            seq_num += 1
            try:
                self._session.send_offline_frame(build_keep_alive(seq_num))
            except OSError as exc:
                # The reading thread sees the lost connection and reports it.
                debug.log("receive", f"keep-alive stopped: {exc}")
                return
            debug.log("receive", f"-> KEEP_ALIVE seq_num={seq_num}")

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            # Bounded: a write stuck on a peer that stopped reading must not
            # hold up the receiver (the thread is a daemon).
            self._thread.join(timeout=self._interval)


PARTIAL_SUFFIX = ".part"


@dataclass
class IncomingFile:
    payload_id: int
    name: str
    size: int
    dest_path: Path
    _fh: object = field(default=None, repr=False)
    bytes_written: int = 0
    started_at: float = field(default=0.0, repr=False)
    finalized: bool = field(default=False, repr=False)

    @property
    def partial_path(self) -> Path:
        """Written to under this name (dest_path + '.part') until the transfer
        completes, so a transfer that's canceled or cut off mid-way never
        leaves behind a file that looks complete under its real name."""
        return self.dest_path.with_name(self.dest_path.name + PARTIAL_SUFFIX)

    def open(self) -> None:
        self.dest_path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = open(self.partial_path, "wb")
        self.started_at = time.monotonic()

    def write_chunk(self, offset: int, data: bytes) -> None:
        self._fh.seek(offset)
        self._fh.write(data)
        self.bytes_written += len(data)

    def close(self) -> None:
        if self._fh is not None:
            self._fh.close()
            self._fh = None

    def finalize(self) -> None:
        """Call once fully received: atomically rename .part -> the real name."""
        self.close()
        self.partial_path.rename(self.dest_path)
        self.finalized = True

    def discard(self) -> None:
        """Call on cancel/abort: remove the partial file instead of finalizing it."""
        self.close()
        self.partial_path.unlink(missing_ok=True)

    @property
    def complete(self) -> bool:
        return self.bytes_written >= self.size

    @property
    def speed_bps(self) -> float:
        """Average transfer speed in bytes/sec since this file started."""
        elapsed = time.monotonic() - self.started_at
        return self.bytes_written / elapsed if elapsed > 0 else 0.0


def sanitize_offered_name(name: str) -> str:
    """FileMetadata.name comes from the sender and is otherwise untrusted --
    without this, a malicious peer could offer a name like "../../.ssh/authorized_keys"
    or an absolute path "/etc/cron.d/evil" and, since callers naively join it
    onto output_dir, write outside the intended output directory entirely.

    Matches google/nearby's own SanitizeFileName (internal/base/file_path_sanitize.cc):
    truncate at the first NUL byte, normalize backslashes to forward slashes,
    then keep only the final path component (everything after the last '/').
    Backslash normalization matters even on Linux, where '\\' is a legal
    filename character and NOT a path separator -- without it, a Windows-style
    traversal string like "..\\..\\evil" would pass through basename() as one
    untouched "filename" instead of being caught. We additionally strip
    leading dots (upstream doesn't need to: it has no equivalent of Python's
    os.path.basename leaving a bare ".." or "." untouched)."""
    truncated = name.split("\x00", 1)[0]
    normalized = truncated.replace("\\", "/")
    base = normalized.rsplit("/", 1)[-1]
    base = base.lstrip(".")
    return base or "unnamed_file"


def unique_destination(output_dir: Path, name: str) -> Path:
    """Avoid clobbering existing files: 'photo.jpg' -> 'photo (1).jpg' -> 'photo (2).jpg' ...

    name must already be sanitized (see sanitize_offered_name) -- this
    doesn't re-sanitize, but does verify as defense-in-depth that the
    resulting path is still actually inside output_dir before returning it.
    """
    output_dir = output_dir.resolve()
    candidate = output_dir / name
    stem, ext = os.path.splitext(name)
    n = 0
    while candidate.exists():
        n += 1
        candidate = output_dir / f"{stem} ({n}){ext}"

    if output_dir not in candidate.resolve().parents:
        raise ReceiveError(f"refusing to write outside output directory: {candidate}")
    return candidate


SENDER_CANCELED = "sender_canceled"


@dataclass
class IncomingText:
    """A text/URL/phone/address attachment. Unlike a file, the content arrives
    as a BYTES payload -- the same payload type the control frames
    (introduction, paired-key, response) use -- so it can only be told apart
    from those by its payload_id having been announced in the introduction's
    text_metadata."""

    payload_id: int
    title: str
    type: int
    size: int
    body: str = ""
    # Tracked separately from `body` being non-empty: a sender is free to
    # share a zero-length text, and testing truthiness would leave that
    # transfer hanging forever waiting for content that already arrived.
    received: bool = False

    @property
    def type_name(self) -> str:
        return wf_pb2.TextMetadata.Type.Name(self.type)


@dataclass
class ReceiveSession:
    channel: SecureChannel
    output_dir: Path
    pin: str
    auto_accept: bool = False
    on_offer: Optional[Callable[[list[wf_pb2.FileMetadata], str, list[wf_pb2.TextMetadata]], bool]] = None
    on_progress: Optional[Callable[[IncomingFile], None]] = None
    on_text: Optional[Callable[["IncomingText"], None]] = None

    files_by_payload_id: dict = field(default_factory=dict)
    texts_by_payload_id: dict = field(default_factory=dict)
    _bytes_reassembly: dict = field(default_factory=dict)  # payload_id -> bytearray
    _offer_accepted: bool = field(default=False, repr=False)
    _send_lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def handle_encrypted_frame(self, secure_message_bytes: bytes) -> Optional[list[Path] | str]:
        """Feed one encrypted OfflineFrame off the wire. Returns a list of completed
        file paths once all offered files have been fully received, SENDER_CANCELED
        if the sender explicitly canceled a payload, or None if still in progress."""
        offline_frame_bytes = self.channel.decrypt(secure_message_bytes)
        frame = parse_offline_frame(offline_frame_bytes)

        if frame.v1.type != off_pb2.V1Frame.FrameType.PAYLOAD_TRANSFER:
            return None

        return self._handle_payload_transfer(frame.v1.payload_transfer)

    def _handle_payload_transfer(self, pt: off_pb2.PayloadTransferFrame) -> Optional[list[Path] | str]:
        header = pt.payload_header
        chunk = pt.payload_chunk
        is_last = bool(chunk.flags & off_pb2.PayloadTransferFrame.PayloadChunk.Flags.LAST_CHUNK)

        if pt.packet_type == off_pb2.PayloadTransferFrame.PacketType.CONTROL:
            event = pt.control_message.event
            debug.log(
                "receive",
                f"<- CONTROL {off_pb2.PayloadTransferFrame.ControlMessage.EventType.Name(event)} payload_id={header.id}",
            )
            if event in (
                off_pb2.PayloadTransferFrame.ControlMessage.EventType.PAYLOAD_CANCELED,
                off_pb2.PayloadTransferFrame.ControlMessage.EventType.PAYLOAD_ERROR,
            ):
                incoming = self.files_by_payload_id.pop(header.id, None)
                if incoming is not None:
                    incoming.discard()
                return SENDER_CANCELED
            return None

        if header.type == off_pb2.PayloadTransferFrame.PayloadHeader.PayloadType.BYTES:
            buf = self._bytes_reassembly.setdefault(header.id, bytearray())
            if chunk.body:
                buf.extend(chunk.body)
            if is_last:
                payload_bytes = bytes(self._bytes_reassembly.pop(header.id))
                # A BYTES payload whose id was announced in the introduction's
                # text_metadata carries the raw text itself, NOT a
                # sharing_nearby.Frame -- feeding it to ParseFromString is
                # what used to abort a text transfer with "Wire format was
                # corrupt".
                incoming_text = self.texts_by_payload_id.get(header.id)
                if incoming_text is not None:
                    return self._handle_text_payload(incoming_text, payload_bytes)
                self._handle_sharing_frame(payload_bytes)
            return None

        if header.type == off_pb2.PayloadTransferFrame.PayloadHeader.PayloadType.FILE:
            incoming = self.files_by_payload_id.get(header.id)
            if incoming is None:
                raise ReceiveError(f"received FILE payload chunk for unknown payload_id {header.id}")
            if incoming.finalized:
                # A file that fits entirely in one data chunk finalizes on
                # that chunk (already complete); the sender's separate empty
                # LAST_CHUNK terminator still arrives afterwards and is a
                # harmless no-op here rather than a re-finalize attempt.
                return None
            if chunk.body:
                incoming.write_chunk(chunk.offset, chunk.body)
                debug.trace(
                    "receive",
                    f"<- FILE chunk payload_id={header.id} offset={chunk.offset} "
                    f"len={len(chunk.body)} ({incoming.bytes_written}/{incoming.size})",
                )
                if self.on_progress:
                    self.on_progress(incoming)
            if is_last or incoming.complete:
                if incoming.complete:
                    incoming.finalize()
                    debug.log("receive", f"payload_id={header.id} complete, finalized {incoming.dest_path}")
                else:
                    incoming.close()
                    debug.log(
                        "receive",
                        f"payload_id={header.id} ended early at {incoming.bytes_written}/{incoming.size} bytes",
                    )
                self.send_offline_frame(build_payload_received_ack(header.id, incoming.bytes_written))
                return self._completion_result()
        return None

    def _handle_text_payload(self, incoming_text: "IncomingText", payload_bytes: bytes) -> Optional[list[Path]]:
        incoming_text.body = payload_bytes.decode("utf-8", "replace")
        incoming_text.received = True
        debug.log(
            "receive",
            f"<- TEXT payload_id={incoming_text.payload_id} type={incoming_text.type_name} "
            f"({len(payload_bytes)} bytes)",
        )
        self.send_offline_frame(build_payload_received_ack(incoming_text.payload_id, len(payload_bytes)))
        if self.on_text is not None:
            self.on_text(incoming_text)
        return self._completion_result()

    def _completion_result(self) -> Optional[list[Path]]:
        """Non-None once every accepted attachment -- files and texts alike --
        has arrived, which ends the connection. Texts contribute no paths, so a
        text-only transfer completes with an empty list (still not None)."""
        if not self._offer_accepted:
            return None
        if not all(f.complete for f in self.files_by_payload_id.values()):
            return None
        if not all(t.received for t in self.texts_by_payload_id.values()):
            return None
        return [f.dest_path for f in self.files_by_payload_id.values()]

    def _handle_sharing_frame(self, sharing_bytes: bytes) -> None:
        frame = wf_pb2.Frame()
        frame.ParseFromString(sharing_bytes)

        debug.log_frame(
            "receive",
            "<-",
            wf_pb2.V1Frame.FrameType.Name(frame.v1.type),
            len(sharing_bytes),
        )

        if frame.v1.type == wf_pb2.V1Frame.FrameType.PAIRED_KEY_ENCRYPTION:
            self._send_frames(build_paired_key_result_frame())
        elif frame.v1.type == wf_pb2.V1Frame.FrameType.INTRODUCTION:
            self._handle_introduction(frame.v1.introduction)

    def _handle_introduction(self, introduction: wf_pb2.IntroductionFrame) -> None:
        if debug.enabled():
            # meta.name/text_title are the sender's raw, unsanitized strings --
            # run them through color.sanitize before they reach the terminal,
            # same as every other display path does (see color.sanitize's docstring).
            for meta in introduction.file_metadata:
                debug.log(
                    "receive",
                    f"offered {color.sanitize(meta.name)!r} "
                    f"({meta.size} bytes, payload_id={meta.payload_id}, "
                    f"type={wf_pb2.FileMetadata.Type.Name(meta.type)})",
                )
            for meta in introduction.text_metadata:
                debug.log(
                    "receive",
                    f"offered text {color.sanitize(meta.text_title)!r} "
                    f"({meta.size} bytes, payload_id={meta.payload_id}, "
                    f"type={wf_pb2.TextMetadata.Type.Name(meta.type)})",
                )

        texts = list(introduction.text_metadata)
        if self.on_offer is not None:
            accept = self.on_offer(list(introduction.file_metadata), self.pin, texts)
        else:
            accept = self.auto_accept

        self._offer_accepted = accept
        debug.log("receive", f"offer {'accepted' if accept else 'declined'}")
        if accept:
            for meta in introduction.file_metadata:
                safe_name = sanitize_offered_name(meta.name) if meta.name else f"file-{meta.payload_id}"
                dest = unique_destination(self.output_dir, safe_name)
                debug.log("receive", f"writing payload_id={meta.payload_id} to {dest}")
                incoming = IncomingFile(payload_id=meta.payload_id, name=safe_name, size=meta.size, dest_path=dest)
                incoming.open()
                self.files_by_payload_id[meta.payload_id] = incoming
            for meta in texts:
                self.texts_by_payload_id[meta.payload_id] = IncomingText(
                    payload_id=meta.payload_id,
                    title=meta.text_title,
                    type=meta.type,
                    size=meta.size,
                )

        self._send_frames(build_connection_response_frame(accept))

    def start(self) -> None:
        """Call once, right after the plaintext ConnectionResponse has been sent
        and the SecureChannel is ready, to kick off the paired-key exchange."""
        self._send_frames(build_paired_key_encryption_frame())

    def cancel(self) -> None:
        """User-initiated abort mid-transfer: tell the sender we canceled each
        in-progress file, then discard the .part partial data we'd written for it."""
        for payload_id, incoming in self.files_by_payload_id.items():
            if not incoming.complete:
                try:
                    self.send_offline_frame(build_payload_canceled(payload_id))
                except Exception:
                    pass  # best-effort notification; we're tearing the connection down regardless
                incoming.discard()

    def discard_incomplete(self) -> None:
        """Clean up .part partials with no attempt to notify the peer -- for
        when the connection is already gone (e.g. the sender disconnected)."""
        for incoming in self.files_by_payload_id.values():
            if not incoming.complete:
                incoming.discard()

    def _send_frames(self, offline_frames: list[bytes]) -> None:
        for frame_bytes in offline_frames:
            self.send_offline_frame(frame_bytes)

    def send_offline_frame(self, frame_bytes: bytes) -> None:
        """Encrypt one OfflineFrame and write it. The lock covers both steps:
        encrypt() takes the next sequence number, and the peer rejects
        messages that arrive out of sequence, so a frame sent from another
        thread must not slip in between a seq being taken and its send."""
        with self._send_lock:
            self.channel_send(self.channel.encrypt(frame_bytes))

    # Set by the server glue: given a fully-encrypted SecureMessage, write it
    # framed (4-byte length prefix) to the socket.
    channel_send: Callable[[bytes], None] = field(default=None, repr=False)
