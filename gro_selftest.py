"""UDP_GRO loopback self-test.

The collector wants to enable UDP_GRO so one receive syscall can return several
coalesced datagrams, while still booking every numbered telemetry packet
individually.  This module proves that on the Linux loopback:

* the sender emits both plain datagrams and UDP_SEGMENT (GSO) batches, the last
  segment of every batch deliberately shorter;
* the receiver enables UDP_GRO, reads with recvmsg(), restores each packet from
  the UDP_GRO control message (gso_size) and checks every restored packet
  against the manifest of what was actually sent (sequence + length);
* a read whose payload or control information was truncated is booked as a
  truncated read and skipped wholesale; later, fully received datagrams keep
  being verified;
* the run only passes when at least one real coalesced (GRO) record was
  received and the whole manifest matches.

Like udp_probe, this module is Flask-free so it can be unit-tested and run
stand-alone.
"""

from __future__ import annotations

import random
import select
import socket
import struct
import time
from dataclasses import dataclass, field

LOOPBACK = "127.0.0.1"
MAGIC = 0x47524F31  # "GRO1"
HEADER = struct.Struct("<QII")  # run id, sequence number, magic

# Python only started exporting these names in later 3.x releases; the numeric
# values come from uapi/linux/udp.h and are stable.  The two share one number:
# UDP_SEGMENT is the send-side (GSO) cmsg/option, UDP_GRO the receive-side one.
SOL_UDP = getattr(socket, "SOL_UDP", 17)
UDP_GRO = getattr(socket, "UDP_GRO", 104)
UDP_SEGMENT = getattr(socket, "UDP_SEGMENT", 104)

# UDP_SEGMENT carries an __u16 gso_size (udp_cmsg_send in net/ipv4/udp.c).
_GSO_CMSG = struct.Struct("H")

DRAIN_QUIET_MS = 300
DRAIN_TIMEOUT_MS = 10_000
# Room for one UDP_GRO cmsg (cmsghdr 16 + int 4, padded to 24) plus slack.
DEFAULT_CTRL_BYTES = 256
MIN_GSO_SEGS = 2
MAX_GSO_SEGS = 32
MIN_SEG_BYTES = HEADER.size + 8
MAX_SEG_BYTES = 60_000
MIN_PLAIN_BYTES = HEADER.size
MAX_PLAIN_BYTES = 65_000


@dataclass
class GroConfig:
    plain_count: int = 6          # plain datagrams sent with sendto()
    gso_batch_count: int = 4      # UDP_SEGMENT batches
    gso_segments: int = 6         # full-size segments per batch
    gso_seg_bytes: int = 400      # bytes per full segment (gso_size)
    gso_last_bytes: int = 180     # shorter trailing segment of each batch
    recv_buf_bytes: int = 60_000      # per-read payload buffer cap (recvmsg max 65535)
    ctrl_buf_bytes: int = DEFAULT_CTRL_BYTES  # per-read control buffer cap

    def validate(self) -> "GroConfig":
        if not 1 <= self.plain_count <= 10_000:
            raise ValueError("普通包数量必须在 1..10000")
        if not 1 <= self.gso_batch_count <= 1_000:
            raise ValueError("GSO 批数必须在 1..1000")
        if not MIN_GSO_SEGS <= self.gso_segments <= MAX_GSO_SEGS:
            raise ValueError(f"每批满长段数必须在 {MIN_GSO_SEGS}..{MAX_GSO_SEGS}")
        if not MIN_SEG_BYTES <= self.gso_seg_bytes <= MAX_SEG_BYTES:
            raise ValueError(f"满长段长度必须在 {MIN_SEG_BYTES}..{MAX_SEG_BYTES} 字节")
        if not HEADER.size <= self.gso_last_bytes < self.gso_seg_bytes:
            raise ValueError("末段长度必须 >= 16 字节且短于满长段")
        if not MIN_PLAIN_BYTES <= self.plain_size <= MAX_PLAIN_BYTES:
            raise ValueError(f"普通包长度必须在 {MIN_PLAIN_BYTES}..{MAX_PLAIN_BYTES} 字节")
        if not 64 <= self.recv_buf_bytes <= 65_535:
            raise ValueError("单次接收正文缓冲上限必须在 64..65535 字节")
        if not 0 <= self.ctrl_buf_bytes <= 4_096:
            raise ValueError("单次接收控制缓冲上限必须在 0..4096 字节")
        return self

    @property
    def plain_size(self) -> int:
        # A deliberately different length from gso_seg_bytes so a plain packet
        # flushes any open GRO aggregate and stays individually recognizable.
        return max(HEADER.size, self.gso_seg_bytes - 60)

    @property
    def batch_segments(self) -> int:
        """Segments produced by the kernel for one GSO batch."""
        return self.gso_segments + 1  # full segments + the short tail


@dataclass
class ManifestEntry:
    """One UDP datagram the sender actually put on the wire (after GSO split)."""
    seq: int
    length: int
    kind: str               # "plain" | "gso"
    batch: int | None = None  # 1-based GSO batch index, None for plain
    segment: int | None = None  # 1-based segment index inside the batch

    def as_dict(self) -> dict:
        return {
            "seq": self.seq,
            "length": self.length,
            "kind": self.kind,
            "batch": self.batch,
            "segment": self.segment,
        }


@dataclass
class _ReadOutcome:
    index: int
    payload_len: int
    flags: int
    coalesced: bool                 # a UDP_GRO cmsg was present
    gso_size: int | None
    truncated_payload: bool
    truncated_control: bool
    restored: list[dict] = field(default_factory=list)  # per-packet check rows
    note: str = ""


@dataclass
class ReadRecord:
    """One recvmsg() return, in syscall order.  Easy to synthesize in tests."""
    data: bytes
    ancdata: list[tuple[int, int, bytes]]
    flags: int


def _build_packet(run_id: int, seq: int, size: int) -> bytes:
    if size < HEADER.size:
        raise ValueError("packet smaller than header")
    return HEADER.pack(run_id, seq, MAGIC) + bytes(size - HEADER.size)


def build_manifest(cfg: GroConfig, run_id: int) -> tuple[list[ManifestEntry], list[bytes], list[bytes]]:
    """Return (manifest, plain_payloads, gso_blobs).

    Plain datagrams and GSO batches are interleaved so the traffic is a genuine
    mix.  Every GSO blob is one sendmsg(); the kernel splits it into
    ``gso_segments`` full-size segments plus one short trailing segment.
    """
    manifest: list[ManifestEntry] = []
    plain_payloads: list[bytes] = []
    gso_blobs: list[bytes] = []
    seq = 0
    plain_left = cfg.plain_count
    batch_left = cfg.gso_batch_count
    batch_no = 0

    def add_plain() -> None:
        nonlocal seq
        seq += 1
        size = cfg.plain_size
        manifest.append(ManifestEntry(seq=seq, length=size, kind="plain"))
        plain_payloads.append(_build_packet(run_id, seq, size))

    while plain_left or batch_left:
        # Alternate: a batch, then up to two plain packets (when available).
        if batch_left:
            batch_no += 1
            batch_left -= 1
            blob = bytearray()
            for seg_idx in range(1, cfg.gso_segments + 1):
                seq += 1
                manifest.append(ManifestEntry(
                    seq=seq, length=cfg.gso_seg_bytes, kind="gso",
                    batch=batch_no, segment=seg_idx,
                ))
                blob += _build_packet(run_id, seq, cfg.gso_seg_bytes)
            seq += 1
            manifest.append(ManifestEntry(
                seq=seq, length=cfg.gso_last_bytes, kind="gso",
                batch=batch_no, segment=cfg.batch_segments,
            ))
            blob += _build_packet(run_id, seq, cfg.gso_last_bytes)
            gso_blobs.append(bytes(blob))
        for _ in range(2):
            if plain_left:
                add_plain()
                plain_left -= 1

    return manifest, plain_payloads, gso_blobs


def parse_gro_cmsg(ancdata: list[tuple[int, int, bytes]]) -> tuple[bool, int | None, str | None]:
    """Extract the UDP_GRO gso_size from recvmsg ancillary data.

    Returns (coalesced, gso_size, error).  At most one UDP_GRO cmsg is defined
    per datagram.
    """
    found: list[int] = []
    for level, ctype, data in ancdata:
        if level == SOL_UDP and ctype == UDP_GRO:
            if len(data) != 4:
                return False, None, f"UDP_GRO 控制信息长度异常：{len(data)} 字节（应为 4）"
            found.append(struct.unpack("I", data)[0])
    if not found:
        return False, None, None
    if len(found) > 1:
        return True, found[0], f"收到 {len(found)} 条 UDP_GRO 控制信息，预期至多 1 条"
    gso_size = found[0]
    if gso_size <= 0:
        return True, None, f"UDP_GRO gso_size 非法：{gso_size}"
    return True, gso_size, None


def restore_segments(data: bytes, gso_size: int) -> list[bytes]:
    """Slice a coalesced recvmsg payload into per-datagram segments.

    All segments except the last are exactly gso_size; the final one is the
    remainder (the short tail).
    """
    segments: list[bytes] = []
    offset = 0
    total = len(data)
    while offset < total:
        end = min(offset + gso_size, total)
        segments.append(data[offset:end])
        offset = end
    return segments


def verify_packet(blob: bytes, expected: ManifestEntry, run_id: int) -> tuple[bool, str]:
    if len(blob) != expected.length:
        return False, f"长度 {len(blob)} 与实发 {expected.length} 不符"
    if len(blob) < HEADER.size:
        return False, "正文短于编号头，无法解析"
    got_run, got_seq, magic = HEADER.unpack_from(blob)
    if magic != MAGIC:
        return False, f"magic 不匹配（收到 {magic:#x}）"
    if got_run != run_id:
        return False, f"运行编号不匹配（收到 {got_run}）"
    if got_seq != expected.seq:
        return False, f"编号 {got_seq} 与预期 {expected.seq} 不符"
    return True, "ok"


def identify_packet(blob: bytes, run_id: int) -> tuple[int | None, str | None]:
    """Read (seq, error) straight from a received packet's numbered header."""
    if len(blob) < HEADER.size:
        return None, "正文短于编号头，无法解析"
    got_run, got_seq, magic = HEADER.unpack_from(blob)
    if magic != MAGIC:
        return None, f"magic 不匹配（收到 {magic:#x}）"
    if got_run != run_id:
        return None, f"运行编号不匹配（收到 {got_run}）"
    return got_seq, None


def probe_support() -> dict:
    """Check whether this kernel/driver path supports UDP_GRO + UDP_SEGMENT.

    The check creates throwaway loopback sockets; no measurement traffic is
    sent.  A GSO send is attempted with a one-segment datagram so no coalescing
    is required to validate the send-side path.
    """
    gro_ok = gso_ok = False
    gro_note = gso_note = None
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    peer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        peer.bind((LOOPBACK, 0))
        port = peer.getsockname()[1]
        try:
            probe.setsockopt(SOL_UDP, UDP_GRO, 1)
            gro_ok = probe.getsockopt(SOL_UDP, UDP_GRO) == 1
        except OSError as exc:
            gro_note = f"setsockopt(UDP_GRO) 失败：{exc}"
        try:
            probe.connect((LOOPBACK, port))
            probe.sendmsg(
                [b"\0" * (HEADER.size * 2)],
                [(SOL_UDP, UDP_SEGMENT, _GSO_CMSG.pack(HEADER.size * 2))],
            )
            gso_ok = True
        except OSError as exc:
            gso_note = f"sendmsg(UDP_SEGMENT) 失败：{exc}"
    finally:
        probe.close()
        peer.close()
    return {
        "gro_setsockopt_ok": gro_ok,
        "gso_send_ok": gso_ok,
        "gro_note": gro_note,
        "gso_note": gso_note,
        "supported": gro_ok and gso_ok,
    }


def _send_traffic(
    sender: socket.socket,
    port: int,
    plain_payloads: list[bytes],
    gso_blobs: list[bytes],
    cfg: GroConfig,
) -> tuple[int, list[str]]:
    """Interleave plain datagrams and GSO batches in manifest order."""
    errors: list[str] = []
    sent = 0
    plain_idx = 0
    batch_idx = 0
    plain_left = len(plain_payloads)
    batches_left = len(gso_blobs)
    while plain_left or batches_left:
        if batches_left:
            blob = gso_blobs[batch_idx]
            batch_idx += 1
            batches_left -= 1
            try:
                sender.sendmsg(
                    [blob],
                    [(SOL_UDP, UDP_SEGMENT, _GSO_CMSG.pack(cfg.gso_seg_bytes))],
                    0,
                    (LOOPBACK, port),
                )
                sent += cfg.batch_segments
            except OSError as exc:
                if len(errors) < 10:
                    errors.append(f"GSO 批 {batch_idx} 发送失败：{exc}")
        for _ in range(2):
            if plain_left:
                try:
                    sender.sendto(plain_payloads[plain_idx], (LOOPBACK, port))
                    sent += 1
                except OSError as exc:
                    if len(errors) < 10:
                        errors.append(f"普通包 {plain_idx + 1} 发送失败：{exc}")
                plain_idx += 1
                plain_left -= 1
    return sent, errors


def run_selftest(cfg: GroConfig) -> dict:
    cfg.validate()
    support = probe_support()
    started_at = time.perf_counter()
    run_id = random.getrandbits(64)
    manifest, plain_payloads, gso_blobs = build_manifest(cfg, run_id)

    result: dict = {
        "started": True,
        "supported": support["supported"],
        "support": support,
        "run_id": run_id,
        "config": {
            "plain_count": cfg.plain_count,
            "gso_batch_count": cfg.gso_batch_count,
            "gso_segments": cfg.gso_segments,
            "gso_seg_bytes": cfg.gso_seg_bytes,
            "gso_last_bytes": cfg.gso_last_bytes,
            "plain_size": cfg.plain_size,
            "recv_buf_bytes": cfg.recv_buf_bytes,
            "ctrl_buf_bytes": cfg.ctrl_buf_bytes,
            "drain_quiet_ms": DRAIN_QUIET_MS,
            "drain_timeout_ms": DRAIN_TIMEOUT_MS,
        },
        "manifest_total": len(manifest),
        "manifest": [entry.as_dict() for entry in manifest],
        "sent_segments": 0,
        "send_errors": [],
        "recv_syscalls": 0,
        "coalesced_records": 0,
        "plain_records": 0,
        "truncated_reads": 0,
        "truncated_payload_reads": 0,
        "truncated_control_reads": 0,
        "verified_packets": 0,
        "mismatch_packets": 0,
        "mismatches": [],
        "unexpected_packets": 0,
        "reads": [],
        "verified_seqs": [],
        "verified_lengths": {},
        "missing_seqs": [],
        "drain_timed_out": False,
        "passed": False,
        "conclusion": "",
    }

    if not support["supported"]:
        result["started"] = False
        reasons = []
        if not support["gro_setsockopt_ok"]:
            reasons.append(support["gro_note"] or "UDP_GRO 套接字选项不可用")
        if not support["gso_send_ok"]:
            reasons.append(support["gso_note"] or "UDP_SEGMENT 发送不可用")
        result["conclusion"] = (
            "当前内核/驱动路径不支持 UDP_GRO 实测（需内核 >= 5.0 且网卡/回环具备 GRO/GSO 能力）："
            + "；".join(reasons)
            + "。已跳过实发实测，请在支持的 Linux 环境（如默认 Docker Compose 部署）重试。"
        )
        result["conditions"] = [
            {
                "id": "kernel_support",
                "name": "内核/驱动支持 UDP_GRO 接收与 UDP_SEGMENT 发送",
                "ok": False,
                "detail": "；".join(reasons),
            }
        ]
        result["failing_conditions"] = [result["conditions"][0]["name"]]
        return result

    recv_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        recv_sock.setsockopt(SOL_UDP, UDP_GRO, 1)
        recv_sock.bind((LOOPBACK, 0))
        port = recv_sock.getsockname()[1]
        recv_sock.setblocking(False)

        sent_segments, send_errors = _send_traffic(
            sender, port, plain_payloads, gso_blobs, cfg
        )
        sender.close()
        result["sent_segments"] = sent_segments
        result["send_errors"] = send_errors

        records: list[ReadRecord] = []
        quiet_s = DRAIN_QUIET_MS / 1000.0
        timeout_s = DRAIN_TIMEOUT_MS / 1000.0
        drain_start = time.perf_counter()
        last_data = drain_start

        while True:
            now = time.perf_counter()
            if now - last_data >= quiet_s:
                break
            if now - drain_start >= timeout_s:
                result["drain_timed_out"] = True
                break
            ready, _, _ = select.select([recv_sock], [], [], min(0.05, quiet_s))
            if not ready:
                continue
            try:
                data, ancdata, flags, _ = recv_sock.recvmsg(
                    cfg.recv_buf_bytes, cfg.ctrl_buf_bytes
                )
            except BlockingIOError:
                continue
            except OSError as exc:
                result["send_errors"].append(f"recvmsg 失败：{exc}")
                break
            last_data = time.perf_counter()
            records.append(ReadRecord(data=data, ancdata=ancdata, flags=flags))

        stats = process_records(records, manifest, run_id)
        for key in (
            "recv_syscalls", "coalesced_records", "plain_records",
            "truncated_reads", "truncated_payload_reads", "truncated_control_reads",
            "verified_packets", "mismatch_packets", "mismatches",
            "unexpected_packets", "reads", "verified_seqs", "verified_lengths",
            "missing_seqs",
        ):
            result[key] = stats[key]
        elapsed_ms = round((time.perf_counter() - started_at) * 1000, 1)
        result["elapsed_ms"] = elapsed_ms
    finally:
        recv_sock.close()
        try:
            sender.close()
        except OSError:
            pass

    _evaluate(result, cfg)
    return result


def process_records(
    records: list[ReadRecord],
    manifest: list[ManifestEntry],
    run_id: int,
) -> dict:
    """Restore and verify every recvmsg record against the sent manifest.

    Pure function (no sockets) so truncation and mixed-traffic behavior can be
    unit-tested by synthesizing records.  Each fully received packet is
    identified by the sequence number in its own header and then checked
    (sequence + length) against the manifest entry with that number, so skipped
    truncated reads never misalign later packets.

    A truncated read (MSG_TRUNC on the payload or MSG_CTRUNC on control data)
    is booked once and skipped wholesale; verification continues with the
    following records.
    """
    expected_by_seq = {entry.seq: entry for entry in manifest}
    total = len(manifest)
    stats = {
        "recv_syscalls": len(records),
        "coalesced_records": 0,
        "plain_records": 0,
        "truncated_reads": 0,
        "truncated_payload_reads": 0,
        "truncated_control_reads": 0,
        "verified_packets": 0,
        "mismatch_packets": 0,
        "mismatches": [],
        "unexpected_packets": 0,
        "reads": [],
        "verified_seqs": [],
        "verified_lengths": {},
    }
    seen_seqs: set[int] = set()

    for read_idx, record in enumerate(records):
        flags = record.flags
        trunc_payload = bool(flags & socket.MSG_TRUNC)
        trunc_control = bool(flags & socket.MSG_CTRUNC)
        coalesced, gso_size, cmsg_err = parse_gro_cmsg(record.ancdata)

        outcome = _ReadOutcome(
            index=read_idx,
            payload_len=len(record.data),
            flags=flags,
            coalesced=coalesced,
            gso_size=gso_size,
            truncated_payload=trunc_payload,
            truncated_control=trunc_control,
        )

        if trunc_payload or trunc_control:
            # Whole read is untrusted: book it as truncated and verify nothing
            # from it, then keep verifying later, fully received datagrams.
            stats["truncated_reads"] += 1
            if trunc_payload:
                stats["truncated_payload_reads"] += 1
            if trunc_control:
                stats["truncated_control_reads"] += 1
            kinds = []
            if trunc_payload:
                kinds.append("正文被截断(MSG_TRUNC)")
            if trunc_control:
                kinds.append("控制信息被截断(MSG_CTRUNC)")
            outcome.note = "整次读取记为截断，跳过其中全部包：" + "、".join(kinds)
            stats["reads"].append(_outcome_dict(outcome))
            continue

        if cmsg_err is not None:
            stats["mismatch_packets"] += 1
            stats["mismatches"].append(f"第 {read_idx + 1} 次读取：{cmsg_err}")
            outcome.note = cmsg_err
            stats["reads"].append(_outcome_dict(outcome))
            continue

        if coalesced:
            stats["coalesced_records"] += 1
            if gso_size is None:
                outcome.note = "缺少 gso_size，无法还原"
                stats["reads"].append(_outcome_dict(outcome))
                continue
            segments = restore_segments(record.data, gso_size)
        else:
            stats["plain_records"] += 1
            segments = [record.data]

        for seg in segments:
            seq, id_err = identify_packet(seg, run_id)
            if id_err is not None:
                stats["mismatch_packets"] += 1
                stats["mismatches"].append(
                    f"第 {read_idx + 1} 次读取：{id_err}"
                )
                outcome.restored.append({
                    "seq": None, "kind": None,
                    "expected_length": None, "actual_length": len(seg),
                    "ok": False, "detail": id_err,
                })
                continue
            expected = expected_by_seq.get(seq)
            if expected is None:
                stats["unexpected_packets"] += 1
                stats["mismatches"].append(
                    f"第 {read_idx + 1} 次读取：编号 {seq} 不在实发清单内"
                )
                outcome.restored.append({
                    "seq": seq, "kind": None,
                    "expected_length": None, "actual_length": len(seg),
                    "ok": False, "detail": "编号不在实发清单内",
                })
                continue
            ok, detail = verify_packet(seg, expected, run_id)
            if seq in seen_seqs:
                ok = False
                detail = f"编号 {seq} 重复入账"
                stats["mismatches"].append(
                    f"第 {read_idx + 1} 次读取：{detail}"
                )
            row = {
                "seq": expected.seq,
                "kind": expected.kind,
                "expected_length": expected.length,
                "actual_length": len(seg),
                "ok": ok,
                "detail": detail,
            }
            outcome.restored.append(row)
            if ok:
                stats["verified_packets"] += 1
                seen_seqs.add(seq)
                stats["verified_seqs"].append(seq)
                stats["verified_lengths"][str(seq)] = expected.length
            else:
                stats["mismatch_packets"] += 1
                stats["mismatches"].append(
                    f"序号 {expected.seq}（{expected.kind}）核对失败：{detail}"
                )
        stats["reads"].append(_outcome_dict(outcome))

    missing = sorted(expected_by_seq.keys() - seen_seqs)
    stats["missing_seqs"] = missing
    return stats


def _outcome_dict(outcome: _ReadOutcome) -> dict:
    return {
        "read_index": outcome.index,
        "payload_len": outcome.payload_len,
        "flags": outcome.flags,
        "coalesced": outcome.coalesced,
        "gso_size": outcome.gso_size,
        "truncated_payload": outcome.truncated_payload,
        "truncated_control": outcome.truncated_control,
        "restored": outcome.restored,
        "note": outcome.note,
    }


def _evaluate(result: dict, cfg: GroConfig) -> None:
    expected_total = result["manifest_total"]
    checks = [
        {
            "id": "gro_record_seen",
            "name": "确实收到至少一条 UDP_GRO 合并记录",
            "ok": result.get("coalesced_records", 0) >= 1,
            "detail": (
                f"共收到 {result.get('coalesced_records', 0)} 条合并记录（每条由 recvmsg 的 UDP_GRO "
                "控制信息给出 gso_size，按其切分还原逐包）。"
            ),
        },
        {
            "id": "all_manifest_matched",
            "name": "实发清单逐包核对全部吻合（编号与长度）",
            "ok": (
                result.get("verified_packets", 0) == expected_total
                and result.get("mismatch_packets", 0) == 0
                and result.get("unexpected_packets", 0) == 0
                and not result.get("missing_seqs")
                and not result.get("send_errors")
            ),
            "detail": (
                f"清单 {expected_total} 包，已核对 {result.get('verified_packets', 0)} 包，"
                f"不符 {result.get('mismatch_packets', 0)} 包，"
                f"多余 {result.get('unexpected_packets', 0)} 包，"
                f"未核到 {len(result.get('missing_seqs', []))} 包"
                f"（{result.get('missing_seqs', [])[:12]}），"
                f"发送错误 {len(result.get('send_errors', []))} 次。"
            ),
        },
        {
            "id": "no_truncation",
            "name": "没有正文或控制信息截断的读取",
            "ok": result.get("truncated_reads", 0) == 0,
            "detail": (
                f"截断读取 {result.get('truncated_reads', 0)} 次"
                f"（正文截断 {result.get('truncated_payload_reads', 0)} 次、"
                f"控制信息截断 {result.get('truncated_control_reads', 0)} 次）。"
                "出现截断时该次读取整笔跳过、不参与逐包核对。"
            ),
        },
    ]
    result["conditions"] = checks
    result["failing_conditions"] = [c["name"] for c in checks if not c["ok"]]
    passed = all(c["ok"] for c in checks) and not result.get("drain_timed_out")
    result["passed"] = passed
    if passed:
        result["conclusion"] = (
            f"通过：{expected_total} 个编号包（{cfg.plain_count} 普通 + "
            f"{cfg.gso_batch_count} 个 UDP_SEGMENT 批、每批 {cfg.batch_segments} 段、末段 "
            f"{cfg.gso_last_bytes} B）全部逐包核对吻合；{result.get('recv_syscalls', 0)} 次接收系统调用"
            f"中含 {result.get('coalesced_records', 0)} 条 UDP_GRO 合并记录，无截断。"
        )
    else:
        result["conclusion"] = "未通过：" + "；".join(result["failing_conditions"])
        if result.get("drain_timed_out"):
            result["conclusion"] += "；排空超时"


def main() -> None:
    import json
    import sys

    cfg = GroConfig()
    if len(sys.argv) > 1:
        with open(sys.argv[1], "r", encoding="utf-8") as fh:
            cfg = GroConfig(**json.load(fh))
    print(json.dumps(run_selftest(cfg), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
