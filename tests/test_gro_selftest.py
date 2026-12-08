"""Unit tests for the UDP_GRO self-test helpers and receive-accounting logic.

The sandbox CI may lack a working UDP_SEGMENT path, so the truncation and
mixed-traffic behaviors are exercised by synthesizing recvmsg records and
feeding them to the pure process_records() function.  A live probe is still
included and simply reports skipped when the kernel path is unavailable.
"""
from __future__ import annotations

import socket
import struct

import pytest

import gro_selftest as gro


def _packet(run_id: int, seq: int, size: int) -> bytes:
    return gro.HEADER.pack(run_id, seq, gro.MAGIC) + bytes(size - gro.HEADER.size)


def _gro_cmsg(gso_size: int) -> tuple[int, int, bytes]:
    return (gro.SOL_UDP, gro.UDP_GRO, struct.pack("I", gso_size))


def test_config_validation_rejects_bad_limits():
    with pytest.raises(ValueError):
        gro.GroConfig(recv_buf_bytes=65536).validate()
    with pytest.raises(ValueError):
        gro.GroConfig(ctrl_buf_bytes=-1).validate()
    with pytest.raises(ValueError):
        gro.GroConfig(gso_last_bytes=400).validate()  # must be shorter than full seg
    with pytest.raises(ValueError):
        gro.GroConfig(gso_segments=1).validate()


def test_build_manifest_interleaves_plain_and_gso_with_short_tail():
    cfg = gro.GroConfig(
        plain_count=5, gso_batch_count=2, gso_segments=3,
        gso_seg_bytes=200, gso_last_bytes=80,
    )
    run_id = 1234
    manifest, plains, blobs = gro.build_manifest(cfg, run_id)
    # 2 batches x (3 full + 1 short) + 5 plain = 13
    assert len(manifest) == 2 * 4 + 5
    assert [e.seq for e in manifest] == list(range(1, 14))
    # batch 1 occupies the first 4 seqs and ends with the short segment
    batch1 = [e for e in manifest if e.batch == 1]
    assert [e.length for e in batch1] == [200, 200, 200, 80]
    assert batch1[-1].segment == 4 and batch1[-1].length == cfg.gso_last_bytes
    # blob bytes match: 3*200 + 80
    assert len(blobs[0]) == 3 * 200 + 80
    # plain packets use the auto-derived distinct size
    assert all(e.length == cfg.plain_size for e in manifest if e.kind == "plain")
    assert cfg.plain_size == 200 - 60
    assert len(plains) == 5
    # every packet header carries its seq and the run id
    for entry, payload in zip([e for e in manifest if e.kind == "plain"], plains):
        assert len(payload) == entry.length
        _, seq, magic = gro.HEADER.unpack_from(payload)
        assert (seq, magic) == (entry.seq, gro.MAGIC)


def test_parse_gro_cmsg_variants():
    coalesced, gso, err = gro.parse_gro_cmsg([_gro_cmsg(400)])
    assert coalesced and gso == 400 and err is None
    assert gro.parse_gro_cmsg([]) == (False, None, None)
    # malformed cmsg body: presence is reported but the value is unusable
    coalesced, gso, err = gro.parse_gro_cmsg([(gro.SOL_UDP, gro.UDP_GRO, b"\x01\x02")])
    assert coalesced is False and gso is None and "长度异常" in err
    # zero gso_size
    coalesced, gso, err = gro.parse_gro_cmsg([_gro_cmsg(0)])
    assert coalesced and gso is None and "非法" in err


def test_restore_segments_uses_short_remainder_as_tail():
    data = b"a" * 400 + b"b" * 400 + b"c" * 120
    segs = gro.restore_segments(data, 400)
    assert [len(s) for s in segs] == [400, 400, 120]
    assert segs[2] == b"c" * 120


def test_verify_packet_checks_seq_length_magic_and_run():
    cfg = gro.GroConfig()
    good = _packet(7, 9, cfg.gso_seg_bytes)
    expected = gro.ManifestEntry(seq=9, length=cfg.gso_seg_bytes, kind="gso")
    assert gro.verify_packet(good, expected, 7) == (True, "ok")
    # wrong length
    bad_len = _packet(7, 9, 100)
    ok, detail = gro.verify_packet(bad_len, expected, 7)
    assert not ok and "长度" in detail
    # wrong seq
    bad_seq = _packet(7, 10, cfg.gso_seg_bytes)
    ok, detail = gro.verify_packet(bad_seq, expected, 7)
    assert not ok and "编号" in detail
    # wrong run id
    ok, detail = gro.verify_packet(_packet(8, 9, cfg.gso_seg_bytes), expected, 7)
    assert not ok and "运行编号" in detail


def _make_manifest(cfg: gro.GroConfig, run_id: int) -> list[gro.ManifestEntry]:
    manifest, _, _ = gro.build_manifest(cfg, run_id)
    return manifest


def test_process_records_mixed_traffic_full_match():
    """Plain records and coalesced GRO records, including the short tail, all match."""
    cfg = gro.GroConfig(
        plain_count=4, gso_batch_count=2, gso_segments=3,
        gso_seg_bytes=120, gso_last_bytes=60,
    )
    run_id = 99
    manifest = _make_manifest(cfg, run_id)
    by_seq = {e.seq: e for e in manifest}

    def pkt(seq: int) -> bytes:
        e = by_seq[seq]
        return _packet(run_id, seq, e.length)

    records = []
    # Simulate kernel delivery in manifest order: batch1 coalesced, 2 plain,
    # batch2 coalesced, 2 plain.
    records.append(gro.ReadRecord(
        data=b"".join(pkt(s) for s in range(1, 5)),
        ancdata=[_gro_cmsg(120)], flags=0,
    ))
    records.append(gro.ReadRecord(data=pkt(5), ancdata=[], flags=0))
    records.append(gro.ReadRecord(data=pkt(6), ancdata=[], flags=0))
    records.append(gro.ReadRecord(
        data=b"".join(pkt(s) for s in range(7, 11)),
        ancdata=[_gro_cmsg(120)], flags=0,
    ))
    records.append(gro.ReadRecord(data=pkt(11), ancdata=[], flags=0))
    records.append(gro.ReadRecord(data=pkt(12), ancdata=[], flags=0))

    stats = gro.process_records(records, manifest, run_id)
    assert stats["recv_syscalls"] == 6
    assert stats["coalesced_records"] == 2
    assert stats["plain_records"] == 4
    assert stats["truncated_reads"] == 0
    assert stats["verified_packets"] == len(manifest)
    assert stats["mismatch_packets"] == 0
    assert stats["verified_seqs"] == [e.seq for e in manifest]
    # short tails were restored with their real length
    assert stats["verified_lengths"]["4"] == 60
    assert stats["verified_lengths"]["10"] == 60


def test_truncated_read_is_skipped_and_later_packets_keep_verifying():
    cfg = gro.GroConfig(
        plain_count=2, gso_batch_count=1, gso_segments=2,
        gso_seg_bytes=120, gso_last_bytes=60,
    )
    run_id = 55
    manifest = _make_manifest(cfg, run_id)
    by_seq = {e.seq: e for e in manifest}
    # manifest order: seq1..3 GSO batch (120,120,60), then plain seq4, seq5.

    def pkt(seq: int) -> bytes:
        e = by_seq[seq]
        return _packet(run_id, seq, e.length)

    records = [
        # read 0: payload truncation (only a prefix of the coalesced blob fits)
        gro.ReadRecord(
            data=pkt(1)[:80],
            ancdata=[_gro_cmsg(120)],
            flags=socket.MSG_TRUNC,
        ),
        # read 1: control truncation on the re-sent full batch (cmsg space 0)
        gro.ReadRecord(
            data=b"".join(pkt(s) for s in range(1, 4)),
            ancdata=[],
            flags=socket.MSG_CTRUNC,
        ),
        # read 2: the same batch eventually delivered intact -> verified by seq
        gro.ReadRecord(
            data=b"".join(pkt(s) for s in range(1, 4)),
            ancdata=[_gro_cmsg(120)], flags=0,
        ),
        # reads 3-4: later fully received plain packets keep being checked
        gro.ReadRecord(data=pkt(4), ancdata=[], flags=0),
        gro.ReadRecord(data=pkt(5), ancdata=[], flags=0),
    ]
    stats = gro.process_records(records, manifest, run_id)
    assert stats["truncated_reads"] == 2
    assert stats["truncated_payload_reads"] == 1
    assert stats["truncated_control_reads"] == 1
    # nothing from the truncated reads was booked as verified or as a mismatch
    assert stats["verified_packets"] == 5
    assert stats["mismatch_packets"] == 0
    assert stats["missing_seqs"] == []
    assert stats["coalesced_records"] == 1 and stats["plain_records"] == 2
    assert "截断" in stats["reads"][0]["note"] and stats["reads"][0]["restored"] == []
    assert stats["reads"][1]["restored"] == []


def test_truncated_reads_leave_missing_seqs_and_fail_gate():
    """When truncated reads truly lose packets, the manifest gap is reported."""
    cfg = gro.GroConfig(
        plain_count=1, gso_batch_count=1, gso_segments=2,
        gso_seg_bytes=120, gso_last_bytes=60,
    )
    run_id = 8
    manifest = _make_manifest(cfg, run_id)
    by_seq = {e.seq: e for e in manifest}
    records = [
        # whole GSO batch (seq1..3) truncated, never re-delivered
        gro.ReadRecord(data=b"\0" * 64, ancdata=[], flags=socket.MSG_TRUNC),
        # plain seq4 delivered fine
        gro.ReadRecord(data=_packet(run_id, 4, by_seq[4].length), ancdata=[], flags=0),
    ]
    stats = gro.process_records(records, manifest, run_id)
    assert stats["truncated_reads"] == 1
    assert stats["verified_packets"] == 1
    assert stats["verified_seqs"] == [4]
    assert stats["missing_seqs"] == [1, 2, 3]
    result = {"manifest_total": len(manifest), **stats, "send_errors": [],
              "drain_timed_out": False}
    gro._evaluate(result, cfg)
    assert result["passed"] is False
    assert any("逐包核对全部吻合" in c["name"] and not c["ok"]
               for c in result["conditions"])


def test_wrong_seq_is_booked_as_mismatch():
    cfg = gro.GroConfig(plain_count=1, gso_batch_count=1, gso_segments=2,
                        gso_seg_bytes=100, gso_last_bytes=50)
    run_id = 7
    manifest = _make_manifest(cfg, run_id)
    # Plain record (no GRO cmsg) carrying a 50-byte packet whose header says
    # seq 1; manifest seq 1 is a 100-byte GSO segment -> length mismatch.
    bad = _packet(run_id, 1, cfg.gso_last_bytes)
    records = [gro.ReadRecord(data=bad, ancdata=[], flags=0)]
    stats = gro.process_records(records, manifest, run_id)
    assert stats["mismatch_packets"] == 1
    assert stats["verified_packets"] == 0
    assert "序号 1（gso）核对失败：长度 50 与实发 100 不符" in stats["mismatches"][0]
    assert stats["missing_seqs"] == [1, 2, 3, 4]


def test_unknown_seq_and_bad_magic_are_booked():
    cfg = gro.GroConfig(plain_count=1, gso_batch_count=1, gso_segments=2,
                        gso_seg_bytes=100, gso_last_bytes=50)
    run_id = 7
    manifest = _make_manifest(cfg, run_id)
    # seq outside the manifest entirely
    foreign = _packet(run_id, 999, 100)
    stats = gro.process_records(
        [gro.ReadRecord(data=foreign, ancdata=[_gro_cmsg(100)], flags=0)],
        manifest, run_id,
    )
    assert stats["unexpected_packets"] == 1
    assert "编号 999 不在实发清单内" in stats["mismatches"][0]
    # corrupted magic
    corrupted = gro.HEADER.pack(run_id, 1, 0xDEADBEEF) + bytes(100 - gro.HEADER.size)
    stats2 = gro.process_records(
        [gro.ReadRecord(data=corrupted, ancdata=[], flags=0)],
        manifest, run_id,
    )
    assert stats2["mismatch_packets"] == 1 and "magic" in stats2["mismatches"][0]


def test_evaluate_gate_requires_coalesced_record_and_full_manifest():
    cfg = gro.GroConfig()
    base = {
        "manifest_total": 10, "verified_packets": 10, "mismatch_packets": 0,
        "unexpected_packets": 0, "send_errors": [], "truncated_reads": 0,
        "truncated_payload_reads": 0, "truncated_control_reads": 0,
        "coalesced_records": 1, "drain_timed_out": False,
    }
    gro._evaluate(base, cfg)
    assert base["passed"] is True
    # no coalesced record -> fail even if everything else matches
    no_gro = dict(base, coalesced_records=0)
    gro._evaluate(no_gro, cfg)
    assert no_gro["passed"] is False
    assert "合并记录" in no_gro["failing_conditions"][0]
    # one truncated read -> fail
    trunc = dict(base, truncated_reads=1, truncated_payload_reads=1)
    gro._evaluate(trunc, cfg)
    assert trunc["passed"] is False
    # one mismatch -> fail
    mismatch = dict(base, verified_packets=9, mismatch_packets=1)
    gro._evaluate(mismatch, cfg)
    assert mismatch["passed"] is False


def test_probe_support_reports_kernel_capability():
    info = gro.probe_support()
    assert set(info) >= {"supported", "gro_setsockopt_ok", "gso_send_ok",
                         "gro_note", "gso_note"}
    # UDP_GRO setsockopt is accepted on any kernel that defines the option;
    # GSO send may be blocked by restricted device features (sandbox).
    assert isinstance(info["supported"], bool)


@pytest.mark.skipif(
    not gro.probe_support()["supported"],
    reason="UDP_SEGMENT/GRO datapath unavailable in this environment",
)
def test_live_selftest_passes_on_supported_kernel():
    cfg = gro.GroConfig(
        plain_count=6, gso_batch_count=3, gso_segments=4,
        gso_seg_bytes=300, gso_last_bytes=120,
        recv_buf_bytes=60000, ctrl_buf_bytes=256,
    )
    result = gro.run_selftest(cfg)
    assert result["supported"] is True
    assert result["passed"] is True, result["conclusion"]
    assert result["coalesced_records"] >= 1
    # fewer syscalls than packets thanks to coalescing
    assert result["recv_syscalls"] < result["manifest_total"]
    assert result["verified_packets"] == result["manifest_total"]
    assert result["truncated_reads"] == 0


@pytest.mark.skipif(
    not gro.probe_support()["supported"],
    reason="UDP_SEGMENT/GRO datapath unavailable in this environment",
)
def test_live_selftest_body_truncation_is_booked_then_drain_continues():
    cfg = gro.GroConfig(
        plain_count=4, gso_batch_count=2, gso_segments=3,
        gso_seg_bytes=400, gso_last_bytes=180,
        recv_buf_bytes=120,           # smaller than one full segment -> MSG_TRUNC
        ctrl_buf_bytes=256,
    )
    result = gro.run_selftest(cfg)
    assert result["truncated_payload_reads"] >= 1
    # the run must not pass while truncation happened
    assert result["passed"] is False
    # truncated reads never feed verification
    for read in result["reads"]:
        if read["truncated_payload"] or read["truncated_control"]:
            assert read["restored"] == []


@pytest.mark.skipif(
    not gro.probe_support()["supported"],
    reason="UDP_SEGMENT/GRO datapath unavailable in this environment",
)
def test_live_selftest_control_truncation_via_zero_ctrl_buffer():
    cfg = gro.GroConfig(
        plain_count=2, gso_batch_count=1, gso_segments=3,
        gso_seg_bytes=300, gso_last_bytes=140,
        recv_buf_bytes=60000, ctrl_buf_bytes=0,   # no cmsg space -> MSG_CTRUNC
    )
    result = gro.run_selftest(cfg)
    assert result["truncated_control_reads"] >= 1
    assert result["passed"] is False
