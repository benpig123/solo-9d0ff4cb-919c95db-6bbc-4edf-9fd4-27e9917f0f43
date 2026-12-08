"""End-to-end checks of the web layer (no browser needed)."""
from __future__ import annotations

import app as webapp
import gro_selftest


def test_index_renders_form_and_buffer_hint():
    client = webapp.app.test_client()
    resp = client.get("/")
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert "开始实测" in body
    assert "漏发序号" in body
    assert "接收停读时长" in body
    assert "rmem_max" in body


def test_index_renders_gro_panel_and_support_probe():
    client = webapp.app.test_client()
    body = client.get("/").get_data(as_text=True)
    assert "UDP_GRO 合并接收自检" in body
    assert "单次接收正文缓冲上限" in body
    assert "UDP_SEGMENT" in body
    assert "/api/gro/run" in body


def test_gro_support_endpoint_reports_capability():
    client = webapp.app.test_client()
    resp = client.get("/api/gro/support")
    assert resp.status_code == 200
    data = resp.get_json()
    assert isinstance(data["supported"], bool)
    assert "gro_setsockopt_ok" in data and "gso_send_ok" in data


def test_gro_run_validates_payload_buffer_range():
    client = webapp.app.test_client()
    resp = client.post("/api/gro/run", json={"gro_recv_buf_bytes": 70000})
    assert resp.status_code == 400
    assert "正文缓冲" in resp.get_json()["error"]


def test_gro_run_returns_structured_result():
    client = webapp.app.test_client()
    resp = client.post("/api/gro/run", json={
        "gro_plain_count": 3,
        "gro_batch_count": 2,
        "gro_segments": 3,
        "gro_seg_bytes": 300,
        "gro_last_bytes": 120,
        "gro_recv_buf_bytes": 60000,
        "gro_ctrl_buf_bytes": 256,
    })
    assert resp.status_code == 200
    data = resp.get_json()
    # Manifest is always built even when the kernel path is unsupported.
    assert data["manifest_total"] == 3 + 2 * 4
    assert {"recv_syscalls", "coalesced_records", "truncated_reads",
            "verified_packets", "verified_seqs", "reads", "passed",
            "conclusion", "conditions"} <= set(data)
    if gro_selftest.probe_support()["supported"]:
        assert data["supported"] is True
        assert data["passed"] is True
        assert data["coalesced_records"] >= 1
        assert data["verified_packets"] == data["manifest_total"]
    else:
        assert data["supported"] is False
        assert data["started"] is False
        assert "无法实测" in data["conclusion"] or "不支持" in data["conclusion"]


def test_api_run_small_config_returns_two_tiers():
    client = webapp.app.test_client()
    resp = client.post(
        "/api/run",
        json={
            "packet_count": 200,
            "skip_spec": "20, 150-152",
            "pause_ms": 150,
            "payload_bytes": 256,
            "small_request": 65536,
            "large_request": 262144,
        },
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["config"]["skipped_count"] == 4
    assert len(data["tiers"]) == 2
    assert {t["label"] for t in data["tiers"]} == {"小缓冲档", "大缓冲档"}
    for tier in data["tiers"]:
        assert tier["sent"] == 196
        assert tier["balance"] == tier["kernel_drops"]
    assert isinstance(data["report_drop_delta"], bool)
    assert data["drop_delta"] == (
        data["tiers"][0]["kernel_drops"] - data["tiers"][1]["kernel_drops"]
        if data["report_drop_delta"] else None
    )


def test_api_rejects_out_of_range_skip():
    client = webapp.app.test_client()
    resp = client.post("/api/run", json={"packet_count": 50, "skip_spec": "999"})
    assert resp.status_code == 400
    assert "超出包数" in resp.get_json()["error"]
