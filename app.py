"""Small web UI around udp_probe.run_measurement and gro_selftest."""
from __future__ import annotations

import dataclasses

from flask import Flask, jsonify, render_template, request

import gro_selftest
import udp_probe

app = Flask(__name__)
app.json.ensure_ascii = False

DEFAULTS = udp_probe.ProbeConfig()
GRO_DEFAULTS = gro_selftest.GroConfig()


def _config_from_request(payload: dict) -> udp_probe.ProbeConfig:
    def pick(key: str, default: int) -> int:
        raw = payload.get(key, default)
        if isinstance(raw, bool) or raw is None:
            return default
        if isinstance(raw, int):
            return raw
        text = str(raw).strip()
        if text == "":
            return default
        if not text.lstrip("+-").isdigit():
            raise ValueError(f"{key} 必须是整数")
        return int(text)

    cfg = udp_probe.ProbeConfig(
        packet_count=pick("packet_count", DEFAULTS.packet_count),
        skip_spec=str(payload.get("skip_spec", DEFAULTS.skip_spec)),
        pause_ms=pick("pause_ms", DEFAULTS.pause_ms),
        drain_quiet_ms=pick("drain_quiet_ms", DEFAULTS.drain_quiet_ms),
        drain_timeout_ms=pick("drain_timeout_ms", DEFAULTS.drain_timeout_ms),
        small_request=pick("small_request", DEFAULTS.small_request),
        large_request=pick("large_request", DEFAULTS.large_request),
        payload_bytes=pick("payload_bytes", DEFAULTS.payload_bytes),
    )
    return cfg.validate()


def _gro_config_from_request(payload: dict) -> gro_selftest.GroConfig:
    def pick(key: str, default: int) -> int:
        raw = payload.get(key, default)
        if isinstance(raw, bool) or raw is None:
            return default
        if isinstance(raw, int):
            return raw
        text = str(raw).strip()
        if text == "":
            return default
        if not text.lstrip("+-").isdigit():
            raise ValueError(f"{key} 必须是整数")
        return int(text)

    cfg = gro_selftest.GroConfig(
        plain_count=pick("gro_plain_count", GRO_DEFAULTS.plain_count),
        gso_batch_count=pick("gro_batch_count", GRO_DEFAULTS.gso_batch_count),
        gso_segments=pick("gro_segments", GRO_DEFAULTS.gso_segments),
        gso_seg_bytes=pick("gro_seg_bytes", GRO_DEFAULTS.gso_seg_bytes),
        gso_last_bytes=pick("gro_last_bytes", GRO_DEFAULTS.gso_last_bytes),
        recv_buf_bytes=pick("gro_recv_buf_bytes", GRO_DEFAULTS.recv_buf_bytes),
        ctrl_buf_bytes=pick("gro_ctrl_buf_bytes", GRO_DEFAULTS.ctrl_buf_bytes),
    )
    return cfg.validate()


@app.get("/")
def index():
    return render_template(
        "index.html",
        defaults=dataclasses.asdict(DEFAULTS),
        gro_defaults=dataclasses.asdict(GRO_DEFAULTS),
        rmem_max=udp_probe.read_sysctl("net.core.rmem_max"),
        gro_support=gro_selftest.probe_support(),
    )


@app.post("/api/run")
def api_run():
    payload = request.get_json(silent=True) or request.form.to_dict()
    try:
        cfg = _config_from_request(payload)
        result = udp_probe.run_measurement(cfg)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify(result)


@app.post("/api/gro/run")
def api_gro_run():
    payload = request.get_json(silent=True) or request.form.to_dict()
    try:
        cfg = _gro_config_from_request(payload)
        result = gro_selftest.run_selftest(cfg)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify(result)


@app.get("/api/gro/support")
def api_gro_support():
    return jsonify(gro_selftest.probe_support())


@app.get("/healthz")
def healthz():
    return jsonify({"ok": True})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, threaded=True)
