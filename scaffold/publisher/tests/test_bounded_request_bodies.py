"""Tests for VAL-SCF-007: streaming bounded request body reads across publisher endpoints."""
from __future__ import annotations

import asyncio
import json

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from scaffold.publisher import app as app_mod
from scaffold.publisher import mechanism_intake, tee_gpu, v2_lean_ingress


def _make_chunked_request(
    chunks: list[bytes],
    *,
    headers: list[tuple[bytes, bytes]] | None = None,
    path: str = "/test",
    method: str = "POST",
) -> tuple[Request, dict[str, int]]:
    """Build a Starlette Request backed by a chunk generator (no Content-Length)
    that counts how many chunks were actually pulled from the wire."""
    pulled = {"count": 0}
    idx = 0

    async def receive():
        nonlocal idx
        if idx < len(chunks):
            body = chunks[idx]
            idx += 1
            pulled["count"] += 1
            return {"type": "http.request", "body": body, "more_body": idx < len(chunks)}
        return {"type": "http.request", "body": b"", "more_body": False}

    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": headers or [(b"transfer-encoding", b"chunked")],
        "client": ("127.0.0.1", 50000),
        "server": ("testserver", 80),
    }
    return Request(scope, receive), pulled


def test_read_bounded_body_aborts_chunked_stream_early_and_preserves_valid_body():
    async def run():
        # Positive control: chunked body under cap succeeds cleanly
        req_ok, pulled_ok = _make_chunked_request([b'{"a":', b'1}'])
        data = await app_mod._read_bounded_body(  # noqa: SLF001
            req_ok, 16, too_large_detail="submit_bitset_body_too_large"
        )
        assert data == b'{"a":1}'
        assert pulled_ok["count"] == 2

        # Negative control: 100 chunks of 512 bytes with cap=1024 aborts after <=3 chunks
        req_big, pulled_big = _make_chunked_request([b"x" * 512 for _ in range(100)])
        with pytest.raises(HTTPException) as exc:
            await app_mod._read_bounded_body(  # noqa: SLF001
                req_big, 1024, too_large_detail="submit_bitset_body_too_large"
            )
        assert exc.value.status_code == 413
        assert exc.value.detail == "submit_bitset_body_too_large"
        assert pulled_big["count"] <= 3

        # Declared oversized Content-Length fails before pulling ANY chunk
        req_cl, pulled_cl = _make_chunked_request(
            [b"x" * 100],
            headers=[(b"content-length", b"999999")],
        )
        with pytest.raises(HTTPException) as exc_cl:
            await app_mod._read_bounded_body(  # noqa: SLF001
                req_cl, 1024, too_large_detail="submit_bitset_body_too_large"
            )
        assert exc_cl.value.status_code == 413
        assert pulled_cl["count"] == 0

        # Malformed non-numeric Content-Length rejected with exact detail when requested
        req_bad_cl, _ = _make_chunked_request(
            [b"{}"],
            headers=[(b"content-length", b"not-a-number")],
        )
        with pytest.raises(HTTPException) as exc_bad:
            await app_mod._read_bounded_body(  # noqa: SLF001
                req_bad_cl,
                1024,
                invalid_cl_detail="invalid_content_length",
                reject_invalid_cl=True,
            )
        assert exc_bad.value.status_code == 400
        assert exc_bad.value.detail == "invalid_content_length"

    asyncio.run(run())


def test_tee_gpu_json_body_aborts_oversized_chunked_stream_and_keeps_normal_json(monkeypatch):
    monkeypatch.setenv("CATHEDRAL_TEE_GPU_MAX_BODY_BYTES", "1024")

    async def run():
        # Positive control: valid JSON object under cap
        req_ok, _ = _make_chunked_request([json.dumps({"node": "n1"}).encode("utf-8")])
        assert await tee_gpu._json_body(req_ok) == {"node": "n1"}  # noqa: SLF001

        # Positive control: empty optional body returns {}
        req_empty, _ = _make_chunked_request([b""])
        assert await tee_gpu._optional_json_body(req_empty) == {}  # noqa: SLF001

        # Negative control: chunked stream over cap aborts early with 413
        req_big, pulled = _make_chunked_request([b"A" * 512 for _ in range(50)])
        with pytest.raises(HTTPException) as exc:
            await tee_gpu._json_body(req_big)  # noqa: SLF001
        assert exc.value.status_code == 413
        assert exc.value.detail == "request_body_too_large"
        assert pulled["count"] <= 3

        # Optional JSON body also enforces cap (never swallows 413 as {})
        req_big2, pulled2 = _make_chunked_request([b"B" * 512 for _ in range(50)])
        with pytest.raises(HTTPException) as exc2:
            await tee_gpu._optional_json_body(req_big2)  # noqa: SLF001
        assert exc2.value.status_code == 413
        assert pulled2["count"] <= 3

    asyncio.run(run())


def test_mechanism_intake_aborts_chunked_body_mid_stream(monkeypatch):
    monkeypatch.setenv("CATHEDRAL_MECHANISM_INTAKE_ENABLED", "1")
    monkeypatch.setenv("CATHEDRAL_MECHANISM_INTAKE_MAX_BODY_BYTES", "1024")

    class DummyStore:
        pass

    class DummyVerifier:
        pass

    async def run():
        req_big, pulled = _make_chunked_request([b"Z" * 512 for _ in range(50)])
        with pytest.raises(HTTPException) as exc:
            await mechanism_intake.post_scores(
                mechanism_id="mech-1",
                request=req_big,
                x_cathedral_hotkey="hk",
                x_cathedral_signature="sig",
                store=DummyStore(),
                verifier=DummyVerifier(),
            )
        assert exc.value.status_code == 413
        assert exc.value.detail == "score_post_body_too_large"
        assert pulled["count"] <= 3

    asyncio.run(run())


def test_v2_lean_ingress_aborts_chunked_bitset_mid_stream(tmp_path):
    store = v2_lean_ingress.LeanIngressStore(str(tmp_path / "lean.sqlite"))
    ingress_app = v2_lean_ingress.build_ingress_app(
        store=store,
        submit_token_secret="test-secret",
        max_body_bytes=1024,
    )
    endpoint = None
    for route in ingress_app.routes:
        if getattr(route, "path", None) == "/v2/agents/submit-bitset":
            endpoint = route.endpoint
            break
    assert endpoint is not None

    async def run():
        req_big, pulled = _make_chunked_request(
            [b"Q" * 512 for _ in range(50)],
            path="/v2/agents/submit-bitset",
        )
        with pytest.raises(HTTPException) as exc:
            await endpoint(
                request=req_big,
                x_cathedral_hotkey="hk",
                x_cathedral_signature="sig",
                x_cathedral_submitted_at="2026-12-07T00:00:00Z",
            )
        assert exc.value.status_code == 413
        assert exc.value.detail == "submit_bitset_body_too_large"
        assert pulled["count"] <= 3

    asyncio.run(run())


def test_new_caps_default_off_read_whole_body(monkeypatch):
    """Routes that had no cap on main keep no cap unless an operator sets one."""
    monkeypatch.delenv("CATHEDRAL_TEE_GPU_MAX_BODY_BYTES", raising=False)
    big = {"evidence": "E" * (3 * 1024 * 1024)}
    raw = json.dumps(big).encode("utf-8")

    async def run():
        req, _ = _make_chunked_request([raw[i:i + 65536] for i in range(0, len(raw), 65536)])
        assert await tee_gpu._json_body(req) == big  # noqa: SLF001
        req2, _ = _make_chunked_request([raw])
        assert await app_mod._read_body_capped(req2, 0, "attest_body_too_large") == raw  # noqa: SLF001
        req3, pulled3 = _make_chunked_request([b"x" * 512 for _ in range(50)])
        with pytest.raises(HTTPException) as exc:
            await app_mod._read_body_capped(req3, 1024, "manifest_body_too_large")  # noqa: SLF001
        assert exc.value.status_code == 413
        assert exc.value.detail == "manifest_body_too_large"
        assert pulled3["count"] <= 3

    asyncio.run(run())


def _shadow_app(tmp_path, monkeypatch, max_solution: int):
    from scaffold.publisher.tests import test_solution_manifest_v2 as m

    m._build(  # noqa: SLF001
        tmp_path, monkeypatch, enabled=True, role="all", separate_v2=True, shadow_v1=True)
    # Rebuild with the solution cap under test (env is read at build time).
    monkeypatch.setenv("CATHEDRAL_V2_SHADOW_V1_MAX_SOLUTION_BYTES", str(max_solution))
    app = app_mod.build_app(
        database_path=str(tmp_path / "pub2.sqlite"), signing_key_hex=m.SIGNING_KEY_HEX)
    return app, m


def test_shadow_v1_urlencoded_solution_at_cap_is_not_refused_by_body_cap(tmp_path, monkeypatch):
    """A solution at the solution cap, url-encoded (newlines become %0A), must pass the body cap."""
    from fastapi.testclient import TestClient

    app, m = _shadow_app(tmp_path, monkeypatch, 200_000)
    # 200,000-byte solution, mostly newlines: about 600 KB once url-encoded,
    # far over 200,000 + 64 KiB but under 3 x 200,000 + 64 KiB.
    solution = "s SATISFIABLE\n" + "\n" * (200_000 - len("s SATISFIABLE\n"))
    assert len(solution.encode("utf-8")) == 200_000
    kp = m._keypair("//ShadowCap")  # noqa: SLF001
    body = {
        "card_id": m._FAMILY,  # noqa: SLF001
        "challenge_id": "pm-t1-e1-shadow",
        "dimacs_solution": solution,
        "submitted_at": m._now_iso(),  # noqa: SLF001
    }
    r = TestClient(app).post(
        "/v2/shadow/v1/agents/submit",
        data=body,
        headers=m._v1_submit_headers(  # noqa: SLF001
            kp, challenge_id=body["challenge_id"], solution=solution,
            submitted_at=body["submitted_at"]),
    )
    assert r.status_code != 413, r.text
    assert r.json().get("detail") != "invalid_v1_submit_form", r.text


def test_shadow_v1_oversized_chunked_body_is_refused_with_same_detail(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    app, m = _shadow_app(tmp_path, monkeypatch, 1_000_000)
    kp = m._keypair("//ShadowBig")  # noqa: SLF001

    def gen():
        for _ in range(200):
            yield b"a" * 65536  # 12.5 MiB total, over 3 x 1,000,000 + 64 KiB (and over Starlette limits)

    r = TestClient(app).post(
        "/v2/shadow/v1/agents/submit",
        content=gen(),
        headers={
            **m._v1_submit_headers(  # noqa: SLF001
                kp, challenge_id="pm-t1-e1-shadow", solution="x", submitted_at=m._now_iso()),
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )
    assert r.status_code == 413
    assert r.json()["detail"] == "solution_too_large"
