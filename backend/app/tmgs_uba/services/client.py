"""Calls from the console backend to the TMGS UBA service (TMGS_UBA_URL, shared key TMGS_UBA_KEY).

An upstream 401/403 must never surface as ours: the console treats a 401 from its own API as the session ending.
404/409/422 pass through (they describe the request); anything else is a 502 with a reason."""

import os
from typing import Optional
from typing import Tuple

import httpx
from fastapi import HTTPException

TIMEOUT = httpx.Timeout(20.0, connect=5.0)
PASS_THROUGH = {404, 409, 422}


async def call_uba(method: str, path: str, params: Optional[dict] = None, json: Optional[dict] = None) -> Tuple[int, dict]:
    url, key = os.environ.get("TMGS_UBA_URL", "").rstrip("/"), os.environ.get("TMGS_UBA_KEY", "")
    if not url or not key:
        raise HTTPException(status_code=502, detail={"reason": "not_configured", "message": "UBA chưa được cấu hình"})
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            r = await client.request(method, url + path, params=params, json=json, headers={"X-TMGS-UBA-Key": key})
    except httpx.HTTPError:
        raise HTTPException(status_code=502, detail={"reason": "unreachable", "message": "Không kết nối được dịch vụ UBA"})
    try:
        body = r.json()
    except ValueError:
        body = {}
    return r.status_code, body


def unwrap(status: int, body: dict) -> dict:
    if 200 <= status < 300:
        return body
    if status in PASS_THROUGH:
        raise HTTPException(status_code=status, detail=body.get("detail", "Request rejected"))
    reason = "key_rejected" if status in (401, 403) else "upstream_error"
    raise HTTPException(status_code=502, detail={"reason": reason, "message": f"Dịch vụ UBA trả lỗi {status}"})
