from __future__ import annotations

import asyncio
import json
import logging
import ssl
import time
from typing import Any, Dict, List, Optional
from urllib import error, request

from .env import getenv
from .policy import Policy

LOG = logging.getLogger("secureshield")

# A controller fronted by a load balancer answers 502/503/504 whenever the
# member picked for our source IP is unhealthy, so a single bad pick should not
# abort startup.
RETRYABLE_STATUS = frozenset({502, 503, 504})


class ControllerClient:
    def __init__(
        self,
        base_url: str,
        *,
        verify_tls: bool = True,
        token: Optional[str] = None,
        cafile: Optional[str] = None,
        retries: int = 3,
        backoff: float = 2.0,
        timeout: float = 30.0,
        budget: float = 45.0,
    ):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.username: Optional[str] = None
        self.device_address: Optional[str] = None
        self.os_type: Any = int(getenv("SECURE_ACCESS_OS_TYPE", "1"))
        self.ip_address: str = getenv("SECURE_ACCESS_IP_ADDRESS", "")
        self.retries = max(1, retries)
        self.backoff = max(0.0, backoff)
        # Per-attempt socket timeout and the wall-clock budget for the whole
        # call including backoff. Without the budget three 30s attempts plus
        # backoff would stall startup for ~96s per endpoint.
        self.timeout = max(1.0, timeout)
        self.budget = max(0.0, budget)
        self.ssl_context = (
            ssl.create_default_context(cafile=cafile) if verify_tls else ssl._create_unverified_context()
        )

    def _remaining(self, started: float) -> Optional[float]:
        """Seconds left in the overall budget, or None when unbounded."""
        if self.budget <= 0:
            return None
        return self.budget - (time.monotonic() - started)

    def _retry_delay(self, started: float, attempt: int) -> Optional[float]:
        """Backoff before the next attempt, or None when the budget is spent."""
        delay = self.backoff * attempt
        remaining = self._remaining(started)
        if remaining is None:
            return delay
        # Keep at least a second for the retry itself, otherwise stop early
        # instead of sleeping past the budget.
        return delay if remaining - delay >= 1.0 else None

    def _http_json(self, method: str, path: str, body: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        data = None if body is None else json.dumps(body).encode("utf-8")
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        started = time.monotonic()
        failure: Optional[str] = None
        for attempt in range(1, self.retries + 1):
            remaining = self._remaining(started)
            if remaining is not None and remaining < 1.0:
                break
            timeout = self.timeout if remaining is None else min(self.timeout, remaining)
            req = request.Request(self.base_url + path, data=data, headers=headers, method=method)
            try:
                with request.urlopen(req, context=self.ssl_context, timeout=timeout) as resp:
                    raw = resp.read().decode("utf-8", errors="replace")
                    return json.loads(raw) if raw else {}
            except error.HTTPError as exc:
                detail = exc.read().decode("utf-8", errors="replace")
                failure = f"HTTP {exc.code} {path}: {detail}"
                if exc.code in RETRYABLE_STATUS and attempt < self.retries:
                    delay = self._retry_delay(started, attempt)
                    if delay is None:
                        break
                    LOG.log(
                        logging.INFO if attempt == 1 else logging.DEBUG,
                        "controller %s %s answered HTTP %s, retrying in %.1fs (%d/%d)",
                        method, path, exc.code, delay, attempt, self.retries,
                    )
                    time.sleep(delay)
                    continue
                raise RuntimeError(failure) from exc
            except error.URLError as exc:
                if is_certificate_error(exc):
                    raise RuntimeError(
                        f"{method} {path} failed: TLS certificate verification failed for "
                        f"{self.base_url}: {exc.reason}. Set \"cafile\" in the config to a CA "
                        "bundle that signs the controller certificate, or \"insecure\": true "
                        "for a lab deployment"
                    ) from exc
                raise RuntimeError(f"{method} {path} failed: {exc}") from exc
        if failure is None:
            raise RuntimeError(f"{method} {path} failed: no time left to attempt the request")
        remaining = self._remaining(started)
        budget_note = "" if remaining is None else f", {self.budget:.0f}s budget exhausted"
        raise RuntimeError(f"{failure} (gave up after {attempt} attempt(s){budget_note})")

    async def login(self, username: str, password: str, device_id: Optional[str] = None) -> Dict[str, Any]:
        device_address = getenv("SECURE_ACCESS_DEVICE_ADDRESS", device_id or "")
        payload = {
            "userName": username,
            "passphrase": password,
            "isUserAgent": True,
            "version": getenv("SECURE_ACCESS_VERSION", "3.4.2"),
            "deviceAddress": device_address,
            "isRegistration": False,
            "os": getenv("SECURE_ACCESS_OS", "Mac"),
        }
        result = await asyncio.to_thread(self._http_json, "POST", "/controller/api/user/login", payload)
        token = find_token(result)
        if token:
            self.token = token
        self.username = username
        self.device_address = device_address
        return result

    async def fetch_policies(self) -> List[Policy]:
        body = {
            "userName": self.username or getenv("SECURE_ACCESS_USERNAME", ""),
            "deviceAddress": self.device_address or getenv("SECURE_ACCESS_DEVICE_ADDRESS", ""),
            "osType": self.os_type,
            "ipAddress": self.ip_address,
        }
        result = await asyncio.to_thread(
            self._http_json,
            "POST",
            "/controller/api/accessPolicy/list/getAccessServiceList",
            body,
        )
        payload = result.get("payload") if isinstance(result, dict) else None
        policies = (payload or {}).get("Policies") or []
        return [Policy.from_api(p) for p in policies if isinstance(p, dict)]

    async def heartbeat(self) -> Dict[str, Any]:
        return await asyncio.to_thread(self._http_json, "GET", "/controller/api/agentHeartbeat/get", None)


def find_token(obj: Any) -> Optional[str]:
    keys = {"token", "accessToken", "access_token", "jwt"}
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in keys and isinstance(v, str) and v:
                return v
            found = find_token(v)
            if found:
                return found
    elif isinstance(obj, list):
        for item in obj:
            found = find_token(item)
            if found:
                return found
    return None


def is_certificate_error(exc: BaseException) -> bool:
    """True when a urllib failure is a TLS trust problem, not a network one.

    Only a real chain-verification failure qualifies: an alert or an EOF during
    the handshake is a protocol or middlebox problem, and pointing those users
    at ``cafile``/``insecure`` would send them the wrong way.
    """
    reason = getattr(exc, "reason", None)
    if isinstance(reason, ssl.SSLCertVerificationError):
        return True
    text = str(reason or exc)
    return "CERTIFICATE_VERIFY_FAILED" in text or "certificate verify failed" in text
