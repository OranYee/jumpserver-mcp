"""JumpServer v5 REST API client with pure-stdlib HTTP Signature (AK/SK) auth."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
from dataclasses import dataclass
from email.utils import formatdate
from typing import Any
from urllib.parse import urlencode, urlparse

import httpx

UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
SUPPORTED_CLI_PROTOCOLS = ("ssh", "winrm")


class JumpServerAPIError(RuntimeError):
    """Raised when a JumpServer REST API request fails."""


@dataclass
class JumpServerConfig:
    url: str
    access_key_id: str = ""
    access_key_secret: str = ""
    token: str = ""
    org_id: str = "00000000-0000-0000-0000-000000000002"
    koko_host: str = ""
    koko_port: int = 2222
    verify_ssl: bool = True
    block_dangerous_commands: bool = True

    @classmethod
    def from_env(cls) -> JumpServerConfig:
        url = os.getenv("JMS_URL", "").strip().rstrip("/")
        if not url:
            raise ValueError("Missing required environment variable: JMS_URL")

        ak_id = os.getenv("JMS_ACCESS_KEY_ID", "").strip()
        ak_secret = os.getenv("JMS_ACCESS_KEY_SECRET", "").strip()
        token = os.getenv("JMS_TOKEN", "").strip()
        if not ((ak_id and ak_secret) or token):
            raise ValueError(
                "Authentication not configured: set JMS_ACCESS_KEY_ID & "
                "JMS_ACCESS_KEY_SECRET (recommended), or JMS_TOKEN."
            )

        parsed = urlparse(url)
        koko_host = os.getenv("JMS_KOKO_HOST", "").strip() or (parsed.hostname or "")
        koko_port = int(os.getenv("JMS_KOKO_PORT", "2222"))
        org_id = os.getenv(
            "JMS_ORG_ID", "00000000-0000-0000-0000-000000000002"
        ).strip()
        verify_ssl = os.getenv("JMS_VERIFY_SSL", "true").strip().lower() not in (
            "0",
            "false",
            "no",
        )
        block_dangerous = os.getenv(
            "JMS_BLOCK_DANGEROUS_COMMANDS", "true"
        ).strip().lower() not in ("0", "false", "no")

        return cls(
            url=url,
            access_key_id=ak_id,
            access_key_secret=ak_secret,
            token=token,
            org_id=org_id,
            koko_host=koko_host,
            koko_port=koko_port,
            verify_ssl=verify_ssl,
            block_dangerous_commands=block_dangerous,
        )


class JumpServerClient:
    """Thin client for JumpServer v5 /api/v1/ endpoints."""

    def __init__(self, config: JumpServerConfig) -> None:
        self.config = config
        self._http = httpx.Client(
            base_url=config.url,
            verify=config.verify_ssl,
            timeout=30.0,
        )

    def close(self) -> None:
        self._http.close()

    def _build_headers(self, method: str, request_target: str) -> dict[str, str]:
        # Always use English RFC 7231 GMT format regardless of OS locale.
        date_str = formatdate(usegmt=True)
        headers: dict[str, str] = {
            "Accept": "application/json",
            "Date": date_str,
        }
        if self.config.org_id:
            headers["X-JMS-ORG"] = self.config.org_id

        if self.config.access_key_id and self.config.access_key_secret:
            string_to_sign = (
                f"(request-target): {method.lower()} {request_target}\n"
                f"accept: application/json\n"
                f"date: {date_str}"
            )
            digest = hmac.new(
                self.config.access_key_secret.encode("utf-8"),
                string_to_sign.encode("utf-8"),
                hashlib.sha256,
            ).digest()
            signature = base64.b64encode(digest).decode("ascii")
            headers["Authorization"] = (
                f'Signature keyId="{self.config.access_key_id}",'
                f'algorithm="hmac-sha256",'
                f'headers="(request-target) accept date",'
                f'signature="{signature}"'
            )
        elif self.config.token:
            token = self.config.token
            if not token.lower().startswith(("bearer ", "token ")):
                token = f"Bearer {token}"
            headers["Authorization"] = token

        return headers

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> Any:
        clean_params = {
            k: v for k, v in (params or {}).items() if v is not None and v != ""
        }
        query = urlencode(clean_params)
        request_target = f"{path}?{query}" if query else path

        headers = self._build_headers(method, request_target)
        if json_body is not None:
            headers["Content-Type"] = "application/json"

        resp = self._http.request(
            method=method.upper(),
            url=request_target,
            headers=headers,
            json=json_body,
        )
        if resp.status_code >= 400:
            raise JumpServerAPIError(
                f"JumpServer API {method.upper()} {path} failed "
                f"[{resp.status_code}]: {resp.text[:500]}"
            )
        if not resp.content:
            return {}
        return resp.json()

    def get_profile(self) -> dict[str, Any]:
        return self._request("GET", "/api/v1/users/profile/")

    def list_nodes(self) -> list[dict[str, Any]]:
        data = self._request("GET", "/api/v1/perms/users/self/nodes/")
        if isinstance(data, dict) and "results" in data:
            return data["results"]
        return data if isinstance(data, list) else []

    def list_assets(
        self,
        *,
        search: str = "",
        node_id: str = "",
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        path = (
            f"/api/v1/perms/users/self/nodes/{node_id}/assets/"
            if node_id
            else "/api/v1/perms/users/self/assets/"
        )
        data = self._request(
            "GET",
            path,
            params={"search": search, "limit": limit, "offset": offset},
        )
        if isinstance(data, list):
            return {"count": len(data), "results": data}
        return data

    def get_asset_detail(self, asset_id: str) -> dict[str, Any]:
        return self._request("GET", f"/api/v1/perms/users/self/assets/{asset_id}/")

    def resolve_asset(self, asset_ref: str) -> dict[str, Any]:
        """Resolve an asset by UUID, exact name, or exact IP/address."""
        ref = asset_ref.strip()
        if UUID_RE.match(ref):
            return self.get_asset_detail(ref)

        data = self.list_assets(search=ref, limit=50)
        results: list[dict[str, Any]] = data.get("results", [])
        if not results:
            raise JumpServerAPIError(f"No permitted asset matched '{asset_ref}'.")

        exact = [
            a
            for a in results
            if ref.lower()
            in (
                str(a.get("id", "")).lower(),
                str(a.get("name", "")).lower(),
                str(a.get("address", "")).lower(),
            )
        ]
        if len(exact) == 1:
            return self.get_asset_detail(exact[0]["id"])
        if len(results) == 1:
            return self.get_asset_detail(results[0]["id"])

        candidates = ", ".join(
            f"{a.get('name')} ({a.get('address')}, id={a.get('id')})"
            for a in (exact or results)[:10]
        )
        raise JumpServerAPIError(
            f"Multiple assets matched '{asset_ref}'. Please specify the exact asset ID: {candidates}"
        )

    @staticmethod
    def get_platform_name(asset_detail: dict[str, Any]) -> str:
        platform = asset_detail.get("platform")
        if isinstance(platform, dict):
            return str(platform.get("name") or "")
        return str(platform or "")

    @staticmethod
    def get_protocol_names(asset_detail: dict[str, Any]) -> list[str]:
        raw = asset_detail.get("permed_protocols") or asset_detail.get("protocols") or []
        names: list[str] = []
        for item in raw:
            name = item.get("name") if isinstance(item, dict) else str(item)
            if name:
                norm = str(name).strip().lower()
                if norm not in names:
                    names.append(norm)
        return names

    @classmethod
    def resolve_protocol(
        cls,
        asset_detail: dict[str, Any],
        requested_protocol: str = "",
        *,
        allowed: tuple[str, ...] = SUPPORTED_CLI_PROTOCOLS,
    ) -> str:
        """Select a supported CLI protocol ('ssh' preferred, fallback to 'winrm')."""
        available = cls.get_protocol_names(asset_detail)
        asset_name = asset_detail.get("name") or asset_detail.get("id")

        if requested_protocol:
            proto = requested_protocol.strip().lower()
            if proto not in allowed:
                raise JumpServerAPIError(
                    f"Protocol '{proto}' is not supported for this operation "
                    f"(supported: {', '.join(allowed)})."
                )
            if available and proto not in available:
                raise JumpServerAPIError(
                    f"Asset '{asset_name}' does not expose protocol '{proto}'. "
                    f"Permitted protocols: {', '.join(available)}."
                )
            return proto

        if not available:
            return allowed[0]

        for candidate in allowed:
            if candidate in available:
                return candidate

        raise JumpServerAPIError(
            f"Asset '{asset_name}' only exposes protocols [{', '.join(available)}], "
            f"none of which support this operation (requires: {', '.join(allowed)}). "
            "For Windows Server, enable OpenSSH Server (ssh) or WinRM (winrm) "
            "and configure the protocol on the asset in JumpServer."
        )

    @staticmethod
    def resolve_account(asset_detail: dict[str, Any], requested_account: str = "") -> str:
        """Pick an authorized account alias/username from asset's permed_accounts."""
        accounts: list[dict[str, Any]] = asset_detail.get("permed_accounts") or []
        if not accounts:
            if requested_account:
                return requested_account
            raise JumpServerAPIError(
                f"Asset '{asset_detail.get('name')}' has no permitted accounts."
            )

        if requested_account:
            target = requested_account.strip().lower()
            for acc in accounts:
                candidates = [
                    str(acc.get("alias", "")).lower(),
                    str(acc.get("username", "")).lower(),
                    str(acc.get("name", "")).lower(),
                    str(acc.get("id", "")).lower(),
                ]
                if target in candidates:
                    return str(
                        acc.get("alias") or acc.get("username") or acc.get("name")
                    )
            available = ", ".join(
                f"{a.get('name')} (username={a.get('username')}, alias={a.get('alias')})"
                for a in accounts
            )
            raise JumpServerAPIError(
                f"Account '{requested_account}' is not permitted on asset "
                f"'{asset_detail.get('name')}'. Permitted accounts: {available}"
            )

        # Auto-select when unambiguous (prefer accounts that don't require manual password input).
        non_input = [a for a in accounts if a.get("alias") != "@INPUT"]
        usable = non_input or accounts
        if len(usable) == 1:
            acc = usable[0]
            return str(acc.get("alias") or acc.get("username") or acc.get("name"))

        available = ", ".join(
            f"{a.get('name')} (alias={a.get('alias')}, username={a.get('username')})"
            for a in usable
        )
        raise JumpServerAPIError(
            f"Asset '{asset_detail.get('name')}' has multiple permitted accounts; "
            f"please specify 'account': {available}"
        )

    def create_connection_token(
        self,
        *,
        asset_id: str,
        account: str,
        protocol: str = "ssh",
        connect_method: str | None = None,
    ) -> dict[str, Any]:
        proto = protocol.strip().lower()
        method = connect_method
        if method is None:
            method = "ssh_client"

        payload: dict[str, Any] = {
            "asset": asset_id,
            "account": account,
            "protocol": proto,
        }
        if method:
            payload["connect_method"] = method

        try:
            data = self._request(
                "POST",
                "/api/v1/authentication/connection-token/",
                json_body=payload,
            )
        except JumpServerAPIError:
            # Some JumpServer v5 WinRM policies reject explicit connect_method="ssh_client";
            # retry once letting JumpServer pick the default terminal method for winrm.
            if proto == "winrm" and "connect_method" in payload:
                fallback_payload = {
                    "asset": asset_id,
                    "account": account,
                    "protocol": proto,
                }
                data = self._request(
                    "POST",
                    "/api/v1/authentication/connection-token/",
                    json_body=fallback_payload,
                )
            else:
                raise

        if not data.get("id") or not data.get("value"):
            raise JumpServerAPIError(
                f"Connection token response missing id/value (check ACL/ticket approval): {data}"
            )
        return data
