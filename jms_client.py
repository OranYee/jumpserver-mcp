"""JumpServer v5 REST API client with pure-stdlib HTTP Signature (AK/SK) auth."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass, field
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


def parse_asset_accounts_env(raw: str) -> dict[str, str]:
    """Parse JMS_ASSET_ACCOUNTS from JSON object or 'asset=account;asset2=account2'."""
    text = raw.strip()
    if not text:
        return {}

    if text.startswith("{"):
        try:
            loaded = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"Invalid JSON in JMS_ASSET_ACCOUNTS: {exc}"
            ) from exc
        if not isinstance(loaded, dict):
            raise ValueError("JMS_ASSET_ACCOUNTS JSON must be an object mapping asset -> account.")
        return {
            str(k).strip().lower(): str(v).strip()
            for k, v in loaded.items()
            if str(k).strip() and str(v).strip()
        }

    mapping: dict[str, str] = {}
    for entry in re.split(r"[;,]+", text):
        item = entry.strip()
        if not item:
            continue
        if "=" not in item:
            raise ValueError(
                f"Invalid entry '{item}' in JMS_ASSET_ACCOUNTS; expected 'asset=account'."
            )
        asset_key, account_val = item.split("=", 1)
        asset_key = asset_key.strip().lower()
        account_val = account_val.strip()
        if asset_key and account_val:
            mapping[asset_key] = account_val
    return mapping


def parse_default_accounts_env(raw: str) -> list[str]:
    """Parse JMS_DEFAULT_ACCOUNT (single name or comma/semicolon-separated preference list)."""
    return [item.strip() for item in re.split(r"[;,]+", raw.strip()) if item.strip()]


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
    default_accounts: list[str] = field(default_factory=list)
    asset_accounts: dict[str, str] = field(default_factory=dict)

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

        default_accounts = parse_default_accounts_env(
            os.getenv("JMS_DEFAULT_ACCOUNT", "")
        )
        asset_accounts = parse_asset_accounts_env(
            os.getenv("JMS_ASSET_ACCOUNTS", "")
        )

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
            default_accounts=default_accounts,
            asset_accounts=asset_accounts,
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
    def _match_permitted_account(
        accounts: list[dict[str, Any]], candidate: str
    ) -> str | None:
        target = candidate.strip().lower()
        if not target:
            return None
        for acc in accounts:
            fields = [
                str(acc.get("alias", "")).lower(),
                str(acc.get("username", "")).lower(),
                str(acc.get("name", "")).lower(),
                str(acc.get("id", "")).lower(),
            ]
            if target in fields:
                return str(acc.get("alias") or acc.get("username") or acc.get("name"))
        return None

    def _lookup_configured_asset_account(
        self, asset_detail: dict[str, Any]
    ) -> str | None:
        if not self.config.asset_accounts:
            return None
        for key in (
            str(asset_detail.get("id", "")).strip().lower(),
            str(asset_detail.get("name", "")).strip().lower(),
            str(asset_detail.get("address", "")).strip().lower(),
        ):
            if key and key in self.config.asset_accounts:
                return self.config.asset_accounts[key]
        return None

    def resolve_account(
        self, asset_detail: dict[str, Any], requested_account: str = ""
    ) -> str:
        """Pick an authorized account alias/username from asset's permed_accounts.

        Precedence:
        1. Explicit ``requested_account`` tool/CLI argument.
        2. Per-asset mapping in ``JMS_ASSET_ACCOUNTS`` (matches asset id/name/address).
        3. First matching entry in ``JMS_DEFAULT_ACCOUNT`` preference list.
        4. Sole non-@INPUT permitted account if unambiguous.
        """
        accounts: list[dict[str, Any]] = asset_detail.get("permed_accounts") or []
        asset_name = asset_detail.get("name") or asset_detail.get("id")

        def _format_available(items: list[dict[str, Any]]) -> str:
            return ", ".join(
                f"{a.get('name')} (username={a.get('username')}, alias={a.get('alias')})"
                for a in items
            )

        if not accounts:
            if requested_account:
                return requested_account
            configured = self._lookup_configured_asset_account(asset_detail)
            if configured:
                return configured
            if self.config.default_accounts:
                return self.config.default_accounts[0]
            raise JumpServerAPIError(f"Asset '{asset_name}' has no permitted accounts.")

        # 1. Explicit tool parameter
        if requested_account:
            matched = self._match_permitted_account(accounts, requested_account)
            if matched is not None:
                return matched
            raise JumpServerAPIError(
                f"Account '{requested_account}' is not permitted on asset "
                f"'{asset_name}'. Permitted accounts: {_format_available(accounts)}"
            )

        # 2. Per-asset override from JMS_ASSET_ACCOUNTS
        configured_asset_acc = self._lookup_configured_asset_account(asset_detail)
        if configured_asset_acc:
            matched = self._match_permitted_account(accounts, configured_asset_acc)
            if matched is not None:
                return matched
            raise JumpServerAPIError(
                f"Configured JMS_ASSET_ACCOUNTS account '{configured_asset_acc}' "
                f"is not permitted on asset '{asset_name}'. "
                f"Permitted accounts: {_format_available(accounts)}"
            )

        # 3. Global preference list from JMS_DEFAULT_ACCOUNT
        for preferred in self.config.default_accounts:
            matched = self._match_permitted_account(accounts, preferred)
            if matched is not None:
                return matched

        # 4. Auto-select when unambiguous (prefer accounts that don't require manual input)
        non_input = [a for a in accounts if a.get("alias") != "@INPUT"]
        usable = non_input or accounts
        if len(usable) == 1:
            acc = usable[0]
            return str(acc.get("alias") or acc.get("username") or acc.get("name"))

        raise JumpServerAPIError(
            f"Asset '{asset_name}' has multiple permitted accounts; "
            "specify 'account' or set JMS_ASSET_ACCOUNTS / JMS_DEFAULT_ACCOUNT: "
            f"{_format_available(usable)}"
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
