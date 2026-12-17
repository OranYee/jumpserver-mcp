"""JumpServer v5 MCP Server (stdio).

Exposes real-time authorized asset discovery and KoKo SSH/WinRM/SFTP execution
backed by JumpServer Connection Tokens (supporting both Linux and Windows Server).
"""

from __future__ import annotations

import atexit
import json
import os
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer

from jms_client import JumpServerClient, JumpServerConfig
from ssh_pool import KoKoSSHPool


def _load_dotenv_if_present() -> None:
    """Load key=value pairs from sibling .env without overriding existing env vars."""
    env_file = Path(__file__).resolve().parent / ".env"
    if not env_file.is_file():
        return
    for raw_line in env_file.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


_load_dotenv_if_present()

mcp = MCPServer("jumpserver")

_jms_client: JumpServerClient | None = None
_ssh_pool: KoKoSSHPool | None = None


def _get_runtime() -> tuple[JumpServerClient, KoKoSSHPool]:
    global _jms_client, _ssh_pool
    if _jms_client is None or _ssh_pool is None:
        config = JumpServerConfig.from_env()
        _jms_client = JumpServerClient(config)
        _ssh_pool = KoKoSSHPool(_jms_client)
    return _jms_client, _ssh_pool


def _cleanup() -> None:
    if _ssh_pool is not None:
        _ssh_pool.close_session()
    if _jms_client is not None:
        _jms_client.close()


atexit.register(_cleanup)


def _format_asset_summary(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": item.get("id"),
        "name": item.get("name"),
        "address": item.get("address"),
        "platform": JumpServerClient.get_platform_name(item),
        "protocols": JumpServerClient.get_protocol_names(item),
        "is_active": item.get("is_active"),
        "comment": item.get("comment", ""),
    }


@mcp.tool()
def jms_list_nodes() -> str:
    """List JumpServer asset nodes (groups/folders) that the current user can access."""
    jms, _ = _get_runtime()
    nodes = jms.list_nodes()
    summary = [
        {
            "id": n.get("id"),
            "name": n.get("name"),
            "full_value": n.get("full_value"),
            "assets_amount": n.get("assets_amount"),
        }
        for n in nodes
    ]
    return json.dumps({"count": len(summary), "nodes": summary}, ensure_ascii=False, indent=2)


@mcp.tool()
def jms_list_assets(
    search: str = "",
    node_id: str = "",
    limit: int = 50,
    offset: int = 0,
) -> str:
    """List remote servers/assets authorized for the current user in JumpServer (real-time).

    Args:
        search: Optional keyword to filter by hostname, IP address, or comment.
        node_id: Optional JumpServer node UUID (from jms_list_nodes) to scope the list.
        limit: Max number of assets to return (default 50, max 200).
        offset: Pagination offset.
    """
    jms, _ = _get_runtime()
    safe_limit = max(1, min(limit, 200))
    data = jms.list_assets(
        search=search, node_id=node_id, limit=safe_limit, offset=max(0, offset)
    )
    assets = [_format_asset_summary(a) for a in data.get("results", [])]
    return json.dumps(
        {
            "total": data.get("count", len(assets)),
            "returned": len(assets),
            "assets": assets,
        },
        ensure_ascii=False,
        indent=2,
    )


@mcp.tool()
def jms_get_asset_accounts(asset: str) -> str:
    """Inspect a JumpServer asset and list its platform, permitted accounts, and protocols.

    Args:
        asset: Asset UUID, exact name, or exact IP address.
    """
    jms, _ = _get_runtime()
    detail = jms.resolve_asset(asset)
    accounts = [
        {
            "name": a.get("name"),
            "username": a.get("username"),
            "alias": a.get("alias"),
            "has_secret": a.get("has_secret"),
            "actions": [
                act.get("value") if isinstance(act, dict) else act
                for act in (a.get("actions") or [])
            ],
        }
        for a in (detail.get("permed_accounts") or [])
    ]
    protocols = [
        {
            "name": p.get("name"),
            "port": p.get("port"),
        }
        for p in (detail.get("permed_protocols") or detail.get("protocols") or [])
        if isinstance(p, dict)
    ]
    configured_default: str | None = None
    try:
        configured_default = jms.resolve_account(detail, "")
    except Exception:
        configured_default = None
    return json.dumps(
        {
            "id": detail.get("id"),
            "name": detail.get("name"),
            "address": detail.get("address"),
            "platform": jms.get_platform_name(detail),
            "resolved_default_account": configured_default,
            "permed_accounts": accounts,
            "permed_protocols": protocols,
        },
        ensure_ascii=False,
        indent=2,
    )


@mcp.tool()
def jms_exec_command(
    asset: str,
    command: str,
    account: str = "",
    protocol: str = "",
    timeout: int = 60,
    use_pty: bool = False,
) -> str:
    """Execute a command on an authorized JumpServer host over KoKo (SSH or WinRM).

    Supports both Linux (bash/sh over ssh) and Windows Server (PowerShell/CMD over ssh
    or PowerShell over JumpServer v5 KoKo winrm). Automatically requests a Connection
    Token, reuses active sessions, decodes UTF-8/GBK output cleanly, and reconnects on drop.

    Args:
        asset: Asset UUID, exact name, or exact IP address (query jms_list_assets first).
        command: Command to run (use POSIX shell for Linux; PowerShell/CMD for Windows).
        account: Optional system account username/alias. When omitted, resolves in order:
            JMS_ASSET_ACCOUNTS (per-asset env) -> JMS_DEFAULT_ACCOUNT (global env preference list)
            -> sole non-@INPUT permitted account.
        protocol: Optional protocol ('ssh' or 'winrm'). Auto-detected ('ssh' preferred, else 'winrm').
        timeout: Command timeout in seconds (default 60, max 600).
        use_pty: Request a pseudo-TTY for ssh exec (default False; ignored for winrm which uses PTY).
    """
    jms, pool = _get_runtime()
    detail = jms.resolve_asset(asset)
    resolved_account = jms.resolve_account(detail, account)
    resolved_protocol = jms.resolve_protocol(detail, protocol)
    platform_name = jms.get_platform_name(detail)
    safe_timeout = max(5, min(timeout, 600))

    result = pool.exec_command(
        asset_id=str(detail["id"]),
        asset_name=str(detail.get("name", "")),
        asset_address=str(detail.get("address", "")),
        platform=platform_name,
        account=resolved_account,
        protocol=resolved_protocol,
        command=command,
        timeout=safe_timeout,
        use_pty=use_pty,
    )
    return json.dumps(result, ensure_ascii=False, indent=2)


@mcp.tool()
def jms_upload_file(
    asset: str,
    local_path: str,
    remote_path: str,
    account: str = "",
) -> str:
    """Upload a local file to a remote JumpServer host via SFTP over KoKo (requires ssh protocol)."""
    jms, pool = _get_runtime()
    detail = jms.resolve_asset(asset)
    jms.resolve_protocol(detail, "ssh", allowed=("ssh",))
    resolved_account = jms.resolve_account(detail, account)
    result = pool.upload_file(
        asset_id=str(detail["id"]),
        asset_name=str(detail.get("name", "")),
        asset_address=str(detail.get("address", "")),
        platform=jms.get_platform_name(detail),
        account=resolved_account,
        local_path=local_path,
        remote_path=remote_path,
    )
    return json.dumps(result, ensure_ascii=False, indent=2)


@mcp.tool()
def jms_download_file(
    asset: str,
    remote_path: str,
    local_path: str,
    account: str = "",
) -> str:
    """Download a file from a remote JumpServer host to local disk via SFTP over KoKo (requires ssh protocol)."""
    jms, pool = _get_runtime()
    detail = jms.resolve_asset(asset)
    jms.resolve_protocol(detail, "ssh", allowed=("ssh",))
    resolved_account = jms.resolve_account(detail, account)
    result = pool.download_file(
        asset_id=str(detail["id"]),
        asset_name=str(detail.get("name", "")),
        asset_address=str(detail.get("address", "")),
        platform=jms.get_platform_name(detail),
        account=resolved_account,
        remote_path=remote_path,
        local_path=local_path,
    )
    return json.dumps(result, ensure_ascii=False, indent=2)


@mcp.tool()
def jms_list_sessions() -> str:
    """List currently cached KoKo sessions maintained by this MCP server."""
    _, pool = _get_runtime()
    return json.dumps({"sessions": pool.list_sessions()}, ensure_ascii=False, indent=2)


@mcp.tool()
def jms_close_session(asset_id: str = "") -> str:
    """Close cached KoKo session(s). Leave asset_id empty to close all sessions."""
    _, pool = _get_runtime()
    closed = pool.close_session(asset_id.strip())
    return json.dumps({"closed_count": closed}, ensure_ascii=False, indent=2)


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
