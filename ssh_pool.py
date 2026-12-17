"""Reusable SSH/WinRM/SFTP connection pool for JumpServer KoKo using Connection Tokens."""

from __future__ import annotations

import re
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any

import paramiko

from jms_client import JumpServerClient

MAX_OUTPUT_CHARS = 30_000

ANSI_ESCAPE_RE = re.compile(
    r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~]|\][^\x07\x1B]*(?:\x07|\x1B\\))"
)

# Basic local safety guardrail; JumpServer server-side Command Filters remain primary.
DANGEROUS_PATTERNS = [
    # Linux / POSIX destructive patterns
    re.compile(r"(^|[;&|]\s*)rm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+/(\s|$|\*)"),
    re.compile(r"(^|[;&|]\s*)mkfs(\.[a-z0-9]+)?\b", re.IGNORECASE),
    re.compile(r"(^|[;&|]\s*)dd\s+.*\bof=/dev/", re.IGNORECASE),
    re.compile(r"(^|[;&|]\s*)(shutdown|poweroff|halt|reboot)\b", re.IGNORECASE),
    re.compile(r"(^|[;&|]\s*)init\s+[06]\b", re.IGNORECASE),
    re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;"),
    # Windows / PowerShell destructive patterns
    re.compile(
        r"(^|[;&|]\s*)(format-volume|clear-disk|initialize-disk|restart-computer|stop-computer)\b",
        re.IGNORECASE,
    ),
    re.compile(r"(^|[;&|]\s*)format\s+[a-z]:", re.IGNORECASE),
    re.compile(r"(^|[;&|]\s*)(diskpart|bcdedit)\b", re.IGNORECASE),
    re.compile(
        r"(^|[;&|]\s*)(rd|rmdir)\s+.*(/s\s+/q|/q\s+/s)\s+(['\"]?[a-z]:\\+\*?['\"]?|\\\\|\*)(\s|$)",
        re.IGNORECASE,
    ),
    re.compile(
        r"(^|[;&|]\s*)del\s+.*(/f|/s).*(['\"]?[a-z]:\\+\*['\"]?|\*\\\*)",
        re.IGNORECASE,
    ),
    re.compile(
        r"(^|[;&|]\s*)(remove-item|ri|rm)\b.*(-recurse|-r)\b.*(-force|-fo)\b.*(['\"]?[a-z]:\\+\*?['\"]?|\s/(\s|$|\*))",
        re.IGNORECASE,
    ),
    re.compile(
        r"(^|[;&|]\s*)(remove-item|ri|rm)\b.*(['\"]?[a-z]:\\+\*?['\"]?|\s/(\s|$|\*)).*(-recurse|-r)\b.*(-force|-fo)\b",
        re.IGNORECASE,
    ),
]


class DangerousCommandError(RuntimeError):
    """Raised when a command matches the local safety blocklist."""


def decode_output(raw: bytes) -> str:
    """Decode remote command output, preferring UTF-8 and falling back to GB18030/GBK."""
    if not raw:
        return ""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    for encoding in ("gb18030", "cp1252"):
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def strip_ansi(text: str) -> str:
    return ANSI_ESCAPE_RE.sub("", text).replace("\r\n", "\n").replace("\r", "\n")


@dataclass
class PooledSession:
    asset_id: str
    asset_name: str
    asset_address: str
    platform: str
    account: str
    protocol: str
    client: paramiko.SSHClient
    created_at: float
    last_used_at: float
    lock: threading.Lock


class KoKoSSHPool:
    """Manages cached KoKo connections (SSH & WinRM) with automatic reconnect."""

    def __init__(self, jms: JumpServerClient) -> None:
        self.jms = jms
        self._pool_lock = threading.Lock()
        self._sessions: dict[tuple[str, str, str], PooledSession] = {}

    @staticmethod
    def _is_alive(client: paramiko.SSHClient) -> bool:
        transport = client.get_transport()
        return transport is not None and transport.is_active()

    def _connect_fresh(
        self,
        *,
        asset_id: str,
        asset_name: str,
        asset_address: str,
        platform: str,
        account: str,
        protocol: str,
    ) -> PooledSession:
        token_data = self.jms.create_connection_token(
            asset_id=asset_id,
            account=account,
            protocol=protocol,
        )
        ssh_user = f"JMS-{token_data['id']}"
        ssh_password = str(token_data["value"])

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(
            hostname=self.jms.config.koko_host,
            port=self.jms.config.koko_port,
            username=ssh_user,
            password=ssh_password,
            look_for_keys=False,
            allow_agent=False,
            timeout=20,
            banner_timeout=20,
            auth_timeout=20,
        )
        transport = client.get_transport()
        if transport is not None:
            transport.set_keepalive(30)

        now = time.time()
        return PooledSession(
            asset_id=asset_id,
            asset_name=asset_name,
            asset_address=asset_address,
            platform=platform,
            account=account,
            protocol=protocol,
            client=client,
            created_at=now,
            last_used_at=now,
            lock=threading.Lock(),
        )

    def _get_session(
        self,
        *,
        asset_id: str,
        asset_name: str,
        asset_address: str,
        platform: str,
        account: str,
        protocol: str,
        force_reconnect: bool = False,
    ) -> PooledSession:
        key = (asset_id, account, protocol)
        with self._pool_lock:
            existing = self._sessions.get(key)
            if existing is not None:
                if not force_reconnect and self._is_alive(existing.client):
                    return existing
                try:
                    existing.client.close()
                except Exception:
                    pass
                self._sessions.pop(key, None)

        fresh = self._connect_fresh(
            asset_id=asset_id,
            asset_name=asset_name,
            asset_address=asset_address,
            platform=platform,
            account=account,
            protocol=protocol,
        )
        with self._pool_lock:
            self._sessions[key] = fresh
        return fresh

    def _evict(self, asset_id: str, account: str, protocol: str) -> None:
        key = (asset_id, account, protocol)
        with self._pool_lock:
            session = self._sessions.pop(key, None)
        if session is not None:
            try:
                session.client.close()
            except Exception:
                pass

    def _check_command_safety(self, command: str) -> None:
        if not self.jms.config.block_dangerous_commands:
            return
        for pattern in DANGEROUS_PATTERNS:
            if pattern.search(command):
                raise DangerousCommandError(
                    "Command blocked by local safety guardrail "
                    "(JMS_BLOCK_DANGEROUS_COMMANDS=true). "
                    "Review carefully before executing manually."
                )

    @staticmethod
    def _truncate(text: str) -> str:
        if len(text) <= MAX_OUTPUT_CHARS:
            return text
        half = MAX_OUTPUT_CHARS // 2
        omitted = len(text) - MAX_OUTPUT_CHARS
        return (
            f"{text[:half]}\n\n... [{omitted} chars truncated] ...\n\n{text[-half:]}"
        )

    @staticmethod
    def _exec_via_winrm_shell(
        client: paramiko.SSHClient,
        command: str,
        timeout: int,
    ) -> tuple[int, str, str]:
        """Run a PowerShell command over KoKo's interactive WinRM PTY session."""
        nonce = secrets.token_hex(6)
        start_token = f"__JMS_START_{nonce}__"
        end_token = f"__JMS_END_{nonce}__"

        chan = client.invoke_shell(term="xterm", width=240, height=40)
        chan.settimeout(1.0)
        try:
            # Drain initial KoKo/PowerShell login banner briefly until quiet or error.
            banner_chunks: list[bytes] = []
            banner_deadline = time.time() + min(15.0, float(timeout))
            last_data = time.time()
            while time.time() < banner_deadline:
                if chan.recv_ready():
                    chunk = chan.recv(65536)
                    if not chunk:
                        break
                    banner_chunks.append(chunk)
                    last_data = time.time()
                    banner_text = strip_ansi(decode_output(b"".join(banner_chunks)))
                    if "Connection failed:" in banner_text:
                        idx = banner_text.find("Connection failed:")
                        return 1, "", banner_text[idx:].strip()
                    if re.search(r"(^|\n)PS [^\n>]*>\s*$", banner_text):
                        break
                elif chan.exit_status_ready():
                    banner_text = strip_ansi(decode_output(b"".join(banner_chunks)))
                    if "Connection failed:" in banner_text:
                        idx = banner_text.find("Connection failed:")
                        return 1, "", banner_text[idx:].strip()
                    return 1, banner_text.strip(), "KoKo closed the WinRM session before shell became ready."
                elif banner_chunks and (time.time() - last_data >= 0.8):
                    break
                else:
                    time.sleep(0.1)

            # Use string concatenation so the echoed input never matches literal markers.
            script = (
                f"Write-Output ('__JMS_START_' + '{nonce}__')\r\n"
                "$global:LASTEXITCODE = $null\r\n"
                f"{command}\r\n"
                "$__jms_ok = $?\r\n"
                "$__jms_ec = if ($null -ne $LASTEXITCODE) { $LASTEXITCODE } "
                "elseif ($__jms_ok) { 0 } else { 1 }\r\n"
                f"Write-Output ('__JMS_END_' + '{nonce}__:' + $__jms_ec)\r\n"
            )
            chan.sendall(script.encode("utf-8"))

            chunks: list[bytes] = []
            end_re = re.compile(rf"{re.escape(end_token)}:(-?\d+)")
            deadline = time.time() + float(timeout)
            exit_code = -1

            while time.time() < deadline:
                if chan.recv_ready():
                    data = chan.recv(65536)
                    if not data:
                        break
                    chunks.append(data)
                    decoded = strip_ansi(decode_output(b"".join(chunks)))
                    if "Connection failed:" in decoded:
                        idx = decoded.find("Connection failed:")
                        return 1, "", decoded[idx:].strip()
                    match = end_re.search(decoded)
                    if match:
                        exit_code = int(match.group(1))
                        break
                elif chan.exit_status_ready():
                    break
                else:
                    time.sleep(0.1)

            full_text = strip_ansi(decode_output(b"".join(chunks)))
            start_idx = full_text.find(start_token)
            match = end_re.search(full_text)
            if start_idx != -1 and match:
                body = full_text[start_idx + len(start_token) : match.start()]
                # Drop trailing echoed helper commands if the PTY echoed them.
                helper_idx = body.find("$__jms_ok = $?")
                if helper_idx != -1:
                    body = body[:helper_idx]
                lines = [
                    ln
                    for ln in body.splitlines()
                    if "$global:LASTEXITCODE = $null" not in ln
                ]
                return exit_code, "\n".join(lines).strip(), ""

            if exit_code == -1:
                return (
                    -1,
                    full_text.strip(),
                    f"Timed out after {timeout}s waiting for WinRM PowerShell output.",
                )
            return exit_code, full_text.strip(), ""
        finally:
            try:
                chan.close()
            except Exception:
                pass

    def exec_command(
        self,
        *,
        asset_id: str,
        asset_name: str,
        asset_address: str,
        platform: str,
        account: str,
        protocol: str,
        command: str,
        timeout: int = 60,
        use_pty: bool = False,
    ) -> dict[str, Any]:
        self._check_command_safety(command)

        last_err: Exception | None = None
        for attempt in range(2):
            session = self._get_session(
                asset_id=asset_id,
                asset_name=asset_name,
                asset_address=asset_address,
                platform=platform,
                account=account,
                protocol=protocol,
                force_reconnect=(attempt > 0),
            )
            try:
                with session.lock:
                    if protocol == "winrm":
                        exit_code, out_text, err_text = self._exec_via_winrm_shell(
                            session.client,
                            command,
                            timeout,
                        )
                    else:
                        _, stdout, stderr = session.client.exec_command(
                            command,
                            timeout=timeout,
                            get_pty=use_pty,
                        )
                        stdout.channel.settimeout(timeout)
                        out_bytes = stdout.read()
                        err_bytes = stderr.read()
                        exit_code = stdout.channel.recv_exit_status()
                        out_text = decode_output(out_bytes)
                        err_text = decode_output(err_bytes)
                    session.last_used_at = time.time()

                return {
                    "asset": f"{asset_name} ({asset_address})",
                    "asset_id": asset_id,
                    "platform": platform,
                    "protocol": protocol,
                    "account": account,
                    "exit_code": exit_code,
                    "stdout": self._truncate(out_text),
                    "stderr": self._truncate(err_text),
                    "reconnected": attempt > 0,
                }
            except (paramiko.SSHException, EOFError, OSError) as exc:
                last_err = exc
                self._evict(asset_id, account, protocol)
                if attempt == 0:
                    continue
                raise

        raise RuntimeError(f"Remote execution failed: {last_err}")

    def upload_file(
        self,
        *,
        asset_id: str,
        asset_name: str,
        asset_address: str,
        platform: str,
        account: str,
        local_path: str,
        remote_path: str,
    ) -> dict[str, Any]:
        for attempt in range(2):
            session = self._get_session(
                asset_id=asset_id,
                asset_name=asset_name,
                asset_address=asset_address,
                platform=platform,
                account=account,
                protocol="ssh",
                force_reconnect=(attempt > 0),
            )
            try:
                with session.lock:
                    sftp = session.client.open_sftp()
                    try:
                        attrs = sftp.put(local_path, remote_path)
                    finally:
                        sftp.close()
                    session.last_used_at = time.time()
                return {
                    "status": "uploaded",
                    "asset": f"{asset_name} ({asset_address})",
                    "local_path": local_path,
                    "remote_path": remote_path,
                    "size_bytes": attrs.st_size,
                }
            except (paramiko.SSHException, EOFError, OSError):
                self._evict(asset_id, account, "ssh")
                if attempt == 0:
                    continue
                raise
        raise RuntimeError("SFTP upload failed")

    def download_file(
        self,
        *,
        asset_id: str,
        asset_name: str,
        asset_address: str,
        platform: str,
        account: str,
        remote_path: str,
        local_path: str,
    ) -> dict[str, Any]:
        for attempt in range(2):
            session = self._get_session(
                asset_id=asset_id,
                asset_name=asset_name,
                asset_address=asset_address,
                platform=platform,
                account=account,
                protocol="ssh",
                force_reconnect=(attempt > 0),
            )
            try:
                with session.lock:
                    sftp = session.client.open_sftp()
                    try:
                        sftp.get(remote_path, local_path)
                    finally:
                        sftp.close()
                    session.last_used_at = time.time()
                return {
                    "status": "downloaded",
                    "asset": f"{asset_name} ({asset_address})",
                    "remote_path": remote_path,
                    "local_path": local_path,
                }
            except (paramiko.SSHException, EOFError, OSError):
                self._evict(asset_id, account, "ssh")
                if attempt == 0:
                    continue
                raise
        raise RuntimeError("SFTP download failed")

    def list_sessions(self) -> list[dict[str, Any]]:
        with self._pool_lock:
            now = time.time()
            items = []
            for session in self._sessions.values():
                items.append(
                    {
                        "asset_id": session.asset_id,
                        "asset_name": session.asset_name,
                        "asset_address": session.asset_address,
                        "platform": session.platform,
                        "protocol": session.protocol,
                        "account": session.account,
                        "alive": self._is_alive(session.client),
                        "idle_seconds": int(now - session.last_used_at),
                        "age_seconds": int(now - session.created_at),
                    }
                )
            return items

    def close_session(self, asset_id: str = "") -> int:
        with self._pool_lock:
            keys = [k for k in self._sessions if not asset_id or k[0] == asset_id]
            removed = [self._sessions.pop(k) for k in keys]
        for session in removed:
            try:
                session.client.close()
            except Exception:
                pass
        return len(removed)
