"""Quick self-test script for JumpServer v5 API + Connection Token + KoKo (SSH/WinRM)."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from jms_client import JumpServerClient, JumpServerConfig
from ssh_pool import KoKoSSHPool


def _load_dotenv() -> None:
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


def main() -> int:
    parser = argparse.ArgumentParser(description="Test JumpServer v5 MCP connectivity")
    parser.add_argument(
        "--asset",
        default="",
        help="Optional asset UUID/name/IP to run a test command via KoKo (ssh/winrm)",
    )
    parser.add_argument(
        "--account",
        default="",
        help="Optional system account username/alias on the target asset",
    )
    parser.add_argument(
        "--protocol",
        default="",
        help="Optional protocol override ('ssh' or 'winrm'); auto-detected by default",
    )
    args = parser.parse_args()

    _load_dotenv()
    config = JumpServerConfig.from_env()
    jms = JumpServerClient(config)
    pool = KoKoSSHPool(jms)

    try:
        print(f"[1/3] Checking JumpServer profile at {config.url} ...")
        profile = jms.get_profile()
        print(
            f"      OK -> user={profile.get('username')} "
            f"(name={profile.get('name')}, org={config.org_id})"
        )

        print("[2/3] Fetching permitted assets ...")
        assets_resp = jms.list_assets(limit=10)
        assets = assets_resp.get("results", [])
        print(f"      OK -> total permitted assets: {assets_resp.get('count', len(assets))}")
        for a in assets[:5]:
            platform = jms.get_platform_name(a)
            protos = ",".join(jms.get_protocol_names(a))
            print(
                f"      - {a.get('name')} | {a.get('address')} | "
                f"platform={platform} | protocols=[{protos}] | id={a.get('id')}"
            )

        if args.asset:
            detail = jms.resolve_asset(args.asset)
            account = jms.resolve_account(detail, args.account)
            protocol = jms.resolve_protocol(detail, args.protocol)
            platform = jms.get_platform_name(detail)
            is_windows = "windows" in platform.lower() or protocol == "winrm"
            test_cmd = "whoami" if is_windows else "hostname && id"

            print(
                f"[3/3] Testing Connection Token + KoKo ({config.koko_host}:{config.koko_port}) "
                f"on '{detail.get('name')}' [platform={platform}, protocol={protocol}, account={account}] ..."
            )
            res = pool.exec_command(
                asset_id=str(detail["id"]),
                asset_name=str(detail.get("name", "")),
                asset_address=str(detail.get("address", "")),
                platform=platform,
                account=account,
                protocol=protocol,
                command=test_cmd,
                timeout=30,
            )
            print(f"      OK -> exit_code={res['exit_code']}")
            print(f"      stdout:\n{res['stdout'].strip()}")
            if res["stderr"].strip():
                print(f"      stderr:\n{res['stderr'].strip()}")
        else:
            print(
                "[3/3] Skipped remote command test. Pass --asset <name-or-ip> to verify "
                "Connection Token + KoKo (ssh/winrm) end-to-end."
            )
        return 0
    finally:
        pool.close_session()
        jms.close()


if __name__ == "__main__":
    sys.exit(main())
