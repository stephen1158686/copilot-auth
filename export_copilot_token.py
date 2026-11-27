"""Export only the selected Copilot account from the macOS login keychain."""
import argparse
import datetime as dt
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import uuid
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parent
TOKEN = re.compile(r"(?:gho_|ghu_|github_pat_)[A-Za-z0-9_]{20,}")
IMPORT_HELP = """Copilot CLI login transfer

This folder contains a live account credential. Keep it private.

On the destination computer, run:
  copilot login --with-token < copilot-token.txt

In Windows PowerShell, run:
  Get-Content -LiteralPath .\\copilot-token.txt -Raw | copilot login --with-token

Then run copilot and /user to confirm the account.
Delete the transferred plaintext file after import succeeds.
No remote validation or destination-machine test was performed during export.
"""


class ExportError(Exception):
    pass


def selected_account(config_path):
    try:
        text = config_path.read_text(encoding="utf-8-sig")
        # Preserve quoted URLs and strings while removing JSONC comments.
        text = re.sub(r'"(?:\\.|[^"\\])*"|/\*[\s\S]*?\*/|//[^\r\n]*',
                      lambda m: m[0] if m[0].startswith('"') else " ", text)
        text = re.sub(r'"(?:\\.|[^"\\])*"|,\s*(?=[}\]])',
                      lambda m: m[0] if m[0].startswith('"') else "", text)
        config = json.loads(text)
    except FileNotFoundError:
        raise ExportError("未找到 Copilot config.json，请先在本机终端运行 copilot login。") from None
    except (OSError, ValueError):
        raise ExportError("无法读取或解析 Copilot config.json。") from None
    account = config.get("lastLoggedInUser") if isinstance(config, dict) else None
    if not isinstance(account, dict):
        raise ExportError("没有选中的 Copilot 账号。请先登录或用 /user switch 选择账号。")
    host, login = account.get("host"), account.get("login")
    if not isinstance(host, str) or not isinstance(login, str):
        raise ExportError("选中账号的 host 或 login 不完整。")
    try:
        url = urlsplit(host)
        valid_host = (url.scheme == "https" and url.hostname and not url.username
                      and not url.password and url.path in ("", "/")
                      and not url.query and not url.fragment)
    except ValueError:
        valid_host = False
    if not valid_host or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}", login):
        raise ExportError("选中账号的 host 或 login 格式无效。")
    return host, login


def read_token(host, login):
    # Exact service AND account: do not enumerate or export other credentials.
    try:
        result = subprocess.run(
            ["/usr/bin/security", "find-generic-password", "-s", "copilot-cli",
             "-a", f"{host}:{login}", "-w"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=120)
    except subprocess.TimeoutExpired:
        raise ExportError("读取钥匙串超时，请在系统弹窗中确认访问后重试。") from None
    except OSError:
        raise ExportError("无法运行 macOS 钥匙串工具 security。") from None
    if result.returncode:
        raise ExportError(
            f"无法读取所选账号的 Copilot 钥匙串凭据（退出码 {result.returncode}）。"
            "请在本机终端运行 copilot login，确认登录钥匙串已解锁，并允许本次访问。"
            "若网页服务运行于受限环境，请改在 Mac 终端启动服务。")
    try:
        token = result.stdout.decode("utf-8-sig").strip("\0\r\n ")
    except UnicodeError:
        raise ExportError("钥匙串凭据格式无效，未导出。") from None
    if not TOKEN.fullmatch(token):
        raise ExportError("所选钥匙串条目不是支持的 Copilot 令牌，未导出。")
    return token


def private_file(path, text):
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
        stream.write(text)


def export_token(output_root, login, token):
    output_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    name = f"{login}-{dt.datetime.now():%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:8]}"
    folder = output_root / name
    folder.mkdir(mode=0o700)
    try:
        token_path = folder / "copilot-token.txt"
        private_file(token_path, token)
        private_file(folder / "README.txt", IMPORT_HELP)
        if token_path.read_text(encoding="utf-8") != token:
            raise ExportError("导出文件校验失败。")
    except Exception:
        shutil.rmtree(folder)
        raise
    return folder


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-root", type=Path, default=ROOT / "exports")
    parser.add_argument("--check-only", action="store_true", help="只检查选中账号，不读取或导出令牌")
    args = parser.parse_args(argv)
    try:
        if sys.platform != "darwin":
            raise ExportError("此版本仅用于 macOS 钥匙串。")
        config_dir = Path(os.environ.get("COPILOT_HOME") or Path.home() / ".copilot").expanduser()
        config_path = config_dir / "config.json"
        host, login = selected_account(config_path)
        output_root = args.output_root.expanduser().resolve()
        if args.check_only:
            print(json.dumps({"SelectedAccount": login, "Host": host, "ConfigFile": str(config_path),
                              "OutputRoot": str(output_root), "CredentialRead": False},
                             ensure_ascii=False, indent=2))
            return 0
        token = read_token(host, login)
        export_token(output_root, login, token)
        # Match the original script: stdout contains only the selected token.
        print(token)
        return 0
    except ExportError as error:
        print(str(error), file=sys.stderr)
    except OSError:
        print("无法写入导出目录，请检查目录权限和磁盘空间。", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
