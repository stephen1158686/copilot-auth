"""Loopback-only GitHub account login and personal token filing."""
import contextlib
import base64
import csv
import datetime as dt
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import webbrowser
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, parse_qsl, urlencode, urlsplit

try:
    import certifi
except ImportError:
    certifi = None

ROOT = Path(__file__).resolve().parent
EXPORTS = ROOT / "exports"
STATIC = ROOT / "web"
HOST, PORT = "127.0.0.1", 4936
LOCAL = f"http://{HOST}:{PORT}"
NONCE = secrets.token_urlsafe(32)
EXPORT_KEY = secrets.token_urlsafe(32)
EXPORT_LOCK = threading.Lock()
EXPORT_TIMEOUT = 600
EXPORT_OUTPUT_LIMIT = 64 * 1024
EXPORT_SHELL = "CMD" if os.name == "nt" else "Bash"
KEYCHAIN_SERVICE = "copilot-auth.github-app"
LOGIN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?")
APP_ID = os.getenv("LOCAL_GITHUB_APP_CLIENT_ID", "").strip()
APP_SECRET = os.getenv("LOCAL_GITHUB_APP_CLIENT_SECRET", "").strip()
RUNTIME = ROOT / ".runtime"
if not (APP_ID or APP_SECRET) and (RUNTIME / "github-app-client-id.txt").is_file():
    APP_ID = (RUNTIME / "github-app-client-id.txt").read_text(encoding="ascii").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", APP_ID):
        raise ValueError("Invalid GitHub App client ID")
CALLBACK = LOCAL + "/callback"
STATE_LOCK = threading.RLock()
AUTH = {"state": "idle", "message": ""}
# Pending PKCE values never enter the public status payload.
PENDING = {}
LAST_EXCHANGE = None
TOKEN_PATH = "/login/oauth/access_token"


class Problem(ValueError):
    pass


def local_key_path():
    if APP_ID and re.fullmatch(r"[A-Za-z0-9_-]{1,100}", APP_ID):
        return RUNTIME / (APP_ID + ".dpapi")
    return None


def app_configured():
    if not APP_ID or APP_SECRET:
        return bool(APP_ID and APP_SECRET)
    if sys.platform == "darwin":
        try:
            result = subprocess.run(["/usr/bin/security", "find-generic-password", "-s", KEYCHAIN_SERVICE,
                                     "-a", APP_ID], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
            return result.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return False
    path = local_key_path()
    return bool(os.name == "nt" and path and path.is_file())


def configure_macos_app():
    prompt = f"GitHub App Client ID [{APP_ID}]: " if APP_ID else "GitHub App Client ID: "
    client_id = input(prompt).strip() or APP_ID
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", client_id):
        raise Problem("请输入有效的 GitHub App Client ID。")
    plain_directory(RUNTIME)
    print("请按钥匙串提示输入 GitHub App Client secret。", flush=True)
    # A trailing -w asks security to prompt on the terminal without echoing the secret.
    result = subprocess.run(["/usr/bin/security", "add-generic-password", "-U",
                             "-s", KEYCHAIN_SERVICE, "-a", client_id, "-w"])
    if result.returncode:
        raise Problem("钥匙串未保存应用密钥。")
    with tempfile.TemporaryDirectory(dir=RUNTIME) as temp:
        client_file = Path(temp) / "github-app-client-id.txt"
        client_file.write_text(client_id, encoding="ascii")
        client_file.replace(RUNTIME / client_file.name)


def client_secret():
    if APP_SECRET:
        return APP_SECRET
    if sys.platform == "darwin":
        result = subprocess.run(["/usr/bin/security", "find-generic-password", "-s", KEYCHAIN_SERVICE,
                                 "-a", APP_ID, "-w"], capture_output=True, timeout=30)
        if result.returncode or not result.stdout.strip():
            raise Problem("无法读取 GitHub App 密钥。请解锁钥匙串或运行 python3 app.py --configure-app。")
        return result.stdout.decode("ascii").strip()
    path = local_key_path()
    if not path or not path.is_file():
        raise Problem("请先在本机运行 configure-app.cmd 配置 Client secret。")
    powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    command = ("$ErrorActionPreference='Stop'; "
               "Import-Module ($PSHOME + '/Modules/Microsoft.PowerShell.Security/Microsoft.PowerShell.Security.psd1'); "
               "$key=ConvertTo-SecureString ([Console]::In.ReadToEnd().Trim()); "
               "[Console]::Out.Write([Net.NetworkCredential]::new('', $key).Password)")
    result = subprocess.run([str(powershell), "-NoProfile", "-NonInteractive", "-Command", command],
                            input=path.read_bytes(), capture_output=True, timeout=15)
    if result.returncode or not result.stdout.strip():
        raise Problem("当前 Windows 用户无法读取应用密钥。请重新运行 configure-app.cmd。")
    return result.stdout.decode("ascii").strip()


@contextlib.contextmanager
def github_connection(host):
    context = ssl.create_default_context()
    for attempt in range(2):
        with contextlib.closing(http.client.HTTPSConnection(host, timeout=20, context=context)) as conn:
            try:
                conn.connect()
            except ssl.SSLCertVerificationError as error:
                # Retry only an incomplete issuer chain, before sending any HTTP data.
                if attempt or certifi is None or error.verify_code not in (2, 20, 21):
                    raise
                context = ssl.create_default_context(cafile=certifi.where())
                continue
            yield conn
            return


def github_json(host, method, path, headers, body=None):
    global LAST_EXCHANGE
    trace = None
    try:
        with github_connection(host) as conn:
            conn.request(method, path, body=body, headers=headers)
            if (host, method, path) == ("github.com", "POST", TOKEN_PATH):
                fields = parse_qsl(body.decode("ascii"), keep_blank_values=True)
                public_fields = [(k, v if k in ("client_id", "redirect_uri") else "REDACTED") for k, v in fields]
                trace = {"time": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
                         "url": "https://" + host + path, "method": method,
                         "content_type": headers["Content-Type"], "body": urlencode(public_fields),
                         "status": None}
                with STATE_LOCK:
                    LAST_EXCHANGE = trace
            response = conn.getresponse()
            if trace is not None:
                with STATE_LOCK:
                    trace["status"] = response.status
            if response.status != 200:
                raise Problem(f"GitHub 返回 HTTP {response.status}。")
            value = json.loads(response.read(128 * 1024))
    except ssl.SSLCertVerificationError as error:
        raise Problem(f"{host} 证书校验失败（{error.verify_code}，{error.verify_message}）。") from None
    except ssl.SSLError as error:
        reason = getattr(error, "reason", None) or type(error).__name__
        raise Problem(f"{host} 的 TLS 连接失败（{reason}）。") from None
    except TimeoutError:
        raise Problem("连接 GitHub 超时。") from None
    except (OSError, http.client.HTTPException) as e:
        raise Problem(f"无法连接 GitHub（{type(e).__name__}）。") from None
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise Problem("GitHub 返回的内容不是有效 JSON。") from None
    if not isinstance(value, dict):
        raise Problem("GitHub 返回的 JSON 结构无效。")
    return value


def exchange_saz(trace):
    """Build a Fiddler session from the already-redacted application trace."""
    body = trace["body"].encode("ascii")
    request = (f'{trace["method"]} {trace["url"]} HTTP/1.1\r\nHost: github.com\r\n'
               f'Content-Type: {trace["content_type"]}\r\nContent-Length: {len(body)}\r\n\r\n')
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as files:
        files.writestr("raw/1_c.txt", request.encode("ascii") + body)
        files.writestr("raw/1_s.txt", f'HTTP/1.1 {trace["status"]} \r\n\r\n')
        files.writestr("raw/1_m.xml", '<Session SID="1" BitFlags="1"><SessionFlags>'
                       '<SessionFlag N="ui-comments" V="App-side trace at ' + trace["time"] +
                       '. Secret values redacted. Response headers and body omitted."/></SessionFlags></Session>')
    return archive.getvalue()


def github_identity(token):
    info = github_json("api.github.com", "GET", "/user", {
        "Accept": "application/vnd.github+json", "User-Agent": "Local-Copilot-Accounts",
        "Authorization": "Bearer " + token})
    login, uid = info.get("login"), info.get("id")
    if not isinstance(login, str) or not LOGIN.fullmatch(login) or type(uid) is not int or uid <= 0:
        raise Problem("GitHub 返回的账号资料不完整。")
    return login, uid


def plain_directory(path):
    path.mkdir(exist_ok=True)
    entry = path.lstat()
    if not stat.S_ISDIR(entry.st_mode) or getattr(entry, "st_file_attributes", 0) & 0x400:
        raise Problem("保存目录必须是本机普通目录。")


def owner_directory(path):
    path.mkdir(mode=0o700)
    if os.name == "nt":
        system32 = Path(os.environ["SystemRoot"]) / "System32"
        info = subprocess.check_output([system32 / "whoami.exe", "/user", "/fo", "csv", "/nh"])
        sid = next(csv.reader([info.decode("ascii", "replace").strip()]))[-1]
        if not re.fullmatch(r"S-1-[0-9-]+", sid):
            raise Problem("无法确认当前 Windows 用户。")
        subprocess.run([system32 / "icacls.exe", str(path), "/inheritance:r", "/grant:r",
                        f"*{sid}:(OI)(CI)F"], check=True, capture_output=True)


def archive_verified(actual, uid, token):
    plain_directory(EXPORTS)
    folder = EXPORTS / f"{actual.lower()}-{uid}"
    plain_directory(folder)
    version = dt.datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(4)
    staging = folder / (".pending-" + uuid.uuid4().hex)
    destination = folder / version
    try:
        owner_directory(staging)
        token_file = os.open(staging / "copilot-token.txt", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(token_file, "w", encoding="ascii") as out:
            out.write(token)
            out.flush()
            os.fsync(out.fileno())
        staging.rename(destination)
    finally:
        if staging.exists():
            (staging / "copilot-token.txt").unlink(missing_ok=True)
            staging.rmdir()
    return {"login": actual, "id": uid, "file": str(destination / "copilot-token.txt")}


def inventory():
    if not EXPORTS.is_dir() or EXPORTS.resolve() != EXPORTS:
        return []
    rows = []
    for folder in EXPORTS.iterdir():
        name, dash, uid = folder.name.rpartition("-")
        if not (dash and uid.isdecimal() and LOGIN.fullmatch(name) and folder.is_dir() and folder.resolve() == folder):
            continue
        versions = sorted((p for p in folder.iterdir() if re.fullmatch(r"\d{8}-\d{6}-[a-f0-9]{8}", p.name)
                           and p.resolve() == p and (p / "copilot-token.txt").is_file()), reverse=True)
        if versions:
            rows.append({"login": name, "versions": len(versions), "id": uid,
                         "file": str(versions[0] / "copilot-token.txt"), "latest": versions[0].name[:15]})
    return sorted(rows, key=lambda row: row["latest"], reverse=True)


def run_export(script):
    if not isinstance(script, str) or not script.strip() or "\0" in script:
        raise Problem(f"请输入有效的 {EXPORT_SHELL} 脚本。")
    if not EXPORT_LOCK.acquire(blocking=False):
        raise Problem("已有导出脚本正在运行。")
    try:
        plain_directory(EXPORTS)
        with tempfile.TemporaryDirectory(prefix="copilot-export-") as temp, tempfile.TemporaryFile() as output:
            script = script.replace("\r\n", "\n").replace("\r", "\n")
            env = os.environ.copy()
            env.pop("LOCAL_GITHUB_APP_CLIENT_SECRET", None)
            if os.name == "nt":
                batch = Path(temp) / "export.cmd"
                with batch.open("w", encoding="utf-8", newline="\r\n") as file:
                    file.write('@"%SystemRoot%\\System32\\chcp.com" 65001 >nul\n' + script + "\n")
                cmd = Path(os.environ["SystemRoot"]) / "System32" / "cmd.exe"
                env["COPILOT_EXPORT_SCRIPT"] = str(batch)
                command = f'"{cmd}" /d /q /e:on /v:off /s /c ""%COPILOT_EXPORT_SCRIPT%""'
                options = {"executable": cmd, "creationflags": subprocess.CREATE_NO_WINDOW}
            else:
                batch = Path(temp) / "export.sh"
                batch.write_bytes((script + "\n").encode("utf-8"))
                command = ["/bin/bash", str(batch)]
                options = {"start_new_session": True}
            with subprocess.Popen(command, cwd=EXPORTS, env=env, stdin=subprocess.DEVNULL,
                                  stdout=output, stderr=subprocess.STDOUT, **options) as process:
                try:
                    exit_code = process.wait(timeout=EXPORT_TIMEOUT)
                except subprocess.TimeoutExpired:
                    if os.name == "nt":
                        process.kill()
                    else:
                        with contextlib.suppress(ProcessLookupError):
                            os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
                    exit_code = None
            output.seek(0)
            captured = output.read(EXPORT_OUTPUT_LIMIT + 1)
        return {"exit_code": exit_code, "output": captured[:EXPORT_OUTPUT_LIMIT].decode("utf-8", "replace"),
                "truncated": len(captured) > EXPORT_OUTPUT_LIMIT}
    finally:
        EXPORT_LOCK.release()


def set_status(state, message, **fields):
    with STATE_LOCK:
        AUTH.clear()
        AUTH.update(state=state, message=message)
        AUTH.update(fields)


def expire_wait():
    # Called under STATE_LOCK; never expire a callback that's already being exchanged.
    if PENDING and time.monotonic() >= PENDING["deadline"]:
        PENDING.clear()
        set_status("error", "浏览器授权已过期，请重新打开授权页。")


def native_login():
    cli = shutil.which("copilot.exe" if os.name == "nt" else "copilot")
    if not cli and os.name == "nt":
        cli = r"D:\google_download\copilot-win32-x64\copilot.exe"
    if not cli or not Path(cli).is_file():
        raise Problem("未找到 Copilot CLI。请安装并加入 Path。")
    env = {k: v for k, v in os.environ.items() if k.upper() not in {
        "GITHUB_TOKEN", "GH_TOKEN", "COPILOT_GITHUB_TOKEN", "GH_HOST", "COPILOT_GH_HOST",
        "LOCAL_GITHUB_APP_CLIENT_SECRET"}}
    env["NO_COLOR"] = "1"
    with subprocess.Popen([cli, "login", "--web-flow", "--host", "https://github.com"],
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          env=env, encoding="utf-8", errors="replace") as process:
        timer = threading.Timer(600, process.kill)
        timer.daemon = True
        timer.start()
        account = None
        diagnostics = []
        try:
            for raw in process.stdout:
                line = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", raw)
                # Keep useful failure details without exposing OAuth URLs or credentials.
                detail = re.sub(r"https?://\S+", "[URL hidden]", line.strip())
                detail = re.sub(r"(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]+", "[REDACTED]", detail)
                detail = re.sub(r"(?i)(bearer\s+)\S+", r"\1[REDACTED]", detail)
                detail = re.sub(r'''(?i)((?:[\w-]*(?:token|secret)|code|code_verifier|state)["']?\s*[:=]\s*["']?)[^\s,"'}]+''',
                                r"\1[REDACTED]", detail)
                if detail:
                    diagnostics.append(detail[:500])
                    diagnostics = diagnostics[-8:]
                match = re.search(r"(?:signed in successfully as|logged in as)\s+([A-Za-z0-9-]+)\b", line, re.I)
                if match and LOGIN.fullmatch(match[1]):
                    account = match[1]
                link = re.search(r"https://github\.com/login/oauth/authorize\?[^\s<>\"']+", line)
                if link:
                    set_status("pending", "请在 GitHub 授权，完成后回到此页。",
                               verification_url=link[0])
            rc = process.wait()
        finally:
            timer.cancel()
    if rc:
        detail = "\n".join(diagnostics)
        if "Login succeeded, but the token was not saved" in detail:
            raise Problem("GitHub 授权成功，但 Copilot CLI 未能保存登录凭据。"
                          "请确认系统钥匙串可用，并在本机终端中启动本服务；"
                          "受限环境可能无法访问钥匙串。也可在终端运行 copilot login 查看提示。")
        raise Problem(f"Copilot 网页登录未完成（退出码 {rc}）。\n{detail}".rstrip())
    if not account:
        raise Problem("CLI 已退出，但未返回可识别的登录账号；可在 Copilot 输入 /user 核对。")
    return account


def start_login(mode="cli"):
    global LAST_EXCHANGE
    with STATE_LOCK:
        expire_wait()
        if AUTH["state"] == "pending":
            raise Problem("已有授权正在进行。")
        if mode not in ("cli", "app"):
            raise Problem("无效的登录方式。")
        if mode == "app":
            if not app_configured():
                raise Problem("GitHub App 尚未配置完成。")
            state, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(64)
            challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
            url = "https://github.com/login/oauth/authorize?" + urlencode({
                "client_id": APP_ID, "redirect_uri": CALLBACK, "state": state,
                "code_challenge": challenge, "code_challenge_method": "S256", "prompt": "select_account"})
            PENDING.update(state=state, verifier=verifier, deadline=time.monotonic()+600)
            LAST_EXCHANGE = None
            set_status("pending", "请在 GitHub 选择本次要授权的账号。", verification_url=url)
            return {"verification_url": url}
        set_status("pending", "正在打开系统浏览器中的 GitHub 授权页…")

    def worker():
        try:
            account = native_login()
            set_status("done", f"已登录 {account}，可直接使用本机 Copilot CLI。", login=account)
        except Problem as error:
            set_status("error", str(error))
        except Exception as error:
            set_status("error", f"启动或等待 Copilot CLI 失败（{type(error).__name__}）。")
    threading.Thread(target=worker, daemon=True).start()
    return {}


def accept_callback(query):
    with STATE_LOCK:
        expire_wait()
        states = query.get("state", [])
        if (not PENDING or len(states) != 1 or not secrets.compare_digest(
                states[0].encode(), PENDING["state"].encode())):
            raise Problem("授权链接无效、已处理或已超时。")
        verifier = PENDING.pop("verifier")
        PENDING.clear()
        set_status("pending", "GitHub 已回调，正在兑换令牌。")
    stage = "兑换令牌"
    try:
        codes = query.get("code", [])
        if query.get("error") or len(codes) != 1 or not codes[0]:
            raise Problem("GitHub 授权已取消或没有返回授权码。")
        token_response = github_json("github.com", "POST", TOKEN_PATH, {
            "Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded",
            "User-Agent": "Local-Copilot-Accounts"}, urlencode({
            "client_id": APP_ID, "client_secret": client_secret(), "code": codes[0],
            "redirect_uri": CALLBACK, "code_verifier": verifier}).encode())
        token = token_response.get("access_token")
        if not isinstance(token, str) or not re.fullmatch(r"ghu_[A-Za-z0-9_]+", token):
            raise Problem("GitHub 没有签发 GitHub App 用户令牌，请检查应用注册、回调地址和密钥。")
        stage = "向 GitHub 核对账号"
        set_status("pending", stage + "…")
        actual, uid = github_identity(token)
        stage = "保存本地账号文件"
        set_status("pending", stage + "…")
        saved = archive_verified(actual, uid, token)
        set_status("done", f"已核对 {actual}，令牌已保存。", file=saved["file"], login=actual)
    except Problem as error:
        set_status("error", f"{stage}失败。{error}")
    except (OSError, subprocess.SubprocessError) as error:
        number = getattr(error, "winerror", None) or getattr(error, "errno", None)
        detail = f"，错误码 {number}" if number else ""
        set_status("error", f"{stage}失败（{type(error).__name__}{detail}）。")
    except Exception as error:
        set_status("error", f"{stage}失败（{type(error).__name__}）。")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, data, mime="application/json; charset=utf-8"):
        if not isinstance(data, bytes):
            data = json.dumps(data, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(data)

    def local(self):
        return self.headers.get("Host") == f"{HOST}:{PORT}"

    def do_GET(self):
        if not self.local():
            return self.reply(403, {})
        if self.path == "/health":
            return self.reply(200, {"app": "copilot-local-accounts", "login": "browser-only", "default": "cli"})
        if urlsplit(self.path).path == "/callback":
            try:
                accept_callback(parse_qs(urlsplit(self.path).query, keep_blank_values=True, max_num_fields=12))
            except ValueError:
                return self.reply(400, "授权链接无效或已过期。".encode(), "text/plain; charset=utf-8")
            self.send_response(303)
            self.send_header("Location", "/")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            return
        files = {"/": ("index.html", "text/html"), "/style.css": ("style.css", "text/css"),
                 "/client.js": ("client.js", "application/javascript")}
        if self.path in files:
            name, mime = files[self.path]
            body = (STATIC / name).read_bytes().replace(b"__LOCAL_NONCE__", NONCE.encode())
            return self.reply(200, body, mime + "; charset=utf-8")
        if self.path in ("/api/status", "/api/exchange.saz") and secrets.compare_digest(
                self.headers.get("X-Local-Key", ""), NONCE):
            with STATE_LOCK:
                expire_wait()
                status = dict(AUTH)
                trace = LAST_EXCHANGE.copy() if LAST_EXCHANGE else None
            if self.path == "/api/exchange.saz":
                if not trace or trace["status"] is None:
                    return self.reply(404, {"error": "尚未收到令牌兑换请求的 HTTP 响应。"})
                return self.reply(200, exchange_saz(trace), "application/octet-stream")
            return self.reply(200, {"auth": status, "exports": inventory(), "portable": app_configured(),
                                    "exchange": trace, "export_dir": str(EXPORTS), "export_shell": EXPORT_SHELL})
        self.reply(404, {})

    def do_POST(self):
        if not (self.local() and self.headers.get("Origin") == LOCAL
                and secrets.compare_digest(self.headers.get("X-Local-Key", "").encode("latin-1"),
                                           NONCE.encode("ascii"))):
            return self.reply(403, {"error": "请在本机页面重新打开后操作。"})
        export = self.path == "/api/export"
        if export:
            key = self.headers.get("X-Export-Key", "").encode("latin-1")
            if not secrets.compare_digest(key, EXPORT_KEY.encode("ascii")):
                return self.reply(403, {"error": "请通过启动窗口里的链接打开页面后导出。"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            limit = 64 * 1024 if export else 8192
            if export and length > limit:
                raise Problem("导出脚本过长，请缩短后重试。")
            if not 0 < length <= limit or self.headers.get_content_type() != "application/json":
                raise Problem("无效请求。")
            data = json.loads(self.rfile.read(length))
            if not isinstance(data, dict):
                raise Problem("无效请求。")
            if self.path == "/api/login":
                result = start_login(data.get("mode", "cli"))
            elif export:
                result = run_export(data.get("script"))
            else:
                return self.reply(404, {})
            self.reply(200, result)
        except Problem as e:
            self.reply(400, {"error": str(e)})
        except (ValueError, OSError, http.client.HTTPException, subprocess.SubprocessError):
            self.reply(400, {"error": "请求未完成。请检查请求或本机目录权限。"})


class LocalServer(ThreadingHTTPServer):
    def server_bind(self):
        if os.name == "nt":
            self.allow_reuse_address = False
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


if __name__ == "__main__":
    if "--configure-app" in sys.argv:
        if sys.platform != "darwin":
            sys.exit("Windows 上请使用 configure-app.cmd。" if os.name == "nt" else "此配置入口需要 macOS 钥匙串。")
        try:
            configure_macos_app()
        except (Problem, OSError, EOFError) as error:
            sys.exit(str(error))
        sys.exit(0)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    with LocalServer((HOST, PORT), Handler) as server:
        export_url = f"{LOCAL}/#export={EXPORT_KEY}"
        print(f"Copilot Accounts: {export_url}", flush=True)
        if "--open" in sys.argv:
            webbrowser.open(export_url)
        server.serve_forever()
