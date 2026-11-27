import hashlib
import base64
from http.client import HTTPConnection
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
import zipfile
from urllib.parse import parse_qs, urlencode, urlsplit
from unittest.mock import Mock, patch

import app


class ScriptExportTests(unittest.TestCase):
    def test_export_requires_the_startup_key_and_local_origin(self):
        with tempfile.TemporaryDirectory() as folder, app.LocalServer((app.HOST, 0), app.Handler) as server:
            port = server.server_port
            local = f"http://{app.HOST}:{port}"
            with patch.multiple(app, PORT=port, LOCAL=local, EXPORTS=Path(folder), APP_ID=""), \
                    patch.object(app, "run_export", return_value={}) as run:
                worker = threading.Thread(target=server.serve_forever)
                worker.start()
                connection = HTTPConnection(app.HOST, port, timeout=5)
                try:
                    connection.request("GET", "/")
                    response = connection.getresponse()
                    self.assertEqual(response.status, 200)
                    self.assertNotIn(app.EXPORT_KEY.encode(), response.read())

                    headers = {"Origin": local, "X-Local-Key": app.NONCE, "Content-Type": "application/json"}
                    connection.request("GET", "/api/status", headers=headers)
                    response = connection.getresponse()
                    self.assertEqual(json.loads(response.read())["export_shell"], app.EXPORT_SHELL)
                    for supplied, status in (({}, 403), ({"X-Export-Key": "wrong"}, 403),
                                             ({"X-Export-Key": app.EXPORT_KEY, "Origin": "null"}, 403),
                                             ({"X-Export-Key": app.EXPORT_KEY}, 200)):
                        connection.request("POST", "/api/export", b'{"script":"echo test"}', {**headers, **supplied})
                        response = connection.getresponse()
                        self.assertEqual(response.status, status)
                        response.read()
                    run.assert_called_once_with("echo test")
                finally:
                    connection.close()
                    server.shutdown()
                    worker.join()

    @unittest.skipUnless(os.name == "nt", "requires Windows CMD")
    def test_export_runs_a_batch_file_in_the_export_directory(self):
        with tempfile.TemporaryDirectory(prefix="export test & ") as folder:
            exports = Path(folder) / "exports"
            script = ('goto main\nexit /b 99\n:main\necho 导出完成>result.txt\n'
                      'echo 中文输出\necho stderr>&2\nexit /b 7')
            with patch.object(app, "EXPORTS", exports):
                result = app.run_export(script)
            self.assertEqual((exports / "result.txt").read_text(encoding="utf-8").strip(), "导出完成")
            self.assertEqual(result["exit_code"], 7)
            self.assertEqual(result["output"].splitlines(), ["中文输出", "stderr"])
            self.assertFalse(result["truncated"])

    @unittest.skipUnless(os.name == "posix", "requires Bash")
    def test_bash_export_runs_relative_script_and_returns_its_output(self):
        with tempfile.TemporaryDirectory(prefix="export test & ") as folder:
            (Path(folder) / "my export.sh").write_bytes(
                'printf "导出完成" > result.txt\nprintf "stderr\\n" >&2\nexit 7\n'.encode())
            exports = Path(folder) / "exports"
            with patch.object(app, "EXPORTS", exports):
                result = app.run_export('echo start\r\nbash "../my export.sh"')
            self.assertEqual((exports / "result.txt").read_text(encoding="utf-8"), "导出完成")
            self.assertEqual(result, {"exit_code": 7, "output": "start\nstderr\n", "truncated": False})

    @unittest.skipUnless(os.name == "posix", "requires POSIX process groups")
    def test_bash_timeout_releases_export_lock(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(app, "EXPORTS", Path(folder)):
            with patch.object(app, "EXPORT_TIMEOUT", 0.2):
                result = app.run_export("sleep 60 & wait")
            self.assertIsNone(result["exit_code"])
            self.assertEqual(app.run_export("echo ready")["output"], "ready\n")


class MacConfigurationTests(unittest.TestCase):
    def test_configuration_uses_keychain_and_persists_client_id_after_success(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(app, "RUNTIME", Path(folder)), \
                patch("builtins.input", return_value="example-client"), patch("builtins.print"), \
                patch.object(app.subprocess, "run") as run:
            client_file = Path(folder) / "github-app-client-id.txt"
            client_file.write_text("previous", encoding="ascii")
            run.return_value.returncode = 1
            with self.assertRaises(app.Problem):
                app.configure_macos_app()
            self.assertEqual(client_file.read_text(), "previous")
            run.return_value.returncode = 0
            app.configure_macos_app()
            run.assert_called_with(["/usr/bin/security", "add-generic-password", "-U", "-s",
                                    app.KEYCHAIN_SERVICE, "-a", "example-client", "-w"])
            self.assertEqual(client_file.read_text(), "example-client")

    def test_status_only_reads_keychain_metadata_before_exchange(self):
        with patch.object(app.sys, "platform", "darwin"), \
                patch.multiple(app, APP_ID="example-client", APP_SECRET=""), \
                patch.object(app.subprocess, "run") as run:
            run.return_value.returncode = 1
            self.assertFalse(app.app_configured())
            with self.assertRaises(app.Problem):
                app.client_secret()
            run.return_value.returncode = 0
            run.return_value.stdout = b"test-secret\n"
            self.assertTrue(app.app_configured())
            lookup = ["/usr/bin/security", "find-generic-password", "-s", app.KEYCHAIN_SERVICE,
                      "-a", "example-client"]
            self.assertEqual(run.call_args.args[0], lookup)
            self.assertEqual(app.client_secret(), "test-secret")
            self.assertEqual(run.call_args.args[0], lookup + ["-w"])


class BrowserLoginTests(unittest.TestCase):
    def setUp(self):
        self.files = tempfile.TemporaryDirectory()
        self.addCleanup(self.files.cleanup)
        for name, value in (("EXPORTS", Path(self.files.name).resolve()/"exports"), ("APP_ID", "test-id"),
                            ("APP_SECRET", "test-secret"), ("AUTH", {"state":"idle","message":""}),
                            ("PENDING", {}), ("LAST_EXCHANGE", None)):
            patcher = patch.object(app, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def start(self):
        link = urlsplit(app.start_login("app")["verification_url"])
        self.assertEqual((link.hostname, link.path), ("github.com", "/login/oauth/authorize"))
        query = parse_qs(link.query)
        self.assertNotIn("login", query)
        self.assertEqual(query["redirect_uri"], [app.CALLBACK])
        self.assertEqual(query["code_challenge_method"], ["S256"])
        return query

    def test_callback_verifies_real_identity_and_saves_versioned_file(self):
        token = "ghu_" + "test" * 10
        for i in range(2):
            session = self.start()
            def github(host, method, path, headers, body=None):
                if method == "POST":
                    self.assertEqual((host,path), ("github.com","/login/oauth/access_token"))
                    params = parse_qs(body.decode())
                    verifier = params["code_verifier"][0].encode()
                    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier).digest()).rstrip(b"=").decode()
                    self.assertEqual(session["code_challenge"], [challenge])
                    return {"access_token":token}
                self.assertEqual((host, path), ("api.github.com","/user"))
                self.assertEqual(headers["Authorization"], "Bearer "+token)
                return {"login":"Alice","id":42}
            with patch.object(app,"github_json", side_effect=github):
                app.accept_callback({"state":session["state"],"code":["test-code"]})
            self.assertEqual(app.AUTH["state"], "done")
            saved = Path(app.AUTH["file"])
            self.assertEqual(saved.parent.parent.name, "alice-42")
            self.assertEqual(saved.read_text(), token)
            if os.name == "posix":
                self.assertEqual(saved.stat().st_mode & 0o077, 0)
                self.assertEqual(saved.parent.stat().st_mode & 0o077, 0)
            self.assertNotIn(token, json.dumps(app.AUTH))
            with self.assertRaises(app.Problem):
                app.accept_callback({"state":session["state"],"code":["test-code"]})
        self.assertEqual(app.inventory()[0]["versions"], 2)

    def test_stale_callback_and_double_start(self):
        session = self.start()
        with self.assertRaises(app.Problem):
            app.start_login()
        with self.assertRaises(app.Problem):
            app.accept_callback({"state":["wrong"], "code":["test-code"]})
        self.assertEqual(app.PENDING["state"], session["state"][0])
        app.PENDING["deadline"] = 0
        with self.assertRaises(app.Problem):
            app.accept_callback({"state":session["state"], "code":["test-code"]})
        self.assertEqual(app.AUTH["state"], "error")
        self.assertFalse(app.EXPORTS.exists())

    def test_denied_and_failed_identity_leave_no_file(self):
        session = self.start()
        with patch.object(app,"github_json") as call:
            app.accept_callback({"state":session["state"],"error":["access_denied"]})
            call.assert_not_called()
        self.assertEqual(app.AUTH["state"],"error")
        session = self.start()
        with patch.object(app,"github_json", side_effect=[{"access_token":"ghu_fixture"},app.Problem("HTTP 403")]):
            app.accept_callback({"state":session["state"],"code":["test-code"]})
        self.assertIn("核对账号",app.AUTH["message"])
        self.assertIn("403",app.AUTH["message"])
        self.assertFalse(app.EXPORTS.exists())

    def test_disk_error_is_identified_separately(self):
        session = self.start()
        with patch.object(app,"github_json", side_effect=[{"access_token":"ghu_fixture"},{"login":"Alice","id":5}]), \
                patch.object(app,"owner_directory", side_effect=PermissionError(13,"denied")):
            app.accept_callback({"state":session["state"],"code":["test-code"]})
        self.assertIn("保存本地账号文件",app.AUTH["message"])
        self.assertIn("13",app.AUTH["message"])
        self.assertEqual(app.inventory(), [])

    def test_only_sent_app_exchange_is_recorded_and_secrets_never_reach_saz(self):
        data = {"client_id":"public-id", "redirect_uri":app.CALLBACK,
                "client_secret":"secret-fixture", "code":"auth-code-fixture", "code_verifier":"pkce-fixture"}
        headers = {"Content-Type":"application/x-www-form-urlencoded"}
        with patch.object(app.http.client, "HTTPSConnection") as connection:
            conn = connection.return_value
            conn.request.side_effect = OSError
            with self.assertRaises(app.Problem):
                app.github_json("github.com", "POST", app.TOKEN_PATH, headers, urlencode(data).encode())
            self.assertIsNone(app.LAST_EXCHANGE)
            conn.request.side_effect = None
            response = conn.getresponse.return_value
            response.status = 200
            response.read.return_value = b'{"access_token":"response-token-fixture"}'
            app.github_json("github.com", "POST", app.TOKEN_PATH, headers, urlencode(data).encode())
            response.status = 403
            with self.assertRaisesRegex(app.Problem, "HTTP 403"):
                app.github_json("api.github.com", "GET", "/user", {"Authorization":"Bearer identity-fixture"})
            self.assertEqual(app.LAST_EXCHANGE["status"], 200)
            with self.assertRaises(app.Problem):
                app.github_json("github.com", "POST", app.TOKEN_PATH, headers, urlencode(data).encode())
        trace = app.LAST_EXCHANGE
        self.assertEqual(trace["status"], 403)
        parsed = parse_qs(trace["body"])
        self.assertEqual(parsed["client_id"], ["public-id"])
        self.assertEqual(parsed["code"], ["REDACTED"])
        with zipfile.ZipFile(io.BytesIO(app.exchange_saz(trace))) as archive:
            content = b'\n'.join(archive.read(name) for name in archive.namelist())
            self.assertTrue(archive.read("raw/1_c.txt").endswith(trace["body"].encode()))
            self.assertIn(b'HTTP/1.1 403', archive.read("raw/1_s.txt"))
        for value in ("secret-fixture","auth-code-fixture","pkce-fixture","response-token-fixture","identity-fixture"):
            self.assertNotIn(value, json.dumps(trace))
            self.assertNotIn(value.encode(), content)

    def test_issuer_chain_fallback_precedes_single_post(self):
        first, second = Mock(), Mock()
        error = app.ssl.SSLCertVerificationError()
        error.verify_code = 2
        error.verify_message = "unable to get issuer certificate"
        first.connect.side_effect = error
        second.getresponse.return_value.status = 200
        second.getresponse.return_value.read.return_value = b'{"ok":true}'
        with patch.object(app, "certifi") as bundle, \
                patch.object(app.ssl, "create_default_context") as contexts, \
                patch.object(app.http.client, "HTTPSConnection", side_effect=[first, second]):
            bundle.where.return_value = "public-roots.pem"
            result = app.github_json("github.com", "POST", app.TOKEN_PATH,
                                     {"Content-Type":"application/x-www-form-urlencoded"}, b"code=fixture")
        self.assertTrue(result["ok"])
        contexts.assert_called_with(cafile="public-roots.pem")
        first.request.assert_not_called()
        first.close.assert_called_once()
        second.request.assert_called_once()

    def test_other_tls_or_response_failures_never_retry(self):
        for stage in ("hostname", "read"):
            with self.subTest(stage=stage), patch.object(app.http.client, "HTTPSConnection") as factory:
                conn = factory.return_value
                if stage == "hostname":
                    error = app.ssl.SSLCertVerificationError()
                    error.verify_code = 62
                    error.verify_message = "hostname mismatch"
                    conn.connect.side_effect = error
                    detail = "hostname mismatch"
                else:
                    conn.getresponse.side_effect = app.ssl.SSLEOFError()
                    detail = "SSLEOFError"
                with self.assertRaisesRegex(app.Problem, detail):
                    app.github_json("github.com", "POST", app.TOKEN_PATH,
                                    {"Content-Type":"application/x-www-form-urlencoded"}, b"code=fixture")
                factory.assert_called_once()
                self.assertEqual(conn.request.call_count, int(stage == "read"))

    def test_default_entry_always_runs_cli_without_using_app_credentials(self):
        for secret in ("", "test-secret"):
            with self.subTest(secret_configured=bool(secret)), patch.object(app, "APP_SECRET", secret), \
                    patch.object(app, "app_configured", side_effect=AssertionError), \
                    patch.object(app, "native_login", return_value="Alice") as native, \
                    patch.object(app.threading, "Thread") as thread:
                self.assertEqual(app.start_login(), {})
                thread.return_value.start.assert_called_once_with()
                thread.call_args.kwargs["target"]()
                native.assert_called_once_with()
                self.assertEqual(app.AUTH["login"], "Alice")
                self.assertEqual(app.AUTH["state"], "done")
                self.assertFalse(app.PENDING)

    def test_native_login_forces_web_flow_and_reads_returned_name(self):
        popen = app.subprocess.Popen
        def capture(args, **kwargs):
            self.assertEqual(args[1:],["login","--web-flow","--host","https://github.com"])
            self.assertNotIn("GH_TOKEN", kwargs["env"])
            kwargs["env"]["PYTHONIOENCODING"] = "utf-8"
            return popen([sys.executable,"-c","print('Signed in successfully as Alice.')"],**kwargs)
        with patch.object(app.shutil, "which", return_value=sys.executable) as find_cli, \
                patch.dict(app.os.environ, {"GH_TOKEN":"fixture"}), \
                patch.object(app.subprocess, "Popen", side_effect=capture):
            self.assertEqual(app.native_login(), "Alice")
            find_cli.assert_called_once_with("copilot.exe" if os.name == "nt" else "copilot")

    def test_native_login_reports_failure_without_oauth_secrets(self):
        popen = app.subprocess.Popen
        output = ("https://github.com/login/oauth/authorize?state=private-state\n"
                  "Authorization: Bearer private-bearer\n"
                  'access_token="private-token" code=private-code\n'
                  "ghu_fixturesecret github_pat_fixturesecret\n"
                  "Error: EPERM: operation not permitted, open '/Users/test/.copilot/config.json'")
        def capture(args, **kwargs):
            kwargs["env"]["PYTHONIOENCODING"] = "utf-8"
            return popen([sys.executable, "-c", f"import sys; print({output!r}); sys.exit(1)"], **kwargs)
        with patch.object(app.shutil, "which", return_value=sys.executable), \
                patch.object(app.subprocess, "Popen", side_effect=capture):
            with self.assertRaises(app.Problem) as caught:
                app.native_login()
        message = str(caught.exception)
        self.assertIn("EPERM", message)
        self.assertIn("config.json", message)
        for secret in ("private-state", "private-bearer", "private-token", "private-code",
                       "ghu_fixturesecret", "github_pat_fixturesecret"):
            self.assertNotIn(secret, message)

    def test_native_login_distinguishes_credential_storage_failure(self):
        with patch.object(app.shutil, "which", return_value=sys.executable), \
                patch.object(app.subprocess, "Popen") as popen:
            process = popen.return_value.__enter__.return_value
            process.stdout = iter(["Login succeeded, but the token was not saved.\n"])
            process.wait.return_value = 1
            with self.assertRaisesRegex(app.Problem, "GitHub 授权成功.*保存登录凭据"):
                app.native_login()
