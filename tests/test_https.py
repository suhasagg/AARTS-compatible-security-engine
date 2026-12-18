"""End-to-end TLS tests on loopback using an ephemeral, test-only certificate authority."""

import asyncio
import http.client
import shutil
import ssl
import subprocess
import tempfile
import unittest
from pathlib import Path

from aarts_engine import Engine, ProtocolError
from aarts_engine.remote import EVENT_PATH, RemoteChannel, make_app, server_context
from aarts_engine.wire import decode, encode
from tests.support import event

try:
    from aiohttp import web
except ImportError:
    web = None


def certificates(path):
    def openssl(*args):
        subprocess.run(["openssl", *args], check=True, cwd=path,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=12)

    openssl("req", "-new", "-x509", "-nodes", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:P-256", "-days", "1",
            "-keyout", "ca.key", "-out", "ca.pem", "-subj", "/CN=test-local-ca",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    for name in ("server", "client", "second"):
        (path / "ext").write_text(
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
            + ("subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n"
               if name == "server" else "extendedKeyUsage=clientAuth\n")
        )
        openssl("req", "-new", "-nodes", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                "-subj", "/CN=" + name, "-keyout", name + ".key", "-out", "request.csr")
        openssl("x509", "-req", "-in", "request.csr", "-CA", "ca.pem",
                "-CAkey", "ca.key", "-CAcreateserial", "-days", "1", "-extfile", "ext",
                "-out", name + ".pem")


@unittest.skipUnless(web and shutil.which("openssl"), "Install remote extra and OpenSSL")
class TLS(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        root = tempfile.TemporaryDirectory()
        cls.addClassCleanup(root.cleanup)
        cls.path = Path(root.name)
        certificates(cls.path)

    async def asyncSetUp(self):
        # The two negative handshake tests intentionally close TLS before HTTP.
        loop = asyncio.get_running_loop()
        def tls_errors(loop, context):
            exc = context.get("exception")
            if isinstance(exc, ssl.SSLError) and exc.reason in {
                "SSLV3_ALERT_BAD_CERTIFICATE", "PEER_DID_NOT_RETURN_A_CERTIFICATE",
                "TLSV1_ALERT_UNKNOWN_CA",
            }:
                return
            loop.default_exception_handler(context)
        loop.set_exception_handler(tls_errors)
        p = self.path
        self.engine = Engine()
        self.addCleanup(self.engine.close)
        ctx = server_context(p / "server.pem", p / "server.key", p / "ca.pem")
        runner = web.AppRunner(make_app(self.engine), access_log=None)
        await runner.setup()
        self.addAsyncCleanup(runner.cleanup)
        site = web.TCPSite(runner, "127.0.0.1", 0, ssl_context=ctx)
        await site.start()
        self.port = runner.addresses[0][1]

    def remote(self, name="client", host="127.0.0.1", consent=True):
        p = self.path
        return RemoteChannel(host, self.port, server_ca=p / "ca.pem", cert=p / (name + ".pem"),
                             key=p / (name + ".key"), consent=consent, timeout=3)

    async def test_verified_round_trip(self):
        def run():
            with self.remote() as remote:
                with self.assertRaises(ProtocolError):
                    remote.request(event())
                self.assertTrue(remote.request({"aarts_version": "0"})["compatible"])
                self.assertEqual(remote.request(event("SessionStart"))["decision"], "allow")
                self.assertEqual(remote.request(event())["decision"], "allow")
                self.assertEqual(remote.request(event(tool_name="shell"))["decision"], "ask")
                self.assertEqual(remote.request(event(tool_name="file_delete"))["decision"], "deny")
            with self.remote("second") as remote:
                remote.request({"aarts_version": "0"})
                self.assertEqual(remote.request(event())["matched_rule_id"], "session.missing")
        await asyncio.to_thread(run)

    async def test_missing_consent(self):
        with self.assertRaises(ValueError):
            self.remote(consent=False)

    async def test_wrong_server_identity(self):
        def run():
            with self.remote(host="localhost") as remote, self.assertRaises(ssl.SSLCertVerificationError):
                remote.request({"aarts_version": "0"})
        await asyncio.to_thread(run)
        self.assertEqual(self.engine.store.recent(), [])

    async def test_client_certificate_and_version_required(self):
        def run():
            for cert in (False, True):
                ctx = ssl.create_default_context(cafile=str(self.path / "ca.pem"))
                if cert:
                    ctx.load_cert_chain(self.path / "client.pem", self.path / "client.key")
                conn = http.client.HTTPSConnection("127.0.0.1", self.port, context=ctx, timeout=3)

                def post():
                    conn.request("POST", EVENT_PATH, encode(event("SessionStart")),
                                 {"Content-Type": "application/json"})
                    return conn.getresponse()
                try:
                    if cert:
                        reply = post()
                        self.assertEqual(reply.status, 409)
                        self.assertEqual(decode(reply.read())["error"], "version_check_required")
                    else:
                        with self.assertRaises((ssl.SSLError, ConnectionError)):
                            post()
                finally:
                    conn.close()
        await asyncio.to_thread(run)
        self.assertEqual(self.engine.store.recent(), [])
