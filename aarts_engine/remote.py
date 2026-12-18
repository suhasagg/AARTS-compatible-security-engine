"""Optional HTTPS binding. A negotiated channel belongs to one mTLS connection."""

import asyncio
import hashlib
import http.client
import secrets
import sqlite3
import ssl
from threading import Lock
from weakref import WeakKeyDictionary

from .schema import VERDICT_VALIDATOR
from .wire import MAX_BYTES, ProtocolError, decode, encode

VERSION_PATH = "/v1/version"
EVENT_PATH = "/v1/evaluate"
REQUEST_ID = "X-AARTS-Request-ID"


def server_context(cert, key, client_ca):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    ctx.load_verify_locations(cafile=client_ca)
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def make_app(engine, concurrency=32):
    from aiohttp import web

    app = web.Application(client_max_size=MAX_BYTES + 1,
                          handler_args={"auto_decompress": False})
    channels = WeakKeyDictionary()
    slots = asyncio.Semaphore(concurrency)

    async def handle(request):
        def reply(data, status=200):
            return web.Response(body=encode(data), content_type="application/json", status=status,
                                headers={"Cache-Control": "no-store", REQUEST_ID: rid})

        rid = request.headers.get(REQUEST_ID, "")
        if len(rid) > 64 or any(c not in "0123456789abcdef" for c in rid):
            raise web.HTTPBadRequest()
        transport = request.transport
        tls = transport.get_extra_info("ssl_object") if transport else None
        if tls is None or tls.context.verify_mode != ssl.CERT_REQUIRED:
            raise web.HTTPForbidden()
        peer = tls.getpeercert(binary_form=True)
        if not peer:
            raise web.HTTPForbidden()
        if request.content_type != "application/json" or request.headers.get("Content-Encoding"):
            raise web.HTTPUnsupportedMediaType()
        if slots.locked():
            return reply({"error": "busy"}, 503)
        async with slots:
            version = request.path == VERSION_PATH
            if version:
                channels.pop(transport, None)
            elif transport not in channels:
                return reply({"error": "version_check_required"}, 409)
            try:
                async with asyncio.timeout(5):
                    raw = await request.read()
                message = decode(raw)
                if version == ("hook_point" in message):
                    raise ProtocolError("wrong_endpoint")
                if version:
                    source = "tls:" + hashlib.sha256(peer).hexdigest()
                    channel = engine.channel(source)
                    result = channel.receive(raw)
                    if result["compatible"]:
                        channels[transport] = channel
                else:
                    result = await asyncio.to_thread(channels[transport].receive, raw)
                return reply(result)
            except ProtocolError as exc:
                return reply({"error": str(exc)}, 400)
            except TimeoutError:
                return reply({"error": "timeout"}, 408)
            except sqlite3.Error:
                return reply({"error": "storage_unavailable"}, 503)

    app.router.add_post(VERSION_PATH, handle)
    app.router.add_post(EVENT_PATH, handle)
    return app


def serve(engine, args):
    from aiohttp import web

    web.run_app(make_app(engine), host=args.host, port=args.port, access_log=None,
                keepalive_timeout=30, ssl_context=server_context(args.cert, args.key, args.client_ca))


class RemoteChannel:
    """One version check per connection. No redirects, proxies or implicit retries."""

    def __init__(self, host, port, *, server_ca, cert, key, consent=False, timeout=5):
        if consent is not True:
            raise ValueError("Remote evaluation requires explicit consent")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_verify_locations(cafile=server_ca)
        ctx.load_cert_chain(cert, key)
        self._conn = http.client.HTTPSConnection(host, port, context=ctx, timeout=timeout)
        # Do not let http.client silently reconnect after the version check.
        self._conn.auto_open = False
        self._lock = Lock()
        self._ready = False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def close(self):
        with self._lock:
            self._conn.close()
            self._ready = False

    def request(self, message: dict) -> dict:
        version = "hook_point" not in message
        raw = encode(message)
        decode(raw)
        with self._lock:
            try:
                if version:
                    self._ready = False
                    if self._conn.sock is None:
                        self._conn.connect()
                elif not self._ready:
                    raise ProtocolError("version_check_required")
                rid = secrets.token_hex(16)
                self._conn.request("POST", VERSION_PATH if version else EVENT_PATH, body=raw,
                                   headers={"Content-Type": "application/json", REQUEST_ID: rid})
                response = self._conn.getresponse()
                if response.status != 200 or response.getheader(REQUEST_ID) != rid:
                    raise ProtocolError("remote_request_failed")
                result = decode(response.read(MAX_BYTES + 1))
                if version:
                    if type(result.get("compatible")) is not bool or not isinstance(result.get("engine_id"), str):
                        raise ProtocolError("invalid_version_response")
                    self._ready = result["compatible"]
                elif not VERDICT_VALIDATOR.is_valid(result):
                    raise ProtocolError("invalid_verdict")
                return result
            except Exception:
                self._conn.close()
                self._ready = False
                raise
