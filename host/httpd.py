"""The HTTP server both processes use: Python's wsgiref, one thread per
connection, at most a set number of connections at once, and a log line per
request without anything of its body or headers. It binds without looking
up the host's name, and makes no outbound connection.

serve() runs it until SIGTERM or SIGINT, then calls the application's
drain() (when it has one) before closing: see host.server.App.drain.
"""

import json
import logging
import signal
import socketserver
import threading
import time
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

log = logging.getLogger("cbom-profile-host")


class Handler(WSGIRequestHandler):
    """Logs the method, the path without its query, and the status; nothing of
    a request's body or headers."""

    timeout = 60
    server_version = "cbom-profile-host"
    sys_version = ""

    def get_environ(self):
        env = super().get_environ()
        env["cph.client"] = self.connection
        return env

    def log_request(self, code="-", size="-"):
        path = self.path.split("?", 1)[0]
        log.info("%s %s %s", self.command, path[:200], code)

    def log_error(self, *args):
        log.info("request error")

    def log_message(self, *args):
        pass


class ThreadingServer(socketserver.ThreadingMixIn, WSGIServer):
    daemon_threads = True
    # At most this many connections are handled at once; one more is answered
    # 503 at once and closed, before anything of it is read. None: no cap.
    max_connections = None
    retry_after = 10

    def server_bind(self):
        # http.server's own server_bind looks up the host's name with
        # socket.getfqdn, which can send a DNS query. This server makes no
        # outbound call, so it binds without the lookup.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]
        self.setup_environ()

    def server_activate(self):
        super().server_activate()
        self._slots = (threading.BoundedSemaphore(self.max_connections)
                       if self.max_connections else None)

    def _count(self, delta):
        with self.__dict__.setdefault("_active_lock", threading.Lock()):
            self._active = getattr(self, "_active", 0) + delta

    def active_connections(self):
        """Connections being handled now, until their answer is sent."""
        with self.__dict__.setdefault("_active_lock", threading.Lock()):
            return getattr(self, "_active", 0)

    def wait_answered(self, seconds):
        """Wait until every connection taken has been answered and closed,
        at most seconds. True if they have."""
        deadline = time.monotonic() + seconds
        while self.active_connections():
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.02)
        return True

    def process_request(self, request, client_address):
        slots = getattr(self, "_slots", None)
        if slots is not None and not slots.acquire(blocking=False):
            body = json.dumps({"error": "too many connections; try again shortly",
                               "result": "limit"}).encode()
            try:
                request.sendall(b"HTTP/1.0 503 Service Unavailable\r\n"
                                b"Content-Type: application/json; charset=utf-8\r\n"
                                b"Retry-After: %d\r\nContent-Length: %d\r\n"
                                b"Connection: close\r\n\r\n%s"
                                % (self.retry_after, len(body), body))
            except OSError:
                pass
            self.shutdown_request(request)
            return
        self._count(1)
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._count(-1)
            if slots is not None:
                slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._count(-1)
            slots = getattr(self, "_slots", None)
            if slots is not None:
                slots.release()


def http_server(app, bind, port, max_connections=None, retry_after=10):
    """A ThreadingServer for app, with its connection cap."""

    class Server(ThreadingServer):
        pass

    Server.max_connections = max_connections
    Server.retry_after = retry_after
    return make_server(bind, port, app, server_class=Server, handler_class=Handler)


def serve(app, server, ready=None, background=()):
    """Serve until SIGTERM or SIGINT (when called in the main thread), or
    until app.stop_event is set. Then stop taking connections, let
    app.drain() finish what is running, and close."""
    stop = getattr(app, "stop_event", None) or threading.Event()
    if threading.current_thread() is threading.main_thread():
        def on_signal(signum, _frame):
            log.info("%s received: stopping", signal.Signals(signum).name)
            stop.set()
        signal.signal(signal.SIGTERM, on_signal)
        signal.signal(signal.SIGINT, on_signal)
    loop = threading.Thread(target=server.serve_forever, name="http", daemon=True)
    loop.start()
    for target in background:
        threading.Thread(target=target, args=(stop,), daemon=True).start()
    if ready:
        ready(server)
    try:
        while not stop.wait(0.5):
            if not loop.is_alive():
                break
    finally:
        drain = getattr(app, "drain", None)
        if drain is not None:
            drain(server)
        else:
            server.shutdown()
        server.server_close()
