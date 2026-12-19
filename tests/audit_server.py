"""Start the real server with an audit hook that records network calls.

    python -I tests/audit_server.py <events-file> <port-file> [webhook]

Every audit event that would reach the network (connect, send to an address,
name resolution) is appended to <events-file> from the moment the interpreter
starts, before the server is built. The port the server bound is written to
<port-file>. With "webhook", the payment-notification receiver
(host.webhook) is started instead. Used by test_no_outbound.py,
test_shutdown.py and test_webhook.py.
"""

import os
import sys

EVENTS = {"socket.connect", "socket.sendto", "socket.sendmsg", "socket.getaddrinfo",
          "socket.gethostbyname", "socket.gethostbyaddr", "socket.getnameinfo",
          "urllib.Request", "http.client.connect", "ftplib.connect", "smtplib.connect",
          "poplib.connect", "imaplib.open", "nntplib.connect", "telnetlib.Telnet.open"}


def install(events_path):
    def hook(event, args):
        if event in EVENTS:
            with open(events_path, "a", encoding="utf-8") as fh:
                fh.write("%s %r\n" % (event, args[1:2]))

    sys.addaudithook(hook)


def main(events_path, port_path, which="server"):
    install(events_path)
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

    def ready(httpd):
        with open(port_path + ".tmp", "w") as fh:
            fh.write(str(httpd.server_address[1]))
        os.replace(port_path + ".tmp", port_path)

    if which == "webhook":
        from host import httpd as httpd_mod, webhook
        receiver = webhook.build()
        cfg = receiver.cfg
        httpd_mod.serve(receiver, httpd_mod.http_server(receiver, cfg.webhook_bind,
                                                        cfg.webhook_port, 16), ready=ready)
        return
    from host import server
    server.serve(server.build(), ready=ready)


if __name__ == "__main__":
    main(*sys.argv[1:4])
