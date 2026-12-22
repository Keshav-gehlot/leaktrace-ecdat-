"""The listener that enrolled laptops and phones reach over the local network.

`leaktrace start` serves the console on 127.0.0.1 only. Devices talk to a second listener over
TLS 1.3 with a pre-shared key instead of a certificate (RFC 8446 section 2.2): every device has
its own random-looking 256-bit key, which travels in its enrolment code. So no certificate
authority is needed, no classical signature is used, and a computer that does not know the key
can neither pretend to be the server nor read the traffic. The enrolment code is therefore a
secret: hand it to the person directly.

Needs Python 3.13 or newer (the built programs have it). For a server with a public name use a
reverse proxy with a certificate instead (docs/TLS_DEPLOYMENT.md).
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import socket
import ssl
from http.server import ThreadingHTTPServer


def supported() -> bool:
    return bool(getattr(ssl, "HAS_PSK", False))


def link_key(secret: bytes, identity: str) -> bytes:
    """A device's own key, derived from the server's secret, so the server stores none of them."""
    return hmac.new(secret, b"leaktrace/device-link/v1\0" + identity.encode(), hashlib.sha256).digest()


def use_tls(server: ThreadingHTTPServer, secret: bytes) -> None:
    """Every accepted connection does its handshake in its own thread, so a silent client blocks nobody."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_psk_server_callback(lambda identity: link_key(secret, identity) if identity else b"")
    plain = server.finish_request

    def finish_request(request, client_address):
        request.settimeout(30)
        with ctx.wrap_socket(request, server_side=True) as tls:
            plain(tls, client_address)
    server.finish_request = finish_request
    server.handle_error = lambda *a: None       # port scans and dropped phones are not worth a stack trace


def client_context(identity: str, key: bytes) -> ssl.SSLContext:
    """Accepts a server only if it proves it has this key. A certificate is always refused: none is trusted here."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = False                  # there is no certificate to read a name from
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.set_psk_client_callback(lambda hint: (identity, key))
    return ctx


def addresses() -> list[str]:
    """This computer's addresses on its networks, the usual one first."""
    found: list[str] = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))         # nothing is sent: it only makes the system pick its outgoing address
            found.append(s.getsockname()[0])
    except OSError:
        pass
    try:
        found += [str(a[4][0]) for a in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)]
    except OSError:
        pass
    ok = [a for a in dict.fromkeys(found) if not ipaddress.ip_address(a).is_loopback]
    return [*ok, "127.0.0.1"]
