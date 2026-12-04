"""Loopback RDP negotiation fixture. It exposes a certificate and stops before authentication."""

import socket
import ssl
import sys
from pathlib import Path


def read_exact(conn, count):
    result = bytearray()
    while len(result) < count:
        chunk = conn.recv(count - len(result))
        if not chunk:
            raise EOFError("Client closed before the negotiation request")
        result.extend(chunk)
    return bytes(result)


def main():
    certificate, key, port_file, expected = sys.argv[1:]
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certificate, key)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(45)
        Path(port_file).write_text(str(listener.getsockname()[1]))
        conn, _ = listener.accept()
        with conn:
            conn.settimeout(10)
            header = read_exact(conn, 4)
            size = int.from_bytes(header[2:], "big")
            if header[:2] != b"\x03\x00" or not 11 <= size <= 4096:
                raise ValueError("Invalid TPKT negotiation header")
            request = read_exact(conn, size - 4)
            if request[1] != 0xE0 or b"fixture-user" in request:
                raise ValueError("Client exposed its login identity before the TLS pin check")
            if expected.startswith("observe") and len(request) != 15:
                raise ValueError("Certificate probe sent a routing token or identity cookie")
            requested_protocols = int.from_bytes(request[-4:], "little")
            if requested_protocols & 0x02 == 0:
                raise ValueError("Client did not request NLA")
            # X.224 Connection Confirm with a successful RDP Negotiation Response.
            selected = 1 if expected in ("tls-only", "observe-tls-only") else 2
            conn.sendall(bytes.fromhex("030000130ed0000012340002000800") + selected.to_bytes(4, "little"))
            if selected == 1:
                if conn.recv(1):
                    raise ValueError("Client continued after a TLS-only negotiation response")
                return
            if expected in ("observe-timeout", "observe-cancel"):
                conn.settimeout(3)
                if conn.recv(1) != b"\x16":
                    raise ValueError("Probe did not start the TLS handshake")
                while conn.recv(4096):
                    pass
                return
            with context.wrap_socket(conn, server_side=True) as tls:
                first = tls.recv(1)
                if expected == "match" and first != b"\x30":
                    raise ValueError("Matching TLS pin did not permit the first CredSSP ASN.1 message")
                if expected in ("reject", "observe") and first:
                    raise ValueError("Certificate rejection or observation allowed application data")


if __name__ == "__main__":
    main()
