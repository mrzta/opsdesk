"""Container health check: does the web interface answer, and with the certificate we serve?

The connection is checked against the certificate file itself (a self-signed one is not in any
trust store, and it may be past its date), not skipped as `curl -k` did: another process on
that address would not pass.
"""

import http.client
import os
import ssl
import sys

STATE = os.environ.get("OPSDESK_VPN_STATE", "/var/lib/opsdesk-vpn")
PORT = int(os.environ.get("OPSDESK_VPN_PORT", "8090"))


def main():
    with open("/run/opsdesk.bind") as f:
        host = f.read().split()[0]
    with open(os.path.join(STATE, "tls", "cert.pem")) as f:
        want = ssl.PEM_cert_to_DER_cert(
            f.read().split("-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----\n"
        )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # the pin below decides, not a trust store
    conn = http.client.HTTPSConnection(host, PORT, timeout=4, context=ctx)
    try:
        conn.connect()
        if conn.sock.getpeercert(binary_form=True) != want:
            print("the certificate served is not the one on disk", file=sys.stderr)
            return 1
        conn.request("GET", "/api/health")
        return 0 if conn.getresponse().status < 400 else 1
    finally:
        conn.close()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, IndexError) as e:
        print("unhealthy: %s" % e, file=sys.stderr)
        sys.exit(1)
