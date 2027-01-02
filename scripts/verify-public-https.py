"""Verify the public HTTPS certificate of a configured deployment from Ubuntu."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import socket
import ssl


def public_context():
    # Private operator roots and SSL_CERT_FILE cannot satisfy public trust.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.hostname_checks_common_name = False
    roots = sorted(Path('/usr/share/ca-certificates/mozilla').glob('*.crt'))
    if not roots:
        raise RuntimeError('Install the Ubuntu ca-certificates package')
    context.load_verify_locations(cadata='\n'.join(p.read_text('ascii') for p in roots))
    return context


def verify(host, port):
    context = public_context()
    with socket.create_connection((host, port), timeout=15) as raw:
        with context.wrap_socket(raw, server_hostname=host) as connection:
            return dict(checkedAt=datetime.now(timezone.utc).isoformat(),
                        host=host, port=port, protocol=connection.version(),
                        expires=connection.getpeercert()['notAfter'],
                        certificateSha256=hashlib.sha256(connection.getpeercert(binary_form=True)).hexdigest(),
                        roots='Ubuntu ca-certificates / Mozilla')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('host', help='Public service DNS name without scheme or path')
    parser.add_argument('--port', default=443, type=int)
    args = parser.parse_args()
    print(json.dumps(verify(args.host, args.port), sort_keys=True))
