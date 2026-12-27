#!/usr/bin/env python3
"""Generate a self-signed TLS certificate for the HTTPS PoC server.

Creates certs/cert.pem and certs/key.pem (RSA 2048, 397 days) with SANs for
localhost, 127.0.0.1, ::1 and this machine's LAN IP, so the page can be
reached from the phone by IP without extra warnings.

Uses the `cryptography` package when available, otherwise falls back to the
`openssl` CLI. Run with no arguments:

    python3 generate_cert.py
"""
import datetime
import ipaddress
import os
import socket
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CERT = os.path.join(HERE, "certs", "cert.pem")
KEY = os.path.join(HERE, "certs", "key.pem")
DAYS = 397  # iOS/Safari cap for trusting a self-signed cert


def lan_ip():
    """Local IPv4 the phone will use to reach us (no external traffic)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))  # never sent; just picks a route
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def all_ipv4s():
    """Every local IPv4 (default-route one + all hostname-resolved ones),
    so the cert stays valid when DHCP or a VPN changes our address."""
    ips = {lan_ip()}
    try:
        for ip in socket.gethostbyname_ex(socket.gethostname())[2]:
            ips.add(ip)
    except OSError:
        pass
    return sorted(i for i in ips if not i.startswith("127."))


def san_list():
    sans = {"DNS:localhost", "IP:127.0.0.1", "IP:::1"}
    sans.update(f"IP:{ip}" for ip in all_ipv4s())
    return sorted(sans)


def generate_with_openssl():
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", KEY, "-out", CERT,
            "-days", str(DAYS), "-nodes",
            "-subj", "/CN=iOS ARW PoC",
            "-addext", "subjectAltName=" + ",".join(san_list()),
        ],
        check=True,
    )


def generate_with_cryptography():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "iOS ARW PoC")])
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=DAYS))
    )
    general_names = [x509.DNSName("localhost")]
    for san in san_list():
        kind, _, value = san.partition(":")
        if kind == "IP":
            general_names.append(x509.IPAddress(ipaddress.ip_address(value)))
    builder = builder.add_extension(x509.SubjectAlternativeName(general_names), critical=False)
    cert = builder.sign(key, hashes.SHA256())

    with open(KEY, "wb") as f:
        f.write(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ))
    with open(CERT, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))


def main():
    os.makedirs(os.path.dirname(CERT), exist_ok=True)
    try:
        generate_with_cryptography()
    except ImportError:
        generate_with_openssl()
    os.chmod(KEY, 0o600)
    print(f"certificate: {CERT}")
    print(f"private key: {KEY}")
    print("SANs: " + ", ".join(san_list()))


if __name__ == "__main__":
    sys.exit(main())
