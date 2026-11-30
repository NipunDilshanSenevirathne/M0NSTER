"""Optional engagement-local CA for TLS interception in the gate proxy
(cage.mitm = true). Requires the `cryptography` package. The CA key never
leaves .m0nster/ca/ (0600, unreadable from the agent sandbox); only the public
certificate is exported to sandboxed tools via SSL_CERT_FILE & friends."""
from __future__ import annotations

import datetime as _dt
import ipaddress
import os
import ssl
import threading

from .paths import Eng
from .util import ensure_dir

_LOCK = threading.Lock()
_CTX: dict[str, ssl.SSLContext] = {}


def available() -> bool:
    try:
        import cryptography  # noqa: F401
        return True
    except ImportError:
        return False


def paths(eng: Eng) -> tuple:
    return eng.ca / "ca.key", eng.ca / "ca.pem"


def ensure_ca(eng: Eng):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    kp, cp = paths(eng)
    if kp.exists() and cp.exists():
        key = serialization.load_pem_private_key(kp.read_bytes(), None)
        cert = x509.load_pem_x509_certificate(cp.read_bytes())
        return key, cert
    ensure_dir(eng.ca)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"M0NSTER Cage CA ({eng.root.name})"),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "M0NSTER engagement-local CA")])
    now = _dt.datetime.now(_dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - _dt.timedelta(days=1))
            .not_valid_after(now + _dt.timedelta(days=730))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                         content_commitment=False, key_encipherment=False, data_encipherment=False,
                                         key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))
    kp.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()))
    os.chmod(kp, 0o600)
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    os.chmod(cp, 0o644)
    return key, cert


def server_context(eng: Eng, host: str) -> ssl.SSLContext:
    with _LOCK:
        if host in _CTX:
            return _CTX[host]
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

        ca_key, ca_cert = ensure_ca(eng)
        key = ec.generate_private_key(ec.SECP256R1())
        try:
            san = x509.IPAddress(ipaddress.ip_address(host))
        except ValueError:
            san = x509.DNSName(host)
        now = _dt.datetime.now(_dt.timezone.utc)
        cert = (x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host[:64])]))
                .issuer_name(ca_cert.subject).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - _dt.timedelta(days=1))
                .not_valid_after(now + _dt.timedelta(days=90))
                .add_extension(x509.SubjectAlternativeName([san]), critical=False)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .sign(ca_key, hashes.SHA256()))
        leaf = ensure_dir(eng.ca / "leaf")
        safe = "".join(ch if ch.isalnum() or ch in ".-" else "_" for ch in host)[:120]
        cf, kf = leaf / f"{safe}.pem", leaf / f"{safe}.key"
        kf.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
        os.chmod(kf, 0o600)
        cf.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + ca_cert.public_bytes(serialization.Encoding.PEM))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.set_alpn_protocols(["http/1.1"])
        ctx.load_cert_chain(str(cf), str(kf))
        _CTX[host] = ctx
        return ctx


def trust_env(eng: Eng) -> dict:
    """Environment that makes common tools trust the engagement CA."""
    _, cp = paths(eng)
    if not cp.exists():
        return {}
    p = str(cp)
    return {"SSL_CERT_FILE": p, "REQUESTS_CA_BUNDLE": p, "CURL_CA_BUNDLE": p, "NODE_EXTRA_CA_CERTS": p,
            "GIT_SSL_CAINFO": p}
