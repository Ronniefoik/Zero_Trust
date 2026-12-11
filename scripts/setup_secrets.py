"""Create new demo secrets outside the repository. Refuses to overwrite any directory."""

import argparse
import os
from pathlib import Path
import secrets
import subprocess
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def generate(directory):
    directory = Path(directory).expanduser().resolve()
    repo = Path(__file__).resolve().parents[1]
    if directory == repo or repo in directory.parents:
        raise ValueError("Secrets must live outside the repository")
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    if os.name == "nt":
        identity = subprocess.check_output(["whoami"], text=True).strip()
        subprocess.run(["icacls", str(directory), "/inheritance:r", "/grant:r", f"{identity}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F"], check=True, stdout=subprocess.DEVNULL)

    def write(name, data):
        path = directory / name
        path.write_bytes(data)
        # Parent is 0700; individual files must be readable by the mapped container UID.
        path.chmod(0o444)

    for name in ("admin_password", "client_secret", "user_password", "operator_password", "ingest_secret", "cookie_secret", "bff_csrf_secret"):
        write(name, secrets.token_urlsafe(32).encode("ascii"))
    redis_password = secrets.token_urlsafe(32)
    write("redis_password", redis_password.encode("ascii"))
    write("redis.conf", ('bind 0.0.0.0\nprotected-mode yes\nport 6379\nsave ""\nappendonly no\nrequirepass ' + redis_password + '\n').encode("ascii"))

    now = datetime.now(timezone.utc)

    def certificate(name, *, ca=None, dns=(), client=False):
        key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        builder = (x509.CertificateBuilder().subject_name(subject)
                   .issuer_name(ca[1].subject if ca else subject)
                   .public_key(key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=30))
                   .add_extension(x509.BasicConstraints(ca=not bool(ca), path_length=0 if not ca else None), critical=True))
        builder = builder.add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        builder = builder.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca[0].public_key() if ca else key.public_key()), critical=False)
        builder = builder.add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=bool(ca),
            data_encipherment=False, key_agreement=False, key_cert_sign=not bool(ca),
            crl_sign=not bool(ca), encipher_only=False, decipher_only=False,
        ), critical=True)
        if ca:
            builder = builder.add_extension(x509.ExtendedKeyUsage([
                ExtendedKeyUsageOID.CLIENT_AUTH if client else ExtendedKeyUsageOID.SERVER_AUTH,
            ]), critical=False)
        if dns:
            builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(value) for value in dns]), critical=False)
        cert = builder.sign(ca[0] if ca else key, hashes.SHA256())
        return key, cert

    def save(name, pair):
        key, cert = pair
        write(name + ".key", key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        write(name + ".crt", cert.public_bytes(serialization.Encoding.PEM))

    server_ca = certificate("Zero Trust demo server CA")
    client_ca = certificate("Zero Trust demo BFF client CA")
    save("server-ca", server_ca)
    save("client-ca", client_ca)
    save("tls", certificate("id.localtest.me", ca=server_ca, dns=("id.localtest.me", "keycloak")))
    save("api", certificate("api", ca=server_ca, dns=("api", "localhost")))
    save("bff", certificate("bff", ca=client_ca, client=True))
    return directory


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", required=True)
    args = parser.parse_args()
    print("Created demo secrets in", generate(args.directory))
