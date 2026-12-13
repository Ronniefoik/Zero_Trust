"""Fail-closed mTLS API launcher; one worker owns the in-memory demo state."""

import os
import ssl

import uvicorn

from .api import create_app


def tls_context(_config=None, _default_factory=None):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(os.environ["TLS_CERT_FILE"], os.environ["TLS_KEY_FILE"])
    context.load_verify_locations(cafile=os.environ["TLS_CLIENT_CA"])
    context.verify_mode = ssl.CERT_REQUIRED
    return context


if __name__ == "__main__":
    uvicorn.run(
        create_app(), host=os.environ.get("API_BIND_HOST", "0.0.0.0"),
        port=int(os.environ.get("API_PORT", "8443")),
        ssl_context_factory=tls_context,
        proxy_headers=False, access_log=False, server_header=False,
    )
