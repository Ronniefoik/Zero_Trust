"""Security behavior with real RSA signatures, HTTPS JWKS and a live mTLS listener."""

import json
import os
from pathlib import Path
import socket
import ssl
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
import uvicorn
import yaml

from scripts.setup_secrets import generate
from zero_trust.api import create_app
from zero_trust.auth import Settings, TokenVerifier
from zero_trust.bff import create_app as create_bff
from zero_trust.serve import tls_context


class IntegratedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.folder = Path(cls.temp.name)
        cls.secrets = generate(cls.folder / 'secrets')
        cls.signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.rotated_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.jwks = {'keys': [cls.jwk(cls.signing_key, 'first')]}
        cls.fetches = 0

        class JWKSHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                cls.fetches += 1
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps(cls.jwks).encode())

            def log_message(self, *_):
                pass

        cls.jwks_server = ThreadingHTTPServer(('127.0.0.1', 0), JWKSHandler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cls.secrets / 'api.crt', cls.secrets / 'api.key')
        cls.jwks_server.socket = context.wrap_socket(cls.jwks_server.socket, server_side=True)
        cls.jwks_thread = threading.Thread(target=cls.jwks_server.serve_forever, daemon=True)
        cls.jwks_thread.start()
        cls.issuer = 'https://id.localtest.me:8443/realms/zero-trust'

    @classmethod
    def tearDownClass(cls):
        cls.jwks_server.shutdown()
        cls.jwks_server.server_close()
        cls.jwks_thread.join()
        # Windows read-only secret files need write permission for cleanup.
        for path in cls.secrets.iterdir():
            path.chmod(0o600)
        cls.temp.cleanup()

    @staticmethod
    def jwk(key, kid):
        value = jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key(), as_dict=True)
        return {**value, 'kid': kid, 'alg': 'RS256', 'use': 'sig'}

    def settings(self):
        return Settings(self.issuer, 'zero-trust-api',
                        f'https://localhost:{self.jwks_server.server_port}/certs',
                        str(self.secrets / 'server-ca.crt'), str(self.folder / (self.id().split('.')[-1] + '.jsonl')))

    def token(self, roles=None, changes=None, remove=(), key=None, kid='first'):
        claims = {'iss': self.issuer, 'aud': 'zero-trust-api', 'sub': 'test-subject',
                  'exp': int(time.time()) + 300, 'roles': ['user'] if roles is None else roles}
        claims.update(changes or {})
        for field in remove:
            claims.pop(field, None)
        return jwt.encode(claims, key or self.signing_key, algorithm='RS256', headers={'kid': kid})

    def client(self):
        return TestClient(create_app(self.settings()))

    def test_role_permissions_and_preserved_resources(self):
        with self.client() as client:
            for roles in (['user'], ['admin']):
                headers = {'Authorization': 'Bearer ' + self.token(roles)}
                self.assertEqual(client.get('/api/telemetry', headers=headers).status_code, 200)
                self.assertEqual(client.get('/api/alerts', headers=headers).status_code, 200)
                self.assertEqual(client.get('/api/metrics', headers=headers).status_code, 503 if roles == ['admin'] else 403)
                self.assertEqual(client.get('/api/security-alerts', headers=headers).status_code, 503 if roles == ['admin'] else 403)
                response = client.post('/api/alerts/ALT-001/ack', headers=headers)
                self.assertEqual(response.status_code, 200 if roles == ['admin'] else 403)
            self.assertEqual(response.json(), {'id': 'ALT-001', 'status': 'potwierdzony'})
            self.assertEqual(client.post('/api/alerts/missing/ack', headers=headers).status_code, 404)
            self.assertEqual(client.post('/auth/login').status_code, 404)
            self.assertEqual(client.post('/auth/login').json(), {'error': 'not_found'})
            self.assertEqual(client.get('/docs').status_code, 404)

    def test_invalid_tokens_are_rejected(self):
        invalid = [
            '', 'malformed', self.token(changes={'exp': time.time() - 10}),
            self.token(changes={'iss': 'https://attacker.invalid'}),
            self.token(changes={'aud': 'another-api'}),
            self.token(changes={'nbf': time.time() + 100}),
            self.token(changes={'roles': 'admin'}),
            self.token(changes={'sub': ''}),
            self.token(key=self.rotated_key),
            jwt.encode({'sub': 'attacker'}, 'x' * 32, algorithm='HS256'),
        ] + [self.token(remove=[field]) for field in ('exp', 'sub', 'iss', 'aud')]
        with self.client() as client:
            for value in invalid:
                with self.subTest(token_case=invalid.index(value)):
                    response = client.get('/api/alerts', headers={'Authorization': 'Bearer ' + value})
                    self.assertEqual(response.status_code, 401)
                    self.assertEqual(response.headers['www-authenticate'], 'Bearer')

    def test_no_role_and_forged_headers_do_not_grant_permissions(self):
        with self.client() as client:
            headers = {'Authorization': 'Bearer ' + self.token([]),
                       'X-Authenticated-Role': 'admin', 'X-Authenticated-User': 'root'}
            self.assertEqual(client.get('/api/alerts', headers=headers).status_code, 403)
            headers['Authorization'] = 'Bearer ' + self.token(['user'])
            self.assertEqual(client.post('/api/alerts/ALT-001/ack', headers=headers).status_code, 403)
            del headers['Authorization']
            self.assertEqual(client.get('/api/alerts', headers=headers).status_code, 401)

    def test_jwks_cache_rotation_and_outage(self):
        verifier = TokenVerifier(self.settings())
        before = self.fetches
        verifier.verify(self.token())
        verifier.verify(self.token())
        self.assertEqual(self.fetches, before + 1)
        # Once the bounded cooldown elapses, an unknown kid refreshes the set.
        verifier.keys.cooldown_duration = 0
        type(self).jwks = {'keys': [self.jwk(self.signing_key, 'first'), self.jwk(self.rotated_key, 'rotated')]}
        try:
            self.assertEqual(verifier.verify(self.token(key=self.rotated_key, kid='rotated')).role, 'user')
        finally:
            type(self).jwks = {'keys': [self.jwk(self.signing_key, 'first')]}
        with patch.object(verifier.keys, 'get_signing_key_from_jwt', side_effect=jwt.PyJWKClientConnectionError('offline')):
            with TestClient(create_app(self.settings(), verifier)) as client:
                self.assertEqual(client.get('/api/alerts', headers={'Authorization': 'Bearer ' + self.token()}).status_code, 401)

    def test_unknown_key_refresh_is_bounded(self):
        verifier = TokenVerifier(self.settings())
        verifier.verify(self.token())
        before = self.fetches
        for _ in range(3):
            with self.assertRaises(jwt.PyJWTError):
                verifier.verify(self.token(kid='unknown'))
        self.assertEqual(self.fetches, before)

    def test_audit_has_correlation_and_no_secrets(self):
        marker = 'private-secret-value'
        token = self.token()
        with self.client() as client:
            headers = {'Authorization': 'Bearer ' + token, 'X-Request-ID': 'a' * 32,
                       'X-Forwarded-For': '192.0.2.10', 'Cookie': 'secret=' + marker}
            response = client.get('/api/alerts?token=' + marker, headers=headers)
            self.assertEqual(response.headers['x-request-id'], 'a' * 32)
            client.post('/api/alerts/' + marker + '/ack', headers={'Authorization': 'Bearer ' + self.token(['admin'])})
            client.get('/' + marker)
        raw = Path(self.settings().audit_file).read_text()
        for secret in (marker, token, 'test-subject'):
            self.assertNotIn(secret, raw)
        records = [json.loads(line) for line in raw.splitlines()]
        self.assertEqual(records[0]['source_ip'], '192.0.2.10')
        self.assertEqual(records[0]['peer_ip'], 'testclient')
        self.assertEqual(records[1]['endpoint'], '/api/alerts/{alert_id}/ack')

    def test_live_mtls_listener(self):
        tls_env = {'TLS_CERT_FILE': str(self.secrets / 'api.crt'),
                   'TLS_KEY_FILE': str(self.secrets / 'api.key'),
                   'TLS_CLIENT_CA': str(self.secrets / 'client-ca.crt')}
        listener = socket.socket()
        listener.bind(('127.0.0.1', 0))
        port = listener.getsockname()[1]
        with patch.dict(os.environ, tls_env):
            config = uvicorn.Config(create_app(self.settings()), ssl_context_factory=tls_context,
                                    access_log=False, proxy_headers=False, log_level='error')
            server = uvicorn.Server(config)
            thread = threading.Thread(target=server.run, kwargs={'sockets': [listener]}, daemon=True)
            thread.start()
            try:
                deadline = time.monotonic() + 30
                while not server.started and thread.is_alive() and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(server.started)
                base = f'https://localhost:{port}'
                for certificate in (None, 'api'):
                    context = ssl.create_default_context(cafile=self.secrets / 'server-ca.crt')
                    if certificate:
                        context.load_cert_chain(self.secrets / 'api.crt', self.secrets / 'api.key')
                    with httpx.Client(verify=context, trust_env=False, timeout=2) as client:
                        with self.assertRaises(httpx.HTTPError):
                            client.get(base + '/healthz')
                context = ssl.create_default_context(cafile=self.secrets / 'server-ca.crt')
                context.load_cert_chain(self.secrets / 'bff.crt', self.secrets / 'bff.key')
                with httpx.Client(verify=context, trust_env=False) as client:
                    self.assertEqual(client.get(base + '/healthz').status_code, 200)
                    self.assertEqual(client.get(base + '/api/alerts').status_code, 401)
                    self.assertEqual(client.get(base + '/api/alerts', headers={'Authorization': 'Bearer ' + self.token()}).status_code, 200)
            finally:
                server.should_exit = True
                thread.join(timeout=5)
                listener.close()

    def test_secret_generation_refuses_overwrite_and_repository(self):
        with self.assertRaises(FileExistsError):
            generate(self.secrets)
        with self.assertRaises(ValueError):
            generate(Path(__file__).resolve().parents[1] / 'secrets-test')


class BFFTests(unittest.TestCase):
    def test_forwarding_csrf_logout_and_error_handling(self):
        calls = []
        def handle(request):
            calls.append(request)
            return httpx.Response(200, json={'items': []})
        with tempfile.TemporaryDirectory() as folder:
            upstream = httpx.AsyncClient(base_url='https://api:8443', transport=httpx.MockTransport(handle))
            app = create_bff(upstream, b'x' * 32, Path(folder) / 'bff.jsonl')
            with TestClient(app, base_url='https://id.localtest.me:8443') as client:
                self.assertEqual(client.get('/session').status_code, 401)
                headers = {'X-Forwarded-Access-Token': 'server-only-token', 'X-Request-ID': 'a' * 32,
                           'X-Real-IP': '192.0.2.10', 'Authorization': 'Bearer attacker'}
                session = client.get('/session', headers=headers)
                self.assertNotIn('server-only-token', session.text)
                self.assertIn('HttpOnly', session.headers['set-cookie'])
                self.assertIn('Secure', session.headers['set-cookie'])
                self.assertEqual(client.get('/api/alerts', headers=headers).status_code, 200)
                self.assertEqual(client.get('/api/metrics', headers=headers).status_code, 200)
                self.assertEqual(client.get('/api/security-alerts', headers=headers).status_code, 200)
                self.assertEqual(calls[-1].headers['Authorization'], 'Bearer server-only-token')
                self.assertEqual(calls[-1].headers['X-Request-ID'], 'a' * 32)
                self.assertEqual(calls[-1].headers['X-Forwarded-For'], '192.0.2.10')
                self.assertNotIn('Cookie', calls[-1].headers)
                self.assertEqual(client.post('/api/alerts/ALT-001/ack', headers=headers).status_code, 403)
                headers.update({'Origin': 'https://attacker.invalid', 'X-CSRF-Token': session.json()['csrf_token']})
                self.assertEqual(client.post('/api/alerts/ALT-001/ack', headers=headers).status_code, 403)
                headers['Origin'] = 'https://id.localtest.me:8443'
                self.assertEqual(client.post('/api/alerts/ALT-001/ack', headers=headers).status_code, 200)
                changed = {**headers, 'X-Forwarded-Access-Token': 'another-session-token'}
                self.assertEqual(client.post('/api/alerts/ALT-001/ack', headers=changed).status_code, 403)
                logout = client.post('/logout', headers=headers, follow_redirects=False)
                self.assertEqual(logout.status_code, 200)
                self.assertIn('/oauth2/sign_out?', logout.json()['redirect_url'])
                self.assertIn('openid-connect', logout.json()['redirect_url'])
                self.assertEqual(client.get('/api/arbitrary').status_code, 404)
            self.assertNotIn('server-only-token', (Path(folder) / 'bff.jsonl').read_text())

    def test_upstream_outage_has_safe_error(self):
        def handle(request):
            raise httpx.ConnectError('sensitive backend details', request=request)
        with tempfile.TemporaryDirectory() as folder:
            upstream = httpx.AsyncClient(base_url='https://api:8443', transport=httpx.MockTransport(handle))
            with TestClient(create_bff(upstream, b'x' * 32, Path(folder) / 'audit.jsonl')) as client:
                response = client.get('/api/alerts', headers={'X-Forwarded-Access-Token': 'secret'})
                self.assertEqual(response.status_code, 502)
                self.assertEqual(response.json(), {'error': 'api_unavailable'})

    def test_ui_static_assets_csp_headers_and_no_token_leak(self):
        secret = b's' * 32
        token = 'server-only-access-token'
        upstream = httpx.AsyncClient(
            base_url='https://api:8443',
            transport=httpx.MockTransport(lambda _request: httpx.Response(200, json={'items': []})),
        )
        with tempfile.TemporaryDirectory() as folder:
            app = create_bff(upstream, secret, Path(folder) / 'bff.jsonl')
            with TestClient(app, base_url='https://id.localtest.me:8443') as client:
                browser_headers = {
                    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                    'X-Forwarded-Access-Token': token,
                }
                html_res = client.get('/', headers=browser_headers)
                self.assertEqual(html_res.status_code, 200)
                self.assertTrue(html_res.headers['content-type'].startswith('text/html'))
                self.assertIn('Panel Operacyjny Bezpieczeństwa', html_res.text)
                self.assertIn('Potwierdź alert ALT-001', html_res.text)
                self.assertIn('Strefa administracyjna — dostęp ograniczony', html_res.text)
                self.assertIn('/static/styles.css', html_res.text)
                self.assertIn('/static/app.js', html_res.text)

                css_res = client.get('/static/styles.css', headers={'X-Forwarded-Access-Token': token})
                js_res = client.get('/static/app.js', headers={'X-Forwarded-Access-Token': token})
                svg_res = client.get('/static/favicon.svg', headers={'X-Forwarded-Access-Token': token})
                self.assertEqual(css_res.status_code, 200)
                self.assertTrue(css_res.headers['content-type'].startswith('text/css'))
                self.assertEqual(js_res.status_code, 200)
                self.assertTrue(js_res.headers['content-type'].startswith('text/javascript'))
                self.assertEqual(svg_res.status_code, 200)
                self.assertTrue(svg_res.headers['content-type'].startswith('image/svg+xml'))

                for response in (html_res, css_res, js_res, svg_res):
                    csp = response.headers['content-security-policy']
                    for directive in (
                        "default-src 'self'",
                        "script-src 'self'",
                        "style-src 'self'",
                        "connect-src 'self'",
                        "frame-ancestors 'none'",
                        "base-uri 'self'",
                        "form-action 'self'",
                    ):
                        self.assertIn(directive, csp)
                    self.assertNotIn('unsafe-inline', csp)
                    self.assertNotIn('unsafe-eval', csp)
                    self.assertEqual(response.headers['x-content-type-options'], 'nosniff')
                    self.assertEqual(response.headers['cache-control'], 'no-store')
                    self.assertNotIn('set-cookie', response.headers)
                    self.assertNotIn(token, response.text)
                    self.assertNotIn(secret.decode(), response.text)

                for asset_text in (html_res.text, css_res.text, js_res.text):
                    self.assertNotIn('http://', asset_text)
                    self.assertNotIn('https://', asset_text)
                for forbidden in ('localStorage', 'sessionStorage', 'document.cookie', 'innerHTML'):
                    self.assertNotIn(forbidden, html_res.text)
                    self.assertNotIn(forbidden, js_res.text)
                for required in (
                    '/session',
                    '/api/telemetry',
                    '/api/alerts',
                    '/api/alerts/ALT-001/ack',
                    '/api/security-alerts',
                    '/api/metrics',
                    '/logout',
                    'X-CSRF-Token',
                    '/oauth2/sign_out?',
                ):
                    self.assertIn(required, js_res.text)

    def test_smoke_stack_json_contract_and_audit_safety(self):
        marker = 'private-url-secret-marker'
        token = 'server-only-smoke-token'
        upstream = httpx.AsyncClient(
            base_url='https://api:8443',
            transport=httpx.MockTransport(lambda _request: httpx.Response(200, json={'items': []})),
        )
        with tempfile.TemporaryDirectory() as folder:
            audit_path = Path(folder) / 'bff_audit.jsonl'
            app = create_bff(upstream, b'z' * 32, audit_path)
            with TestClient(app, base_url='https://id.localtest.me:8443') as client:
                # smoke_stack.py relies on default httpx Accept (*/*) returning application/json on GET /
                for accept in ('*/*', '', 'application/json', 'application/json, text/html;q=0.5', 'text/html;q=0'):
                    headers = {'X-Forwarded-Access-Token': token, 'Accept': accept}
                    res = client.get('/', headers=headers)
                    self.assertEqual(res.status_code, 200)
                    self.assertTrue(res.headers['content-type'].startswith('application/json'), accept)
                    self.assertEqual(res.json()['service'], 'zero-trust-bff')
                    self.assertEqual(res.json()['session'], '/session')

                self.assertTrue(
                    client.get('/', headers={'Accept': 'application/xhtml+xml'}).headers['content-type'].startswith('text/html')
                )

                audit_path.write_text('', encoding='utf-8')
                req_headers = {'X-Forwarded-Access-Token': token, 'Cookie': 'zt=' + marker}
                client.get('/?secret=' + marker, headers={**req_headers, 'Accept': 'text/html'})
                client.get('/static/app.js?secret=' + marker, headers=req_headers)
                missing = client.get('/static/' + marker, headers=req_headers)
                self.assertEqual(missing.status_code, 404)
                self.assertEqual(missing.json(), {'error': 'not_found'})

            raw_audit = audit_path.read_text(encoding='utf-8')
            self.assertNotIn(marker, raw_audit)
            self.assertNotIn(token, raw_audit)
            records = [json.loads(line) for line in raw_audit.splitlines()]
            self.assertEqual([r['endpoint'] for r in records], ['/', '/static/app.js', '/unmatched'])
            self.assertEqual([r['status_code'] for r in records], [200, 200, 404])


class DeploymentTests(unittest.TestCase):
    def test_compose_trust_boundaries(self):
        root = Path(__file__).resolve().parents[1]
        compose = yaml.safe_load((root / 'security-telemetry/compose.yml').read_text())
        services = compose['services']
        for name, service in services.items():
            self.assertFalse(service.get('ports') if name != 'gateway' else False, name)
        self.assertEqual(services['gateway']['ports'], ['127.0.0.1:8443:443'])
        self.assertTrue(set(services['api']['networks']).isdisjoint(services['gateway']['networks']))
        self.assertTrue(set(services['api']['networks']).isdisjoint(services['oauth']['networks']))
        for name, service in services.items():
            if name != 'bff':
                self.assertFalse(any('/bff.key:' in volume for volume in service.get('volumes', [])))
        self.assertFalse(compose['networks']['edge']['internal'])
        self.assertTrue(all(network['internal'] for name, network in compose['networks'].items() if name != 'edge'))
        self.assertEqual(services['redis']['networks'], ['sessions'])
        self.assertIn('telemetry_data:/collector:ro', services['analytics']['volumes'])
        self.assertIn('telemetry_data:/collector:ro', services['api']['volumes'])
        self.assertIn('analytics_data:/analytics:ro', services['api']['volumes'])
        self.assertEqual(services['analytics']['networks'], ['telemetry'])


if __name__ == '__main__':
    unittest.main()
