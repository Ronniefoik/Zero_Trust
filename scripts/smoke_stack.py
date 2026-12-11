"""Exercise a fresh disposable stack via OIDC forms without printing credentials.

This enrolls demo TOTP credentials. Use only a newly created test realm, never team accounts.
"""

import argparse
import base64
import hashlib
import hmac
from html.parser import HTMLParser
from pathlib import Path
import ssl
import struct
import time
from urllib.parse import urljoin

import httpx


class Forms(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.forms = []
        self.current = None
        self.manual_url = None
        self.encoded_secret = ''
        self.reading_secret = False
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'a' and attrs.get('id') == 'mode-manual':
            self.manual_url = attrs.get('href')
        if tag == 'span' and attrs.get('id') == 'kc-totp-secret-key':
            self.reading_secret = True
        if tag == 'form':
            self.current = {'action': attrs.get('action', ''), 'fields': {}}
            self.forms.append(self.current)
        elif tag in ('input', 'button') and self.current is not None and attrs.get('name'):
            self.current['fields'][attrs['name']] = attrs.get('value', '')

    def handle_endtag(self, tag):
        if tag == 'form':
            self.current = None
        if tag == 'span':
            self.reading_secret = False

    def handle_data(self, data):
        if self.reading_secret:
            self.encoded_secret += data.strip()


def otp(secret):
    secret = secret.replace(' ', '')
    key = base64.b32decode(secret + '=' * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack('>Q', int(time.time()) // 30), hashlib.sha1).digest()
    offset = digest[-1] & 15
    return f'{(struct.unpack(">I", digest[offset:offset+4])[0] & 0x7fffffff) % 1000000:06d}'


def login(client, origin, username, password, otp_file):
    response = client.get(origin + '/oauth2/start?rd=%2F')
    for _ in range(8):
        if response.headers.get('content-type', '').startswith('application/json'):
            return response
        parsed = Forms(response.text)
        forms = parsed.forms
        form = next((f for f in forms if any(key in f['fields'] for key in ('username', 'totpSecret', 'firstName', 'otp'))), None)
        if form is None:
            raise RuntimeError(f'Unexpected OIDC page (HTTP {response.status_code}); no supported login/MFA form')
        fields = form['fields']
        if 'username' in fields:
            fields.update(username=username, password=password)
        elif 'totpSecret' in fields:
            if not parsed.encoded_secret and parsed.manual_url:
                response = client.get(urljoin(str(response.url), parsed.manual_url))
                continue
            if not parsed.encoded_secret:
                raise RuntimeError('No encoded MFA secret found on the disposable enrollment page')
            otp_file.write_text(parsed.encoded_secret)
            otp_file.chmod(0o600)
            fields.update(totp=otp(parsed.encoded_secret), userLabel='Disposable smoke test')
        elif 'otp' in fields:
            if not otp_file.exists():
                raise RuntimeError('Existing MFA account has no disposable smoke-test OTP file; use a fresh test realm')
            fields['otp'] = otp(otp_file.read_text())
        elif 'firstName' in fields:
            fields.update(firstName='Demo', lastName='Account')
        action = urljoin(str(response.url), form['action'])
        if not action.startswith(origin + '/'):
            raise RuntimeError('Refused a login form outside the configured public origin')
        response = client.post(action, data=fields)
    raise RuntimeError('OIDC flow did not finish in eight form submissions')


def run(directory, account=None):
    directory = Path(directory)
    origin = 'https://id.localtest.me:8443'
    context = ssl.create_default_context(cafile=directory / 'server-ca.crt')
    with httpx.Client(verify=context, trust_env=False, timeout=2) as ready:
        deadline = time.monotonic() + 45
        while True:
            try:
                if ready.get(origin + '/oauth2/auth').status_code == 401:
                    break
            except httpx.HTTPError:
                pass
            if time.monotonic() >= deadline:
                raise RuntimeError('Gateway did not become ready in 45 seconds')
            time.sleep(0.5)
    for username, password_file, expected in [('test-user', 'user_password', 403), ('test-admin', 'operator_password', 200)]:
        if account and username != account:
            continue
        with httpx.Client(verify=context, trust_env=False, follow_redirects=True, timeout=10) as client:
            login(client, origin, username, (directory / password_file).read_text().strip(), directory / (username + '-totp'))
            for path in ('/api/telemetry', '/api/alerts'):
                response = client.get(origin + path)
                if response.status_code != 200 or 'items' not in response.json():
                    raise RuntimeError(f'{username}: read failed with HTTP {response.status_code}')
            session = client.get(origin + '/session')
            csrf = session.json()['csrf_token']
            response = client.post(origin + '/api/alerts/ALT-001/ack', headers={'Origin': origin, 'X-CSRF-Token': csrf})
            if response.status_code != expected:
                raise RuntimeError(f'{username}: acknowledgement expected {expected}, got {response.status_code}')
            response = client.post(origin + '/api/alerts/ALT-001/ack', headers={'Origin': origin})
            if response.status_code != 403:
                raise RuntimeError('Missing CSRF token was accepted')
            response = client.post(origin + '/logout', headers={'Origin': origin, 'X-CSRF-Token': csrf})
            if response.status_code != 200 or not response.json()['redirect_url'].startswith('/oauth2/sign_out?'):
                raise RuntimeError('Logout navigation contract failed')
            # Navigate through gateway signout and confirm Keycloak logout if requested.
            logout = client.get(origin + response.json()['redirect_url'])
            for form in Forms(logout.text).forms:
                action = urljoin(str(logout.url), form['action'])
                if action.startswith(origin + '/') and 'logout-confirm' in action:
                    client.post(action, data=form['fields'])
                    break
            auth = client.get(origin + '/oauth2/auth', follow_redirects=False)
            if auth.status_code != 401:
                raise RuntimeError('Gateway session remained active after signout')
            next_login = client.get(origin + '/oauth2/start?rd=%2F')
            if not any('username' in form['fields'] for form in Forms(next_login.text).forms):
                raise RuntimeError('Keycloak SSO remained active after confirmed logout')
            print(f'{username}: OIDC + TOTP, reads, role enforcement, CSRF and gateway/Keycloak logout passed')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--secrets-directory', required=True)
    parser.add_argument('--account', choices=['test-user', 'test-admin'])
    parser.add_argument('--disposable-realm', required=True, action='store_true', help='Confirm the realm and accounts are disposable; enrolls MFA')
    args = parser.parse_args()
    run(args.secrets_directory, args.account)
