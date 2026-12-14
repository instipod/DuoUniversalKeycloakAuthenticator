"""Run against a local Keycloak with the plugin installed (no Duo account needed).

Usage: python3 src/test/python/test_callback.py <local-http-base-url> <public-base-url>
"""

import sys
from html.parser import HTMLParser
from http.client import HTTPConnection
from urllib.parse import parse_qs, urlencode, urlsplit


class CallbackForm(HTMLParser):
    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'form' and attrs.get('name') == 'duo-post-binding':
            self.action = attrs['action']
            assert attrs['method'].lower() == 'post'
        if tag == 'input' and attrs.get('name') == 'authenticationExecution':
            self.execution = attrs['value']


def check_callback(local_base, public_base):
    local = urlsplit(local_base)
    connection = HTTPConnection(local.netloc, timeout=10)
    callback = local.path.rstrip('/') + '/realms/master/duo-universal/callback?'
    expected_action = public_base.rstrip('/') + '/realms/master/login-actions/authenticate'
    expected = {'execution': 'execution-1', 'client_id': 'client & %2F', 'tab_id': 'tab-1'}
    params = {'kc_' + key: value for key, value in expected.items()}

    def check_action(url):
        path, query = url.split('?', 1)
        assert path == expected_action, path
        assert parse_qs(query) == {key: [value] for key, value in expected.items()}, query

    connection.request('GET', callback + urlencode(params))
    response = connection.getresponse()
    assert response.status == 307, response.status
    check_action(response.getheader('Location'))
    response.read()

    params.update(kc_session_code='session-1', state='state+one', duo_code='code-1')
    expected.update(session_code='session-1', state='state+one', duo_code='code-1')
    connection.request('GET', callback + urlencode(params))
    response = connection.getresponse()
    assert response.status == 200, response.status
    form = CallbackForm()
    form.feed(response.read().decode())
    check_action(form.action)
    assert form.execution == expected['execution']
    connection.close()


if __name__ == '__main__':
    check_callback(*sys.argv[1:])
