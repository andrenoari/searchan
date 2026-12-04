import logging
import urllib.parse as urlparse

import pytest
import requests
from app import app
from app.models.config import Config
from app.request import Request, TorError
from app.utils.search import Search
from cryptography.fernet import Fernet

CAPTCHA_PAGE = (
    '<html><body><div class="g-recaptcha"></div>'
    '<p>unusual traffic</p></body></html>'
)


def _messages(caplog, event):
    return [r.getMessage() for r in caplog.records
            if r.getMessage().startswith(event)]


def _fake_get(url, **kwargs):
    response = requests.Response()
    response.status_code = 200
    if 'torproject' in url:
        response._content = b'Congratulations'
    else:
        response._content = b'<form id="captcha-form"></form>'
    return response


def test_search_logs_tor_error(client, monkeypatch, caplog):
    monkeypatch.setenv('HTTPS_ONLY', '')

    def broken_response(self):
        raise TorError('Tor identity is stale', disable=True)

    monkeypatch.setattr(Search, 'generate_response', broken_response)
    caplog.set_level(logging.WARNING)

    rv = client.get('/search?q=test')

    assert rv._status_code == 302
    messages = _messages(caplog, 'tor_request_failed')
    assert len(messages) == 1
    assert 'disable_tor=True' in messages[0]
    assert 'session_id=test' in messages[0]


def test_search_logs_captcha_block(client, monkeypatch, caplog):
    monkeypatch.setenv('HTTPS_ONLY', '')
    monkeypatch.setattr(Search, 'generate_response',
                        lambda self: CAPTCHA_PAGE)
    caplog.set_level(logging.WARNING)

    rv = client.get('/search?q=test')

    assert rv._status_code == 503
    messages = _messages(caplog, 'google_captcha_blocked')
    assert len(messages) == 1
    assert 'tor=False' in messages[0]
    assert 'session_id=test' in messages[0]


def test_element_logs_failed_fetch(client, monkeypatch, caplog):
    monkeypatch.setenv('HTTPS_ONLY', '')
    with client.session_transaction() as session:
        key = session['key']
    token = Fernet(key).encrypt(
        b'https://images.example.com/thumb.png').decode()

    def broken_send(self, base_url='', query='', attempt=0,
                    force_mobile=False):
        raise requests.exceptions.ConnectionError('upstream reset')

    monkeypatch.setattr(Request, 'send', broken_send)
    caplog.set_level(logging.WARNING)

    rv = client.get('/element?type=image/png&url=' + urlparse.quote(token))

    assert rv._status_code == 200
    assert rv.mimetype == 'image/gif'
    messages = _messages(caplog, 'element_fetch_failed')
    assert len(messages) == 1
    assert 'host="images.example.com"' in messages[0]
    assert 'session_id=test' in messages[0]


def test_tor_captcha_retry_logs_each_attempt(monkeypatch, caplog):
    monkeypatch.setenv('HTTPS_ONLY', '')
    monkeypatch.setenv('WHOOGLE_CONFIG_TOR', '1')
    monkeypatch.setattr('app.request.send_tor_signal', lambda signal: True)
    monkeypatch.setattr('app.request.requests.get', _fake_get)
    caplog.set_level(logging.WARNING)

    with app.app_context():
        tor_request = Request('Mozilla/5.0', 'https://localhost/',
                              Config())
        with pytest.raises(TorError):
            tor_request.send(query='q=test')

    messages = _messages(caplog, 'tor_captcha_retry')
    assert len(messages) == 10
    assert 'attempt=1 max_attempts=10' in messages[0]
    assert 'attempt=10 max_attempts=10' in messages[-1]
