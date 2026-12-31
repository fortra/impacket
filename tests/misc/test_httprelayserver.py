import base64
import http.client
import socket
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from impacket.examples.ntlmrelayx.servers.httprelayserver import HTTPRelayServer
from impacket.ntlm import getNTLMSSPType1


class _NoTargets:
    def getTarget(self, identity=None, multiRelay=True):
        return None


def _free_port():
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        return probe.getsockname()[1]


def _relay_config(port):
    return SimpleNamespace(
        listeningPort=port,
        interfaceIp='127.0.0.1',
        ipv6=False,
        https=False,
        mode='RELAY',
        target=_NoTargets(),
        disableMulti=False,
    )


class HTTPRelayServerAuthTests(unittest.TestCase):
    def _handler(self, authorization=None):
        handler = HTTPRelayServer.HTTPHandler.__new__(HTTPRelayServer.HTTPHandler)
        handler.headers = {} if authorization is None else {'Authorization': authorization}
        handler.do_AUTHHEAD = Mock()
        return handler

    def test_missing_authorization_requests_ntlm(self):
        handler = self._handler()

        self.assertEqual((None, 0), handler.strip_blob(False))
        handler.do_AUTHHEAD.assert_called_once_with(message=b'NTLM', proxy=False)

    def test_malformed_authorization_requests_ntlm(self):
        malformed = [
            'NTLM plop',
            'NTLM !!!',
            'Basic abc',
            'NTLM',
            'NTLM ' + base64.b64encode(b'NTLMSSP\x00\x02\x00\x00\x00').decode(),
            'NTLM ' + base64.b64encode(b'NTLMSSP\x00\x04\x00\x00\x00').decode(),
            'NTLM ' + base64.b64encode(b'NOTNTLM\x00\x01\x00\x00\x00').decode(),
        ]
        for value in malformed:
            with self.subTest(value=value):
                handler = self._handler(value)

                self.assertEqual((None, 0), handler.strip_blob(False))
                handler.do_AUTHHEAD.assert_called_once_with(message=b'NTLM', proxy=False)

    def test_valid_negotiate_and_authenticate_tokens_are_returned(self):
        tokens = [
            (1, getNTLMSSPType1('', '').getData()),
            (3, b'NTLMSSP\x00\x03\x00\x00\x00'),
        ]
        for message_type, token in tokens:
            with self.subTest(message_type=message_type):
                handler = self._handler('NTLM ' + base64.b64encode(token).decode())

                self.assertEqual((token, message_type), handler.strip_blob(False))
                handler.do_AUTHHEAD.assert_not_called()


class HTTPRelayServerKeepAliveTests(unittest.TestCase):
    def setUp(self):
        self.port = _free_port()
        self.relay = HTTPRelayServer(_relay_config(self.port))
        self.relay.start()
        self.addCleanup(self._stop_relay)
        deadline = time.time() + 5
        while self.relay.server is None and time.time() < deadline:
            time.sleep(0.01)
        self.assertIsNotNone(self.relay.server)

    def _stop_relay(self):
        if self.relay.server is not None:
            self.relay.server.shutdown()
            self.relay.server.server_close()
        self.relay.join(timeout=2)

    def test_keepalive_connection_survives_malformed_authorization(self):
        connection = http.client.HTTPConnection('127.0.0.1', self.port, timeout=2)
        self.addCleanup(connection.close)

        connection.request('POST', '/foo123', body=b'SOME DATA',
                           headers={'Content-Type': 'application/octet-stream'})
        response = connection.getresponse()
        response.read()
        self.assertEqual(401, response.status)
        self.assertEqual('keep-alive', response.getheader('Connection'))
        self.assertEqual('NTLM', response.getheader('WWW-Authenticate'))

        connection.request('POST', '/foo123', headers={'Authorization': 'NTLM plop'})
        response = connection.getresponse()
        response.read()
        self.assertEqual(401, response.status)
        self.assertEqual('NTLM', response.getheader('WWW-Authenticate'))

        type1 = getNTLMSSPType1('', '').getData()
        connection.request('POST', '/foo123',
                           headers={'Authorization': 'NTLM ' + base64.b64encode(type1).decode()})
        response = connection.getresponse()
        response.read()
        self.assertEqual(401, response.status)
        self.assertTrue(response.getheader('WWW-Authenticate').startswith('NTLM TlRMTVNTUAAC'))
