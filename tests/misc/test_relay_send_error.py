#!/usr/bin/env python
# Impacket - Collection of Python classes for working with network protocols.
#
# Copyright Fortra, LLC and its affiliated companies
#
# All rights reserved.
#
# This software is provided under a slightly modified version
# of the Apache Software License. See the accompanying LICENSE file
# for more information.
#
import http.server
import unittest
from unittest import mock

from impacket.examples.ntlmrelayx.servers.httprelayserver import HTTPRelayServer
from impacket.examples.ntlmrelayx.servers.winrmrelayserver import WinRMRelayServer
from impacket.examples.ntlmrelayx.servers.winrmsrelayserver import WinRMSRelayServer


class RelayServerSendErrorTests(unittest.TestCase):
    HANDLER_CLASSES = (
        HTTPRelayServer.HTTPHandler,
        WinRMRelayServer.HTTPHandler,
        WinRMSRelayServer.HTTPHandler,
    )

    def _make_handler(self, handler_cls):
        handler = handler_cls.__new__(handler_cls)
        handler.path = '/rpc/rpcproxy.dll'
        handler.do_GET = mock.MagicMock(return_value='do_GET_called')
        return handler

    def test_normal_http_error_calls_parent_send_error(self):
        for handler_cls in self.HANDLER_CLASSES:
            with self.subTest(handler=handler_cls.__qualname__):
                handler = self._make_handler(handler_cls)
                with mock.patch.object(http.server.SimpleHTTPRequestHandler, 'send_error') as parent_send_error:
                    handler.send_error(404, 'File not found')
                    parent_send_error.assert_called_once_with(handler, 404, 'File not found')
                    handler.do_GET.assert_not_called()

    def test_none_message_calls_parent_send_error(self):
        for handler_cls in self.HANDLER_CLASSES:
            with self.subTest(handler=handler_cls.__qualname__):
                handler = self._make_handler(handler_cls)
                with mock.patch.object(http.server.SimpleHTTPRequestHandler, 'send_error') as parent_send_error:
                    handler.send_error(501, None)
                    parent_send_error.assert_called_once_with(handler, 501, None)
                    handler.do_GET.assert_not_called()

    def test_rpc_in_and_rpc_out_messages_dispatch_to_do_get(self):
        for handler_cls in self.HANDLER_CLASSES:
            for msg in (
                'RPC_IN_DATA',
                "Unsupported method ('RPC_IN_DATA')",
                'RPC_OUT_DATA',
                "Unsupported method ('RPC_OUT_DATA')",
            ):
                with self.subTest(handler=handler_cls.__qualname__, msg=msg):
                    handler = self._make_handler(handler_cls)
                    with mock.patch.object(http.server.SimpleHTTPRequestHandler, 'send_error') as parent_send_error:
                        result = handler.send_error(501, msg)
                        self.assertEqual(result, 'do_GET_called')
                        handler.do_GET.assert_called_once_with()
                        parent_send_error.assert_not_called()


if __name__ == '__main__':
    unittest.main()
