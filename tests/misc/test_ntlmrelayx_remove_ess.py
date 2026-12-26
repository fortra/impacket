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
import unittest

try:
    from urllib.parse import urlparse
except ImportError:
    from urlparse import urlparse

from impacket.examples.ntlmrelayx.clients.smbrelayclient import SMBRelayClient
from impacket.examples.ntlmrelayx.utils.config import NTLMRelayxConfig
from impacket.ntlm import NTLMAuthChallenge, NTLMAuthNegotiate, NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY, \
    NTLMSSP_NEGOTIATE_SIGN
from impacket.smbconnection import SMB_DIALECT


class FakeSession(object):
    """Stands in for the already-negotiated SMBConnection; sendNegotiate only calls getDialect()."""

    def getDialect(self):
        return SMB_DIALECT


def relayClient(remove_ess):
    config = NTLMRelayxConfig()
    config.setExploitOptions(remove_mic=False, remove_target=False, remove_ess=remove_ess)
    client = SMBRelayClient(config, urlparse('smb://10.0.0.10'))
    client.session = FakeSession()

    # sendNegotiate forwards to the real target and parses its reply as an NTLMAuthChallenge;
    # stub that leg out so the test never touches a socket, and capture what was sent.
    sent = {}

    def fakeSendNegotiatev1(negotiateMessage):
        sent['negotiateMessage'] = negotiateMessage
        challenge = NTLMAuthChallenge()
        challenge['challenge'] = b'\x11\x22\x33\x44\x55\x66\x77\x88'
        challenge['flags'] = 0
        challenge['domain_name'] = b''
        challenge['domain_offset'] = 48
        challenge['Version'] = b''
        challenge['TargetInfoFields'] = b''
        challenge['TargetInfoFields_offset'] = 48
        return challenge.getData()

    client.sendNegotiatev1 = fakeSendNegotiatev1
    return client, sent


class RemoveEssConfigTests(unittest.TestCase):
    def test_remove_ess_is_off_by_default(self):
        config = NTLMRelayxConfig()

        self.assertFalse(config.remove_ess)

    def test_set_exploit_options_stores_remove_ess(self):
        config = NTLMRelayxConfig()
        config.setExploitOptions(remove_mic=False, remove_target=False, remove_sign_seal=False, remove_ess=True)

        self.assertTrue(config.remove_ess)


class RemoveEssSmbRelayClientTests(unittest.TestCase):
    @staticmethod
    def negotiateMessageWithEss():
        negotiate = NTLMAuthNegotiate()
        negotiate['flags'] |= NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
        return negotiate.getData()

    def test_ess_is_kept_by_default(self):
        client, sent = relayClient(remove_ess=False)

        client.sendNegotiate(self.negotiateMessageWithEss())

        relayed = NTLMAuthNegotiate()
        relayed.fromString(sent['negotiateMessage'])
        self.assertEqual(relayed['flags'] & NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY,
                         NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY)

    def test_remove_ess_strips_the_flag_from_the_relayed_negotiate(self):
        client, sent = relayClient(remove_ess=True)

        client.sendNegotiate(self.negotiateMessageWithEss())

        relayed = NTLMAuthNegotiate()
        relayed.fromString(sent['negotiateMessage'])
        self.assertEqual(relayed['flags'] & NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY, 0)

    def test_remove_ess_does_not_touch_unrelated_flags(self):
        client, sent = relayClient(remove_ess=True)
        negotiate = NTLMAuthNegotiate()
        negotiate['flags'] |= NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY | NTLMSSP_NEGOTIATE_SIGN

        client.sendNegotiate(negotiate.getData())

        relayed = NTLMAuthNegotiate()
        relayed.fromString(sent['negotiateMessage'])
        self.assertEqual(relayed['flags'] & NTLMSSP_NEGOTIATE_SIGN, NTLMSSP_NEGOTIATE_SIGN)


if __name__ == "__main__":
    unittest.main(verbosity=1)
