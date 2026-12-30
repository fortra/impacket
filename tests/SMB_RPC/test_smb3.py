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
import ntpath
import unittest
from binascii import a2b_hex
from unittest.mock import Mock

from impacket import ntlm
from impacket.nt_errors import STATUS_MORE_PROCESSING_REQUIRED, STATUS_SUCCESS
from impacket.smb3 import SMB3
from impacket.smb3structs import (
    SMB2_DIALECT_21,
    SMB2_DIALECT_30,
    SMB2_DIALECT_311,
    SMB2_FLAGS_SIGNED,
    SMB2_NEGOTIATE_SIGNING_ENABLED,
    SMB2_NEGOTIATE_SIGNING_REQUIRED,
    SMB2_SESSION_FLAG_IS_GUEST,
    SMB2_SESSION_FLAG_IS_NULL,
    SMB2Packet,
    SMB2SessionSetup_Response,
    SMB2TreeConnect_Response,
    SMB3Packet,
)
from impacket.spnego import SPNEGO_NegTokenResp


class _SendReached(Exception):
    pass


class SMB3CreateTests(unittest.TestCase):

    @staticmethod
    def create_client(global_file_table=None, share_name='share'):
        client = object.__new__(SMB3)
        client._Session = {
            'TreeConnectTable': {1: {'IsDfsShare': False, 'ShareName': share_name}},
            'OpenTable': {},
        }
        client._Connection = {
            'Dialect': SMB2_DIALECT_30,
            'SupportsDirectoryLeasing': True,
            'ServerName': 'server',
        }
        client.GlobalFileTable = {} if global_file_table is None else global_file_table
        client.SMB_PACKET = SMB3Packet
        client.sendSMB = Mock(side_effect=_SendReached)
        return client

    def assert_create_reaches_send(self, client, file_name):
        with self.assertRaises(_SendReached):
            client.create(1, file_name, 0, 0, 0, 0, 0)

    def test_directory_leasing_parent_tracking(self):
        cases = (
            ('', False),
            (r'\lsarpc', True),
            (r'folder\file.txt', True),
            (r'folder\child\file.txt', True),
        )

        for file_name, has_parent in cases:
            with self.subTest(file_name=file_name):
                client = self.create_client()
                self.assert_create_reaches_send(client, file_name)

                path_name = r'\\server\share'
                if file_name:
                    normalized_name = ntpath.normpath(file_name).lstrip('\\')
                    path_name += '\\' + normalized_name
                self.assertIn(path_name, client.GlobalFileTable)

                if has_parent:
                    parent_dir = ntpath.dirname(path_name).rstrip('\\')
                    self.assertIn(parent_dir, client.GlobalFileTable)
                    self.assertEqual(len(client.GlobalFileTable), 2)
                else:
                    self.assertEqual(list(client.GlobalFileTable), [path_name])

    def test_existing_parent_entry_is_reused(self):
        file_name = r'folder\file.txt'
        path_name = '\\\\server\\share\\' + file_name
        parent_dir = ntpath.dirname(path_name)
        parent_entry = object()
        client = self.create_client({parent_dir: parent_entry})

        self.assert_create_reaches_send(client, file_name)

        self.assertIs(client.GlobalFileTable[parent_dir], parent_entry)

    def test_root_entry_is_reused_for_root_level_file(self):
        client = self.create_client(share_name='IPC$')

        self.assert_create_reaches_send(client, '')
        self.assert_create_reaches_send(client, r'\lsarpc')

        self.assertEqual(
            set(client.GlobalFileTable),
            {r'\\server\IPC$', r'\\server\IPC$\lsarpc'},
        )


class SMB3SessionSigningTests(unittest.TestCase):

    @staticmethod
    def _build_ntlm_challenge_packet():
        challenge = ntlm.NTLMAuthChallenge()
        challenge['flags'] = (
            ntlm.NTLMSSP_NEGOTIATE_UNICODE
            | ntlm.NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
            | ntlm.NTLMSSP_NEGOTIATE_128
            | ntlm.NTLMSSP_NEGOTIATE_KEY_EXCH
            | ntlm.NTLMSSP_NEGOTIATE_SIGN
            | ntlm.NTLMSSP_NEGOTIATE_ALWAYS_SIGN
        )
        challenge['challenge'] = b'\x11\x22\x33\x44\x55\x66\x77\x88'
        challenge['domain_name'] = b''
        challenge['Version'] = b''
        av_pairs = ntlm.AV_PAIRS()
        av_pairs[ntlm.NTLMSSP_AV_DNS_HOSTNAME] = 'server.local'.encode('utf-16le')
        challenge['TargetInfoFields'] = av_pairs.getData()
        challenge['TargetInfoFields_len'] = len(challenge['TargetInfoFields'])
        challenge['TargetInfoFields_offset'] = 48

        token = SPNEGO_NegTokenResp()
        token['ResponseToken'] = challenge.getData()

        resp = SMB2SessionSetup_Response()
        resp['SecurityBufferOffset'] = 72
        resp['SecurityBufferLength'] = len(token)
        resp['Buffer'] = token.getData()

        packet = SMB3Packet()
        packet['Status'] = STATUS_MORE_PROCESSING_REQUIRED
        packet['SessionID'] = 0x42
        packet['Data'] = resp.getData()
        packet.rawData = packet.getData()
        return packet

    @staticmethod
    def _build_session_setup_success(session_flags, session_id=0x42, packet_cls=SMB3Packet):
        resp = SMB2SessionSetup_Response()
        resp['SessionFlags'] = session_flags
        resp['SecurityBufferOffset'] = 72
        resp['SecurityBufferLength'] = 0
        resp['Buffer'] = b''

        packet = packet_cls()
        packet['Status'] = STATUS_SUCCESS
        packet['SessionID'] = session_id
        packet['Data'] = resp.getData()
        packet.rawData = packet.getData()
        return packet

    @staticmethod
    def _build_tree_connect_success(tree_id=7, session_id=0x42):
        resp = SMB2TreeConnect_Response()
        resp['ShareType'] = 0x02
        resp['ShareFlags'] = 0
        resp['Capabilities'] = 0
        resp['MaximalAccess'] = 0x001f01ff

        packet = SMB3Packet()
        packet['Status'] = STATUS_SUCCESS
        packet['SessionID'] = session_id
        packet['TreeID'] = tree_id
        packet['Data'] = resp.getData()
        packet.rawData = packet.getData()
        return packet

    @staticmethod
    def _create_negotiated_client(
        dialect=SMB2_DIALECT_311,
        server_security_mode=SMB2_NEGOTIATE_SIGNING_ENABLED,
        require_signing=True,
        require_message_signing=False,
        supports_encryption=False,
    ):
        client = object.__new__(SMB3)
        client.RequireMessageSigning = require_message_signing
        client._strict_hostname_validation = False
        client._timeout = 5
        client._doKerberos = False
        client.SMB_PACKET = SMB3Packet if dialect >= SMB2_DIALECT_30 else SMB2Packet
        client._Connection = {
            'ClientName': 'CLIENT',
            'ServerName': 'SERVER',
            'ServerIP': '127.0.0.1',
            'Dialect': dialect,
            'RequireSigning': require_signing,
            'ServerSecurityMode': server_security_mode,
            'SupportsEncryption': supports_encryption,
            'PreauthIntegrityHashValue': a2b_hex(b'ab' * 64),
            'SequenceWindow': 3,
            'OutstandingResponses': {},
        }
        client._Session = {
            'SessionID': 0,
            'SessionFlags': 0,
            'SessionKey': b'',
            'SigningKey': '',
            'SigningRequired': False,
            'SigningActivated': False,
            'TreeConnectTable': {},
            'OpenTable': {},
            'PreauthIntegrityHashValue': a2b_hex(b'00' * 64),
            'CalculatePreAuthHash': False,
        }
        client._sent_raw_packets = []

        class _FakeNetBIOS:
            def __init__(self, sink):
                self._sink = sink

            def get_socket(self):
                return None

            def send_packet(self, data):
                self._sink.append(data)

        client._NetBIOSSession = _FakeNetBIOS(client._sent_raw_packets)
        return client

    def _run_ntlm_login(self, client, user, password, session_flags):
        packet_cls = client.SMB_PACKET
        responses = [
            self._build_ntlm_challenge_packet(),
            self._build_session_setup_success(session_flags, packet_cls=packet_cls),
        ]
        client.recvSMB = Mock(side_effect=responses)
        self.assertTrue(client.login(user, password))

    def test_smb311_guest_session_disables_signing_and_sends_unsigned_tree_connect(self):
        client = self._create_negotiated_client(supports_encryption=True)

        self._run_ntlm_login(client, 'guest', '', SMB2_SESSION_FLAG_IS_GUEST)

        self.assertTrue(client.isGuestSession())
        self.assertTrue(client.is_signing_required())
        self.assertFalse(client._Session['SigningRequired'])
        self.assertFalse(client._Session['SigningActivated'])
        self.assertEqual(client._Session['SigningKey'], '')
        self.assertFalse(client._Connection['SupportsEncryption'])

        client.recvSMB = Mock(return_value=self._build_tree_connect_success())
        client.connectTree('IPC$')

        sent_tree_connect = SMB3Packet(client._sent_raw_packets[-1])
        self.assertEqual(sent_tree_connect['Flags'] & SMB2_FLAGS_SIGNED, 0)
        self.assertEqual(sent_tree_connect['Signature'], b'\x00' * 16)

    def test_smb311_mapped_guest_with_wrong_password_disables_signing(self):
        client = self._create_negotiated_client(supports_encryption=True)

        self._run_ntlm_login(client, 'nosuchuser', 'wrongpw', SMB2_SESSION_FLAG_IS_GUEST)

        self.assertTrue(client.isGuestSession())
        self.assertFalse(client._Session['SigningRequired'])
        self.assertFalse(client._Session['SigningActivated'])
        self.assertEqual(client._Session['SigningKey'], '')
        self.assertFalse(client._Connection['SupportsEncryption'])

    def test_smb311_null_session_disables_signing_and_encryption(self):
        for user in ('', 'anonymous-alias'):
            with self.subTest(user=user):
                client = self._create_negotiated_client(supports_encryption=True)

                self._run_ntlm_login(client, user, '', SMB2_SESSION_FLAG_IS_NULL)

                self.assertFalse(client._Session['SigningRequired'])
                self.assertFalse(client._Session['SigningActivated'])
                self.assertEqual(client._Session['SigningKey'], '')
                self.assertFalse(client._Connection['SupportsEncryption'])

    def test_smb311_authenticated_session_still_signs(self):
        client = self._create_negotiated_client(supports_encryption=False)

        self._run_ntlm_login(client, 'alice', 'secret', 0)

        self.assertFalse(client.isGuestSession())
        self.assertTrue(client._Session['SigningRequired'])
        self.assertTrue(client._Session['SigningActivated'])
        self.assertEqual(len(client._Session['SigningKey']), 16)

        client.recvSMB = Mock(return_value=self._build_tree_connect_success())
        client.connectTree('IPC$')

        sent_tree_connect = SMB3Packet(client._sent_raw_packets[-1])
        self.assertEqual(sent_tree_connect['Flags'] & SMB2_FLAGS_SIGNED, SMB2_FLAGS_SIGNED)
        self.assertNotEqual(sent_tree_connect['Signature'], b'\x00' * 16)

    def test_smb311_guest_keeps_signing_when_client_requires_signing(self):
        client = self._create_negotiated_client(
            server_security_mode=SMB2_NEGOTIATE_SIGNING_ENABLED,
            require_message_signing=True,
        )

        self._run_ntlm_login(client, 'guest', '', SMB2_SESSION_FLAG_IS_GUEST)

        self.assertTrue(client._Session['SigningRequired'])
        self.assertTrue(client._Session['SigningActivated'])
        self.assertEqual(len(client._Session['SigningKey']), 16)

    def test_smb311_guest_keeps_signing_when_server_requires_signing(self):
        client = self._create_negotiated_client(
            server_security_mode=SMB2_NEGOTIATE_SIGNING_ENABLED | SMB2_NEGOTIATE_SIGNING_REQUIRED,
            require_message_signing=False,
        )

        self._run_ntlm_login(client, 'guest', '', SMB2_SESSION_FLAG_IS_GUEST)

        self.assertTrue(client._Session['SigningRequired'])
        self.assertTrue(client._Session['SigningActivated'])
        self.assertEqual(len(client._Session['SigningKey']), 16)

    def test_smb21_guest_keeps_signing_when_server_requires_signing(self):
        # negotiateSession() does not populate ServerSecurityMode for dialects < 3.0.
        client = self._create_negotiated_client(
            dialect=SMB2_DIALECT_21,
            server_security_mode=0,
            require_signing=True,
            require_message_signing=False,
        )

        self._run_ntlm_login(client, 'guest', '', SMB2_SESSION_FLAG_IS_GUEST)

        self.assertTrue(client._Session['SigningRequired'])
        self.assertTrue(client._Session['SigningActivated'])

    def test_relogin_after_guest_session_restores_signing(self):
        client = self._create_negotiated_client(supports_encryption=False)

        self._run_ntlm_login(client, 'guest', '', SMB2_SESSION_FLAG_IS_GUEST)
        self.assertFalse(client._Session['SigningActivated'])

        self._run_ntlm_login(client, 'alice', 'secret', 0)
        self.assertTrue(client._Session['SigningRequired'])
        self.assertTrue(client._Session['SigningActivated'])
        self.assertEqual(len(client._Session['SigningKey']), 16)

    def _run_kerberos_login(self, client, session_flags):
        from pyasn1.codec.der import encoder
        from pyasn1.type.univ import noValue
        from impacket.krb5.asn1 import TGS_REP
        from impacket.krb5.crypto import Key, _enctype_table
        from impacket.krb5.constants import ApplicationTagNumbers, PrincipalNameType
        from impacket.krb5.types import Principal

        cipher = _enctype_table[23]()
        session_key = Key(23, b'\x01' * 16)

        tgs_rep = TGS_REP()
        tgs_rep['pvno'] = 5
        tgs_rep['msg-type'] = int(ApplicationTagNumbers.TGS_REP.value)
        tgs_rep['crealm'] = 'CORP.LOCAL'
        cname = Principal('alice', type=PrincipalNameType.NT_PRINCIPAL.value)
        tgs_rep['cname'] = noValue
        tgs_rep['cname']['name-type'] = cname.type
        tgs_rep['cname']['name-string'] = noValue
        tgs_rep['cname']['name-string'][0] = 'alice'
        tgs_rep['ticket'] = noValue
        tgs_rep['ticket']['tkt-vno'] = 5
        tgs_rep['ticket']['realm'] = 'CORP.LOCAL'
        tgs_rep['ticket']['sname'] = noValue
        tgs_rep['ticket']['sname']['name-type'] = PrincipalNameType.NT_SRV_INST.value
        tgs_rep['ticket']['sname']['name-string'] = noValue
        tgs_rep['ticket']['sname']['name-string'][0] = 'cifs'
        tgs_rep['ticket']['sname']['name-string'][1] = 'SERVER'
        tgs_rep['ticket']['enc-part'] = noValue
        tgs_rep['ticket']['enc-part']['etype'] = 23
        tgs_rep['ticket']['enc-part']['cipher'] = b'ticket-bytes'
        tgs_rep['enc-part'] = noValue
        tgs_rep['enc-part']['etype'] = 23
        tgs_rep['enc-part']['cipher'] = b'enc-part-bytes'

        tgs = {'KDC_REP': encoder.encode(tgs_rep), 'cipher': cipher, 'sessionKey': session_key}
        client.recvSMB = Mock(return_value=self._build_session_setup_success(session_flags))
        self.assertTrue(client.kerberosLogin('alice', '', 'CORP.LOCAL', TGS=tgs))

    def test_smb311_kerberos_guest_session_disables_signing(self):
        client = self._create_negotiated_client(supports_encryption=True)

        self._run_kerberos_login(client, SMB2_SESSION_FLAG_IS_GUEST)

        self.assertTrue(client.isGuestSession())
        self.assertFalse(client._Session['SigningRequired'])
        self.assertFalse(client._Session['SigningActivated'])
        self.assertEqual(client._Session['SigningKey'], '')
        self.assertFalse(client._Connection['SupportsEncryption'])

    def test_smb311_kerberos_authenticated_session_still_signs(self):
        client = self._create_negotiated_client(supports_encryption=False)

        self._run_kerberos_login(client, 0)

        self.assertFalse(client.isGuestSession())
        self.assertTrue(client._Session['SigningRequired'])
        self.assertTrue(client._Session['SigningActivated'])
        self.assertEqual(len(client._Session['SigningKey']), 16)


if __name__ == '__main__':
    unittest.main(verbosity=1)
