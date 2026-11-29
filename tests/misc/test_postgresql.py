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

import base64
import socket
import struct
import unittest
from unittest import mock

from impacket import postgresql
from impacket.krb5.crypto import Key
from impacket.krb5.gssapi import GSSAPI_RC4


def message(messageType, data=b''):
    return messageType + struct.pack('>L', len(data) + 4) + data


def authentication(code, data=b''):
    return message(postgresql.PG_MSG_AUTHENTICATION, struct.pack('>L', code) + data)


def row_description(*names):
    fields = b''.join(name.encode('utf-8') + b'\x00' + struct.pack('>LHLhlH', 0, 0, 25, -1, -1, 0) for name in names)
    return message(postgresql.PG_MSG_ROW_DESCRIPTION, struct.pack('>H', len(names)) + fields)


def data_row(*values):
    data = struct.pack('>H', len(values))
    for value in values:
        data += struct.pack('>l', -1) if value is None else struct.pack('>l', len(value)) + value
    return message(postgresql.PG_MSG_DATA_ROW, data)


READY = message(postgresql.PG_MSG_READY_FOR_QUERY, b'I')
LOGIN_TAIL = (message(postgresql.PG_MSG_PARAMETER_STATUS, b'server_version\x0017.6\x00') +
              message(postgresql.PG_MSG_BACKEND_KEY_DATA, struct.pack('>LL', 1234, 5678)) + READY)


class FakeSocket:
    def __init__(self, incoming):
        self.incoming = incoming
        self.sent = []

    def sendall(self, data):
        self.sent.append(data)

    def recv(self, length):
        data, self.incoming = self.incoming[:length], self.incoming[length:]
        return data

    def close(self):
        pass


def client_with(incoming):
    client = postgresql.PostgreSQL('server')
    client.socket = FakeSocket(incoming)
    return client


class PostgreSQLTests(unittest.TestCase):
    def test_startup_message(self):
        client = client_with(b'')
        client._startup('db', 'user')
        packet = client.socket.sent[0]
        self.assertEqual(struct.unpack('>LL', packet[:8]), (len(packet), 196608))
        self.assertTrue(packet[8:].startswith(b'user\x00user\x00database\x00db\x00'))
        self.assertTrue(packet.endswith(b'\x00\x00'))

    def test_ssl_request(self):
        self.assertEqual(postgresql.PGSSLRequest().getData(), struct.pack('>LL', 8, 80877103))

    def test_md5_password(self):
        self.assertEqual(postgresql.md5_password('user', 'secret', b'\x01\x02\x03\x04'),
                         'md5fccef98e4f1cf6cbe96b743fad4e8bd0')

    def test_scram_rfc7677_vector(self):
        client_final, server_signature = postgresql.scram_client_final(
            'pencil', 'n=user,r=rOprNGfwEbeRWgbNEkqO',
            'r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096')
        self.assertEqual(client_final, 'c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,'
                                       'p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=')
        self.assertEqual(base64.b64encode(server_signature), b'6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=')

    def test_scram_rejects_foreign_nonce(self):
        with self.assertRaises(postgresql.PostgreSQLError):
            postgresql.scram_client_final('pencil', 'n=,r=abc', 'r=xyz,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096')

    def test_saslprep(self):
        self.assertEqual(postgresql.saslprep('I­X'), 'IX')
        self.assertEqual(postgresql.saslprep('Ⅸ'), 'IX')
        self.assertEqual(postgresql.saslprep('a b'), 'a b')
        # Prohibited output (control character): PostgreSQL falls back to the raw password
        self.assertEqual(postgresql.saslprep('a\u0007b'), 'a\u0007b')

    def test_login_md5(self):
        client = client_with(authentication(postgresql.PG_AUTH_MD5_PASSWORD, b'salt') +
                             authentication(postgresql.PG_AUTH_OK) + LOGIN_TAIL)
        self.assertTrue(client.login('db', 'user', 'secret'))
        expected = postgresql.md5_password('user', 'secret', b'salt').encode('ascii') + b'\x00'
        self.assertEqual(client.socket.sent[1], message(postgresql.PG_MSG_PASSWORD, expected))
        self.assertEqual(client.parameters['server_version'], '17.6')
        self.assertEqual((client.processID, client.secretKey), (1234, 5678))

    def test_login_trust(self):
        client = client_with(authentication(postgresql.PG_AUTH_OK) + LOGIN_TAIL)
        self.assertTrue(client.login('db', 'user'))
        self.assertEqual(len(client.socket.sent), 1)

    def test_login_failure_raises_sqlstate(self):
        error = message(postgresql.PG_MSG_ERROR_RESPONSE, b'SFATAL\x00C28P01\x00Mpassword authentication failed\x00\x00')
        client = client_with(authentication(postgresql.PG_AUTH_CLEARTEXT_PASSWORD) + error)
        with self.assertRaises(postgresql.PostgreSQLError) as context:
            client.login('db', 'user', 'bad')
        self.assertEqual(context.exception.get_error_code(), '28P01')
        self.assertEqual(str(context.exception), 'FATAL: 28P01 - password authentication failed')

    def test_login_gss_requires_kerberos(self):
        client = client_with(authentication(postgresql.PG_AUTH_GSS))
        with self.assertRaises(postgresql.PostgreSQLError):
            client.login('db', 'user', 'secret')

    def test_kerberos_login_rejects_password_method(self):
        client = client_with(authentication(postgresql.PG_AUTH_MD5_PASSWORD, b'salt'))
        with self.assertRaises(postgresql.PostgreSQLError):
            client.kerberosLogin('db', 'user', 'secret', 'DOMAIN', useCache=False)

    def test_query_results(self):
        client = client_with(
            row_description('a', 'café') + data_row(b'1', None) + data_row('é'.encode('utf-8'), b'') +
            message(postgresql.PG_MSG_COMMAND_COMPLETE, b'SELECT 2\x00') +
            message(postgresql.PG_MSG_COMMAND_COMPLETE, b'CREATE TABLE\x00') + READY)
        results = client.query('select 1; create table t()')
        self.assertEqual(client.socket.sent[0], message(postgresql.PG_MSG_QUERY, b'select 1; create table t()\x00'))
        self.assertEqual(len(results), 2)
        self.assertEqual(results[0].column_names(), ['a', 'café'])
        self.assertEqual(results[0].columns[0]['TypeOID'], 25)
        self.assertEqual(results[0].rows, [['1', None], ['é', '']])
        self.assertEqual(results[0].tag, 'SELECT 2')
        self.assertEqual((results[1].rows, results[1].tag), ([], 'CREATE TABLE'))

    def test_query_copy_out(self):
        client = client_with(message(postgresql.PG_MSG_COPY_OUT_RESPONSE, b'\x00\x00\x00') +
                             message(postgresql.PG_MSG_COPY_DATA, b'1\t2\n') + message(postgresql.PG_MSG_COPY_DONE) +
                             message(postgresql.PG_MSG_COMMAND_COMPLETE, b'COPY 1\x00') + READY)
        results = client.query('copy t to stdout')
        self.assertEqual((results[0].copy_data, results[0].tag), (b'1\t2\n', 'COPY 1'))

    def test_query_error_is_raised_after_ready(self):
        error = message(postgresql.PG_MSG_ERROR_RESPONSE, b'SERROR\x00C42P01\x00Mrelation "x" does not exist\x00\x00')
        client = client_with(error + READY + message(postgresql.PG_MSG_COMMAND_COMPLETE, b'SELECT 0\x00') + READY)
        with self.assertRaises(postgresql.PostgreSQLError) as context:
            client.query('select * from x')
        self.assertEqual(context.exception.get_error_code(), '42P01')
        self.assertEqual(client.query('select')[0].tag, 'SELECT 0')

    def test_error_fields_fall_back_to_server_locale(self):
        fields = postgresql.parse_fields(b'SFATAL\x00M\xe9chou\xe9e\x00\x00')
        self.assertEqual(fields, {'S': 'FATAL', 'M': 'échouée'})

    def test_scram_rejects_mandatory_extension_and_bad_iterations(self):
        for server_first in ('m=ext,r=abcdef,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096', 'r=abcdef,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=0',
                             'r=abcdef,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=-1', 'r=abc,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096',
                             'r=abcdef,s=not base64!,i=4096'):
            with self.assertRaises(postgresql.PostgreSQLError):
                postgresql.scram_client_final('pencil', 'n=,r=abc', server_first)

    def test_scram_server_error_is_reported(self):
        client = client_with(authentication(postgresql.PG_AUTH_SASL, b'SCRAM-SHA-256\x00\x00'))
        client.socket.recv = None
        replies = [(postgresql.PG_AUTH_SASL_CONTINUE, None), (postgresql.PG_AUTH_SASL_FINAL, b'e=invalid-proof')]

        def expect(code):
            expected, data = replies.pop(0)
            self.assertEqual(code, expected)
            if data is None:
                nonce = client.socket.sent[-1].split(b'r=')[1]
                return b'r=' + nonce + b'srv,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096'
            return data
        client._expect_authentication = expect
        with self.assertRaises(postgresql.PostgreSQLError) as context:
            client._auth_scram('user', postgresql.Credentials('user', 'pencil', '', '', ''),
                               b'SCRAM-SHA-256-PLUS\x00SCRAM-SHA-256\x00\x00')
        self.assertIn('invalid-proof', str(context.exception))

    def test_saslprep_zero_width_space_maps_to_space(self):
        self.assertEqual(postgresql.saslprep('a\u200bb'), 'a b')

    def test_binary_column_is_returned_as_bytes(self):
        columns = postgresql.parse_row_description(row_description('a', 'b')[5:])
        columns[0]['FormatCode'] = postgresql.PG_FORMAT_BINARY
        row = data_row(b'\x00\xff', b'text')[5:]
        self.assertEqual(postgresql.parse_data_row(row, columns), [b'\x00\xff', 'text'])

    def test_notification_is_collected(self):
        notification = message(postgresql.PG_MSG_NOTIFICATION_RESPONSE, struct.pack('>L', 42) + b'chan\x00hello\x00')
        client = client_with(notification + message(postgresql.PG_MSG_COMMAND_COMPLETE, b'NOTIFY\x00') + READY)
        client.query('notify chan')
        self.assertEqual(client.notifications, [(42, 'chan', 'hello')])

    def test_cancel_request_layout(self):
        request = postgresql.PGCancelRequest()
        request['ProcessID'] = 1234
        request['SecretKey'] = 5678
        self.assertEqual(request.getData(), struct.pack('>LLLL', 16, 80877102, 1234, 5678))

    def test_negotiate_protocol_version_is_tolerated(self):
        negotiate = message(postgresql.PG_MSG_NEGOTIATE_PROTOCOL_VERSION, struct.pack('>LL', 0, 0))
        client = client_with(negotiate + authentication(postgresql.PG_AUTH_OK) + LOGIN_TAIL)
        self.assertTrue(client.login('db', 'user'))

    def test_kerberos_requires_server_proof(self):
        with self.assertRaises(postgresql.PostgreSQLError):
            postgresql.PostgreSQL._verify_ap_rep(None, None, None, None)

    def test_localized_severity_is_replaced_by_stable_one(self):
        error = postgresql.PostgreSQLError.from_fields(postgresql.parse_fields(b'SERREUR\x00VERROR\x00C42703\x00Mx\x00\x00'))
        self.assertEqual(str(error), 'ERROR: 42703 - x')

    def test_scram_channel_binding_input(self):
        server_first = 'r=abcsrv,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096'
        client_final, _ = postgresql.scram_client_final('pencil', 'n=,r=abc', server_first, b'y,,')
        self.assertTrue(client_final.startswith('c=eSws,r=abcsrv,p='))
        cbind_input = b'p=tls-server-end-point,,' + b'\x01' * 32
        bound, _ = postgresql.scram_client_final('pencil', 'n=,r=abc', server_first, cbind_input)
        self.assertTrue(bound.startswith('c=%s,r=abcsrv,p=' % base64.b64encode(cbind_input).decode('ascii')))
        self.assertNotEqual(bound.split('p=')[-1], client_final.split('p=')[-1])

    def _scram_first_message(self, mechanisms, cbind_data):
        client = client_with(b'')
        client._tls_server_end_point = lambda: cbind_data
        client._expect_authentication = mock.Mock(side_effect=postgresql.PostgreSQLError('stop'))
        with self.assertRaises(postgresql.PostgreSQLError):
            client._auth_scram('user', postgresql.Credentials('user', 'pencil', '', '', ''), mechanisms)
        return client.socket.sent[0][5:]

    def test_scram_mechanism_selection(self):
        both = b'SCRAM-SHA-256-PLUS\x00SCRAM-SHA-256\x00\x00'
        plain = b'SCRAM-SHA-256\x00\x00'
        self.assertTrue(self._scram_first_message(both, b'\x01' * 32).startswith(
            b'SCRAM-SHA-256-PLUS\x00\x00\x00\x00\x35p=tls-server-end-point,,n=,r='))
        # TLS in use but no -PLUS offered: "y" lets the server detect a downgrade
        self.assertTrue(self._scram_first_message(plain, b'\x01' * 32).startswith(b'SCRAM-SHA-256\x00\x00\x00\x00\x20y,,n=,r='))
        self.assertTrue(self._scram_first_message(both, None).startswith(b'SCRAM-SHA-256\x00\x00\x00\x00\x20n,,n=,r='))

    def test_execute_messages(self):
        client = client_with(message(b'1') + message(b'2') + row_description('n') + data_row(b'42') +
                             message(postgresql.PG_MSG_COMMAND_COMPLETE, b'SELECT 1\x00') + READY)
        result = client.execute('select $1, $2, $3', [41, None, b'\xff'])
        self.assertEqual((result.rows, result.tag), ([['42']], 'SELECT 1'))
        expected = (
            message(b'P', b'\x00select $1, $2, $3\x00\x00\x00') +
            message(b'B', b'\x00\x00' + struct.pack('>HHHHH', 3, 0, 0, 1, 3) + struct.pack('>l', 2) + b'41' +
                    struct.pack('>l', -1) + struct.pack('>l', 1) + b'\xff' + struct.pack('>H', 0)) +
            message(b'D', b'P\x00') + message(b'E', b'\x00\x00\x00\x00\x00') + message(b'S'))
        self.assertEqual(client.socket.sent[0], expected)

    def test_execute_error_and_empty_query(self):
        error = message(postgresql.PG_MSG_ERROR_RESPONSE, b'SERROR\x00C22P02\x00Mbad\x00\x00')
        client = client_with(message(b'1') + error + READY + message(b'1') + message(b'2') + message(b'n') +
                             message(postgresql.PG_MSG_EMPTY_QUERY_RESPONSE) + READY)
        with self.assertRaises(postgresql.PostgreSQLError):
            client.execute('select $1::int', ['abc'])
        self.assertIsNone(client.execute('').tag)

    def test_execute_copy_in_sends_sync_after_copy_fail(self):
        error = message(postgresql.PG_MSG_ERROR_RESPONSE, b'SERROR\x00C57014\x00MCOPY from stdin failed\x00\x00')
        client = client_with(message(b'1') + message(b'2') + message(b'n') +
                             message(postgresql.PG_MSG_COPY_IN_RESPONSE, b'\x00\x00\x00') + error + READY)
        with self.assertRaises(postgresql.PostgreSQLError):
            client.execute('copy t from stdin')
        self.assertEqual(client.socket.sent[1][:1], postgresql.PG_MSG_COPY_FAIL)
        self.assertEqual(client.socket.sent[2], message(postgresql.PG_MSG_SYNC))

    def test_query_copy_in_sends_no_sync(self):
        error = message(postgresql.PG_MSG_ERROR_RESPONSE, b'SERROR\x00C57014\x00MCOPY from stdin failed\x00\x00')
        client = client_with(message(postgresql.PG_MSG_COPY_IN_RESPONSE, b'\x00\x00\x00') + error + READY)
        with self.assertRaises(postgresql.PostgreSQLError):
            client.query('copy t from stdin')
        self.assertEqual(len(client.socket.sent), 2)

    def test_fatal_error_is_raised_without_ready(self):
        error = message(postgresql.PG_MSG_ERROR_RESPONSE, b'SFATAL\x00VFATAL\x00C57P01\x00Mterminating connection\x00\x00')
        client = client_with(error)
        with self.assertRaises(postgresql.PostgreSQLError) as context:
            client.query('select 1')
        self.assertEqual(context.exception.get_error_code(), '57P01')

    def test_malformed_hashes_are_rejected(self):
        for hashes in ('31d6cfe0d16ae931b73c59d7e0c089c0', ':zz'):
            with self.assertRaises(postgresql.PostgreSQLError):
                postgresql.PostgreSQL._parse_hashes(hashes)

    def test_gss_encrypted_transport(self):
        class FakeGSS:
            def GSS_Wrap_LDAP(self, key, data, sequence):
                return bytes(byte ^ 0x55 for byte in data), b'H%03d' % sequence

            def GSS_Unwrap_LDAP(self, key, data, sequence):
                return bytes(byte ^ 0x55 for byte in data[4:]), None

        payload = message(postgresql.PG_MSG_COMMAND_COMPLETE, b'SELECT 1\x00') + READY
        packets = b''
        for chunk in (payload[:7], payload[7:]):
            wrapped = b'HDR0' + bytes(byte ^ 0x55 for byte in chunk)
            packets += struct.pack('>L', len(wrapped)) + wrapped
        client = client_with(packets)
        client.gss = FakeGSS()
        results = client.query('x' * 10000)
        self.assertEqual(results[0].tag, 'SELECT 1')
        sent = client.socket.sent
        self.assertEqual([packet[4:8] for packet in sent], [b'H000', b'H001'])
        self.assertEqual([struct.unpack('>L', packet[:4])[0] for packet in sent], [len(packet) - 4 for packet in sent])
        clear = b''.join(bytes(byte ^ 0x55 for byte in packet[8:]) for packet in sent)
        self.assertEqual(clear, message(postgresql.PG_MSG_QUERY, b'x' * 10000 + b'\x00'))
        self.assertEqual(len(sent[0]) - 8, postgresql.PG_GSS_CHUNK_SIZE)

    def test_gss_oversized_packet_is_rejected(self):
        client = client_with(struct.pack('>L', 70000) + b'x' * 10)
        client.gss = mock.Mock()
        with self.assertRaises(postgresql.PostgreSQLError):
            client.recv_message()

    def test_gss_rc4_transport_roundtrip(self):
        key = Key(23, b'\x11' * 16)
        sender = client_with(b'')
        sender.gss, sender.gssKey = GSSAPI_RC4(), key
        payload = message(postgresql.PG_MSG_QUERY, b'select 1 -- ' + b'x' * 9000 + b'\x00')
        sender._send(payload)
        self.assertEqual(len(sender.socket.sent), 2)
        self.assertNotIn(b'select 1', b''.join(sender.socket.sent))
        receiver = client_with(b''.join(sender.socket.sent))
        receiver.gss, receiver.gssKey = GSSAPI_RC4(), key
        self.assertEqual(receiver.recv_message().getData(), payload)

    def test_gssenc_request(self):
        self.assertEqual(postgresql.PGGSSENCRequest().getData(), struct.pack('>LL', 8, 80877104))

    def test_data_row_without_row_description_is_rejected(self):
        client = client_with(data_row(b'1') + READY)
        with self.assertRaises(postgresql.PostgreSQLError):
            client.query('select 1')

    def test_auth_method_tells_trust_from_verified_credentials(self):
        trusted = client_with(authentication(postgresql.PG_AUTH_OK) + LOGIN_TAIL)
        trusted.login('db', 'user', 'anything')
        self.assertEqual(trusted.authMethod, postgresql.PG_AUTH_METHOD_TRUST)
        verified = client_with(authentication(postgresql.PG_AUTH_MD5_PASSWORD, b'salt') +
                               authentication(postgresql.PG_AUTH_OK) + LOGIN_TAIL)
        verified.login('db', 'user', 'secret')
        self.assertEqual(verified.authMethod, 'md5')

    def test_failed_login_leaves_no_auth_method(self):
        error = message(postgresql.PG_MSG_ERROR_RESPONSE, b'SFATAL\x00C28P01\x00Mfailed\x00\x00')
        client = client_with(authentication(postgresql.PG_AUTH_MD5_PASSWORD, b'salt') + error)
        with self.assertRaises(postgresql.PostgreSQLError):
            client.login('db', 'user', 'bad')
        self.assertIsNone(client.authMethod)

    def test_kerberos_login_refuses_trust(self):
        client = client_with(authentication(postgresql.PG_AUTH_OK) + LOGIN_TAIL)
        with self.assertRaises(postgresql.PostgreSQLError):
            client.kerberosLogin('db', 'user', 'secret', 'DOMAIN', useCache=False)
        self.assertIsNone(client.authMethod)

    def test_timeout_closes_the_connection(self):
        client = client_with(b'')
        client.socket.recv = mock.Mock(side_effect=socket.timeout('timed out'))
        with self.assertRaises(postgresql.PostgreSQLError):
            client.query('select pg_sleep(60)')
        self.assertIsNone(client.socket)
        with self.assertRaises(postgresql.PostgreSQLError):
            client.query('select 1')

    def test_requested_auth_is_known_even_when_login_fails(self):
        error = message(postgresql.PG_MSG_ERROR_RESPONSE, b'SFATAL\x00C28P01\x00Mfailed\x00\x00')
        client = client_with(authentication(postgresql.PG_AUTH_SASL, b'SCRAM-SHA-256\x00\x00') + error)
        with self.assertRaises(postgresql.PostgreSQLError):
            client.login('db', 'user', 'bad', 'DOMAIN', hashes=':' + '11' * 16)
        self.assertEqual((client.requestedAuth, client.authMethod), ('scram-sha-256', None))
        kerberos = client_with(authentication(postgresql.PG_AUTH_MD5_PASSWORD, b'salt'))
        with self.assertRaises(postgresql.PostgreSQLError) as context:
            kerberos.kerberosLogin('db', 'user', 'secret', 'DOMAIN', useCache=False)
        self.assertEqual(kerberos.requestedAuth, 'md5')
        self.assertIn('md5', str(context.exception))

    def test_allowed_methods_refuse_before_sending_credentials(self):
        for request in (authentication(postgresql.PG_AUTH_CLEARTEXT_PASSWORD),
                        authentication(postgresql.PG_AUTH_MD5_PASSWORD, b'salt'),
                        authentication(postgresql.PG_AUTH_SASL, b'SCRAM-SHA-256\x00\x00'),
                        authentication(postgresql.PG_AUTH_OK) + LOGIN_TAIL):
            client = client_with(request)
            with self.assertRaises(postgresql.PostgreSQLError):
                client.login('db', 'user', 'domain password', 'DOMAIN', allowedMethods=('sspi',))
            self.assertEqual(len(client.socket.sent), 1)
            self.assertNotIn(b'domain password', client.socket.sent[0])
            self.assertIsNone(client.authMethod)

    def test_allowed_methods_let_the_listed_one_through(self):
        client = client_with(authentication(postgresql.PG_AUTH_MD5_PASSWORD, b'salt') +
                             authentication(postgresql.PG_AUTH_OK) + LOGIN_TAIL)
        self.assertTrue(client.login('db', 'user', 'secret', allowedMethods=('md5', 'scram-sha-256')))

    def test_auth_method_is_only_set_once_the_login_completes(self):
        client = client_with(authentication(postgresql.PG_AUTH_MD5_PASSWORD, b'salt') +
                             authentication(postgresql.PG_AUTH_OK))
        with self.assertRaises(postgresql.PostgreSQLError):
            client.login('db', 'user', 'secret')
        self.assertIsNone(client.authMethod)

    def test_fatal_error_and_protocol_error_close_the_connection(self):
        fatal = message(postgresql.PG_MSG_ERROR_RESPONSE, b'SFATAL\x00VFATAL\x00C57P01\x00Mterminating\x00\x00')
        for incoming in (fatal, data_row(b'1') + READY, b'Z\x00\x00\x00\x03'):
            client = client_with(incoming)
            with self.assertRaises(postgresql.PostgreSQLError):
                client.query('select 1')
            self.assertIsNone(client.socket)

    def test_connect_resets_the_previous_session_state(self):
        client = client_with(b'')
        client.gss, client.gssKey, client.gssSequence, client.gssBuffer = mock.Mock(), b'key', 7, b'left'
        client.authMethod, client.requestedAuth = 'md5', 'md5'
        client._open_socket = lambda: (FakeSocket(b''), False)
        client.connect()
        self.assertEqual((client.gss, client.gssKey, client.gssSequence, client.gssBuffer), (None, None, 0, b''))
        self.assertEqual((client.authMethod, client.requestedAuth), (None, None))

    def test_settimeout_requires_a_connection(self):
        client = postgresql.PostgreSQL('server')
        with self.assertRaises(postgresql.PostgreSQLError):
            client.settimeout(None)

    def test_connection_closed(self):
        client = client_with(b'R\x00\x00')
        with self.assertRaises(postgresql.PostgreSQLError):
            client.recv_message()


if __name__ == "__main__":
    unittest.main(verbosity=1)
