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
# Description:
#   PostgreSQL frontend/backend protocol (version 3.0) client implementation.
#   Supports TLS (negotiated or direct), GSSAPI session encryption, the password
#   based methods (cleartext, md5, SCRAM-SHA-256 with or without channel binding),
#   NTLM (sspi) and Kerberos (gss and sspi), and both query protocols.
#
# Author:
#   Giovanni A. (@azoxlpf)
#
# References:
#   https://www.postgresql.org/docs/current/protocol.html
#   RFC 5802 / RFC 7677 (SCRAM-SHA-256)
#   RFC 4121 (Kerberos GSS-API mechanism), RFC 5929 (TLS channel bindings)

import base64
import binascii
import datetime
import hashlib
import hmac
import os
import socket
import ssl
import stringprep
import struct
import unicodedata
from collections import namedtuple

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from pyasn1.codec.der import decoder, encoder
from pyasn1.error import PyAsn1Error
from pyasn1.type.univ import noValue

from impacket import ntlm, LOG
from impacket.krb5 import constants
from impacket.krb5.asn1 import AP_REP, AP_REQ, Authenticator, EncAPRepPart, KRB_ERROR, TGS_REP, seq_set
from impacket.krb5.ccache import CCache
from impacket.krb5.crypto import InvalidChecksum, Key, _enctype_table
from impacket.krb5.gssapi import CheckSumField, GSSAPI, GSS_C_CONF_FLAG, GSS_C_INTEG_FLAG, GSS_C_MUTUAL_FLAG, \
    GSS_C_REPLAY_FLAG, GSS_C_SEQUENCE_FLAG, KRB5_AP_REQ, KRB_OID, MechIndepToken
from impacket.krb5.kerberosv5 import KerberosError, getKerberosTGS, getKerberosTGT
from impacket.krb5.types import KerberosTime, Principal, Ticket
from impacket.spnego import ASN1_AID
from impacket.structure import Structure

PG_PROTOCOL_VERSION = 196608  # 3.0
PG_SSL_REQUEST_CODE = 80877103
PG_CANCEL_REQUEST_CODE = 80877102
PG_GSSENC_REQUEST_CODE = 80877104
PG_ALPN_PROTOCOL = 'postgresql'

# Frontend message types
PG_MSG_PASSWORD = b'p'  # also carries GSSResponse and SASL responses
PG_MSG_QUERY = b'Q'
PG_MSG_COPY_FAIL = b'f'
PG_MSG_TERMINATE = b'X'
PG_MSG_PARSE = b'P'
PG_MSG_BIND = b'B'
PG_MSG_DESCRIBE = b'D'
PG_MSG_EXECUTE = b'E'
PG_MSG_SYNC = b'S'

# Backend message types
PG_MSG_AUTHENTICATION = b'R'
PG_MSG_BACKEND_KEY_DATA = b'K'
PG_MSG_PARAMETER_STATUS = b'S'
PG_MSG_READY_FOR_QUERY = b'Z'
PG_MSG_ROW_DESCRIPTION = b'T'
PG_MSG_DATA_ROW = b'D'
PG_MSG_COMMAND_COMPLETE = b'C'
PG_MSG_EMPTY_QUERY_RESPONSE = b'I'
PG_MSG_ERROR_RESPONSE = b'E'
PG_MSG_NOTICE_RESPONSE = b'N'
PG_MSG_NOTIFICATION_RESPONSE = b'A'
PG_MSG_COPY_IN_RESPONSE = b'G'
PG_MSG_COPY_OUT_RESPONSE = b'H'
PG_MSG_COPY_DATA = b'd'
PG_MSG_COPY_DONE = b'c'
PG_MSG_NEGOTIATE_PROTOCOL_VERSION = b'v'

# Authentication request codes
PG_AUTH_OK = 0
PG_AUTH_CLEARTEXT_PASSWORD = 3
PG_AUTH_MD5_PASSWORD = 5
PG_AUTH_GSS = 7
PG_AUTH_GSS_CONTINUE = 8
PG_AUTH_SSPI = 9
PG_AUTH_SASL = 10
PG_AUTH_SASL_CONTINUE = 11
PG_AUTH_SASL_FINAL = 12

# Values of PostgreSQL.requestedAuth: what the server asked for, known even when the login fails
PG_AUTH_REQUESTS = {
    PG_AUTH_OK: 'trust',
    PG_AUTH_CLEARTEXT_PASSWORD: 'password',
    PG_AUTH_MD5_PASSWORD: 'md5',
    PG_AUTH_GSS: 'gss',
    PG_AUTH_SSPI: 'sspi',
    PG_AUTH_SASL: 'scram-sha-256',
}

# Values of PostgreSQL.authMethod. With trust the server verified nothing: the credentials are not proven valid
PG_AUTH_METHOD_TRUST = 'trust'
PG_AUTH_METHOD_KERBEROS = 'kerberos'
PG_AUTH_METHODS = {
    PG_AUTH_OK: PG_AUTH_METHOD_TRUST,
    PG_AUTH_CLEARTEXT_PASSWORD: 'password',
    PG_AUTH_MD5_PASSWORD: 'md5',
    PG_AUTH_SASL: 'scram-sha-256',
    PG_AUTH_SSPI: 'ntlm',
}

# ErrorResponse / NoticeResponse field types
PG_FIELD_SEVERITY = 'S'
PG_FIELD_SEVERITY_NON_LOCALIZED = 'V'
PG_FIELD_SQLSTATE = 'C'
PG_FIELD_MESSAGE = 'M'

PG_SEVERITIES_FATAL = ('FATAL', 'PANIC')

SCRAM_SHA_256 = 'SCRAM-SHA-256'
SCRAM_SHA_256_PLUS = 'SCRAM-SHA-256-PLUS'
SCRAM_CHANNEL_BINDING = 'tls-server-end-point'

# The server rejects GSSAPI encrypted packets of 16kB or more, libpq sends 8kB of cleartext at a time
PG_GSS_MAX_PACKET = 16384
PG_GSS_CHUNK_SIZE = 8192
# Encryption types impacket has RFC 4121 / RFC 4757 per-message tokens for
PG_GSS_ENCTYPES = (constants.EncryptionTypes.aes256_cts_hmac_sha1_96.value,
                   constants.EncryptionTypes.aes128_cts_hmac_sha1_96.value,
                   constants.EncryptionTypes.rc4_hmac.value)

PG_FORMAT_BINARY = 1

# RFC 4121 4.1 token identifiers
KRB5_AP_REP = b'\x02\x00'
KRB5_ERROR = b'\x03\x00'

Credentials = namedtuple('Credentials', 'username password domain lmhash nthash')


class PGSSLRequest(Structure):
    structure = (
        ('Length', '>L=8'),
        ('RequestCode', '>L=%d' % PG_SSL_REQUEST_CODE),
    )


class PGGSSENCRequest(Structure):
    structure = (
        ('Length', '>L=8'),
        ('RequestCode', '>L=%d' % PG_GSSENC_REQUEST_CODE),
    )


class PGCancelRequest(Structure):
    structure = (
        ('Length', '>L=16'),
        ('RequestCode', '>L=%d' % PG_CANCEL_REQUEST_CODE),
        ('ProcessID', '>L'),
        ('SecretKey', '>L'),
    )


class PGStartupMessage(Structure):
    structure = (
        ('Length', '>L=8+len(Parameters)'),
        ('ProtocolVersion', '>L=%d' % PG_PROTOCOL_VERSION),
        ('Parameters', ':'),
    )


class PGMessage(Structure):
    structure = (
        ('Type', '1s'),
        ('Length', '>L=4+len(Data)'),
        ('Data', ':'),
    )


class PGBackendKeyData(Structure):
    structure = (
        ('ProcessID', '>L'),
        ('SecretKey', '>L'),
    )


class PGRowField(Structure):
    structure = (
        ('Name', 'z'),
        ('TableOID', '>L'),
        ('ColumnNumber', '>H'),
        ('TypeOID', '>L'),
        ('TypeSize', '>h'),
        ('TypeModifier', '>l'),
        ('FormatCode', '>H'),
    )


class PostgreSQLError(Exception):
    def __init__(self, message, fields=None):
        Exception.__init__(self, message)
        self.fields = fields or {}

    @classmethod
    def from_fields(cls, fields):
        severity = fields.get(PG_FIELD_SEVERITY_NON_LOCALIZED) or fields.get(PG_FIELD_SEVERITY, 'ERROR')
        message = '%s: %s - %s' % (severity, fields.get(PG_FIELD_SQLSTATE, ''), fields.get(PG_FIELD_MESSAGE, ''))
        return cls(message, fields)

    def get_error_code(self):
        return self.fields.get(PG_FIELD_SQLSTATE)

    def get_severity(self):
        return self.fields.get(PG_FIELD_SEVERITY_NON_LOCALIZED) or self.fields.get(PG_FIELD_SEVERITY)


class PGResult:
    def __init__(self, columns=None):
        self.columns = columns or []
        self.rows = []
        self.tag = None
        self.copy_data = b''

    def column_names(self):
        # Structure decodes 'z' fields as latin-1, column names are UTF-8 (client_encoding)
        return [column['Name'].encode('latin-1').decode('utf-8', 'replace') for column in self.columns]


def parse_fields(data):
    fields = {}
    for field in data.split(b'\x00'):
        if not field:
            continue
        key, value = chr(field[0]), field[1:]
        try:
            fields[key] = value.decode('utf-8')
        except UnicodeDecodeError:
            # Errors raised before the startup completes come in the server's locale encoding
            fields[key] = value.decode('latin-1')
    return fields


def parse_row_description(data):
    count = struct.unpack('>H', data[:2])[0]
    data = data[2:]
    columns = []
    for _ in range(count):
        column = PGRowField(data)
        columns.append(column)
        data = data[len(column.getData()):]
    return columns


def parse_data_row(data, columns=()):
    count = struct.unpack_from('>H', data)[0]
    binary = [column['FormatCode'] == PG_FORMAT_BINARY for column in columns]
    binary += [False] * (count - len(binary))
    offset = 2
    values = []
    for index in range(count):
        length = struct.unpack_from('>l', data, offset)[0]
        offset += 4
        if length == -1:
            values.append(None)
            continue
        value = data[offset:offset + length]
        offset += length
        values.append(value if binary[index] else value.decode('utf-8', 'replace'))
    return values


def parse_notification(data):
    channel, payload = data[4:].split(b'\x00')[:2]
    return struct.unpack('>L', data[:4])[0], channel.decode('utf-8', 'replace'), payload.decode('utf-8', 'replace')


def md5_password(username, password, salt):
    inner = hashlib.md5(password.encode('utf-8') + username.encode('utf-8')).hexdigest()
    return 'md5' + hashlib.md5(inner.encode('ascii') + salt).hexdigest()


def saslprep(password):
    # Like the server, map non-ASCII spaces first: U+200B is in both C.1.2 and B.1
    mapped = ''.join(' ' if stringprep.in_table_c12(char) else char
                     for char in password if stringprep.in_table_c12(char) or not stringprep.in_table_b1(char))
    prepared = unicodedata.normalize('NFKC', mapped)
    prohibited = (stringprep.in_table_a1, stringprep.in_table_c12, stringprep.in_table_c21_c22,
                  stringprep.in_table_c3, stringprep.in_table_c4, stringprep.in_table_c5, stringprep.in_table_c6,
                  stringprep.in_table_c7, stringprep.in_table_c8, stringprep.in_table_c9)
    invalid = any(check(char) for char in prepared for check in prohibited)
    if any(stringprep.in_table_d1(char) for char in prepared):
        invalid = invalid or any(stringprep.in_table_d2(char) for char in prepared)
        invalid = invalid or not (stringprep.in_table_d1(prepared[0]) and stringprep.in_table_d1(prepared[-1]))
    # PostgreSQL uses the raw password when SASLprep rejects it
    return password if invalid or not prepared else prepared


def parse_scram_attributes(message):
    return dict(item.split('=', 1) for item in message.split(',') if '=' in item)


def scram_client_final(password, client_first_bare, server_first, cbind_input=b'n,,'):
    """
    Returns the SCRAM-SHA-256 client-final-message and the expected server signature.
    cbind_input is the GS2 header, followed by the channel binding data when there is one.
    """
    attributes = parse_scram_attributes(server_first)
    # RFC 5802 5.1: a mandatory extension (m=) must fail the authentication
    if 'm' in attributes or not attributes.get('i', '').isdigit() or int(attributes['i']) < 1:
        raise PostgreSQLError('Unsupported or malformed SCRAM server-first-message: %s' % server_first)
    try:
        nonce, salt = attributes['r'], base64.b64decode(attributes['s'], validate=True)
    except (KeyError, binascii.Error):
        raise PostgreSQLError('Malformed SCRAM server-first-message: %s' % server_first)
    iterations = int(attributes['i'])
    client_nonce = parse_scram_attributes(client_first_bare)['r']
    if not nonce.startswith(client_nonce) or len(nonce) == len(client_nonce):
        raise PostgreSQLError('SCRAM server nonce does not extend the client nonce')

    salted_password = hashlib.pbkdf2_hmac('sha256', saslprep(password).encode('utf-8'), salt, iterations)
    client_key = hmac.new(salted_password, b'Client Key', hashlib.sha256).digest()
    server_key = hmac.new(salted_password, b'Server Key', hashlib.sha256).digest()
    client_final_bare = 'c=%s,r=%s' % (base64.b64encode(cbind_input).decode('ascii'), nonce)
    auth_message = ','.join((client_first_bare, server_first, client_final_bare)).encode('utf-8')
    client_signature = hmac.new(hashlib.sha256(client_key).digest(), auth_message, hashlib.sha256).digest()
    proof = bytes(key ^ signature for key, signature in zip(client_key, client_signature))
    server_signature = hmac.new(server_key, auth_message, hashlib.sha256).digest()
    return '%s,p=%s' % (client_final_bare, base64.b64encode(proof).decode('ascii')), server_signature


class PostgreSQL:
    def __init__(self, address, port=5432, remoteName=None, useTLS=None, timeout=30, krbService='postgres',
                 tlsDirect=False):
        """
        :param string address: IP address or hostname to connect to
        :param string remoteName: target FQDN, used to build the Kerberos SPN (defaults to address)
        :param bool useTLS: None upgrades to TLS when the server offers it, True requires it, False disables it
        :param string krbService: service class of the Kerberos SPN (krb_srvname on the server side)
        :param bool tlsDirect: starts TLS right away instead of sending an SSLRequest (PostgreSQL 17+)
        """
        self.address = address
        self.port = port
        self.remoteName = remoteName or address
        self.useTLS = useTLS
        self.timeout = timeout
        self.krbService = krbService
        self.tlsDirect = tlsDirect
        self.gss = None
        self.gssKey = None
        self.gssSequence = 0
        self.gssBuffer = b''
        self.gssUsername = None
        self.socket = None
        self.tls = False
        self.parameters = {}
        self.processID = None
        self.secretKey = None
        self.transactionStatus = None
        self.notices = []
        self.notifications = []
        self.authMethod = None
        self.requestedAuth = None

    @staticmethod
    def _wrap_tls(sock):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.set_ciphers('ALL:@SECLEVEL=0')
        context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        context.set_alpn_protocols([PG_ALPN_PROTOCOL])
        return context.wrap_socket(sock)

    def _open_socket(self):
        sock = socket.create_connection((self.address, self.port), self.timeout)
        try:
            return self._negotiate_tls(sock)
        except (OSError, PostgreSQLError):
            sock.close()
            raise

    def _negotiate_tls(self, sock):
        if self.tlsDirect:
            return self._wrap_tls(sock), True
        if self.useTLS is False:
            return sock, False
        sock.sendall(PGSSLRequest().getData())
        # Read exactly one byte: more buffered data would be a buffer-stuffing attempt (CVE-2021-23222)
        answer = sock.recv(1)
        if answer == b'S':
            return self._wrap_tls(sock), True
        if answer != b'N':
            # Not displayed on purpose, the server is not authenticated at this point (CVE-2024-10977)
            raise PostgreSQLError('Unexpected answer to SSLRequest: %r' % answer)
        if self.useTLS is True:
            raise PostgreSQLError('Server does not support TLS')
        LOG.debug('Server does not support TLS, continuing in cleartext')
        return sock, False

    def connect(self):
        self._close()
        self.gss = self.gssKey = self.gssUsername = None
        self.gssSequence, self.gssBuffer = 0, b''
        self.authMethod = self.requestedAuth = None
        self.processID = self.secretKey = self.transactionStatus = None
        self.parameters, self.notices, self.notifications = {}, [], []
        self.socket, self.tls = self._open_socket()

    def cancel(self):
        """
        Asks the server to cancel the query running on this connection, through a separate connection.
        The server never answers a cancel request: the outcome shows up in the running query.
        """
        if self.processID is None:
            raise PostgreSQLError('No BackendKeyData received, cannot cancel')
        request = PGCancelRequest()
        request['ProcessID'] = self.processID
        request['SecretKey'] = self.secretKey
        sock, _ = self._open_socket()
        try:
            sock.sendall(request.getData())
        finally:
            sock.close()

    def disconnect(self):
        if self.socket is None:
            return
        try:
            self.send_message(PG_MSG_TERMINATE)
        except OSError as e:
            LOG.debug('Could not send Terminate: %s' % e)
        self._close()

    def _close(self):
        if self.socket is not None:
            self.socket.close()
            self.socket = None

    def settimeout(self, timeout):
        """
        Sets the timeout of the reads on this connection, None waits forever (long running statements).
        The timeout given to the constructor still bounds new connections, such as the one cancel() opens.
        """
        if self.socket is None:
            raise PostgreSQLError('Not connected')
        self.socket.settimeout(timeout)

    def _recv_raw(self, length):
        if self.socket is None:
            raise PostgreSQLError('Not connected')
        data = bytearray()
        while len(data) < length:
            try:
                chunk = self.socket.recv(length - len(data))
            except socket.timeout:
                # A late answer would otherwise be read as the reply to the next query
                self._close()
                raise PostgreSQLError('Timed out waiting for the server, connection closed')
            if not chunk:
                self._close()
                raise PostgreSQLError('Connection closed by the server')
            data += chunk
        return bytes(data)

    def _recv_gss_packet(self):
        length = struct.unpack('>L', self._recv_raw(4))[0]
        if length > PG_GSS_MAX_PACKET:
            self._close()
            raise PostgreSQLError('Oversized GSSAPI packet received from the server (%d bytes)' % length)
        return self._recv_raw(length)

    def _recv_exact(self, length):
        if self.gss is None:
            return self._recv_raw(length)
        chunks, size = [self.gssBuffer], len(self.gssBuffer)
        while size < length:
            chunks.append(self.gss.GSS_Unwrap_LDAP(self.gssKey, self._recv_gss_packet(), 0)[0])
            size += len(chunks[-1])
        buffered = b''.join(chunks)
        data, self.gssBuffer = buffered[:length], buffered[length:]
        return data

    def _send_gss_packet(self, data):
        self.socket.sendall(struct.pack('>L', len(data)) + data)

    def _send(self, data):
        if self.socket is None:
            raise PostgreSQLError('Not connected')
        if self.gss is None:
            self.socket.sendall(data)
            return
        for offset in range(0, len(data), PG_GSS_CHUNK_SIZE):
            cipherText, header = self.gss.GSS_Wrap_LDAP(self.gssKey, data[offset:offset + PG_GSS_CHUNK_SIZE],
                                                        self.gssSequence)
            self.gssSequence += 1
            self._send_gss_packet(header + cipherText)

    @staticmethod
    def _build_message(messageType, data=b''):
        message = PGMessage()
        message['Type'] = messageType
        message['Data'] = data
        return message.getData()

    def send_message(self, messageType, data=b''):
        self._send(self._build_message(messageType, data))

    def _recv_message(self):
        header = self._recv_exact(5)
        length = struct.unpack('>L', header[1:])[0]
        if length < 4:
            self._close()
            raise PostgreSQLError('Invalid message length received: %d' % length)
        return header[:1], self._recv_exact(length - 4)

    def recv_message(self):
        messageType, data = self._recv_message()
        return PGMessage(self._build_message(messageType, data))

    def _startup(self, database, role):
        parameters = {'user': role, 'database': database or role, 'client_encoding': 'UTF8',
                      'application_name': 'impacket'}
        startup = PGStartupMessage()
        startup['Parameters'] = b''.join(
            key.encode('utf-8') + b'\x00' + value.encode('utf-8') + b'\x00' for key, value in parameters.items()
        ) + b'\x00'
        self._send(startup.getData())

    def _recv_authentication(self):
        while True:
            messageType, data = self._recv_message()
            if messageType == PG_MSG_ERROR_RESPONSE:
                raise PostgreSQLError.from_fields(parse_fields(data))
            if messageType == PG_MSG_AUTHENTICATION and len(data) >= 4:
                return struct.unpack('>L', data[:4])[0], data[4:]
            if messageType == PG_MSG_NEGOTIATE_PROTOCOL_VERSION:
                LOG.debug('Server negotiated the protocol version down to 3.%d' % struct.unpack('>L', data[:4])[0])
            elif messageType == PG_MSG_NOTICE_RESPONSE:
                self._handle_notice(data)
            else:
                raise PostgreSQLError('Unexpected message %r during authentication' % messageType)

    def _recv_authentication_request(self):
        code, data = self._recv_authentication()
        self.requestedAuth = PG_AUTH_REQUESTS.get(code, str(code))
        return code, data

    def _expect_authentication(self, expected):
        code, data = self._recv_authentication()
        if code != expected:
            raise PostgreSQLError('Unexpected authentication request %d (expected %d)' % (code, expected))
        return data

    def _handle_notice(self, data):
        fields = parse_fields(data)
        self.notices.append(fields)
        LOG.debug('PostgreSQL %s: %s' % (fields.get(PG_FIELD_SEVERITY, 'NOTICE'), fields.get(PG_FIELD_MESSAGE, '')))

    def _handle_parameter_status(self, data):
        name, value = data.split(b'\x00')[:2]
        self.parameters[name.decode('utf-8', 'replace')] = value.decode('utf-8', 'replace')

    def _handle_notification(self, data):
        self.notifications.append(parse_notification(data))

    def _handle_async(self, messageType, data):
        """Messages the server may send at any time, whatever the client is waiting for."""
        handlers = {
            PG_MSG_PARAMETER_STATUS: self._handle_parameter_status,
            PG_MSG_NOTICE_RESPONSE: self._handle_notice,
            PG_MSG_NOTIFICATION_RESPONSE: self._handle_notification,
            PG_MSG_BACKEND_KEY_DATA: self._handle_backend_key_data,
        }
        if messageType in handlers:
            handlers[messageType](data)

    def _auth_cleartext(self, role, credentials, data):
        if not self.tls:
            LOG.debug('Sending the password in cleartext over an unencrypted connection')
        self.send_message(PG_MSG_PASSWORD, credentials.password.encode('utf-8') + b'\x00')

    def _auth_md5(self, role, credentials, data):
        self.send_message(PG_MSG_PASSWORD, md5_password(role, credentials.password, data[:4]).encode('ascii') + b'\x00')

    def _auth_scram(self, role, credentials, data):
        mechanisms = [mechanism.decode('ascii', 'replace') for mechanism in data.split(b'\x00') if mechanism]
        if SCRAM_SHA_256 not in mechanisms:
            raise PostgreSQLError('No supported SASL mechanism offered by the server: %s' % ', '.join(mechanisms))
        cbind_data = self._tls_server_end_point()
        if cbind_data is None:
            mechanism, gs2_header, cbind_data = SCRAM_SHA_256, b'n,,', b''
        elif SCRAM_SHA_256_PLUS in mechanisms:
            mechanism, gs2_header = SCRAM_SHA_256_PLUS, ('p=%s,,' % SCRAM_CHANNEL_BINDING).encode('ascii')
        else:
            # RFC 5802 6: "y" lets the server detect a stripped SCRAM-SHA-256-PLUS offer
            mechanism, gs2_header, cbind_data = SCRAM_SHA_256, b'y,,', b''
        LOG.debug('Authenticating with %s' % mechanism)
        # The server takes the user from the startup message and ignores n=
        client_first_bare = 'n=,r=%s' % base64.b64encode(os.urandom(18)).decode('ascii')
        client_first = gs2_header + client_first_bare.encode('ascii')
        self.send_message(PG_MSG_PASSWORD, mechanism.encode('ascii') + b'\x00' +
                          struct.pack('>L', len(client_first)) + client_first)
        server_first = self._expect_authentication(PG_AUTH_SASL_CONTINUE).decode('utf-8', 'replace')
        client_final, server_signature = scram_client_final(credentials.password, client_first_bare, server_first,
                                                            gs2_header + cbind_data)
        self.send_message(PG_MSG_PASSWORD, client_final.encode('ascii'))
        server_final = parse_scram_attributes(self._expect_authentication(PG_AUTH_SASL_FINAL).decode('utf-8', 'replace'))
        if 'e' in server_final:
            raise PostgreSQLError('SCRAM authentication failed: %s' % server_final['e'])
        expected = base64.b64encode(server_signature).decode('ascii')
        if not hmac.compare_digest(server_final.get('v', ''), expected):
            raise PostgreSQLError('SCRAM server signature mismatch, the server does not know the password')

    def _tls_server_end_point(self):
        """RFC 5929 4.1 channel binding data, None when it cannot be computed for this connection."""
        if not self.tls:
            return None
        certificate = self.socket.getpeercert(binary_form=True)
        try:
            algorithm = x509.load_der_x509_certificate(certificate).signature_hash_algorithm
            # RFC 5929 4.1: MD5 and SHA-1 are replaced by SHA-256
            name = 'sha256' if algorithm.name in ('md5', 'sha1') else algorithm.name.replace('-', '_')
            return hashlib.new(name, certificate).digest()
        except (AttributeError, ValueError, UnsupportedAlgorithm) as e:
            LOG.debug('No channel binding possible with the server certificate signature: %s' % e)
            return None

    def _auth_ntlm(self, role, credentials, data):
        negotiate = ntlm.getNTLMSSPType1('', '', use_ntlmv2=True)
        self.send_message(PG_MSG_PASSWORD, negotiate.getData())
        challenge = self._expect_authentication(PG_AUTH_GSS_CONTINUE)
        authenticate, _ = ntlm.getNTLMSSPType3(negotiate, challenge, credentials.username, credentials.password,
                                               credentials.domain, credentials.lmhash, credentials.nthash,
                                               use_ntlmv2=True, service=self.krbService)
        self.send_message(PG_MSG_PASSWORD, authenticate.getData())

    def _wait_authentication_ok(self):
        gssToken = None
        while True:
            code, data = self._recv_authentication()
            if code == PG_AUTH_OK:
                return gssToken
            if code != PG_AUTH_GSS_CONTINUE:
                raise PostgreSQLError('Unexpected authentication request %d' % code)
            gssToken = data

    def _finish_login(self, authMethod):
        while True:
            messageType, data = self._recv_message()
            if messageType == PG_MSG_READY_FOR_QUERY:
                self.transactionStatus = data[:1]
                self.authMethod = authMethod
                return True
            if messageType == PG_MSG_ERROR_RESPONSE:
                raise PostgreSQLError.from_fields(parse_fields(data))
            self._handle_async(messageType, data)

    def _handle_backend_key_data(self, data):
        keyData = PGBackendKeyData(data)
        self.processID = keyData['ProcessID']
        self.secretKey = keyData['SecretKey']

    @staticmethod
    def _parse_hashes(hashes):
        if not hashes:
            return '', ''
        try:
            lmhash, nthash = hashes.split(':')
            return binascii.unhexlify(lmhash), binascii.unhexlify(nthash)
        except ValueError:
            raise PostgreSQLError('Invalid hashes, expected LMHASH:NTHASH in hexadecimal')

    def login(self, database, username, password='', domain='', hashes=None, role=None, allowedMethods=None):
        """
        Authenticates with whatever method the server requests for this connection: trust, cleartext password,
        md5, SCRAM-SHA-256 or NTLM (sspi). With NTLM, role is the database role to map the Windows account to.

        :param string hashes: LMHASH:NTHASH, only used for NTLM
        :param allowedMethods: requestedAuth values to accept, e.g. ('sspi',) to never send a domain password to a
                               server asking for a password method. None accepts whatever the server requests
        :return: True, raises PostgreSQLError otherwise
        """
        lmhash, nthash = self._parse_hashes(hashes)
        credentials = Credentials(username, password, domain, lmhash, nthash)
        role = role or username
        handlers = {
            PG_AUTH_CLEARTEXT_PASSWORD: self._auth_cleartext,
            PG_AUTH_MD5_PASSWORD: self._auth_md5,
            PG_AUTH_SASL: self._auth_scram,
            PG_AUTH_SSPI: self._auth_ntlm,
        }
        self._startup(database, role)
        code, data = self._recv_authentication_request()
        if code == PG_AUTH_GSS:
            raise PostgreSQLError('Server requires GSSAPI (Kerberos) authentication, use kerberosLogin()')
        if allowedMethods is not None and self.requestedAuth not in allowedMethods:
            raise PostgreSQLError('Server requests %s authentication, which is not allowed for this login'
                                  % self.requestedAuth)
        if code != PG_AUTH_OK:
            if code not in handlers:
                raise PostgreSQLError('Unsupported authentication method requested by the server: %d' % code)
            handlers[code](role, credentials, data)
            self._wait_authentication_ok()
        elif self.gss is not None:
            # Over GSSAPI encryption an immediate Ok reuses the identity of the encryption context
            return self._finish_login(PG_AUTH_METHOD_KERBEROS)
        return self._finish_login(PG_AUTH_METHODS[code])

    def kerberosLogin(self, database, username, password='', domain='', hashes=None, aesKey='', kdcHost=None,
                      TGT=None, TGS=None, useCache=True, role=None):
        """
        Authenticates with Kerberos against a server requesting gss or sspi for this connection.

        :param string role: database role to map the Kerberos principal to (defaults to username)
        :return: True, raises PostgreSQLError or KerberosError otherwise
        """
        lmhash, nthash = self._parse_hashes(hashes)
        if self.gss is None:
            domain, username, TGT, TGS = self._load_ccache(domain, username, TGT, TGS, useCache)
        # With a ccache only, the role defaults to the principal the tickets belong to
        self._startup(database, role or username or self.gssUsername)
        code, _ = self._recv_authentication_request()
        if code == PG_AUTH_OK and self.gss is None:
            raise PostgreSQLError('Server accepts this connection without authentication (trust), the Kerberos '
                                  'credentials were not verified')
        if code not in (PG_AUTH_OK, PG_AUTH_GSS, PG_AUTH_SSPI):
            raise PostgreSQLError('Server does not request Kerberos for this connection but %s authentication'
                                  % self.requestedAuth)
        # Over GSSAPI encryption the server answers Ok at once: it reuses the identity of the encryption context
        if code != PG_AUTH_OK:
            token, cipher, sessionKey, timestamp = self._get_kerberos_token(username, password, domain, lmhash,
                                                                            nthash, aesKey, kdcHost, TGT, TGS)
            self.send_message(PG_MSG_PASSWORD, token)
            self._verify_ap_rep(self._wait_authentication_ok(), cipher, sessionKey, timestamp)
        return self._finish_login(PG_AUTH_METHOD_KERBEROS)

    def gssEncrypt(self, username, password='', domain='', hashes=None, aesKey='', kdcHost=None, TGT=None, TGS=None,
                   useCache=True):
        """
        Negotiates GSSAPI session encryption (gssencmode) with Kerberos. To be called right after connect(), on a
        connection without TLS, and followed by kerberosLogin() or login().
        """
        if self.socket is None:
            raise PostgreSQLError('Not connected')
        if self.tls:
            raise PostgreSQLError('GSSAPI encryption cannot be used over TLS')
        lmhash, nthash = self._parse_hashes(hashes)
        self.socket.sendall(PGGSSENCRequest().getData())
        answer = self.socket.recv(1)
        # Windows servers answer 'N': their builds are SSPI only, and SSPI does authentication but not encryption
        if answer != b'G':
            raise PostgreSQLError('Server does not support GSSAPI encryption' if answer == b'N' else
                                  'Unexpected answer to GSSENCRequest: %r' % answer)
        domain, username, TGT, TGS = self._load_ccache(domain, username, TGT, TGS, useCache)
        token, cipher, sessionKey, timestamp = self._get_kerberos_token(
            username, password, domain, lmhash, nthash, aesKey, kdcHost, TGT, TGS, GSS_C_CONF_FLAG | GSS_C_INTEG_FLAG)
        self._send_gss_packet(token)
        encAPRepPart = self._verify_ap_rep(self._recv_gss_packet(), cipher, sessionKey, timestamp)
        gssKey = sessionKey
        if encAPRepPart['subkey'].hasValue():
            keytype = int(encAPRepPart['subkey']['keytype'])
            if keytype not in PG_GSS_ENCTYPES:
                raise PostgreSQLError('GSSAPI encryption is not supported with encryption type %d' % keytype)
            gssKey = Key(keytype, encAPRepPart['subkey']['keyvalue'].asOctets())
        elif gssKey.enctype != constants.EncryptionTypes.rc4_hmac.value:
            # RFC 4121 tokens built by impacket always flag the acceptor subkey
            raise PostgreSQLError('GSSAPI encryption without an acceptor subkey is not supported')
        self.gss, self.gssKey, self.gssUsername = GSSAPI(_enctype_table[gssKey.enctype]()), gssKey, username
        return True

    def _load_ccache(self, domain, username, TGT, TGS, useCache):
        if TGT is None and TGS is None and useCache:
            return CCache.parseFile(domain, username, '%s/%s' % (self.krbService, self.remoteName))
        return domain, username, TGT, TGS

    def _get_kerberos_token(self, username, password, domain, lmhash, nthash, aesKey, kdcHost, TGT, TGS,
                            extraFlags=0):
        spn = '%s/%s' % (self.krbService, self.remoteName)
        if TGS is not None:
            tgs, cipher, sessionKey = TGS['KDC_REP'], TGS['cipher'], TGS['sessionKey']
        else:
            if TGT is not None:
                tgt, cipher, sessionKey = TGT['KDC_REP'], TGT['cipher'], TGT['sessionKey']
            else:
                userName = Principal(username, type=constants.PrincipalNameType.NT_PRINCIPAL.value)
                tgt, cipher, _, sessionKey = getKerberosTGT(userName, password, domain, lmhash, nthash, aesKey,
                                                            kdcHost)
            serverName = Principal(spn, type=constants.PrincipalNameType.NT_SRV_INST.value)
            tgs, cipher, _, sessionKey = getKerberosTGS(serverName, domain, kdcHost, tgt, cipher, sessionKey)

        tgs = decoder.decode(tgs, asn1Spec=TGS_REP())[0]
        ticket = Ticket()
        ticket.from_asn1(tgs['ticket'])
        # A MIT acceptor compares the authenticator with the ticket case-sensitively: reuse the KDC's naming
        clientName = Principal()
        clientName.from_asn1(tgs, 'crealm', 'cname')

        apReq = AP_REQ()
        apReq['pvno'] = 5
        apReq['msg-type'] = int(constants.ApplicationTagNumbers.AP_REQ.value)
        apReq['ap-options'] = constants.encodeFlags([constants.APOptions.mutual_required.value])
        seq_set(apReq, 'ticket', ticket.to_asn1)

        authenticator = Authenticator()
        authenticator['authenticator-vno'] = 5
        authenticator['crealm'] = str(tgs['crealm'])
        seq_set(authenticator, 'cname', clientName.components_to_asn1)
        now = datetime.datetime.now(datetime.timezone.utc)
        authenticator['cusec'] = now.microsecond
        authenticator['ctime'] = KerberosTime.to_asn1(now)
        authenticator['cksum'] = noValue
        authenticator['cksum']['cksumtype'] = 0x8003  # GSS-API checksum (RFC 4121 4.1.1)
        chkField = CheckSumField()
        chkField['Lgth'] = 16
        chkField['Flags'] = GSS_C_MUTUAL_FLAG | GSS_C_REPLAY_FLAG | GSS_C_SEQUENCE_FLAG | extraFlags
        authenticator['cksum']['checksum'] = chkField.getData()
        authenticator['seq-number'] = 0

        # Key Usage 11: AP-REQ Authenticator, encrypted with the application session key
        apReq['authenticator'] = noValue
        apReq['authenticator']['etype'] = cipher.enctype
        apReq['authenticator']['cipher'] = cipher.encrypt(sessionKey, 11, encoder.encode(authenticator), None)

        token = b''.join(MechIndepToken(KRB5_AP_REQ + encoder.encode(apReq), KRB_OID).to_bytes())
        return token, cipher, sessionKey, now

    @staticmethod
    def _verify_ap_rep(token, cipher, sessionKey, timestamp):
        if not token or token[:1] != struct.pack('B', ASN1_AID):
            raise PostgreSQLError('Server did not prove its identity (no Kerberos AP-REP received)')
        try:
            innerToken = MechIndepToken.from_bytes(token).data
            if innerToken[:2] == KRB5_ERROR:
                raise KerberosError(packet=decoder.decode(innerToken[2:], asn1Spec=KRB_ERROR())[0])
            if innerToken[:2] != KRB5_AP_REP:
                raise PostgreSQLError('Unexpected Kerberos token received from the server')
            apRep = decoder.decode(innerToken[2:], asn1Spec=AP_REP())[0]
            # Key Usage 12: AP-REP encrypted part, encrypted with the application session key
            plainText = cipher.decrypt(sessionKey, 12, apRep['enc-part']['cipher'])
            encAPRepPart = decoder.decode(plainText, asn1Spec=EncAPRepPart())[0]
        except (InvalidChecksum, PyAsn1Error, IndexError) as e:
            raise PostgreSQLError('Kerberos mutual authentication failed: invalid AP-REP (%s)' % e)
        if (str(encAPRepPart['ctime']), int(encAPRepPart['cusec'])) != (KerberosTime.to_asn1(timestamp),
                                                                       timestamp.microsecond):
            raise PostgreSQLError('Kerberos mutual authentication failed: AP-REP does not match the request')
        return encAPRepPart

    def query(self, sql):
        """
        Runs one or more statements with the simple query protocol.

        :return: a list of PGResult, one per statement. Values are str (bytes for binary columns), None for NULL
        """
        self.send_message(PG_MSG_QUERY, sql.encode('utf-8') + b'\x00')
        return self._read_results()

    def execute(self, sql, parameters=()):
        """
        Runs a single statement with the extended query protocol, binding parameters to $1, $2... server-side.
        bytes parameters are sent in binary format, None as NULL, anything else as the text of str().

        :return: a PGResult
        """
        formats, values = [], b''
        for parameter in parameters:
            if parameter is None:
                formats.append(0)
                values += struct.pack('>l', -1)
                continue
            binary = isinstance(parameter, bytes)
            value = parameter if binary else str(parameter).encode('utf-8')
            formats.append(PG_FORMAT_BINARY if binary else 0)
            values += struct.pack('>l', len(value)) + value
        count = len(formats)
        # Unnamed statement and portal, no parameter type hints, text results, no row limit
        parse = b'\x00' + sql.encode('utf-8') + b'\x00' + struct.pack('>H', 0)
        bind = b'\x00\x00' + struct.pack('>H%dHH' % count, count, *formats, count) + values + struct.pack('>H', 0)
        self._send(self._build_message(PG_MSG_PARSE, parse) + self._build_message(PG_MSG_BIND, bind) +
                   self._build_message(PG_MSG_DESCRIBE, b'P\x00') +
                   self._build_message(PG_MSG_EXECUTE, b'\x00' + struct.pack('>L', 0)) +
                   self._build_message(PG_MSG_SYNC))
        results = self._read_results(extended=True)
        return results[0] if results else PGResult()

    def _read_results(self, extended=False):
        results = []
        current = None
        copy_chunks = []
        error = None
        while True:
            messageType, data = self._recv_message()
            if messageType == PG_MSG_READY_FOR_QUERY:
                self.transactionStatus = data[:1]
                break
            if current is None and messageType in (PG_MSG_DATA_ROW, PG_MSG_COPY_DATA):
                # The rest of this answer would otherwise be read as the reply to the next query
                self._close()
                raise PostgreSQLError('Unexpected message %r outside of a result set' % messageType)
            if messageType == PG_MSG_DATA_ROW:
                current.rows.append(parse_data_row(data, current.columns))
            elif messageType == PG_MSG_COPY_DATA:
                copy_chunks.append(data)
            elif messageType == PG_MSG_ROW_DESCRIPTION:
                current, copy_chunks = PGResult(parse_row_description(data)), []
            elif messageType == PG_MSG_COPY_OUT_RESPONSE:
                current, copy_chunks = PGResult(), []
            elif messageType == PG_MSG_COMMAND_COMPLETE:
                current = current or PGResult()
                current.copy_data = b''.join(copy_chunks)
                current.tag = data.rstrip(b'\x00').decode('utf-8', 'replace')
                results.append(current)
                current, copy_chunks = None, []
            elif messageType == PG_MSG_COPY_IN_RESPONSE:
                self.send_message(PG_MSG_COPY_FAIL, b'COPY FROM STDIN is not supported\x00')
                if extended:
                    # The Sync sent with Execute is ignored in copy-in mode, the server waits for a new one
                    self.send_message(PG_MSG_SYNC)
            elif messageType == PG_MSG_ERROR_RESPONSE:
                error = PostgreSQLError.from_fields(parse_fields(data))
                if error.get_severity() in PG_SEVERITIES_FATAL:
                    # The server closes the connection without sending ReadyForQuery
                    self._close()
                    raise error
            else:
                self._handle_async(messageType, data)
        if error is not None:
            raise error
        return results
