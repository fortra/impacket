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
#   RFC 4511 Minimalistic implementation. We don't need much functionality yet
#   If we need more complex use cases we might opt to use a third party implementation
#   Keep in mind the APIs are still unstable, might require to re-write your scripts
#   as we change them.
#   Adding [MS-ADTS] specific functionality
#
# Authors:
#   Alberto Solino (@agsolino)
#   Kacper Nowak (@kacpern)
#
# ToDo:
#   [x] Implement Paging Search, especially important for big requests
#   [x] Implement Range Retrieval of multivalued attributes ([MS-ADTS] 3.1.1.3.1.3.3)
#

import re
import struct
import socket
from binascii import unhexlify
import random
import six

from cryptography.hazmat.primitives.serialization import pkcs12
from pyasn1.codec.ber import encoder, decoder
from pyasn1.error import SubstrateUnderrunError
from pyasn1.type.univ import noValue

from impacket import LOG
from impacket.ldap.ldapasn1 import Filter, Control, SimplePagedResultsControl, ResultCode, Scope, DerefAliases, Operation, \
    KNOWN_CONTROLS, CONTROL_PAGEDRESULTS, NOTIFICATION_DISCONNECT, KNOWN_NOTIFICATIONS, BindRequest, SearchRequest, \
    SearchResultDone, SearchResultEntry, LDAPMessage, AddRequest, ModifyRequest, ModifyDNRequest, DelRequest, ExtendedRequest
from impacket.ntlm import getNTLMSSPType1, getNTLMSSPType3, VERSION, hmac_md5, NTLMAuthChallenge
from impacket.spnego import SPNEGO_NegTokenInit, SPNEGO_NegTokenResp, SPNEGOCipher, TypesMech

try:
    import OpenSSL
    from OpenSSL import SSL, crypto
except:
    LOG.critical("pyOpenSSL is not installed, can't continue")
    raise

__all__ = [
    'LDAPConnection', 'LDAPFilterSyntaxError', 'LDAPFilterInvalidException', 'LDAPSessionError', 'LDAPSearchError',
    'Control', 'SimplePagedResultsControl', 'ResultCode', 'Scope', 'DerefAliases', 'Operation',
    'CONTROL_PAGEDRESULTS', 'KNOWN_CONTROLS', 'NOTIFICATION_DISCONNECT', 'KNOWN_NOTIFICATIONS',
    'escape_filter_chars', 'get_entry_dn', 'get_entry_values', 'get_entry_value', 'load_pkcs12', 'parse_range_option',
]

# https://tools.ietf.org/search/rfc4515#section-3
DESCRIPTION = r'(?:[a-z][a-z0-9\-]*)'
NUMERIC_OID = r'(?:(?:\d|[1-9]\d+)(?:\.(?:\d|[1-9]\d+))*)'
OID = r'(?:%s|%s)' % (DESCRIPTION, NUMERIC_OID)
OPTIONS = r'(?:(?:;[a-z0-9\-]+)*)'
ATTRIBUTE = r'(%s%s)' % (OID, OPTIONS)
DN = r'(:dn)'
MATCHING_RULE = r'(?::(%s))' % OID

RE_OPERATOR = re.compile(r'([:<>~]?=)')
RE_ATTRIBUTE = re.compile(r'^%s$' % ATTRIBUTE, re.I)
RE_EX_ATTRIBUTE_1 = re.compile(r'^%s%s?%s?$' % (ATTRIBUTE, DN, MATCHING_RULE), re.I)
RE_EX_ATTRIBUTE_2 = re.compile(r'^(){0}%s?%s$' % (DN, MATCHING_RULE), re.I)

# [MS-ADTS] 3.1.1.3.1.3.3 Range Retrieval of Attribute Values: "range=low-high", high can be "*"
RE_RANGE_OPTION = re.compile(r'^range=(\d+)-(\d+|\*)$', re.I)

# LDAP_SERVER_DIRSYNC_OID: DirSync answers carry range options that are not range retrieval (e.g. "member;range=1-1")
CONTROL_DIRSYNC = '1.2.840.113556.1.4.841'

# LDAP modify operations
MODIFY_ADD = 0
MODIFY_DELETE = 1
MODIFY_REPLACE = 2
MODIFY_INCREMENT = 3


def escape_filter_chars(value):
    """Escape special characters in an LDAP filter value per RFC 4515."""
    escaped = value.replace('\\', '\\5c')
    escaped = escaped.replace('*', '\\2a')
    escaped = escaped.replace('(', '\\28')
    escaped = escaped.replace(')', '\\29')
    escaped = escaped.replace('\x00', '\\00')
    return escaped


def get_entry_dn(entry):
    """Return the DN of a SearchResultEntry."""
    return str(entry['objectName'])


def get_entry_values(entry, attribute_name):
    """Return the list of raw values for the named attribute in a SearchResultEntry."""
    for attribute in entry['attributes']:
        if str(attribute['type']).lower() == attribute_name.lower():
            return list(attribute['vals'])
    return []


def get_entry_value(entry, attribute_name):
    """Return the first value for the named attribute, or None."""
    values = get_entry_values(entry, attribute_name)
    return values[0] if values else None


def parse_range_option(attributeType):
    """
    Split an attribute description holding a range option, e.g. 'member;range=0-1499', into
    (description without the range option, low, high). high is None when the server returned '*'.
    Returns None when the description has no range option.
    """
    options = str(attributeType).split(';')
    for i in range(1, len(options)):
        match = RE_RANGE_OPTION.match(options[i])
        if match is not None:
            low, high = match.groups()
            return ';'.join(options[:i] + options[i + 1:]), int(low), None if high == '*' else int(high)
    return None


def certificate_file_type(path):
    try:
        with open(path, 'rb') as fd:
            header = fd.read(10)
    except OSError as e:
        raise LDAPSessionError(errorString="Could not read '%s': %s" % (path, e))

    return crypto.FILETYPE_PEM if header.startswith(b'-----BEGIN') else crypto.FILETYPE_ASN1


def load_pkcs12(pfxfile, password=None):
    """Return the (certificate, private key) pair held in a PKCS#12 file, as pyOpenSSL objects."""
    if isinstance(password, str):
        password = password.encode('utf-8')
    if not password:
        password = None   # cryptography expects None, not an empty password, for an unencrypted bundle

    try:
        with open(pfxfile, 'rb') as fd:
            privateKey, certificate, _ = pkcs12.load_key_and_certificates(fd.read(), password)
    except OSError as e:
        raise LDAPSessionError(errorString="Could not read the PKCS#12 file '%s': %s" % (pfxfile, e))
    except ValueError as e:
        raise LDAPSessionError(errorString="Could not parse the PKCS#12 file '%s' (wrong password?): %s" % (pfxfile, e))

    if certificate is None or privateKey is None:
        raise LDAPSessionError(errorString="PKCS#12 file '%s' does not hold both a certificate and a private key" % pfxfile)

    return crypto.X509.from_cryptography(certificate), crypto.PKey.from_cryptography_key(privateKey)


class LDAPConnection:
    def __init__(self, url, baseDN='', dstIp=None, signing=True, timeout=None, *, certfile=None, keyfile=None,
                 pfxfile=None, pfxpass=None):
        """
        LDAPConnection class

        :param string url:
        :param string baseDN:
        :param string dstIp:
        :param timeout: connection timeout in seconds (None = blocking)
        :param string certfile: PEM or DER client certificate file used for Schannel authentication over TLS
        :param string keyfile: PEM or DER private key file matching certfile
        :param string pfxfile: PKCS#12 file holding both the client certificate and its private key
        :param pfxpass: password protecting pfxfile, None when it is not encrypted

        :return: a LDAP instance, if not raises a LDAPSessionError exception
        """
        self._SSL = False
        self._dstPort = 0
        self._dstHost = 0
        self._socket = None
        self._baseDN = baseDN
        self._dstIp = dstIp
        self.__signing = signing

        if url.startswith('ldap://'):
            self._dstPort = 389
            self._SSL = False
            self._dstHost = url[7:]
        elif url.startswith('ldaps://'):
            self._dstPort = 636
            self._SSL = True
            self.__signing = False
            self._dstHost = url[8:]
        elif url.startswith('gc://'):
            self._dstPort = 3268
            self._SSL = False
            self.__signing = False
            self._dstHost = url[5:]
        else:
            raise LDAPSessionError(errorString="Unknown URL prefix: '%s'" % url)

        self.__binded = False
        self.channel_binding_value = None
        self._channel_binding_error = None

        # Schannel client certificate, presented during the TLS handshake (LDAPS or StartTLS)
        self._certfile = certfile
        self._keyfile = keyfile
        self._pfxfile = pfxfile
        self._pfxpass = pfxpass
        self._client_cert_loaded = False

        ### SASL Auth LDAP Signing arguments
        self.sequenceNumber = 0
        
        # Kerberos
        self.__auth_type = None
        self.__gss = None
        self.__sessionKey = None

        # NTLM
        self.__spnego_cipher_blob = None

        # Try to connect
        if self._dstIp is not None:
            targetHost = self._dstIp
        else:
            targetHost = self._dstHost

        LOG.debug('Connecting to %s, port %d, SSL %s, signing %s' % (targetHost, self._dstPort, self._SSL, self.__signing))
        try:
            af, socktype, proto, _, sa = socket.getaddrinfo(targetHost, self._dstPort, 0, socket.SOCK_STREAM)[0]
            self._socket = socket.socket(af, socktype, proto)
        except socket.error as e:
            raise socket.error('Connection error (%s:%d)' % (targetHost, self._dstPort), e)

        self._socket.settimeout(timeout)
        if self._SSL is False:
            self._socket.connect(sa)
        else:
            # Switching to TLS now
            ctx = self.build_tls_context()
            self._socket = SSL.Connection(ctx, self._socket)
            self._socket.connect(sa)
            self._socket.settimeout(None)   # do_handshake() on a non-blocking (timeout-mode) socket raises WantReadError
            self._socket.do_handshake()
            self.compute_channel_binding()

        self._socket.settimeout(None)

    def _get_channel_binding_value(self):
        if not self._SSL:
            return b''

        if self._channel_binding_error is not None:
            raise LDAPSessionError(errorString=self._channel_binding_error)

        return self.channel_binding_value or b''

    def build_tls_context(self):
        ctx = SSL.Context(SSL.TLS_METHOD)
        ctx.set_cipher_list('ALL:@SECLEVEL=0'.encode('utf-8'))
        SSL_OP_ALLOW_UNSAFE_LEGACY_RENEGOTIATION = 0x00040000
        ctx.set_options(SSL_OP_ALLOW_UNSAFE_LEGACY_RENEGOTIATION)
        self.load_client_certificate(ctx)
        return ctx

    def load_client_certificate(self, ctx):
        """Load the Schannel client certificate into ctx, from a PKCS#12 file or a certificate/key file pair."""
        self._client_cert_loaded = False
        if self._pfxfile is None and self._certfile is None and self._keyfile is None:
            return

        if self._pfxfile is not None:
            certificate, privateKey = load_pkcs12(self._pfxfile, self._pfxpass)
            try:
                ctx.use_certificate(certificate)
                ctx.use_privatekey(privateKey)
            except (SSL.Error, crypto.Error) as e:
                raise LDAPSessionError(errorString="Could not use the client certificate from '%s': %s" % (self._pfxfile, e))
        elif self._certfile is None or self._keyfile is None:
            raise LDAPSessionError(errorString='Both certfile and keyfile are required, use pfxfile for a PKCS#12 bundle')
        else:
            try:
                ctx.use_certificate_file(self._certfile, certificate_file_type(self._certfile))
                ctx.use_privatekey_file(self._keyfile, certificate_file_type(self._keyfile))
            except (SSL.Error, OSError) as e:
                raise LDAPSessionError(errorString="Could not load the client certificate '%s' and key '%s': %s" %
                                                   (self._certfile, self._keyfile, e))

        try:
            ctx.check_privatekey()
        except SSL.Error as e:
            raise LDAPSessionError(errorString='Client certificate and private key do not match: %s' % e)

        self._client_cert_loaded = True

    def compute_channel_binding(self):
        """Compute the LDAP channel binding token from the negotiated TLS server certificate."""
        self._channel_binding_error = None
        # From https://github.com/ThePirateWhoSmellsOfSunflowers/ldap3/blob/0181dbec0c0671237f96d9acf4a71044001acaf2/ldap3/core/connection.py#L1414
        from cryptography import x509
        from cryptography.hazmat.backends import default_backend
        from cryptography.hazmat.primitives import hashes
        from hashlib import md5

        # RFC 5929 section 4.1 hashes list
        rfc5929_hashes_list = (hashes.MD5, hashes.SHA1)

        der_cert = crypto.dump_certificate(crypto.FILETYPE_ASN1, self._socket.get_peer_certificate())
        peer_certificate = x509.load_der_x509_certificate(der_cert, default_backend())
        peer_certificate_hash_algorithm = peer_certificate.signature_hash_algorithm

        # RFC 5929 section 4.1 leaves tls-server-end-point undefined when
        # the certificate signature does not use a separate hash function.
        if peer_certificate_hash_algorithm is None:
            self._channel_binding_error = (
                'Cannot compute tls-server-end-point channel binding: '
                'the certificate signature algorithm does not use a separate hash function'
            )
            LOG.debug(self._channel_binding_error)
        else:
            # RFC 5929 section 4.1 hash function selection
            if isinstance(peer_certificate_hash_algorithm, rfc5929_hashes_list):
                digest = hashes.Hash(hashes.SHA256(), default_backend())
            else:
                digest = hashes.Hash(peer_certificate_hash_algorithm, default_backend())
            digest.update(der_cert)
            peer_cert_digest_bytes = digest.finalize()

            channel_binding_struct = b''
            initiator_address = b'\x00'*8
            acceptor_address = b'\x00'*8

            # https://datatracker.ietf.org/doc/html/rfc5929#section-4
            application_data_raw = b'tls-server-end-point:' + peer_cert_digest_bytes
            len_application_data = len(application_data_raw).to_bytes(4, byteorder='little', signed = False)
            application_data = len_application_data
            application_data += application_data_raw
            channel_binding_struct += initiator_address
            channel_binding_struct += acceptor_address
            channel_binding_struct += application_data
            self.channel_binding_value = md5(channel_binding_struct).digest()

    def startTLS(self):
        """Upgrade a plaintext LDAP connection (ldap://) to TLS using the StartTLS extended operation."""
        if self._SSL:
            return

        request = ExtendedRequest()
        request['requestName'] = '1.3.6.1.4.1.1466.20037'  # StartTLS OID
        response = self.sendReceive(request)[0]['protocolOp']
        if response['extendedResp']['resultCode'] != ResultCode('success'):
            raise LDAPSessionError(
                errorString='Error in StartTLS request -> %s: %s' % (response['extendedResp']['resultCode'].prettyPrint(),
                                                                     response['extendedResp']['diagnosticMessage'])
            )

        ctx = self.build_tls_context()
        self._socket = SSL.Connection(ctx, self._socket)
        self._socket.set_connect_state()
        self._socket.do_handshake()
        self._SSL = True
        self.compute_channel_binding()

    def whoami(self):
        """Return the identity the server bound this connection to, empty when the connection is anonymous."""
        request = ExtendedRequest()
        request['requestName'] = '1.3.6.1.4.1.4203.1.11.3'  # RFC 4532 "Whoami?" OID
        response = self.sendReceive(request)[0]['protocolOp']['extendedResp']
        if response['resultCode'] != ResultCode('success'):
            raise LDAPSessionError(
                errorString='Error in whoami request -> %s: %s' % (response['resultCode'].prettyPrint(),
                                                                   response['diagnosticMessage'])
            )

        identity = response['responseValue']
        return bytes(identity).decode('utf-8') if identity.hasValue() else ''

    def check_certificate_mapping(self):
        """Fail when the server did not map the client certificate presented during the handshake to an account."""
        identity = self.whoami()
        if not identity:
            raise LDAPSessionError(errorString='The server did not map the client certificate to an account, '
                                               'the connection is anonymous')
        LOG.debug('Client certificate mapped to %s' % identity)

    def kerberosLogin(self, user, password, domain='', lmhash='', nthash='', aesKey='', kdcHost=None, TGT=None,
                      TGS=None, useCache=True):
        """
        logins into the target system explicitly using Kerberos. Hashes are used if RC4_HMAC is supported.

        :param string user: username
        :param string password: password for the user
        :param string domain: domain where the account is valid for (required)
        :param string lmhash: LMHASH used to authenticate using hashes (password is not used)
        :param string nthash: NTHASH used to authenticate using hashes (password is not used)
        :param string aesKey: aes256-cts-hmac-sha1-96 or aes128-cts-hmac-sha1-96 used for Kerberos authentication
        :param string kdcHost: hostname or IP Address for the KDC. If None, the domain will be used (it needs to resolve tho)
        :param struct TGT: If there's a TGT available, send the structure here and it will be used
        :param struct TGS: same for TGS. See smb3.py for the format
        :param bool useCache: whether or not we should use the ccache for credentials lookup. If TGT or TGS are specified this is False

        :return: True, raises a LDAPSessionError if error.
        """

        if lmhash != '' or nthash != '':
            if len(lmhash) % 2:
                lmhash = '0' + lmhash
            if len(nthash) % 2:
                nthash = '0' + nthash
            try:  # just in case they were converted already
                lmhash = unhexlify(lmhash)
                nthash = unhexlify(nthash)
            except TypeError:
                pass

        # Importing down here so pyasn1 is not required if kerberos is not used.
        from impacket.krb5.ccache import CCache
        from impacket.krb5.gssapi import GSSAPI, GSS_C_CONF_FLAG, GSS_C_INTEG_FLAG, GSS_C_SEQUENCE_FLAG, GSS_C_REPLAY_FLAG
        from impacket.krb5.asn1 import AP_REQ, Authenticator, TGS_REP, seq_set
        from impacket.krb5.kerberosv5 import getKerberosTGT, getKerberosTGS, CheckSumField
        from impacket.krb5 import constants
        from impacket.krb5.types import Principal, KerberosTime, Ticket
        import datetime

        if TGT is not None or TGS is not None:
            useCache = False

        targetName = 'ldap/%s' % self._dstHost
        if useCache:
            domain, user, TGT, TGS = CCache.parseFile(domain, user, targetName)

        # First of all, we need to get a TGT for the user
        userName = Principal(user, type=constants.PrincipalNameType.NT_PRINCIPAL.value)
        if TGT is None:
            if TGS is None:
                tgt, cipher, oldSessionKey, sessionKey = getKerberosTGT(userName, password, domain, lmhash, nthash,
                                                                        aesKey, kdcHost)
        else:
            tgt = TGT['KDC_REP']
            cipher = TGT['cipher']
            sessionKey = TGT['sessionKey']

        if TGS is None:
            serverName = Principal(targetName, type=constants.PrincipalNameType.NT_SRV_INST.value)
            tgs, cipher, oldSessionKey, sessionKey = getKerberosTGS(serverName, domain, kdcHost, tgt, cipher,
                                                                    sessionKey)
        else:
            tgs = TGS['KDC_REP']
            cipher = TGS['cipher']
            sessionKey = TGS['sessionKey']

            # Let's build a NegTokenInit with a Kerberos REQ_AP

        blob = SPNEGO_NegTokenInit()

        # Kerberos
        blob['MechTypes'] = [TypesMech['MS KRB5 - Microsoft Kerberos 5']]

        # Let's extract the ticket from the TGS
        tgs = decoder.decode(tgs, asn1Spec=TGS_REP())[0]
        ticket = Ticket()
        ticket.from_asn1(tgs['ticket'])

        # Now let's build the AP_REQ
        apReq = AP_REQ()
        apReq['pvno'] = 5
        apReq['msg-type'] = int(constants.ApplicationTagNumbers.AP_REQ.value)

        opts = []
        apReq['ap-options'] = constants.encodeFlags(opts)
        seq_set(apReq, 'ticket', ticket.to_asn1)

        authenticator = Authenticator()
        authenticator['authenticator-vno'] = 5
        authenticator['crealm'] = domain
        seq_set(authenticator, 'cname', userName.components_to_asn1)
        now = datetime.datetime.now(datetime.timezone.utc)

        authenticator['cusec'] = now.microsecond
        authenticator['ctime'] = KerberosTime.to_asn1(now)
        
        authenticator['cksum'] = noValue
        authenticator['cksum']['cksumtype'] = 0x8003

        chkField = CheckSumField()
        chkField['Lgth'] = 16

        chkField['Flags'] = GSS_C_SEQUENCE_FLAG | GSS_C_REPLAY_FLAG

        # If TLS is used, setup channel binding
        
        if self._SSL:
            chkField['Bnd'] = self._get_channel_binding_value()
        if self.__signing:
            chkField['Flags'] |= GSS_C_CONF_FLAG
            chkField['Flags'] |= GSS_C_INTEG_FLAG
        authenticator['cksum']['checksum'] = chkField.getData()
        authenticator['seq-number'] = 0
        encodedAuthenticator = encoder.encode(authenticator)

        # Key Usage 11
        # AP-REQ Authenticator (includes application authenticator
        # subkey), encrypted with the application session key
        # (Section 5.5.1)
        encryptedEncodedAuthenticator = cipher.encrypt(sessionKey, 11, encodedAuthenticator, None)

        apReq['authenticator'] = noValue
        apReq['authenticator']['etype'] = cipher.enctype
        apReq['authenticator']['cipher'] = encryptedEncodedAuthenticator
        blob['MechToken'] = encoder.encode(apReq)
        
        # Done with the Kerberos saga, now let's get into LDAP

        bindRequest = BindRequest()
        bindRequest['version'] = 3
        bindRequest['name'] = 'user'
        bindRequest['authentication']['sasl']['mechanism'] = 'GSS-SPNEGO'
        bindRequest['authentication']['sasl']['credentials'] = blob.getData()
        
        response = self.sendReceive(bindRequest)[0]['protocolOp']
        if response['bindResponse']['resultCode'] != ResultCode('success'):
            raise LDAPSessionError(
                errorString='Error in bindRequest -> %s: %s' % (response['bindResponse']['resultCode'].prettyPrint(),
                                                                response['bindResponse']['diagnosticMessage'])
            )
        
        self.__auth_type = "KRB5"
        self.__binded = True

        if self.__signing:
            self.__sessionKey = sessionKey
            self.__gss = GSSAPI(cipher)

        return True

    def login(self, user='', password='', domain='', lmhash='', nthash='', authenticationChoice='sasl'):
        """
        logins into the target system

        :param string user: username
        :param string password: password for the user
        :param string domain: domain where the account is valid for
        :param string lmhash: LMHASH used to authenticate using hashes (password is not used)
        :param string nthash: NTHASH used to authenticate using hashes (password is not used)
        :param string authenticationChoice: type of authentication protocol to use (default NTLM), 'external' binds
               with the TLS client certificate given to LDAPConnection (Schannel)

        :return: True, raises a LDAPSessionError if error.
        """
        bindRequest = BindRequest()
        bindRequest['version'] = 3

        if authenticationChoice == 'simple':
            if '.' in domain:
                bindRequest['name'] = user + '@' + domain
            elif domain:
                bindRequest['name'] = domain + '\\' + user
            else:
                bindRequest['name'] = user
            bindRequest['authentication']['simple'] = password
            response = self.sendReceive(bindRequest)[0]['protocolOp']
        elif authenticationChoice == 'sicilyPackageDiscovery':
            bindRequest['name'] = user
            bindRequest['authentication']['sicilyPackageDiscovery'] = ''
            response = self.sendReceive(bindRequest)[0]['protocolOp']
        elif authenticationChoice == 'sicilyNegotiate':
            # Deal with NTLM Authentication
            if lmhash != '' or nthash != '':
                if len(lmhash) % 2:
                    lmhash = '0' + lmhash
                if len(nthash) % 2:
                    nthash = '0' + nthash
                try:  # just in case they were converted already
                    lmhash = unhexlify(lmhash)
                    nthash = unhexlify(nthash)
                except TypeError:
                    pass

            bindRequest['name'] = user

            # NTLM Negotiate
            negotiate = getNTLMSSPType1('', domain)
            bindRequest['authentication']['sicilyNegotiate'] = negotiate.getData()
            response = self.sendReceive(bindRequest)[0]['protocolOp']
            if response['bindResponse']['resultCode'] != ResultCode('success'):
                raise LDAPSessionError(
                    errorString='Error in bindRequest during the NTLMAuthNegotiate request -> %s: %s' %
                                (response['bindResponse']['resultCode'].prettyPrint(),
                                 response['bindResponse']['diagnosticMessage'])
                )

            # NTLM Challenge
            type2 = response['bindResponse']['matchedDN']

            # If TLS is used, setup channel binding
            channel_binding_value = self._get_channel_binding_value()

            # NTLM Auth
            type3, exportedSessionKey = getNTLMSSPType3(negotiate, bytes(type2), user, password, domain, lmhash, nthash, channel_binding_value=channel_binding_value)
            bindRequest['authentication']['sicilyResponse'] = type3.getData()
            response = self.sendReceive(bindRequest)[0]['protocolOp']
        elif authenticationChoice == 'sasl':
            if lmhash != '' or nthash != '':
                if len(lmhash) % 2:
                    lmhash = '0' + lmhash
                if len(nthash) % 2:
                    nthash = '0' + nthash
                try:
                    lmhash = unhexlify(lmhash)
                    nthash = unhexlify(nthash)
                except TypeError:
                    pass

            bindRequest['name'] = ''
            self.version = VERSION()
            self.version['ProductMajorVersion'], self.version['ProductMinorVersion'], self.version['ProductBuild'] = 10, 0, 19041
            # NTLM Negotiate
            negotiate = getNTLMSSPType1('', domain, signingRequired=self.__signing, use_ntlmv2=True, version=self.version)

            blob = SPNEGO_NegTokenInit()
            blob['MechTypes'] = [TypesMech['NTLMSSP - Microsoft NTLM Security Support Provider']]
            blob['MechToken'] = negotiate.getData()

            bindRequest['authentication']['sasl']['mechanism'] = 'GSS-SPNEGO'
            bindRequest['authentication']['sasl']['credentials'] = blob.getData()
            response = self.sendReceive(bindRequest)[0]['protocolOp']
            if response['bindResponse']['resultCode'] != ResultCode('saslBindInProgress'):
                raise LDAPSessionError(
                    errorString='Error in bindRequest during the NTLMAuthNegotiate request -> %s: %s' %
                                (response['bindResponse']['resultCode'].prettyPrint(),
                                 response['bindResponse']['diagnosticMessage'])
                )

            # NTLM Challenge
            serverSaslCreds = response['bindResponse']['serverSaslCreds']
            spnegoTokenResp = SPNEGO_NegTokenResp(serverSaslCreds.asOctets())
            if spnegoTokenResp.isNegoExSelected():
                raise LDAPSessionError(errorString='NEGOEX / PKU2U authentication is not implemented yet')
                #should this be a LDAPSessionError or an NotImplementedError?
            type2 = spnegoTokenResp['ResponseToken']
            
            # channel binding
            channel_binding_value = self._get_channel_binding_value()
            
            # NTLM Auth
            type3, exportedSessionKey = getNTLMSSPType3(negotiate, type2, user, password, domain, lmhash, nthash, service='ldap', version=self.version, use_ntlmv2=True, channel_binding_value=channel_binding_value)
            
            # calculate MIC
            newmic = hmac_md5(exportedSessionKey, negotiate.getData() + NTLMAuthChallenge(type2).getData() + type3.getData())
            type3['MIC'] = newmic

            blob = SPNEGO_NegTokenResp()
            blob['ResponseToken'] = type3.getData()
            if self.__signing:
                self.__spnego_cipher_blob = SPNEGOCipher(flags=negotiate['flags'], randomSessionKey=exportedSessionKey)
                blob['mechListMIC'] = self.__spnego_cipher_blob.sign(b'0\x0c\x06\n+\x06\x01\x04\x01\x827\x02\x02\n', 0, reset_cipher=True).getData()
            bindRequest['authentication']['sasl']['mechanism'] = 'GSS-SPNEGO'
            bindRequest['authentication']['sasl']['credentials'] = blob.getData()
            response = self.sendReceive(bindRequest)[0]['protocolOp']
        elif authenticationChoice == 'external':
            self.__signing = False
            # The client certificate is only presented once the socket is wrapped in TLS
            handshake_bound = self._SSL
            if not handshake_bound:
                self.startTLS()

            if not self._client_cert_loaded:
                raise LDAPSessionError(errorString='SASL EXTERNAL requires a client certificate: pass pfxfile, '
                                                   'or both certfile and keyfile, to LDAPConnection')

            # Active Directory answers authMethodNotSupported to an EXTERNAL bind over LDAPS, the handshake bound it
            if handshake_bound:
                self.check_certificate_mapping()
            else:
                bindRequest['name'] = ''
                bindRequest['authentication']['sasl']['mechanism'] = 'EXTERNAL'
                response = self.sendReceive(bindRequest)[0]['protocolOp']
                if response['bindResponse']['resultCode'] != ResultCode('success'):
                    raise LDAPSessionError(
                        errorString='Error in bindRequest -> %s: %s' % (response['bindResponse']['resultCode'].prettyPrint(),
                                                                        response['bindResponse']['diagnosticMessage'])
                    )

            self.__auth_type = authenticationChoice
            self.__binded = True
            return True
        else:
            raise LDAPSessionError(errorString="Unknown authenticationChoice: '%s'" % authenticationChoice)

        if response['bindResponse']['resultCode'] != ResultCode('success'):
            raise LDAPSessionError(
                errorString='Error in bindRequest -> %s: %s' % (response['bindResponse']['resultCode'].prettyPrint(),
                                                                response['bindResponse']['diagnosticMessage'])
            )
        
        self.__auth_type = f"NTLM-{authenticationChoice}"
        self.__binded = True
        return True

    def encrypt(self, data):
        if self.__auth_type == "KRB5":
            data, signature = self.__gss.GSS_Wrap_LDAP(self.__sessionKey, data, self.sequenceNumber)
            data = signature + data
            data = len(data).to_bytes(4, byteorder = 'big', signed = False) + data
        elif self.__auth_type == "NTLM-sasl":
            signature, data = self.__spnego_cipher_blob.encrypt(data)
            data = signature.getData() + data
            data = len(data).to_bytes(4, byteorder = 'big', signed = False) + data
        else:
            raise(f"Encryption not implemented for {self.__auth_type} protocol")
        return data

    def decrypt(self, data):
        if self.__auth_type == "KRB5":
            data = data[4:]
            data, _ = self.__gss.GSS_Unwrap_LDAP(self.__sessionKey, data, 0, direction='init')
        elif self.__auth_type == "NTLM-sasl":
            data= data[4:]
            signature, data = self.__spnego_cipher_blob.decrypt(data)
        else:
            raise(f"Decryption not implemented for {self.__auth_type} protocol")
        return data

    #  searchFilter expects a string (not bytes), otherwise it will raise an exception
    def search(self, searchBase=None, scope=None, derefAliases=None, sizeLimit=0, timeLimit=0, typesOnly=False,
               searchFilter='(objectClass=*)', attributes=None, searchControls=None, perRecordCallback=None,
               rangeRetrieval=True):
        """
        Search the directory and return the matching entries (or hand them to perRecordCallback).

        When a multivalued attribute has more values than the server returns at once (MaxValRange, 1500 by
        default on Active Directory), the server answers with a 'name;range=0-1499' attribute. With
        rangeRetrieval set (the default), the remaining values are fetched and the entry carries the complete
        set under the plain attribute name. Attributes requested with an explicit range option are returned
        as the server sent them. Set rangeRetrieval=False to get the raw server answer.
        """

        if not isinstance(searchFilter, six.text_type):
            raise LDAPFilterInvalidException("searchFilter must be %s, got %s" % (six.text_type, type(searchFilter)))

        if searchBase is None:
            searchBase = self._baseDN
        if scope is None:
            scope = Scope('wholeSubtree')
        if derefAliases is None:
            derefAliases = DerefAliases('neverDerefAliases')
        if attributes is None:
            attributes = []

        searchRequest = SearchRequest()
        searchRequest['baseObject'] = searchBase
        searchRequest['scope'] = scope
        searchRequest['derefAliases'] = derefAliases
        searchRequest['sizeLimit'] = sizeLimit
        searchRequest['timeLimit'] = timeLimit
        searchRequest['typesOnly'] = typesOnly
        searchRequest['filter'] = self._parseFilter(searchFilter)
        searchRequest['attributes'].setComponents(*attributes)

        rangeRetrieval = rangeRetrieval and not typesOnly and not any(
            str(control['controlType']) == CONTROL_DIRSYNC for control in searchControls or [])

        done = False
        answers = []
        # We keep asking records until we get a SearchResultDone packet and all controls are handled
        while not done:
            response = self.sendReceive(searchRequest, searchControls)
            for message in response:
                searchResult = message['protocolOp'].getComponent()
                if searchResult.isSameTypeWith(SearchResultDone()):
                    if searchResult['resultCode'] == ResultCode('success'):
                        done = self._handleControls(searchControls, message['controls'])
                    else:
                        raise LDAPSearchError(
                            error=int(searchResult['resultCode']),
                            errorString='Error in searchRequest -> %s: %s' % (searchResult['resultCode'].prettyPrint(),
                                                                              searchResult['diagnosticMessage']),
                            answers=answers
                        )
                else:
                    if rangeRetrieval and searchResult.isSameTypeWith(SearchResultEntry()):
                        self._retrieveRangedAttributes(searchResult, attributes, searchControls)
                    if perRecordCallback is None:
                        answers.append(searchResult)
                    else:
                        perRecordCallback(searchResult)

        return answers

    def _retrieveRangedAttributes(self, entry, requestedAttributes, searchControls):
        """
        [MS-ADTS] 3.1.1.3.1.3.3: if an attribute has too many values to be returned at once, the server returns
        the attribute without values plus 'name;range=0-high' holding the first values. Fetch the rest with
        base searches on the entry and merge them under the plain attribute name. The entry is left as the
        server sent it if the follow-up answers do not line up.
        """
        explicitRanges = set()
        for attribute in requestedAttributes:
            parsed = parse_range_option(attribute)
            if parsed is not None:
                explicitRanges.add(parsed[0].lower())

        dn = str(entry['objectName'])
        # With the extended DN control the name is '<GUID=...>;<SID=...>;dn'. Active Directory rejects that as a
        # search base (invalidDNSyntax) but takes '<GUID=...>' on its own ([MS-ADTS] 3.1.1.3.1.2.4)
        if dn.startswith('<GUID='):
            dn = dn.split(';', 1)[0]

        merged = {}
        for attribute in entry['attributes']:
            parsed = parse_range_option(attribute['type'])
            if parsed is None:
                continue
            name, low, high = parsed
            # Only a first chunk the server cut short on its own; leave alone what the caller asked for
            if low != 0 or name.lower() in explicitRanges or name.lower() in merged:
                continue
            values = list(attribute['vals'])
            if high is not None:
                if high - low + 1 != len(values):
                    continue
                remaining = self._retrieveRemainingValues(dn, name, high, searchControls)
                if remaining is None:
                    continue
                values.extend(remaining)
            merged[name.lower()] = (name, values)

        if not merged:
            return

        # Put the values in the ranged attribute, renamed, and drop the empty attribute the server sent alongside
        attributes = entry['attributes'].clone()
        for attribute in entry['attributes']:
            parsed = parse_range_option(attribute['type'])
            if parsed is not None and parsed[1] == 0 and parsed[0].lower() in merged:
                name, values = merged[parsed[0].lower()]
                attribute['type'] = name
                for value in values[len(attribute['vals']):]:
                    attribute['vals'].setComponentByPosition(len(attribute['vals']), value)
            elif parsed is None and str(attribute['type']).lower() in merged and len(attribute['vals']) == 0:
                continue
            attributes.setComponentByPosition(len(attributes), attribute)
        entry['attributes'] = attributes

    def _retrieveRemainingValues(self, dn, name, high, searchControls):
        """
        Return the values of attribute name on dn from index high + 1 to the last one, asking 'name;range=low-*'
        until the server answers with high '*'. Returns None if an answer is missing or inconsistent.
        """
        # The paged results cookie belongs to the outer search; other controls (e.g. extended DN) still apply
        controls = [control for control in searchControls or []
                    if str(control['controlType']) != CONTROL_PAGEDRESULTS] or None
        values = []
        while high is not None:
            low = high + 1
            try:
                answers = self.search(searchBase=dn, scope=Scope('baseObject'), searchFilter='(objectClass=*)',
                                      attributes=['%s;range=%d-*' % (name, low)], searchControls=controls,
                                      rangeRetrieval=False)
            except LDAPSearchError as e:
                LOG.warning('Could not retrieve %s values from %d on for %s: %s' % (name, low, dn, e))
                return None

            chunk = None
            for answer in answers:
                if not answer.isSameTypeWith(SearchResultEntry()):
                    continue
                for attribute in answer['attributes']:
                    parsed = parse_range_option(attribute['type'])
                    if parsed is not None and parsed[0].lower() == name.lower() and parsed[1] == low:
                        chunk, high = list(attribute['vals']), parsed[2]

            # A chunk that is not '*' has to hold high - low + 1 values, at least one, so every round makes progress
            if chunk is None or (high is not None and (high < low or high - low + 1 != len(chunk))):
                LOG.warning('Unexpected range retrieval answer for %s values from %d on for %s, '
                            'leaving the attribute as the server returned it' % (name, low, dn))
                return None
            values.extend(chunk)
        return values

    def _handleControls(self, requestControls, responseControls):
        done = True
        if requestControls is not None:
            for requestControl in requestControls:
                if responseControls is not None:
                    for responseControl in responseControls:
                        if str(requestControl['controlType']) == CONTROL_PAGEDRESULTS:
                            if str(responseControl['controlType']) == CONTROL_PAGEDRESULTS:
                                if hasattr(responseControl, 'getCookie') is not True:
                                    responseControl = decoder.decode(encoder.encode(responseControl),
                                                                 asn1Spec=KNOWN_CONTROLS[CONTROL_PAGEDRESULTS]())[0]
                                if responseControl.getCookie():
                                    done = False
                                requestControl.setCookie(responseControl.getCookie())
                                break
                        else:
                            # handle different controls here
                            pass
        return done

    def add(self, dn, objectClass, attributes=None, controls=None):
        """
        Add an entry to the LDAP directory.

        :param dn: Distinguished Name of the entry to add
        :param objectClass: Tuple or list of object classes for the entry
        :param attributes: Dictionary of attributes for the entry
        :param controls: LDAP controls to include in the request
        :return: True if the entry was added successfully, else raises LDAPSessionError
        """
        addRequest = AddRequest()
        addRequest['entry'] = dn
        addRequest['attributes'][0]['type'] = 'objectClass'
        addRequest['attributes'][0]['vals'].setComponents(*objectClass)

        index = 1
        for key, value in attributes.items():
            addRequest['attributes'][index]['type'] = key
            if isinstance(value, list):
                addRequest['attributes'][index]['vals'].setComponents(*(str(val) if isinstance(val, int) else val for val in value))
            else:
                addRequest['attributes'][index]['vals'].setComponents(str(value) if isinstance(value, int) else value)
            index += 1

        response = self.sendReceive(addRequest, controls)[0]['protocolOp']
        if response['addResponse']['resultCode'] != ResultCode('success'):
            raise LDAPSessionError(
                error=int(response['addResponse']['resultCode']),
                errorString=f"Error in addRequest -> {response['addResponse']['resultCode'].prettyPrint()}: {response['addResponse']['diagnosticMessage']}"
            )
        return True

    def modify(self, dn, modifications, controls=None):
        """
        Modify an entry in the LDAP directory.
        RFC 4511 Section 4.6

        :param dn: Distinguished Name of the entry to modify
        :param modifications: Dictionary of modifications of form {attribute: [(operation, values), ...]}.
                Operation: 0 - add, 1 - delete, 2 - replace, 3 - increment.
                Values: single value or list of values.
        :param controls: LDAP controls to include in the request
        :return: True if the entry was modified successfully, else raises LDAPSessionError
        """
        modifyRequest = ModifyRequest()
        modifyRequest['object'] = dn

        # idx keeps track of the current change index
        idx = 0
        for attr, ops in modifications.items():
            for op in ops:
                # op should be a tuple (operation, values)
                if op[0] not in [MODIFY_ADD, MODIFY_DELETE, MODIFY_REPLACE, MODIFY_INCREMENT]:
                    raise LDAPSessionError(errorString=f"Invalid modification operation '{op[0]}' for attribute '{attr}'")
                modifyRequest['changes'][idx]['operation'] = op[0]  # operation code
                modifyRequest['changes'][idx]['modification']['type'] = attr

                # prepare changed values. Integer values need to be converted to string
                vals = []
                if isinstance(op[1], list):
                    vals.extend([str(val) if isinstance(val, int) else val for val in op[1]])
                else:
                    vals.append(str(op[1]) if isinstance(op[1], int) else op[1])
                modifyRequest['changes'][idx]['modification']['vals'].setComponents(*vals)
                idx += 1

        response = self.sendReceive(modifyRequest, controls)[0]['protocolOp']
        if response['modifyResponse']['resultCode'] != ResultCode('success'):
            raise LDAPSessionError(
                error=int(response['modifyResponse']['resultCode']),
                errorString=f"Error in modifyRequest -> {response['modifyResponse']['resultCode'].prettyPrint()}: {response['modifyResponse']['diagnosticMessage']}"
            )
        return True

    def modify_dn(self, dn, newrdn, deleteoldrdn=True, newSuperior=None, controls=None):
        """
        Modify the Distinguished Name of an entry in the LDAP directory.
        RFC 4511 Section 4.9

        :param dn: Current Distinguished Name of the entry
        :param newrdn: New Relative Distinguished Name for the entry
        :param deleteoldrdn: Whether to delete the old RDN from the entry
        :param newSuperior: New superior DN if moving the entry to a different container
        :param controls: LDAP controls to include in the request
        :return: True if the DN was modified successfully, else raises LDAPSessionError
        """
        modifyDNRequest = ModifyDNRequest()
        modifyDNRequest['entry'] = dn
        modifyDNRequest['newrdn'] = newrdn
        modifyDNRequest['deleteoldrdn'] = deleteoldrdn
        if newSuperior is not None:
            modifyDNRequest['newSuperior'] = newSuperior

        response = self.sendReceive(modifyDNRequest, controls)[0]['protocolOp']
        if response['modDNResponse']['resultCode'] != ResultCode('success'):
            raise LDAPSessionError(
                error=int(response['modDNResponse']['resultCode']),
                errorString=f"Error in modifyDNRequest -> {response['modDNResponse']['resultCode'].prettyPrint()}: {response['modDNResponse']['diagnosticMessage']}"
            )
        return True

    def delete(self, dn, controls=None):
        """
        Delete an entry from the LDAP directory.
        RFC 4511 Section 4.8

        :param dn: Distinguished Name of the entry to delete
        :param controls: LDAP controls to include in the request
        :return: True if the entry was deleted successfully, else raises LDAPSessionError
        """
        deleteRequest = DelRequest(dn)

        response = self.sendReceive(deleteRequest, controls)[0]['protocolOp']
        if response['delResponse']['resultCode'] != ResultCode('success'):
            raise LDAPSessionError(
                error=int(response['delResponse']['resultCode']),
                errorString=f"Error in deleteRequest -> {response['delResponse']['resultCode'].prettyPrint()}: {response['delResponse']['diagnosticMessage']}"
            )
        return True

    def close(self):
        if self._socket is not None:
            self._socket.close()

    def send(self, request, controls=None):
        message = LDAPMessage()
        message['messageID'] = random.randrange(1, 2147483647)
        message['protocolOp'].setComponentByType(request.getTagSet(), request)
        if controls is not None:
            message['controls'].setComponents(*controls)

        data = encoder.encode(message)

        if self.__binded and self.__signing:
            data = self.encrypt(data)
            self.sequenceNumber += 1
        return self._socket.sendall(data)

    def recv_raw(self):
        REQUEST_SIZE = 8192
        data = b''
        done = False
        while not done:
            recvData = self._socket.recv(REQUEST_SIZE)
            if len(recvData) < REQUEST_SIZE:
                done = True
            data += recvData

        if self.__binded and self.__signing: # we need to decrypt every TCP frames, all at once
            message_length = struct.unpack('!I', data[:4])[0]

            while message_length != len(data) - 4:
                done = False
                while not done:
                    recvData = self._socket.recv(REQUEST_SIZE)
                    if len(recvData) < REQUEST_SIZE:
                        done = True
                    data += recvData

            data = self.decrypt(data)

        return data

    def recv(self):
        response = []
        data = self.recv_raw()
        while len(data) > 0:
            try:
                # need to decrypt before
                message, remaining = decoder.decode(data, asn1Spec=LDAPMessage())
            except SubstrateUnderrunError:
                # We need more data
                remaining = data + self.recv_raw() 
            else:
                if message['messageID'] == 0:  # unsolicited notification
                    name = message['protocolOp']['extendedResp']['responseName'] or message['responseName']
                    notification = KNOWN_NOTIFICATIONS.get(name, "Unsolicited Notification '%s'" % name)
                    if name == NOTIFICATION_DISCONNECT:  # Server has disconnected
                        self.close()
                    raise LDAPSessionError(
                        error=int(message['protocolOp']['extendedResp']['resultCode']),
                        errorString='%s -> %s: %s' % (notification,
                                                      message['protocolOp']['extendedResp']['resultCode'].prettyPrint(),
                                                      message['protocolOp']['extendedResp']['diagnosticMessage'])
                    )
                response.append(message)
            data = remaining

        return response

    def sendReceive(self, request, controls=None):
        self.send(request, controls)
        return self.recv()

    def _parseFilter(self, filterStr):
        filterList = list(reversed(filterStr))
        searchFilter = self._consumeCompositeFilter(filterList)
        if filterList:  # we have not consumed the whole filter string
            raise LDAPFilterSyntaxError("unexpected token: '%s'" % filterList[-1])
        return searchFilter

    def _consumeCompositeFilter(self, filterList):
        try:
            c = filterList.pop()
        except IndexError:
            raise LDAPFilterSyntaxError('EOL while parsing search filter')
        if c != '(':  # filter must start with a '('
            filterList.append(c)
            raise LDAPFilterSyntaxError("unexpected token: '%s'" % c)

        try:
            operator = filterList.pop()
        except IndexError:
            raise LDAPFilterSyntaxError('EOL while parsing search filter')
        if operator not in ['!', '&', '|']:  # must be simple filter in this case
            filterList.extend([operator, c])
            return self._consumeSimpleFilter(filterList)

        filters = []
        while True:
            try:
                filters.append(self._consumeCompositeFilter(filterList))
            except LDAPFilterSyntaxError:
                break

        try:
            c = filterList.pop()
        except IndexError:
            raise LDAPFilterSyntaxError('EOL while parsing search filter')
        if c != ')':  # filter must end with a ')'
            filterList.append(c)
            raise LDAPFilterSyntaxError("unexpected token: '%s'" % c)

        return self._compileCompositeFilter(operator, filters)

    def _consumeSimpleFilter(self, filterList):
        try:
            c = filterList.pop()
        except IndexError:
            raise LDAPFilterSyntaxError('EOL while parsing search filter')
        if c != '(':  # filter must start with a '('
            filterList.append(c)
            raise LDAPFilterSyntaxError("unexpected token: '%s'" % c)

        filter = []
        while True:
            try:
                c = filterList.pop()
            except IndexError:
                raise LDAPFilterSyntaxError('EOL while parsing search filter')
            if c == ')':  # we pop till we find a ')'
                break
            elif c == '(':  # should be no unencoded parenthesis
                filterList.append(c)
                raise LDAPFilterSyntaxError("unexpected token: '('")
            else:
                filter.append(c)

        filterStr = ''.join(filter)
        try:
            # https://tools.ietf.org/search/rfc4515#section-3
            attribute, operator, value = RE_OPERATOR.split(filterStr, 1)
        except ValueError:
            raise LDAPFilterInvalidException("invalid filter: '(%s)'" % filterStr)

        return self._compileSimpleFilter(attribute, operator, value)

    @staticmethod
    def _compileCompositeFilter(operator, filters):
        searchFilter = Filter()
        if operator == '!':
            if len(filters) != 1:
                raise LDAPFilterInvalidException("'not' filter must have exactly one element")
            searchFilter['not'].setComponents(*filters)
        elif operator == '&':
            if len(filters) == 0:
                raise LDAPFilterInvalidException("'and' filter must have at least one element")
            searchFilter['and'].setComponents(*filters)
        elif operator == '|':
            if len(filters) == 0:
                raise LDAPFilterInvalidException("'or' filter must have at least one element")
            searchFilter['or'].setComponents(*filters)

        return searchFilter

    @staticmethod
    def _compileSimpleFilter(attribute, operator, value):
        searchFilter = Filter()
        if operator == ':=':  # extensibleMatch
            match = RE_EX_ATTRIBUTE_1.match(attribute) or RE_EX_ATTRIBUTE_2.match(attribute)
            if not match:
                raise LDAPFilterInvalidException("invalid filter attribute: '%s'" % attribute)
            attribute, dn, matchingRule = match.groups()
            if attribute:
                searchFilter['extensibleMatch']['type'] = attribute
            if dn:
                searchFilter['extensibleMatch']['dnAttributes'] = bool(dn)
            if matchingRule:
                searchFilter['extensibleMatch']['matchingRule'] = matchingRule
            searchFilter['extensibleMatch']['matchValue'] = LDAPConnection._processLdapString(value)
        else:
            if not RE_ATTRIBUTE.match(attribute):
                raise LDAPFilterInvalidException("invalid filter attribute: '%s'" % attribute)
            if value == '*' and operator == '=':  # present
                searchFilter['present'] = attribute
            elif '*' in value and operator == '=':  # substring
                assertions = [LDAPConnection._processLdapString(assertion) for assertion in value.split('*')]
                choice = searchFilter['substrings']['substrings'].getComponentType()
                substrings = []
                if assertions[0]:
                    substrings.append(choice.clone().setComponentByName('initial', assertions[0]))
                for assertion in assertions[1:-1]:
                    substrings.append(choice.clone().setComponentByName('any', assertion))
                if assertions[-1]:
                    substrings.append(choice.clone().setComponentByName('final', assertions[-1]))
                searchFilter['substrings']['type'] = attribute
                searchFilter['substrings']['substrings'].setComponents(*substrings)
            elif '*' not in value:  # simple
                value = LDAPConnection._processLdapString(value)
                if operator == '=':
                    searchFilter['equalityMatch'].setComponents(attribute, value)
                elif operator == '~=':
                    searchFilter['approxMatch'].setComponents(attribute, value)
                elif operator == '>=':
                    searchFilter['greaterOrEqual'].setComponents(attribute, value)
                elif operator == '<=':
                    searchFilter['lessOrEqual'].setComponents(attribute, value)
            else:
                raise LDAPFilterInvalidException("invalid filter '(%s%s%s)'" % (attribute, operator, value))

        return searchFilter


    @classmethod
    def _processLdapString(cls, ldapstr):
        # RFC 4515: each "\XX" is a single octet, everything else is UTF-8 encoded
        escaped_chars = re.compile(r'\\([0-9a-fA-F]{2})')  # Capture any sequence of "\XX" (where XX is a valid hex)
        parts = escaped_chars.split(ldapstr)  # odd indexes hold the captured "XX"
        return b''.join(bytes.fromhex(part) if i % 2 else part.encode('utf-8') for i, part in enumerate(parts))


class LDAPFilterSyntaxError(SyntaxError):
    pass


class LDAPFilterInvalidException(Exception):
    pass


class LDAPSessionError(Exception):
    """
    This is the exception every client should catch
    """

    def __init__(self, error=0, packet=0, errorString=''):
        Exception.__init__(self)
        self.error = error
        self.packet = packet
        self.errorString = errorString

    def getErrorCode(self):
        return self.error

    def getErrorPacket(self):
        return self.packet

    def getErrorString(self):
        return self.errorString

    def __str__(self):
        return self.errorString


class LDAPSearchError(LDAPSessionError):
    def __init__(self, error=0, packet=0, errorString='', answers=None):
        LDAPSessionError.__init__(self, error, packet, errorString)
        if answers is None:
            answers = []
        self.answers = answers

    def getAnswers(self):
        return self.answers
