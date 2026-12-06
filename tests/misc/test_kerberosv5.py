from datetime import datetime, timezone
from hashlib import md5
from unittest import TestCase, mock

from pyasn1.codec.der import decoder, encoder
from pyasn1.type.univ import noValue

from impacket.krb5 import constants
from impacket.krb5.asn1 import AP_REQ, AS_REP, Authenticator, EncTGSRepPart, KDC_REQ_BODY, TGS_REP, TGS_REQ, seq_set
from impacket.krb5.crypto import Key, _checksum_table, _enctype_table
from impacket.krb5.kerberosv5 import DEFAULT_TGS_ENCTYPES, RC4_PREFERRED_TGS_ENCTYPES, KerberosError, \
    getKerberosTGS, getKerberosTGSChecksum, getKerberosTGSRequestEnctypes, getKerberosTGT
from impacket.krb5.types import KerberosTime, Principal


class _RC4Cipher:
    enctype = constants.EncryptionTypes.rc4_hmac.value

    @staticmethod
    def encrypt(key, keyUsage, data, iv):
        return b'encrypted-authenticator'


class KerberosTGSEnctypeTests(TestCase):
    @staticmethod
    def build_reply_part(service='krbtgt/EXAMPLE.COM'):
        now = KerberosTime.to_asn1(datetime.now(timezone.utc))
        encTGSRepPart = EncTGSRepPart()
        encTGSRepPart['key'] = noValue
        encTGSRepPart['key']['keytype'] = constants.EncryptionTypes.rc4_hmac.value
        encTGSRepPart['key']['keyvalue'] = b'S' * 16
        encTGSRepPart['last-req'] = noValue
        encTGSRepPart['last-req'][0] = noValue
        encTGSRepPart['last-req'][0]['lr-type'] = 0
        encTGSRepPart['last-req'][0]['lr-value'] = now
        encTGSRepPart['nonce'] = 0
        encTGSRepPart['flags'] = constants.encodeFlags([])
        encTGSRepPart['authtime'] = now
        encTGSRepPart['endtime'] = now
        encTGSRepPart['srealm'] = 'EXAMPLE.COM'
        seq_set(encTGSRepPart, 'sname', Principal(service, type=constants.PrincipalNameType.NT_SRV_INST.value).components_to_asn1)
        return encoder.encode(encTGSRepPart)

    def test_as_reply_accepts_compatibility_tgs_part_tag(self):
        clientKey = Key(constants.EncryptionTypes.rc4_hmac.value, b'K' * 16)
        reply = self._build_rc4_tgt(_enctype_table[clientKey.enctype].encrypt(clientKey, 3, self.build_reply_part(), None))

        with mock.patch('impacket.krb5.kerberosv5.sendReceive', return_value=reply) as sendReceive:
            result = getKerberosTGT(Principal('user', type=constants.PrincipalNameType.NT_PRINCIPAL.value), '', 'EXAMPLE.COM', b'', clientKey.contents)

        sendReceive.assert_called_once()
        self.assertEqual(result[3].contents, b'S' * 16)

    def test_tgs_authenticator_checksum_uses_session_enctype(self):
        for enctype, checksumType, keyValue in (
            (
                constants.EncryptionTypes.des3_cbc_sha1_kd.value,
                constants.ChecksumTypes.hmac_sha1_des3_kd.value,
                bytes.fromhex('7A25DF8992296DCEDA0E135BC4046E2375B3C14C98FBC162'),
            ),
            (
                constants.EncryptionTypes.aes256_cts_hmac_sha1_96.value,
                constants.ChecksumTypes.hmac_sha1_96_aes256.value,
                b'K' * 32,
            ),
            (
                constants.EncryptionTypes.rc4_hmac.value,
                constants.ChecksumTypes.hmac_md5.value,
                b'K' * 16,
            ),
        ):
            with self.subTest(enctype=enctype):
                key = Key(enctype, keyValue)

                actualChecksumType, checksum = getKerberosTGSChecksum(key, b'encoded-kdc-request-body')

                self.assertEqual(actualChecksumType, checksumType)
                _checksum_table[actualChecksumType].verify(key, 6, b'encoded-kdc-request-body', checksum)

    def test_tgs_authenticator_checksum_preserves_unsupported_legacy_enctype(self):
        key = Key(constants.EncryptionTypes.des_cbc_md5.value, b'K' * 8)

        self.assertIsNone(getKerberosTGSChecksum(key, b'encoded-kdc-request-body'))

    @staticmethod
    def _build_rc4_tgt(reply=b'reply'):
        asRep = AS_REP()
        asRep['pvno'] = 5
        asRep['msg-type'] = constants.ApplicationTagNumbers.AS_REP.value
        asRep['crealm'] = 'EXAMPLE.COM'
        seq_set(
            asRep,
            'cname',
            Principal('user', type=constants.PrincipalNameType.NT_PRINCIPAL.value).components_to_asn1,
        )

        asRep['ticket'] = noValue
        asRep['ticket']['tkt-vno'] = 5
        asRep['ticket']['realm'] = 'EXAMPLE.COM'
        seq_set(
            asRep['ticket'],
            'sname',
            Principal(
                'krbtgt/EXAMPLE.COM',
                type=constants.PrincipalNameType.NT_SRV_INST.value,
            ).components_to_asn1,
        )
        asRep['ticket']['enc-part'] = noValue
        asRep['ticket']['enc-part']['etype'] = constants.EncryptionTypes.rc4_hmac.value
        asRep['ticket']['enc-part']['cipher'] = b'ticket'

        asRep['enc-part'] = noValue
        asRep['enc-part']['etype'] = constants.EncryptionTypes.rc4_hmac.value
        asRep['enc-part']['cipher'] = reply
        return encoder.encode(asRep)

    def request_tgs(self, key, **options):
        service = Principal('cifs/server.example.com', type=constants.PrincipalNameType.NT_SRV_INST.value)
        return getKerberosTGS(service, 'EXAMPLE.COM', None, self._build_rc4_tgt(), _enctype_table[key.enctype], key, **options)

    def decode_request(self, wire, key):
        request = decoder.decode(wire, asn1Spec=TGS_REQ())[0]
        ap = decoder.decode(request['padata'][0]['padata-value'], asn1Spec=AP_REQ())[0]
        plaintext = _enctype_table[key.enctype].decrypt(key, 7, ap['authenticator']['cipher'].asOctets())
        body = encoder.encode(request['req-body'].clone(tagSet=KDC_REQ_BODY.tagSet, cloneValueFlag=True))
        self.assertTrue(wire.endswith(body))
        return decoder.decode(plaintext, asn1Spec=Authenticator())[0], body

    def test_authenticator_checksum_and_sequence_options(self):
        key = Key(constants.EncryptionTypes.aes256_cts_hmac_sha1_96.value, b'K' * 32)
        for options, checksum_type, sequence in (
            ({}, 7, True),
            ({'includeSequenceNumber': False}, 7, False),
            ({'checksumtype': None}, None, True),
            ({'checksumtype': None, 'includeSequenceNumber': False}, None, False),
            ({'checksumtype': constants.ChecksumTypes.hmac_sha1_96_aes256}, 16, True),
            ({'checksumtype': 16, 'includeSequenceNumber': False}, 16, False),
        ):
            with self.subTest(options=options), mock.patch('impacket.krb5.kerberosv5.sendReceive', side_effect=KerberosError()) as send:
                with self.assertRaises(KerberosError):
                    self.request_tgs(key, **options)
                auth, body = self.decode_request(send.call_args.args[0], key)
                self.assertEqual(auth['seq-number'].hasValue(), sequence)
                if sequence:
                    self.assertTrue(1 <= int(auth['seq-number']) <= 0xffffffff)
                self.assertEqual(auth['cksum'].hasValue(), checksum_type is not None)
                if checksum_type is not None:
                    self.assertEqual(int(auth['cksum']['cksumtype']), checksum_type)
                    checksum = auth['cksum']['checksum'].asOctets()
                    if checksum_type == 7:
                        self.assertEqual(checksum, md5(body).digest())
                    else:
                        _checksum_table[checksum_type].verify(key, 6, body, checksum)

    def test_invalid_tgs_checksum_rejected_before_send(self):
        key = Key(constants.EncryptionTypes.aes256_cts_hmac_sha1_96.value, b'K' * 32)
        for checksum_type in (999999, constants.ChecksumTypes.hmac_sha1_96_aes128, constants.ChecksumTypes.hmac_md5):
            with self.subTest(checksum_type=checksum_type), mock.patch('impacket.krb5.kerberosv5.sendReceive') as send:
                with self.assertRaises(ValueError):
                    self.request_tgs(key, checksumtype=checksum_type)
                send.assert_not_called()

    def test_referral_preserves_authenticator_options(self):
        key = Key(constants.EncryptionTypes.rc4_hmac.value, b'K' * 16)
        service = Principal('krbtgt/NEXT.EXAMPLE.COM', type=constants.PrincipalNameType.NT_SRV_INST.value)
        encrypted = _enctype_table[key.enctype].encrypt(key, 8, self.build_reply_part('krbtgt/NEXT.EXAMPLE.COM'), None)
        reply = decoder.decode(self._build_rc4_tgt(encrypted), asn1Spec=AS_REP())[0].clone(tagSet=TGS_REP.tagSet, cloneValueFlag=True)
        reply['msg-type'] = constants.ApplicationTagNumbers.TGS_REP.value
        seq_set(reply['ticket'], 'sname', service.components_to_asn1)
        with mock.patch('impacket.krb5.kerberosv5.sendReceive', side_effect=[encoder.encode(reply), KerberosError()]) as send:
            with self.assertRaises(KerberosError):
                self.request_tgs(key, checksumtype=None, includeSequenceNumber=False)
        self.assertEqual(send.call_count, 2)
        wire, realm, _ = send.call_args.args
        self.assertEqual(realm, 'NEXT.EXAMPLE.COM')
        auth, _ = self.decode_request(wire, Key(key.enctype, b'S' * 16))
        self.assertFalse(auth['cksum'].hasValue())
        self.assertFalse(auth['seq-number'].hasValue())

    def _assert_request_enctypes(self, requestedEtypes, expectedEtypes):
        requests = []

        def capture_request(data, domain, kdcHost):
            tgsReq = decoder.decode(data, asn1Spec=TGS_REQ())[0]
            requests.append(tuple(int(etype) for etype in tgsReq['req-body']['etype']))
            raise KerberosError(constants.ErrorCodes.KDC_ERR_ETYPE_NOSUPP.value)

        with mock.patch('impacket.krb5.kerberosv5.sendReceive', side_effect=capture_request) as sendReceive:
            with self.assertRaises(KerberosError):
                getKerberosTGS(
                    Principal('cifs/server.example.com', type=constants.PrincipalNameType.NT_SRV_INST.value),
                    'EXAMPLE.COM',
                    None,
                    self._build_rc4_tgt(),
                    _RC4Cipher(),
                    Key(constants.EncryptionTypes.rc4_hmac.value, b'K' * 16),
                    etypes=requestedEtypes,
                )

        sendReceive.assert_called_once()
        self.assertEqual(requests, [expectedEtypes])

    def test_default_tgs_enctypes_are_aes_first(self):
        self.assertEqual(
            getKerberosTGSRequestEnctypes(),
            (
                constants.EncryptionTypes.aes256_cts_hmac_sha1_96.value,
                constants.EncryptionTypes.aes128_cts_hmac_sha1_96.value,
                constants.EncryptionTypes.rc4_hmac.value,
                constants.EncryptionTypes.des3_cbc_sha1_kd.value,
                constants.EncryptionTypes.des_cbc_md5.value,
            ),
        )
        self.assertEqual(getKerberosTGSRequestEnctypes(), DEFAULT_TGS_ENCTYPES)

    def test_tgs_enctype_override_is_normalized(self):
        self.assertEqual(
            getKerberosTGSRequestEnctypes(
                (
                    constants.EncryptionTypes.rc4_hmac,
                    constants.EncryptionTypes.aes256_cts_hmac_sha1_96.value,
                )
            ),
            (
                constants.EncryptionTypes.rc4_hmac.value,
                constants.EncryptionTypes.aes256_cts_hmac_sha1_96.value,
            ),
        )

    def test_empty_tgs_enctype_override_is_rejected(self):
        with self.assertRaises(ValueError):
            getKerberosTGSRequestEnctypes(())

    def test_rc4_tgt_advertises_default_enctypes_in_one_request(self):
        self._assert_request_enctypes(None, DEFAULT_TGS_ENCTYPES)

    def test_rc4_preference_can_be_requested_explicitly(self):
        self._assert_request_enctypes(RC4_PREFERRED_TGS_ENCTYPES, RC4_PREFERRED_TGS_ENCTYPES)
