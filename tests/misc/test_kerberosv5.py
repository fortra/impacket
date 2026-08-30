from datetime import datetime, timezone
from unittest import TestCase, mock

from pyasn1.codec.der import decoder, encoder
from pyasn1.type.univ import noValue

from impacket.krb5 import constants
from impacket.krb5.asn1 import AS_REP, EncTGSRepPart, TGS_REQ, seq_set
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
    def test_as_reply_accepts_compatibility_tgs_part_tag(self):
        clientKey = Key(constants.EncryptionTypes.rc4_hmac.value, b'K' * 16)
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
        seq_set(encTGSRepPart, 'sname', Principal('krbtgt/EXAMPLE.COM', type=constants.PrincipalNameType.NT_SRV_INST.value).components_to_asn1)
        reply = self._build_rc4_tgt(_enctype_table[clientKey.enctype].encrypt(clientKey, 3, encoder.encode(encTGSRepPart), None))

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
