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
import os
import logging
import struct
import pytest
import unittest
from unittest import mock
from tests import RemoteTestCase

from impacket.dcerpc.v5 import drsuapi, samr
from impacket.dcerpc.v5.dtypes import SID
from impacket.examples.secretsdump import (
    LocalOperations, RemoteOperations, SAMHashes, LSASecrets, NTDSHashes,
)
from impacket.smbconnection import SMBConnection

LOCAL_SYSTEM_HIVE = os.path.join("tests", "data", "secretsdump_local_SYSTEM")
LOCAL_SECURITY_HIVE = os.path.join("tests", "data", "secretsdump_local_SECURITY")


class FakeServiceRegistry:
    def __init__(self, services):
        self.services = services

    def getValue(self, path):
        if path == '\\Select\\Current':
            return 4, 1

        prefix = '\\ControlSet001\\Services\\'
        suffix = '\\ObjectName'
        if path.startswith(prefix) and path.endswith(suffix):
            serviceName = path[len(prefix):-len(suffix)]
            username = self.services.get(serviceName)
            if username is not None:
                return 1, (username + '\x00').encode('utf-16-le')

        return None


def _print_helper(*args, **kwargs):
    try:
        print(args[-1])
    except UnicodeError:
        pass


class DumpSecrets:

    def __init__(self, remoteName, username='', password='', domain='', options=None):
        self.__useVSSMethod = options.use_vss
        self.__remoteName = remoteName
        self.__remoteHost = options.target_ip
        self.__username = username
        self.__password = password
        self.__domain = domain
        self.__lmhash = ''
        self.__nthash = ''
        self.__aes_key_128 = options.aes_key_128
        self.__smbConnection = None
        self.__remoteOps = None
        self.__SAMHashes = None
        self.__NTDSHashes = None
        self.__LSASecrets = None
        self.__systemHive = options.system
        self.__bootkey = options.bootkey
        self.__securityHive = options.security
        self.__samHive = options.sam
        self.__ntdsFile = options.ntds
        self.__history = options.history
        self.__noLMHash = True
        self.__isRemote = True
        self.__outputFileName = options.outputfile
        self.__doKerberos = options.k
        self.__justDC = options.just_dc
        self.__justDCNTLM = options.just_dc_ntlm
        self.__justUser = options.just_dc_user
        self.__pwdLastSet = options.pwd_last_set
        self.__printUserStatus= options.user_status
        self.__resumeFileName = options.resumefile
        self.__canProcessSAMLSA = True
        self.__kdcHost = options.dc_ip
        self.__options = options

        if options.hashes is not None:
            self.__lmhash, self.__nthash = options.hashes.split(':')

    def connect(self):
        self.__smbConnection = SMBConnection(self.__remoteName, self.__remoteHost)
        if self.__doKerberos:
            self.__smbConnection.kerberosLogin(self.__username, self.__password, self.__domain, self.__lmhash,
                                               self.__nthash, self.__aes_key_128, self.__kdcHost)
        else:
            self.__smbConnection.login(self.__username, self.__password, self.__domain, self.__lmhash, self.__nthash)

    def dump(self):
        try:
            if self.__remoteName.upper() == 'LOCAL' and self.__username == '':
                self.__isRemote = False
                self.__useVSSMethod = True
                if self.__systemHive:
                    localOperations = LocalOperations(self.__systemHive)
                    bootKey = localOperations.getBootKey()
                    if self.__ntdsFile is not None:
                    # Let's grab target's configuration about LM Hashes storage
                        self.__noLMHash = localOperations.checkNoLMHashPolicy()
                else:
                    import binascii
                    bootKey = binascii.unhexlify(self.__bootkey)

            else:
                self.__isRemote = True
                bootKey = None
                try:
                    try:
                        self.connect()
                    except Exception as e:
                        if os.getenv('KRB5CCNAME') is not None and self.__doKerberos is True:
                            # SMBConnection failed. That might be because there was no way to log into the
                            # target system. We just have a last resort. Hope we have tickets cached and that they
                            # will work
                            logging.debug('SMBConnection didn\'t work, hoping Kerberos will help (%s)' % str(e))
                            pass
                        else:
                            raise

                    self.__remoteOps  = RemoteOperations(self.__smbConnection, self.__doKerberos, self.__kdcHost)
                    self.__remoteOps.setExecMethod(self.__options.exec_method)
                    if self.__justDC is False and self.__justDCNTLM is False or self.__useVSSMethod is True:
                        self.__remoteOps.enableRegistry()
                        bootKey             = self.__remoteOps.getBootKey()
                        # Let's check whether target system stores LM Hashes
                        self.__noLMHash = self.__remoteOps.checkNoLMHashPolicy()
                except Exception as e:
                    self.__canProcessSAMLSA = False
                    if str(e).find('STATUS_USER_SESSION_DELETED') and os.getenv('KRB5CCNAME') is not None \
                        and self.__doKerberos is True:
                        # Giving some hints here when SPN target name validation is set to something different to Off
                        # This will prevent establishing SMB connections using TGS for SPNs different to cifs/
                        logging.error('Policy SPN target name validation might be restricting full DRSUAPI dump. Try -just-dc-user')
                    else:
                        logging.error('RemoteOperations failed: %s' % str(e))

            # If RemoteOperations succeeded, then we can extract SAM and LSA
            if self.__justDC is False and self.__justDCNTLM is False and self.__canProcessSAMLSA:
                try:
                    if self.__isRemote is True:
                        SAMFileName         = self.__remoteOps.saveSAM()
                    else:
                        SAMFileName         = self.__samHive

                    self.__SAMHashes    = SAMHashes(SAMFileName, bootKey, isRemote=self.__isRemote, mode='rb')
                    self.__SAMHashes.dump()
                    if self.__outputFileName is not None:
                        self.__SAMHashes.export(self.__outputFileName)
                except Exception as e:
                    logging.error('SAM hashes extraction failed: %s' % str(e))

                try:
                    if self.__isRemote is True:
                        SECURITYFileName = self.__remoteOps.saveSECURITY()
                    else:
                        SECURITYFileName = self.__securityHive

                    self.__LSASecrets = LSASecrets(SECURITYFileName, bootKey, self.__remoteOps,
                                                   isRemote=self.__isRemote, history=self.__history, mode='rb')
                    self.__LSASecrets.dumpCachedHashes()
                    if self.__outputFileName is not None:
                        self.__LSASecrets.exportCached(self.__outputFileName)
                    self.__LSASecrets.dumpSecrets()
                    if self.__outputFileName is not None:
                        self.__LSASecrets.exportSecrets(self.__outputFileName)
                except Exception as e:
                    if logging.getLogger().level == logging.DEBUG:
                        import traceback
                        traceback.print_exc()
                    logging.error('LSA hashes extraction failed: %s' % str(e))

            # NTDS Extraction we can try regardless of RemoteOperations failing. It might still work
            if self.__isRemote is True:
                if self.__useVSSMethod and self.__remoteOps is not None:
                    NTDSFileName = self.__remoteOps.saveNTDS()
                else:
                    NTDSFileName = None
            else:
                NTDSFileName = self.__ntdsFile

            self.__NTDSHashes = NTDSHashes(NTDSFileName, bootKey, isRemote=self.__isRemote, history=self.__history,
                                           noLMHash=self.__noLMHash, remoteOps=self.__remoteOps,
                                           useVSSMethod=self.__useVSSMethod, justNTLM=self.__justDCNTLM,
                                           pwdLastSet=self.__pwdLastSet, resumeSession=self.__resumeFileName,
                                           outputFileName=self.__outputFileName, justUser=self.__justUser,
                                           printUserStatus= self.__printUserStatus)
            try:
                self.__NTDSHashes.dump()
            except Exception as e:
                if logging.getLogger().level == logging.DEBUG:
                    import traceback
                    traceback.print_exc()
                if str(e).find('ERROR_DS_DRA_BAD_DN') >= 0:
                    # We don't store the resume file if this error happened, since this error is related to lack
                    # of enough privileges to access DRSUAPI.
                    resumeFile = self.__NTDSHashes.getResumeSessionFile()
                    if resumeFile is not None:
                        os.unlink(resumeFile)
                logging.error(e)
                if self.__justUser and str(e).find("ERROR_DS_NAME_ERROR_NOT_UNIQUE") >=0:
                    logging.info("You just got that error because there might be some duplicates of the same name. "
                                 "Try specifying the domain name for the user as well. It is important to specify it "
                                 "in the form of NetBIOS domain name/user (e.g. contoso/Administratror).")
                elif self.__useVSSMethod is False:
                    logging.info('Something wen\'t wrong with the DRSUAPI approach. Try again with -use-vss parameter')
            self.cleanup()
        except (Exception, KeyboardInterrupt) as e:
            if logging.getLogger().level == logging.DEBUG:
                import traceback
                traceback.print_exc()
            logging.error(e)
            if self.__NTDSHashes is not None:
                if isinstance(e, KeyboardInterrupt):
                    while True:
                        answer =  input("Delete resume session file? [y/N] ")
                        if answer.upper() == '':
                            answer = 'N'
                            break
                        elif answer.upper() == 'Y':
                            answer = 'Y'
                            break
                        elif answer.upper() == 'N':
                            answer = 'N'
                            break
                    if answer == 'Y':
                        resumeFile = self.__NTDSHashes.getResumeSessionFile()
                        if resumeFile is not None:
                            os.unlink(resumeFile)
            try:
                self.cleanup()
            except Exception:
                pass

    def cleanup(self):
        try:
            logging.info('Cleaning up... ')
            if self.__remoteOps:
                self.__remoteOps.finish()
            if self.__SAMHashes:
                self.__SAMHashes.finish()
            if self.__LSASecrets:
                self.__LSASecrets.finish()
            if self.__NTDSHashes:
                self.__NTDSHashes.finish()
        except Exception as e:
            if str(e).find('ERROR_DEPENDENT_SERVICES_RUNNING') < 0:
                raise

class Options(object):
    aes_key_128 = None
    bootkey=None
    dc_ip=None
    debug=False
    exec_method='smbexec'
    hashes=None
    history=False
    just_dc=False
    just_dc_ntlm=False
    just_dc_user=None
    k=False
    no_pass=False
    ntds=None
    outputfile=None
    pwd_last_set=False
    resumefile=None
    sam=None
    security=None
    system=None
    target=''
    target_ip=''
    use_vss=False
    user_status=False


class NTDSHashesUnitTests(unittest.TestCase):

    def test_trust_key_history_is_controlled_by_history_option(self):
        class FakeESEDB:
            def openTable(self, table_name):
                self.returned = False
                return object()

            def getNextRow(self, cursor, filter_tables=None):
                if self.returned:
                    return None
                self.returned = True
                return self.record

        # per trust value, with an authoritative flat name: rc4 + aes256 + aes256(trust account)
        # + aes128 + aes128(trust account)
        for history, expected_lines in ((False, 5), (True, 10)):
            with self.subTest(history=history):
                esedb = FakeESEDB()
                esedb.record = {
                    NTDSHashes.NAME_TO_INTERNAL['trustPartner']: 'partner.example',
                    NTDSHashes.NAME_TO_INTERNAL['flatName']: 'PARTNER',
                    NTDSHashes.NAME_TO_INTERNAL['trustAuthIncoming']: b'encrypted',
                    NTDSHashes.NAME_TO_INTERNAL['trustAuthOutgoing']: None,
                }

                ntds = object.__new__(NTDSHashes)
                ntds._NTDSHashes__domainFQDN = 'local.example'
                ntds._NTDSHashes__securityHive = None
                ntds._NTDSHashes__ESEDB = esedb
                ntds._NTDSHashes__history = history
                ntds._NTDSHashes__justNTLM = False
                output = []
                ntds._NTDSHashes__perSecretCallback = lambda secret_type, line: output.append(line)
                ntds._NTDSHashes__decryptTrustAuthBlob = lambda value: b'trust-auth-info'

                with mock.patch('impacket.examples.secretsdump._parse_trust_auth_info',
                                return_value=(b'current-secret', b'previous-secret')):
                    ntds._NTDSHashes__dumpTrustKeysOffline()

                self.assertEqual(expected_lines, len(output))
                self.assertEqual(history, any(', previous)' in line for line in output))

    def test_header_only_supplemental_credentials_are_ignored(self):
        header_only_properties = (
            b'\x00\x00\x00\x00'
            b'\x62\x00\x00\x00'
            b'\x00\x00'
            b'\x00\x00'
            + (b'\x20\x00' * 48)
            + b'\x50\x00\x00\x01'
        )

        user_properties, property_count, properties_data = samr.unpack_user_properties(header_only_properties)

        self.assertEqual(98, user_properties['Length'])
        self.assertEqual(0, property_count)
        self.assertEqual(b'', properties_data)
        self.assertEqual(b'\x00', user_properties['Reserved5'])

        ntds = object.__new__(NTDSHashes)
        ntds._NTDSHashes__useVSSMethod = True
        ntds._NTDSHashes__remoteSSMethodWMINTDS = False
        ntds._NTDSHashes__kerberosKeys = {}
        ntds._NTDSHashes__clearTextPwds = {}
        ntds._NTDSHashes__perSecretCallback = lambda *args, **kwargs: None
        ntds._NTDSHashes__removeRC4Layer = lambda cipherText: header_only_properties

        record = {
            NTDSHashes.NAME_TO_INTERNAL['supplementalCredentials']: b'00' * 32,
            NTDSHashes.NAME_TO_INTERNAL['userPrincipalName']: None,
            NTDSHashes.NAME_TO_INTERNAL['sAMAccountName']: 'Administrator',
        }

        ntds._NTDSHashes__decryptSupplementalInfo(record)

        self.assertEqual({}, ntds._NTDSHashes__kerberosKeys)
        self.assertEqual({}, ntds._NTDSHashes__clearTextPwds)

    def test_unpack_user_properties_excludes_reserved5_and_padding(self):
        property_data = (
            b'\x04\x00'
            b'\x02\x00'
            b'\x00\x00'
            b'A\x00B\x00'
            b'ff'
        )
        user_properties_blob = (
            b'\x00\x00\x00\x00'
            + (100 + len(property_data)).to_bytes(4, 'little')
            + b'\x00\x00'
            + b'\x00\x00'
            + (b'\x20\x00' * 48)
            + b'\x50\x00'
            + b'\x01\x00'
            + property_data
            + b'\x00'
            + b'\x03\x03\x03'
        )

        user_properties, property_count, properties_data = samr.unpack_user_properties(user_properties_blob)
        user_property = samr.USER_PROPERTY(properties_data)

        self.assertEqual(1, property_count)
        self.assertEqual(112, user_properties['Length'])
        self.assertEqual(b'\x00', user_properties['Reserved5'])
        self.assertEqual(property_data, properties_data)
        self.assertEqual('AB', user_property['PropertyName'].decode('utf-16le'))
        self.assertEqual(b'ff', user_property['PropertyValue'])

    def test_unpack_user_properties_requires_reserved5_for_header_only_blob(self):
        header_only_properties = (
            b'\x00\x00\x00\x00'
            b'\x62\x00\x00\x00'
            b'\x00\x00'
            b'\x00\x00'
            + (b'\x20\x00' * 48)
            + b'\x50\x00'
        )

        with self.assertRaisesRegex(struct.error, 'missing Reserved5'):
            samr.unpack_user_properties(header_only_properties)

    def test_unpack_user_properties_requires_reserved5_for_property_blob(self):
        property_data = (
            b'\x04\x00'
            b'\x02\x00'
            b'\x00\x00'
            b'A\x00B\x00'
            b'ff'
        )
        user_properties_blob = (
            b'\x00\x00\x00\x00'
            + (100 + len(property_data)).to_bytes(4, 'little')
            + b'\x00\x00'
            + b'\x00\x00'
            + (b'\x20\x00' * 48)
            + b'\x50\x00'
            + b'\x01\x00'
            + property_data
        )

        with self.assertRaisesRegex(struct.error, 'missing Reserved5'):
            samr.unpack_user_properties(user_properties_blob)

    def test_unpack_user_properties_rejects_length_shorter_than_fixed_header(self):
        invalid_header = (
            b'\x00\x00\x00\x00'
            b'\x61\x00\x00\x00'
            b'\x00\x00'
            b'\x00\x00'
            + (b'\x20\x00' * 48)
            + b'\x50\x00\x00'
        )

        with self.assertRaisesRegex(struct.error, 'length shorter than the fixed header'):
            samr.unpack_user_properties(invalid_header)


class TransportIndependentDRSTests(unittest.TestCase):

    class ResumeSession:
        def __init__(self, _):
            self.resumeData = None
            self.written = []

        def hasResumeData(self):
            return self.resumeData is not None

        def getResumeData(self):
            return self.resumeData

        def beginTransaction(self):
            pass

        def writeResumeData(self, sid):
            self.written.append(sid)

        def clearResumeData(self):
            self.resumeData = None

        def endTransaction(self):
            pass

    class Client:
        def __init__(self, records):
            self.records = records
            self.requestedAccount = None

        def bind(self):
            pass

        def getDCE(self):
            return None

        def getRecord(self, account, attributes):
            self.requestedAccount = account
            return self.records[0]

        def iterDomainRecords(self, attributes):
            return iter(self.records)

    @staticmethod
    def makeRecord(name, accountType=NTDSHashes.SAM_NORMAL_USER_ACCOUNT):
        sid = SID()
        sid.fromCanonical('S-1-5-21-1-2-3-1000')
        attributes = {
            'sAMAccountName': name.encode('utf-16le'),
            'objectSid': sid.getData(),
        }
        if accountType is not None:
            attributes['sAMAccountType'] = struct.pack('<L', accountType)

        pAttr = []
        for attributeName, value in attributes.items():
            pAttr.append({
                'attrTyp': NTDSHashes.NAME_TO_ATTRTYP[attributeName],
                'AttrVal': {'valCount': 1, 'pAVal': [{'pVal': list(value)}]},
            })
        return drsuapi.DRSUAPIRecord(
            {'AttrBlock': {'pAttr': pAttr}, 'pName': {'Sid': list(sid.getData())}}, []
        )

    def makeHashes(self, client, justUser=None):
        hashes = NTDSHashes(
            None, None, isRemote=True, justNTLM=True, justUser=justUser,
            drsClient=client, resumeSessionMgr=self.ResumeSession,
        )
        processed = []
        hashes._NTDSHashes__decryptHash = lambda record, outputFile=None: processed.append(record)
        return hashes, processed

    def test_selected_account_does_not_require_remote_operations(self):
        client = self.Client([self.makeRecord('alice')])
        hashes, processed = self.makeHashes(client, justUser='alice')

        hashes.dump()

        self.assertEqual('alice', client.requestedAccount)
        self.assertEqual(client.records, processed)

    def test_domain_iteration_filters_non_account_objects(self):
        account = self.makeRecord('alice')
        nonAccount = self.makeRecord('domain-object', accountType=None)
        client = self.Client([nonAccount, account])
        hashes, processed = self.makeHashes(client)

        hashes.dump()

        self.assertEqual([account], processed)
        self.assertEqual(['S-1-5-21-1-2-3-1000'], hashes._NTDSHashes__resumeSession.written)


class SecretsDumpTests(RemoteTestCase):

    def test_VSS_History(self):
        options = Options()
        options.target_ip = self.machine
        options.use_vss = True
        options.history = True
        dumper = DumpSecrets(self.serverName, self.username, self.password, self.domain, options)
        dumper.dump()

    def aaaa_VSS_WMI(self):
        options = Options()
        options.target_ip = self.machine
        options.use_vss = True
        options.exec_method='wmiexec'
        dumper = DumpSecrets(self.serverName, self.username, self.password, self.domain, options)
        dumper.dump()

    def test_DRSUAPI_DC_USER(self):
        options = Options()
        options.target_ip = self.machine
        options.use_vss = False
        options.just_dc = True
        options.just_dc_user = '%s/%s' % (self.domain.split('.')[0], 'Administrator')
        dumper = DumpSecrets(self.serverName, self.username, self.password, self.domain, options)
        dumper.dump()

    def aaaa_VSS_MMC(self):
        options = Options()
        options.target_ip = self.machine
        options.use_vss = True
        options.exec_method='mmcexec'
        dumper = DumpSecrets(self.serverName, self.username, self.password, self.domain, options)
        dumper.dump()

    def test_DRSUAPI(self):
        options = Options()
        options.target_ip = self.machine
        options.use_vss = False
        dumper = DumpSecrets(self.serverName, self.username, self.password, self.domain, options)
        dumper.dump()


@pytest.mark.remote
class Tests(SecretsDumpTests, unittest.TestCase):

    def setUp(self):
        super(Tests, self).setUp()
        self.set_transport_config(aes_keys=True)


class LocalServiceAccountSecretsTests(unittest.TestCase):
    """Offline test for the local service-account LSA secret decryption.

    Replicates:
        secretsdump.py local -system SYSTEM -security SECURITY -history

    using the minimal SYSTEM/SECURITY fixtures, and checks that the
    _SC_UevAgentService secret (current and history) decrypts to the expected
    account/password, with the service account resolved from the SYSTEM hive.
    """

    EXPECTED = [
        ".\\Services:Totobolo123",          # _SC_UevAgentService (CurrVal)
        ".\\Services:Password123",          # _SC_UevAgentService_history (OldVal)
    ]

    def test_local_service_decryption(self):
        secrets = []

        def callback(secretType, secret):
            if secretType == LSASecrets.SECRET_TYPE.LSA:
                secrets.append(secret)

        bootKey = LocalOperations(LOCAL_SYSTEM_HIVE).getBootKey()
        self.assertEqual(bootKey.hex(), "4c695b55f0f423fa70a87bbe173edfc6")

        lsa = LSASecrets(LOCAL_SECURITY_HIVE, bootKey, isRemote=False,
                         history=True, perSecretCallback=callback,
                         systemHive=LOCAL_SYSTEM_HIVE, mode='rb')
        lsa.dumpCachedHashes()
        lsa.dumpSecrets()
        lsa.finish()

        for expected in self.EXPECTED:
            self.assertIn(expected, secrets)

    def test_missing_service_uses_unknown_user(self):
        secrets = []
        lsa = LSASecrets(
            None,
            b'',
            systemHive='SYSTEM',
            perSecretCallback=lambda _, secret: secrets.append(secret),
        )

        registry = FakeServiceRegistry({})
        with mock.patch(
            'impacket.examples.secretsdump.winregistry.get_registry_parser',
            return_value=registry,
        ):
            lsa._LSASecrets__printSecret(
                '_SC_missing',
                'password'.encode('utf-16-le'),
            )

        self.assertEqual(secrets, ['(Unknown User):password'])

    def test_empty_remote_service_account_uses_unknown_user(self):
        secrets = []
        remote_ops = mock.Mock()
        remote_ops.getServiceAccount.return_value = ''
        lsa = LSASecrets(
            None,
            b'',
            remoteOps=remote_ops,
            perSecretCallback=lambda _, secret: secrets.append(secret),
        )

        lsa._LSASecrets__printSecret(
            '_SC_missing',
            'password'.encode('utf-16-le'),
        )

        remote_ops.getServiceAccount.assert_called_once_with('missing')
        self.assertEqual(secrets, ['(Unknown User):password'])

    def test_service_name_ending_in_history(self):
        secrets = []
        lsa = LSASecrets(
            None,
            b'',
            systemHive='SYSTEM',
            perSecretCallback=lambda _, secret: secrets.append(secret),
        )

        registry = FakeServiceRegistry({
            'backup': 'wrong-user',
            'backup_history': 'right-user',
        })
        with mock.patch(
            'impacket.examples.secretsdump.winregistry.get_registry_parser',
            return_value=registry,
        ):
            lsa._LSASecrets__printSecret(
                '_SC_backup_history',
                'current'.encode('utf-16-le'),
            )
            lsa._LSASecrets__printSecret(
                '_SC_backup_history_history',
                'old'.encode('utf-16-le'),
                isHistory=True,
            )

        self.assertEqual(secrets, [
            'right-user:current',
            'right-user:old',
        ])


if __name__ == "__main__":
    unittest.main(verbosity=1)
