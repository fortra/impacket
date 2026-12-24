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
# Range retrieval of multivalued attributes ([MS-ADTS] 3.1.1.3.1.3.3) against a fake
# directory that answers the way Active Directory does when MaxValRange is exceeded.
#
import unittest

from pyasn1.codec.ber import decoder, encoder

from impacket.ldap import ldap, ldapasn1
from impacket.ldap.ldap import LDAPConnection, get_entry_values, parse_range_option

GROUP_DN = 'CN=Big Group,CN=Users,DC=corp,DC=local'
OTHER_DN = 'CN=Other Group,CN=Users,DC=corp,DC=local'
CONTROL_EXTENDED_DN = '1.2.840.113556.1.4.529'


def members(count, prefix='user'):
    return ['CN=%s%05d,CN=Users,DC=corp,DC=local' % (prefix, i) for i in range(count)]


class FakeDirectory:
    """
    Stands in for LDAPConnection.sendReceive. Entries are {dn: {attribute: [values]}}; a multivalued
    attribute with more than maxValRange values is cut the way [MS-ADTS] 3.1.1.3.1.3.3 describes.
    With the extended DN control, entry names are '<GUID=...>;<SID=...>;dn' and, like Active Directory,
    a base search takes '<GUID=...>' but rejects the whole extended name.
    """

    def __init__(self, entries, maxValRange=1500, pageSize=None):
        self.entries = entries
        self.maxValRange = maxValRange
        self.pageSize = pageSize
        self.requests = []
        self.failRanges = False

    def _attribute(self, name, values):
        attribute = ldapasn1.PartialAttribute()
        attribute['type'] = name
        attribute['vals'].setComponents(*values)
        return attribute

    def _entryAttributes(self, values, requested):
        if not requested or '*' in requested:
            requested = [r for r in requested if r != '*'] + [k for k in values if k not in requested]
        attributes = []
        for description in requested:
            parsed = parse_range_option(description)
            name = parsed[0] if parsed else description
            stored = next((v for k, v in values.items() if k.lower() == name.lower()), None)
            if stored is None:
                continue
            if parsed is not None:
                low, high = parsed[1], parsed[2]
                if self.failRanges or low >= len(stored):
                    continue
                last = len(stored) - 1 if high is None else min(high, len(stored) - 1)
                last = min(last, low + self.maxValRange - 1)
                high = '*' if last == len(stored) - 1 else str(last)
                attributes.append(self._attribute('%s;range=%d-%s' % (name, low, high), stored[low:last + 1]))
            elif len(stored) > self.maxValRange:
                attributes.append(self._attribute(name, []))
                attributes.append(self._attribute('%s;range=0-%d' % (name, self.maxValRange - 1),
                                                  stored[:self.maxValRange]))
            else:
                attributes.append(self._attribute(name, stored))
        return attributes

    def guid(self, dn):
        return '%032x' % (list(self.entries).index(dn) + 1)

    def _extendedName(self, dn):
        return '<GUID=%s>;<SID=010500000000000515000000%08x>;%s' % (self.guid(dn), list(self.entries).index(dn), dn)

    def _resolveBase(self, base):
        if base.startswith('<GUID=') and base.endswith('>') and ';' not in base:
            return next((dn for dn in self.entries if self.guid(dn) == base[6:-1].lower()), None)
        if base.startswith('<'):
            return None
        return base if base in self.entries else None

    @staticmethod
    def _wire(message):
        # Go through BER so the test sees the same objects LDAPConnection.recv() produces
        return decoder.decode(encoder.encode(message), asn1Spec=ldapasn1.LDAPMessage())[0]

    def _message(self, op, value, controls=None):
        message = ldapasn1.LDAPMessage()
        message['messageID'] = len(self.requests)
        message['protocolOp'][op] = value
        if controls:
            message['controls'].setComponents(*controls)
        return self._wire(message)

    def __call__(self, request, controls=None):
        base = str(request['baseObject'])
        requested = [str(a) for a in request['attributes']]
        self.requests.append({'base': base, 'scope': str(request['scope'].prettyPrint()),
                              'attributes': requested,
                              'controls': [str(c['controlType']) for c in controls or []]})

        if str(request['scope'].prettyPrint()) == 'baseObject':
            dns = [self._resolveBase(base)] if self._resolveBase(base) else []
        else:
            dns = list(self.entries)

        responseControls = []
        paged = [c for c in controls or [] if str(c['controlType']) == ldapasn1.CONTROL_PAGEDRESULTS]
        if paged and self.pageSize:
            start = int(paged[0].getCookie() or 0)
            end = start + self.pageSize
            dns = dns[start:end]
            cookie = str(end) if end < len(self.entries) else ''
            responseControls.append(ldapasn1.SimplePagedResultsControl(size=0, cookie=cookie))

        extendedDN = any(str(c['controlType']) == CONTROL_EXTENDED_DN for c in controls or [])
        response = []
        for dn in dns:
            entry = ldapasn1.SearchResultEntry()
            entry['objectName'] = self._extendedName(dn) if extendedDN else dn
            entry['attributes'].setComponents(*self._entryAttributes(self.entries[dn], requested))
            response.append(self._message('searchResEntry', entry))

        done = ldapasn1.SearchResultDone()
        if base.startswith('<') and self._resolveBase(base) is None:
            done['resultCode'] = ldapasn1.ResultCode('invalidDNSyntax')
        elif not dns and str(request['scope'].prettyPrint()) == 'baseObject':
            done['resultCode'] = ldapasn1.ResultCode('noSuchObject')
        else:
            done['resultCode'] = ldapasn1.ResultCode('success')
        done['matchedDN'] = ''
        done['diagnosticMessage'] = ''
        response.append(self._message('searchResDone', done, responseControls))
        return response


class LDAPRangeRetrievalTests(unittest.TestCase):
    def _connection(self, directory):
        connection = LDAPConnection.__new__(LDAPConnection)
        connection._baseDN = 'DC=corp,DC=local'
        connection.sendReceive = directory
        return connection

    @staticmethod
    def _types(entry):
        return [str(attribute['type']) for attribute in entry['attributes']]

    @staticmethod
    def _values(entry, name):
        return [str(value) for value in get_entry_values(entry, name)]

    def test_parse_range_option(self):
        self.assertEqual(parse_range_option('member;range=0-1499'), ('member', 0, 1499))
        self.assertEqual(parse_range_option('member;range=1500-*'), ('member', 1500, None))
        self.assertEqual(parse_range_option('Member;Range=3000-*'), ('Member', 3000, None))
        self.assertEqual(parse_range_option('userCertificate;binary;range=0-9'), ('userCertificate;binary', 0, 9))
        self.assertIsNone(parse_range_option('member'))
        self.assertIsNone(parse_range_option('member;range=0-'))
        self.assertIsNone(parse_range_option('member;binary'))

    def test_small_attribute_single_search(self):
        directory = FakeDirectory({GROUP_DN: {'cn': ['Big Group'], 'member': members(3)}})
        entry, = self._connection(directory).search(attributes=['cn', 'member'])

        self.assertEqual(self._types(entry), ['cn', 'member'])
        self.assertEqual(self._values(entry, 'member'), members(3))
        self.assertEqual(len(directory.requests), 1)

    def test_large_attribute_is_completed(self):
        directory = FakeDirectory({GROUP_DN: {'cn': ['Big Group'], 'member': members(4000)}})
        entry, = self._connection(directory).search(attributes=['cn', 'member'])

        self.assertEqual(self._types(entry), ['cn', 'member'])
        self.assertEqual(self._values(entry, 'member'), members(4000))
        self.assertEqual([r['attributes'] for r in directory.requests[1:]],
                         [['member;range=1500-*'], ['member;range=3000-*']])
        for followUp in directory.requests[1:]:
            self.assertEqual(followUp['base'], GROUP_DN)
            self.assertEqual(followUp['scope'], 'baseObject')

    def test_exact_multiple_of_max_val_range(self):
        directory = FakeDirectory({GROUP_DN: {'member': members(3000)}})
        entry, = self._connection(directory).search(attributes=['member'])

        self.assertEqual(self._values(entry, 'member'), members(3000))
        self.assertEqual(len(directory.requests), 2)

    def test_lower_max_val_range(self):
        # Windows 2000 used 1000, administrators can lower or raise MaxValRange
        directory = FakeDirectory({GROUP_DN: {'member': members(25)}}, maxValRange=7)
        entry, = self._connection(directory).search(attributes=['member'])

        self.assertEqual(self._values(entry, 'member'), members(25))
        self.assertEqual(len(directory.requests), 4)

    def test_several_ranged_attributes(self):
        directory = FakeDirectory({GROUP_DN: {'member': members(1600), 'memberOf': members(1700, 'group')}})
        entry, = self._connection(directory).search(attributes=['member', 'memberOf'])

        self.assertEqual(self._types(entry), ['member', 'memberOf'])
        self.assertEqual(self._values(entry, 'member'), members(1600))
        self.assertEqual(self._values(entry, 'memberOf'), members(1700, 'group'))

    def test_all_attributes_requested(self):
        for requested in ([], ['*']):
            with self.subTest(attributes=requested):
                directory = FakeDirectory({GROUP_DN: {'cn': ['Big Group'], 'member': members(2000)}})
                entry, = self._connection(directory).search(attributes=requested)
                self.assertEqual(self._types(entry), ['cn', 'member'])
                self.assertEqual(self._values(entry, 'member'), members(2000))

    def test_range_retrieval_disabled(self):
        directory = FakeDirectory({GROUP_DN: {'member': members(2000)}})
        entry, = self._connection(directory).search(attributes=['member'], rangeRetrieval=False)

        self.assertEqual(self._types(entry), ['member', 'member;range=0-1499'])
        self.assertEqual(self._values(entry, 'member'), [])
        self.assertEqual(len(directory.requests), 1)

    def test_explicit_range_is_left_alone(self):
        directory = FakeDirectory({GROUP_DN: {'member': members(2000)}})
        entry, = self._connection(directory).search(attributes=['member;range=0-9'])

        self.assertEqual(self._types(entry), ['member;range=0-9'])
        self.assertEqual(self._values(entry, 'member;range=0-9'), members(10))
        self.assertEqual(len(directory.requests), 1)

    def test_per_record_callback_gets_complete_entries(self):
        directory = FakeDirectory({GROUP_DN: {'member': members(2000)}, OTHER_DN: {'member': members(2)}})
        received = []
        answers = self._connection(directory).search(attributes=['member'], perRecordCallback=received.append)

        self.assertEqual(answers, [])
        self.assertEqual([len(get_entry_values(entry, 'member')) for entry in received], [2000, 2])

    def test_paged_search(self):
        directory = FakeDirectory({GROUP_DN: {'member': members(2000)}, OTHER_DN: {'member': members(1501, 'other')}},
                                  pageSize=1)
        extendedDN = ldapasn1.Control()
        extendedDN['controlType'] = CONTROL_EXTENDED_DN
        controls = [ldapasn1.SimplePagedResultsControl(size=1), extendedDN]
        first, second = self._connection(directory).search(attributes=['member'], searchControls=controls)

        self.assertEqual(self._values(first, 'member'), members(2000))
        self.assertEqual(self._values(second, 'member'), members(1501, 'other'))
        # page 1, range for page 1, page 2, range for page 2
        self.assertEqual([r['base'] for r in directory.requests],
                         ['DC=corp,DC=local', '<GUID=%s>' % directory.guid(GROUP_DN),
                          'DC=corp,DC=local', '<GUID=%s>' % directory.guid(OTHER_DN)])
        for page in directory.requests[0::2]:
            self.assertEqual(page['controls'], [ldapasn1.CONTROL_PAGEDRESULTS, CONTROL_EXTENDED_DN])
        for followUp in directory.requests[1::2]:
            self.assertEqual(followUp['controls'], [CONTROL_EXTENDED_DN])

    def test_extended_dn_control(self):
        # Seen on Windows Server 2022: the follow-up base has to be '<GUID=...>', the whole
        # '<GUID=...>;<SID=...>;dn' name is rejected with invalidDNSyntax
        directory = FakeDirectory({GROUP_DN: {'member': members(4000)}})
        extendedDN = ldapasn1.Control()
        extendedDN['controlType'] = CONTROL_EXTENDED_DN
        entry, = self._connection(directory).search(attributes=['member'], searchControls=[extendedDN])

        self.assertTrue(str(entry['objectName']).startswith('<GUID=%s>;<SID=' % directory.guid(GROUP_DN)))
        self.assertEqual(self._types(entry), ['member'])
        self.assertEqual(self._values(entry, 'member'), members(4000))
        self.assertEqual([r['base'] for r in directory.requests[1:]], ['<GUID=%s>' % directory.guid(GROUP_DN)] * 2)

    def test_dirsync_ranges_are_not_followed(self):
        directory = FakeDirectory({GROUP_DN: {'member': members(2000)}})
        dirsync = ldapasn1.Control()
        dirsync['controlType'] = ldap.CONTROL_DIRSYNC
        entry, = self._connection(directory).search(attributes=['member'], searchControls=[dirsync])

        self.assertEqual(self._types(entry), ['member', 'member;range=0-1499'])
        self.assertEqual(len(directory.requests), 1)

    def test_types_only(self):
        directory = FakeDirectory({GROUP_DN: {'member': members(2000)}})
        self._connection(directory).search(attributes=['member'], typesOnly=True)
        self.assertEqual(len(directory.requests), 1)

    def test_missing_follow_up_answer_leaves_entry_as_returned(self):
        directory = FakeDirectory({GROUP_DN: {'member': members(2000)}})
        directory.failRanges = True
        with self.assertLogs(ldap.LOG, level='WARNING'):
            entry, = self._connection(directory).search(attributes=['member'])

        self.assertEqual(self._types(entry), ['member', 'member;range=0-1499'])
        self.assertEqual(len(self._values(entry, 'member;range=0-1499')), 1500)

    def test_follow_up_error_leaves_entry_as_returned(self):
        directory = FakeDirectory({GROUP_DN: {'member': members(2000)}})
        connection = self._connection(directory)

        def failingFollowUps(request, controls=None):
            if str(request['scope'].prettyPrint()) == 'baseObject':
                request['baseObject'] = 'CN=Gone,DC=corp,DC=local'
            return directory(request, controls)

        connection.sendReceive = failingFollowUps
        with self.assertLogs(ldap.LOG, level='WARNING'):
            entry, = connection.search(attributes=['member'])
        self.assertEqual(self._types(entry), ['member', 'member;range=0-1499'])

    def test_server_without_progress_does_not_loop(self):
        directory = FakeDirectory({GROUP_DN: {'member': members(2000)}})
        connection = self._connection(directory)

        def stuckServer(request, controls=None):
            response = directory(request, controls)
            if str(request['scope'].prettyPrint()) == 'baseObject':
                if len(directory.requests) > 5:
                    self.fail('range retrieval did not stop')
                attribute = response[0]['protocolOp']['searchResEntry']['attributes'][0]
                low = parse_range_option(attribute['type'])[1]
                attribute['type'] = 'member;range=%d-%d' % (low, low - 1)
                attribute['vals'] = attribute['vals'].clone()
            return response

        connection.sendReceive = stuckServer
        with self.assertLogs(ldap.LOG, level='WARNING'):
            entry, = connection.search(attributes=['member'])
        self.assertEqual(self._types(entry), ['member', 'member;range=0-1499'])


if __name__ == '__main__':
    unittest.main(verbosity=1)
