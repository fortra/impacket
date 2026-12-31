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

from pyasn1.codec.ber import decoder, encoder

from impacket.ldap import ldapasn1
from impacket.ldap.ldap import LDAPConnection


class LDAPFilterTests(unittest.TestCase):
    def _parse(self, filterStr):
        return LDAPConnection.__new__(LDAPConnection)._parseFilter(filterStr)

    def test_escaped_binary_value(self):
        searchFilter = self._parse(r'(objectGUID=\a1\00\ff\28)')
        self.assertEqual(bytes(searchFilter['equalityMatch']['assertionValue']), b'\xa1\x00\xff(')

    def test_escaped_utf8_value(self):
        searchFilter = self._parse(r'(cn=Jos\c3\a9)')
        self.assertEqual(bytes(searchFilter['equalityMatch']['assertionValue']), 'José'.encode('utf-8'))

    def test_unescaped_utf8_value(self):
        searchFilter = self._parse('(cn=José)')
        self.assertEqual(bytes(searchFilter['equalityMatch']['assertionValue']), 'José'.encode('utf-8'))

    def test_escaped_substring_value(self):
        searchFilter = self._parse(r'(objectGUID=\a1*\ff\2a*\00)')
        substrings = searchFilter['substrings']['substrings']
        self.assertEqual(bytes(substrings[0]['initial']), b'\xa1')
        self.assertEqual(bytes(substrings[1]['any']), b'\xff*')
        self.assertEqual(bytes(substrings[2]['final']), b'\x00')

    def test_composite_filter_round_trip(self):
        for filter_str in [
            '(&(cn=x)(sn=y))',
            '(!(cn=x))',
            '(|(cn=x)(sn=y))',
            '(&(!(modifyTimestamp<=20150302092004Z))(objectclass=groupOfNames))',
        ]:
            encoded = encoder.encode(self._parse(filter_str))
            decoded, _ = decoder.decode(encoded, asn1Spec=ldapasn1.Filter())
            self.assertEqual(encoder.encode(decoded), encoded)

    def test_decode_search_request_with_not_less_or_equal(self):
        # OpenLDAP-style request from issue #273: an 'and' filter
        # containing 'not' around a lessOrEqual timestamp assertion.
        request = (
            b'0\x81\xa3\x02\x01\x02c\x81\x9d\x04\x1bou=groups,DC=example,DC=foo'
            b'\n\x01\x02\n\x01\x03\x02\x01\x00\x02\x01\x00\x01\x01\x00'
            b'\xa0C\xa3\x1b\x04\x0bobjectclass\x04\x0cgroupOfNames'
            b'\xa2$\xa6"\x04\x0fmodifyTimestamp\x04\x0f20150302092004Z'
            b'0*\x04\x02cn\x04\x0bdescription\x04\x06member\x04\x0fmodifyTimestamp'
        )
        message, _ = decoder.decode(request, asn1Spec=ldapasn1.LDAPMessage())
        self.assertEqual(encoder.encode(message), request)

    def test_escaped_extensible_match_value(self):
        searchFilter = self._parse(r'(cn:caseExactMatch:=Jos\c3\a9)')
        self.assertEqual(bytes(searchFilter['extensibleMatch']['matchValue']), 'José'.encode('utf-8'))


if __name__ == '__main__':
    unittest.main(verbosity=1)
