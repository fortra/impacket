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

from impacket.krb5 import constants
from impacket.krb5.types import Principal


class PrincipalEqualityTests(unittest.TestCase):
    def test_equal_principals(self):
        self.assertEqual(Principal('cifs/host.example.com@EXAMPLE.COM'),
                         Principal('cifs/host.example.com@EXAMPLE.COM'))
        self.assertEqual(Principal('cifs/host.example.com@EXAMPLE.COM'), 'cifs/host.example.com@EXAMPLE.COM')

    def test_different_number_of_components(self):
        self.assertNotEqual(Principal('cifs/host.example.com@EXAMPLE.COM'), Principal('cifs@EXAMPLE.COM'))
        self.assertNotEqual(Principal('cifs@EXAMPLE.COM'), Principal('cifs/host.example.com@EXAMPLE.COM'))
        self.assertNotEqual(Principal('cifs@EXAMPLE.COM'), 'cifs/host.example.com@EXAMPLE.COM')

    def test_different_realm_or_component(self):
        self.assertNotEqual(Principal('user@EXAMPLE.COM'), Principal('user@OTHER.COM'))
        self.assertNotEqual(Principal('cifs/a@EXAMPLE.COM'), Principal('cifs/b@EXAMPLE.COM'))

    def test_components_as_list_or_tuple(self):
        self.assertEqual(Principal((['cifs', 'host'], 'EXAMPLE.COM')),
                         Principal(('cifs', 'host', 'EXAMPLE.COM')))

    def test_unknown_name_type_matches_any_type(self):
        typed = Principal('user@EXAMPLE.COM', type=constants.PrincipalNameType.NT_PRINCIPAL.value)
        self.assertEqual(Principal('user@EXAMPLE.COM'), typed)
        self.assertEqual(typed, Principal('user@EXAMPLE.COM'))
        self.assertEqual(typed, 'user@EXAMPLE.COM')

    def test_different_name_types(self):
        self.assertNotEqual(Principal('host/a@EXAMPLE.COM', type=constants.PrincipalNameType.NT_PRINCIPAL.value),
                            Principal('host/a@EXAMPLE.COM', type=constants.PrincipalNameType.NT_SRV_INST.value))


if __name__ == '__main__':
    unittest.main(verbosity=1)
