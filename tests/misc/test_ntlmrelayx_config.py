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

from impacket.examples.ntlmrelayx.utils.config import parse_listening_ports


class ParseListeningPortsTests(unittest.TestCase):
    def test_single_port(self):
        self.assertEqual(parse_listening_ports('80'), {80})

    def test_port_list_and_range(self):
        self.assertEqual(parse_listening_ports('80,8000-8002'), {80, 8000, 8001, 8002})

    def test_maximum_port_is_accepted(self):
        self.assertEqual(parse_listening_ports('65535'), {65535})

    def test_port_above_maximum_is_rejected(self):
        with self.assertRaises(ValueError):
            parse_listening_ports('65536')

    def test_range_above_maximum_is_rejected(self):
        with self.assertRaises(ValueError):
            parse_listening_ports('65530-65536')


if __name__ == '__main__':
    unittest.main(verbosity=1)
