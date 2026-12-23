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

import os
import shutil
import unittest
from contextlib import closing, redirect_stdout
from io import StringIO, UnsupportedOperation
from pathlib import Path
from tempfile import TemporaryDirectory

from impacket.winregistry import REG_BINARY, REG_MULTISZ, exportRegistryParser, format_multi_sz, get_registry_parser, saveRegistryParser


class BinaryHiveAccessTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.hive = Path(directory.name) / 'test.hive'
        # The synthetic hive contains one binary value, \Demo, at the root.
        shutil.copyfile(Path(__file__).resolve().parents[1] / 'data' / 'winregistry.hive', self.hive)
        self.addCleanup(self.hive.chmod, 0o600)

    def test_read_only_hive(self):
        self.hive.chmod(0o444)
        with closing(get_registry_parser(self.hive, mode='rb')) as registry:
            self.assertEqual(registry.getValue(r'\Demo'), (REG_BINARY, b'original'))
            with self.assertRaises(UnsupportedOperation):
                registry.setValue(r'\Demo', b'modified')

    def test_edit_requires_write_permission_at_open(self):
        self.hive.chmod(0o444)
        if os.access(self.hive, os.W_OK):
            self.skipTest('User can write to read-only files')
        with self.assertRaises(PermissionError):
            get_registry_parser(self.hive, mode='r+b')

    def test_explicit_and_default_edit_modes_persist_updates(self):
        for options, value in (({'mode': 'r+b'}, b'modified'), ({}, b'restored')):
            with self.subTest(options=options):
                with closing(get_registry_parser(self.hive, **options)) as registry:
                    self.assertEqual(registry.setValue(r'\Demo', value), (REG_BINARY, len(value)))
                with closing(get_registry_parser(self.hive, mode='rb')) as registry:
                    self.assertEqual(registry.getValue(r'\Demo'), (REG_BINARY, value))


class WinRegistryTests(unittest.TestCase):

    def test_format_multi_sz_splits_values_and_removes_trailing_terminators(self):
        value = "first\0second\0\0".encode("utf-16le")

        self.assertEqual(format_multi_sz(value, separator="\n\t\t"), "first\n\t\tsecond")

    def test_format_multi_sz_accepts_unpacked_remote_registry_strings(self):
        value = "first\0second\0\0"

        self.assertEqual(format_multi_sz(value, separator="\n  "), "first\n  second")

    def test_format_multi_sz_preserves_null_sentinel(self):
        self.assertEqual(format_multi_sz(0), "NULL")

    def test_save_registry_print_value_formats_reg_multi_sz(self):
        value = "first\0second\0\0".encode("utf-16le")
        output = StringIO()

        with redirect_stdout(output):
            saveRegistryParser.printValue(None, REG_MULTISZ, value, multiSzSeparator="\n     ")

        self.assertEqual(output.getvalue(), "first\n     second\n")

    def test_export_registry_print_value_formats_empty_reg_multi_sz_as_null(self):
        output = StringIO()

        with redirect_stdout(output):
            exportRegistryParser.printValue(None, REG_MULTISZ, b"\x00\x00")

        self.assertEqual(output.getvalue(), "NULL\n")

    def test_save_registry_find_key_below_key_without_subkeys_returns_none(self):
        hive = os.path.join(os.path.dirname(__file__), "..", "data", "secretsdump_local_SYSTEM")
        registry = saveRegistryParser(hive, mode='rb')
        try:
            # 'Select' has no subkeys (OffsetSubKeyLf == -1)
            self.assertIsNotNone(registry.findKey("Select"))
            self.assertIsNone(registry.findKey("Select\\Missing"))
            self.assertIsNone(registry.getValue("Select\\Missing\\default"))
        finally:
            registry.close()


if __name__ == "__main__":
    unittest.main(verbosity=1)
