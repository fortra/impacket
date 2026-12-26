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
from struct import pack
from tempfile import TemporaryDirectory

from impacket.winregistry import REG_BINARY, REG_MULTISZ, ROOT_KEY, exportRegistryParser, format_multi_sz, get_registry_parser, saveRegistryParser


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


class SubKeyListTests(unittest.TestCase):
    """Subkeys can be listed by an lf, lh or li record, or by an ri record that points to several of those."""

    NAMES = ['Alpha', 'Bravo', 'Charlie', 'Delta', 'Echo']

    @staticmethod
    def build_hive(magic, parts):
        """Synthetic hive where the root has a subkey per name in parts, and each of those has a subkey 'Child'.

        :param bytes magic: Type of the records that list the subkeys (lf, lh or li)
        :param list parts: Names in each record. If there is more than one record, an ri points to them
        """
        cells = b''

        def add(data):
            nonlocal cells
            data += b'\0' * (-(len(data) + 4) % 8)
            offset = 0x20 + len(cells)
            cells += pack('<l', -(len(data) + 4)) + data
            return offset

        def add_key(name, subkeys=0, subkeys_offset=-1, flags=0x20):
            return add(pack('<2sHQLlLLlLLlll20sHH', b'nk', flags, 0, 0, 0, subkeys, 0, subkeys_offset, 0, 0, -1, -1, -1,
                            b'', len(name), 0) + name.encode())

        def add_list(magic, names, offsets):
            records = b''
            for name, offset in zip(names, offsets):
                records += pack('<L', offset)
                if magic == b'lf':
                    records += pack('4s', name[:4].encode())
                elif magic == b'lh':
                    name_hash = 0
                    for char in name.upper():
                        name_hash = (name_hash * 37 + ord(char)) & 0xffffffff
                    records += pack('<L', name_hash)
            return add(pack('<2sH', magic, len(offsets)) + records)

        lists = []
        for names in parts:
            keys = [add_key(name, 1, add_list(magic, ['Child'], [add_key('Child')])) for name in names]
            lists.append(add_list(magic, names, keys))
        subkeys_offset = lists[0] if len(lists) == 1 else add_list(b'ri', parts, lists)
        add_key('Root', sum(map(len, parts)), subkeys_offset, ROOT_KEY)

        size = -(-(0x20 + len(cells)) // 4096) * 4096
        free = size - 0x20 - len(cells)
        if free:
            cells += pack('<L', free) + b'\0' * (free - 4)
        header = pack('<4sLLQLLLLLL', b'regf', 1, 1, 0, 1, 5 if magic == b'lh' else 3, 0, 1, 0x20, size)
        return header.ljust(4096, b'\0') + pack('<4sLL', b'hbin', 0, size).ljust(0x20, b'\0') + cells

    def for_each_hive(self, check):
        with TemporaryDirectory() as directory:
            for magic in (b'lf', b'lh', b'li'):
                for parts in ([self.NAMES], [self.NAMES[:2], self.NAMES[2:4], self.NAMES[4:]]):
                    with self.subTest(magic=magic, lists=len(parts)):
                        hive = Path(directory) / 'test.hive'
                        hive.write_bytes(self.build_hive(magic, parts))
                        with closing(saveRegistryParser(hive, mode='rb')) as registry:
                            check(registry)

    def test_enum_key(self):
        def check(registry):
            self.assertEqual(registry.enumKey(registry.rootKey), self.NAMES)

        self.for_each_hive(check)

    def test_find_key(self):
        def check(registry):
            for name in self.NAMES:
                self.assertEqual(registry.findKey(name)['KeyName'], name.encode())
                self.assertEqual(registry.findKey('\\%s\\Child' % name)['KeyName'], b'Child')
            self.assertIsNone(registry.findKey('Missing'))
            self.assertIsNone(registry.findKey('Alpha\\Missing'))

        self.for_each_hive(check)

    def test_walk(self):
        def check(registry):
            output = StringIO()
            with redirect_stdout(output):
                registry.walk('\\')
            self.assertEqual(output.getvalue(), ''.join('%s\n  Child\n' % name for name in self.NAMES))

        self.for_each_hive(check)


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
