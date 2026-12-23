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
from binascii import hexlify

from impacket.dcerpc.v5.ndr import (NDR, NDRSTRUCT, NDRUNION, NDRCALL,
                                    NDRLONG, NDRULONG, NDRSHORT, NDRUSHORT,
                                    NDRUniFixedArray,
                                    NDRUniConformantArray,
                                    NDRUniVaryingArray,
                                    NDRUniConformantVaryingArray,
                                    NDRVaryingString,
                                    NDRConformantVaryingString,
                                    NDRPOINTERNULL)


def hexl(b):
    hexstr = str(hexlify(b).decode('ascii'))
    return ' '.join([hexstr[i:i + 8] for i in range(0, len(hexstr), 8)])


class NDRTest(object):

    def create(self, data=None, isNDR64=False):
        if data is not None:
            return self.theClass(data, isNDR64=isNDR64)
        else:
            return self.theClass(isNDR64=isNDR64)

    def do_test(self, isNDR64=False):
        a = self.create(isNDR64=isNDR64)
        self.populate(a)
        # packing...
        a_str = a.getData()
        self.check_data(a_str, isNDR64)
        # unpacking...
        b = self.create(a_str, isNDR64=isNDR64)
        b_str = b.getData()
        self.assertEqual(b_str, a_str)

    def test_false(self):
        self.do_test(False)

    def test_true(self):
        # Now the same tests but with NDR64
        self.do_test(True)

    def check_data(self, a_str, isNDR64):
        try:
            hexData = getattr(self, 'hexData64' if isNDR64 else 'hexData')
            # Regression check
            self.assertEqual(hexl(a_str), hexData)
        except AttributeError:
            # Show result, to aid adding regression check
            print(self.__class__.__name__, isNDR64, hexl(a_str))


class TestUniFixedArray(NDRTest, unittest.TestCase):
    class theClass(NDRSTRUCT):
        structure = (
            ('Array', NDRUniFixedArray),
        )

    def populate(self, a):
        a['Array'] = b'12345678'

    hexData = '31323334 35363738'
    hexData64 = hexData


class TestStructWithPad(NDRTest, unittest.TestCase):
    class theClass(NDRSTRUCT):
        structure = (
            ('long', NDRLONG),
            ('short', NDRSHORT),
        )

    def populate(self, a):
        a['long'] = 0xaa
        a['short'] = 0xbb

    hexData = 'aa000000 bb00'
    hexData64 = hexData


# class TestUniConformantArray(NDRTest):
#    class theClass(NDRCall):
#        structure = (
#            ('Array', PNDRUniConformantArray),
#            ('Array2', PNDRUniConformantArray),
#        )
#        def __init__(self, data = None,isNDR64 = False):
#            NDRCall.__init__(self, None, isNDR64)
#            self.fields['Array'].fields['Data'].item = RPC_UNICODE_STRING
#            self.fields['Array2'].fields['Data'].item = RPC_UNICODE_STRING
#            if data is not None:
#                self.fromString(data)
#        
#    def populate(self, a):
#        array = []
#        strstr = RPC_UNICODE_STRING()
#        strstr['Data'] = 'ThisIsMe'
#        array.append(strstr)
#        strstr = RPC_UNICODE_STRING()
#        strstr['Data'] = 'ThisIsYou'
#        array.append(strstr)
#        a['Array'] = array
#        a['Array2'] = array

class TestUniVaryingArray(NDRTest, unittest.TestCase):
    class theClass(NDRSTRUCT):
        structure = (
            ('Array', NDRUniVaryingArray),
        )

    def populate(self, a):
        a['Array'] = b'12345678'

    hexData = '00000000 08000000 31323334 35363738'
    hexData64 = '00000000 00000000 08000000 00000000 31323334 35363738'


class TestUniConformantVaryingArray(NDRTest, unittest.TestCase):
    class theClass(NDRSTRUCT):
        structure = (
            ('Array', NDRUniConformantVaryingArray),
        )

    def populate(self, a):
        a['Array'] = b'12345678'

    hexData = '08000000 00000000 08000000 31323334 35363738'
    hexData64 = '08000000 00000000 00000000 00000000 08000000 00000000 31323334 35363738'


class TestVaryingString(NDRTest, unittest.TestCase):
    class theClass(NDRSTRUCT):
        structure = (
            ('Array', NDRVaryingString),
        )

    def populate(self, a):
        a['Array'] = b'12345678'

    hexData = '00000000 09000000 31323334 35363738 00'
    hexData64 = '00000000 00000000 09000000 00000000 31323334 35363738 00'


class TestConformantVaryingString(NDRTest, unittest.TestCase):
    class theClass(NDRSTRUCT):
        structure = (
            ('Array', NDRConformantVaryingString),
        )

    def populate(self, a):
        a['Array'] = b'12345678'

    hexData = '08000000 00000000 08000000 31323334 35363738'
    hexData64 = '08000000 00000000 00000000 00000000 08000000 00000000 31323334 35363738'


class TestPointerNULL(NDRTest, unittest.TestCase):
    class theClass(NDRSTRUCT):
        structure = (
            ('Array', NDRPOINTERNULL),
        )

    def populate(self, a):
        pass

    hexData = '00000000'
    hexData64 = '00000000 00000000'



class TestNDRDefaultsAndCaching(unittest.TestCase):
    def test_constant_and_dynamic_defaults_ndr(self):
        class SampleNDR(NDR):
            structure = (
                ('zero', '<L=0'),
                ('neg', '<l=-5'),
                ('hexv', '<H=0x1234'),
                ('raw', '4s=b"abcd"'),
                ('txt', '4s="wxyz"'),
                ('dyn', '<L=zero+7'),
            )

        a = SampleNDR()
        self.assertEqual(a['zero'], 0)
        self.assertEqual(a['neg'], -5)
        self.assertEqual(a['hexv'], 0x1234)
        self.assertEqual(a['raw'], b'abcd')
        self.assertEqual(a['txt'], 'wxyz')
        # Dynamic expression referencing another field fails at __init__ -> None, evaluated on pack
        self.assertIsNone(a['dyn'])

        a['zero'] = 10
        a['txt'] = b'wxyz'
        packed = a.getData()
        self.assertEqual(a['dyn'], 17)

        b = SampleNDR(packed)
        self.assertEqual(b['zero'], 10)
        self.assertEqual(b['neg'], -5)
        self.assertEqual(b['hexv'], 0x1234)
        self.assertEqual(b['raw'], b'abcd')
        self.assertEqual(b['txt'], b'wxyz')
        self.assertEqual(b['dyn'], 17)
        self.assertEqual(b.getData(), packed)

    def test_mutable_defaults_not_shared(self):
        class MutableDefaultNDR(NDR):
            structure = (
                ('items', ':=[]'),
                ('mapping', ':={}'),
            )

        a = MutableDefaultNDR()
        b = MutableDefaultNDR()
        self.assertEqual(a['items'], [])
        self.assertEqual(a['mapping'], {})
        self.assertIsNot(a['items'], b['items'])
        self.assertIsNot(a['mapping'], b['mapping'])
        a['items'].append(1)
        a['mapping']['k'] = 'v'
        self.assertEqual(b['items'], [])
        self.assertEqual(b['mapping'], {})

    def test_union_and_call_defaults(self):
        class SampleUnion(NDRUNION):
            commonHdr = (
                ('tag', NDRUSHORT),
            )
            union = {
                1: ('val', '<L=0x2a'),
                2: ('raw', ':'),
            }

        u = SampleUnion()
        u['tag'] = 1
        self.assertEqual(u['val'], 0x2a)
        u_bytes = u.getData()
        u2 = SampleUnion(u_bytes)
        self.assertEqual(u2['tag'], 1)
        self.assertEqual(u2['val'], 0x2a)
        self.assertEqual(u2.getData(), u_bytes)

        class SampleCall(NDRCALL):
            structure = (
                ('Count', '<L=len(Data)'),
                ('Flags', '<H=0x00ff'),
                ('Data', NDRUniFixedArray),
            )

        c = SampleCall()
        self.assertIsNone(c['Count'])
        self.assertEqual(c['Flags'], 0x00ff)
        c['Data'] = b'hello'
        raw = c.getData()
        self.assertEqual(c['Count'], 5)
        c2 = SampleCall(raw)
        self.assertEqual(c2['Count'], 5)
        self.assertEqual(c2['Flags'], 0x00ff)
        self.assertEqual(c2['Data'], b'hello')


class TestCalculatePad(unittest.TestCase):
    def test_alignments_and_edge_cases(self):
        # 1-byte alignment
        for off in range(0, 9):
            self.assertEqual(NDR.calculatePad('c', off), 0)
            self.assertEqual(NDR.calculatePad('B=0', off), 0)

        # 2-byte alignment
        self.assertEqual(NDR.calculatePad('<H', 0), 0)
        self.assertEqual(NDR.calculatePad('<H=0', 1), 1)
        self.assertEqual(NDR.calculatePad('<H', 2), 0)
        self.assertEqual(NDR.calculatePad('<H', 3), 1)

        # 4-byte alignment (NDR32)
        self.assertEqual([NDR.calculatePad('<L=0', i) for i in range(8)], [0, 3, 2, 1, 0, 3, 2, 1])

        # 8-byte alignment (NDR64)
        self.assertEqual([NDR.calculatePad('<Q=0', i) for i in range(9)], [0, 7, 6, 5, 4, 3, 2, 1, 0])

        # Non-string and un-sized specifiers yield 0 pad
        self.assertEqual(NDR.calculatePad(NDRLONG, 3), 0)
        self.assertEqual(NDR.calculatePad(':', 3), 0)
        self.assertEqual(NDR.calculatePad('*ActualCount', 3), 0)
        self.assertEqual(NDR.calculatePad(None, 3), 0)


class TestNDRArrayFastPaths(unittest.TestCase):
    def test_byte_arrays_sizes_and_input_types(self):
        class ByteConfArray(NDRUniConformantArray):
            item = 'c'

        class ByteConfStruct(NDRSTRUCT):
            structure = (
                ('Data', ByteConfArray),
            )

        class ByteVarStruct(NDRSTRUCT):
            structure = (
                ('Data', NDRUniVaryingArray),
            )

        class ByteConfVarStruct(NDRSTRUCT):
            structure = (
                ('Data', NDRUniConformantVaryingArray),
            )

        class ByteFixedStruct(NDRSTRUCT):
            structure = (
                ('Data', NDRUniFixedArray),
            )

        payloads = [
            b'',
            b'X',
            b'abc',
            bytes(range(256)) * 78 + b'1234567',  # ~20 KB odd length
        ]

        for isNDR64 in (False, True):
            for payload in payloads:
                for cls in (ByteConfStruct, ByteVarStruct, ByteConfVarStruct, ByteFixedStruct):
                    obj = cls(isNDR64=isNDR64)
                    obj['Data'] = payload
                    wire = obj.getData()

                    decoded = cls(wire, isNDR64=isNDR64)
                    if cls is ByteFixedStruct:
                        self.assertEqual(decoded['Data'], payload)
                    else:
                        self.assertIsInstance(decoded['Data'], list)
                        self.assertEqual(len(decoded['Data']), len(payload))
                        if payload:
                            self.assertIsInstance(decoded['Data'][0], bytes)
                            self.assertEqual(len(decoded['Data'][0]), 1)
                        self.assertEqual(b''.join(decoded['Data']), payload)
                    # Re-packing decoded list of 1-byte bytes must be byte-for-byte identical
                    self.assertEqual(decoded.getData(), wire)

            # Verify bytearray and list-of-int inputs match bytes input byte-for-byte
            sample = b'\x00\x01\x7f\x80\xff'
            for alt_input in (bytearray(sample), list(sample), [bytes([x]) for x in sample]):
                ref = ByteConfStruct(isNDR64=isNDR64)
                ref['Data'] = sample
                alt = ByteConfStruct(isNDR64=isNDR64)
                alt['Data'] = alt_input
                self.assertEqual(alt.getData(), ref.getData())

    def test_primitive_arrays_and_alignment(self):
        for fmt, values in (
            ('B', [0, 1, 127, 255]),
            ('<H', [0, 1, 0x1234, 0xffff]),
            ('<L', [0, 1, 0xdeadbeef, 0xffffffff]),
            ('<Q', [0, 1, 0x0102030405060708, 0xffffffffffffffff]),
        ):
            class PrimArray(NDRUniConformantArray):
                item = fmt

            class PrimStruct(NDRSTRUCT):
                structure = (
                    ('Prefix', 'B=0x7a'),
                    ('Items', PrimArray),
                )

            for isNDR64 in (False, True):
                s = PrimStruct(isNDR64=isNDR64)
                s['Items'] = values
                wire = s.getData()

                s2 = PrimStruct(wire, isNDR64=isNDR64)
                self.assertEqual(s2['Prefix'], 0x7a)
                self.assertIsInstance(s2['Items'], list)
                self.assertEqual(s2['Items'], values)
                self.assertEqual(s2.getData(), wire)

    def test_nested_ndrstruct_array(self):
        class Entry(NDRSTRUCT):
            structure = (
                ('Id', NDRULONG),
                ('Flag', NDRUSHORT),
            )

        class EntryArray(NDRUniConformantArray):
            item = Entry

        class EntryList(NDRSTRUCT):
            structure = (
                ('Count', '<L=len(Entries["Data"])'),
                ('Entries', EntryArray),
            )

        for isNDR64 in (False, True):
            el = EntryList(isNDR64=isNDR64)
            items = []
            for i in range(15):
                e = Entry(isNDR64=isNDR64)
                e['Id'] = 1000 + i
                e['Flag'] = i
                items.append(e)
            el['Entries'] = items
            wire = el.getData()

            el2 = EntryList(wire, isNDR64=isNDR64)
            self.assertEqual(el2['Count'], 15)
            self.assertEqual(len(el2['Entries']), 15)
            for i, e in enumerate(el2['Entries']):
                self.assertEqual(e['Id'], 1000 + i)
                self.assertEqual(e['Flag'], i)
            self.assertEqual(el2.getData(), wire)


if __name__ == '__main__':
    unittest.main(verbosity=1)
