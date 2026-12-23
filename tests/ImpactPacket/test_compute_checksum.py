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
import array
import random
import unittest

from impacket.ImpactDecoder import EthDecoder
from impacket.ImpactPacket import Data, Ethernet, IP, PacketBuffer, TCP, UDP


def reference_checksum(data):
    total = 0
    data = list(data)
    for i in range(0, len(data) - 1, 2):
        total += data[i] * 256 + data[i + 1]
    if len(data) % 2:
        total += data[-1] * 256
    total = (total >> 16) + (total & 0xFFFF)
    total += (total >> 16)
    return ~total & 0xFFFF


class TestComputeChecksum(unittest.TestCase):

    def setUp(self):
        self.pb = PacketBuffer()
        rnd = random.Random(1234)
        self.samples = [b'', b'\x01', b'\x12\x34', b'\x12\x34\x56', b'\xab' * 20,
                        b'\x00' * 64, b'\xff' * 64, b'\xff' * 65, b'\xff' * 70000,
                        bytes(rnd.getrandbits(8) for _ in range(1536)),
                        bytes(rnd.getrandbits(8) for _ in range(1537))]

    def test_buffer_types(self):
        for raw in self.samples:
            expected = reference_checksum(raw)
            for value in (array.array('B', raw), raw, bytearray(raw), memoryview(raw), list(raw)):
                self.assertEqual(self.pb.compute_checksum(value), expected, (type(value), len(raw)))

    def test_non_contiguous_memoryview(self):
        raw = bytes(range(200))
        self.assertEqual(self.pb.compute_checksum(memoryview(raw)[::2]), reference_checksum(raw[::2]))

    def _eth_ip(self, l4, payload):
        l4.contains(Data(payload))
        ip = IP()
        ip.set_ip_src('192.168.1.10')
        ip.set_ip_dst('10.0.0.1')
        ip.contains(l4)
        eth = Ethernet()
        eth.contains(ip)
        return eth

    def _roundtrip(self, eth, l4_class):
        raw = eth.get_packet()
        ip = EthDecoder().decode(raw).child()
        l4 = ip.child()
        self.assertIsInstance(l4, l4_class)
        self.assertEqual(reference_checksum(ip.get_bytes()[:ip.get_header_size()]), 0)
        pseudo = ip.get_bytes()[12:20].tobytes() + bytes([0, ip.get_ip_p()]) + \
            len(l4.get_packet()).to_bytes(2, 'big')
        self.assertEqual(reference_checksum(pseudo + l4.get_packet()), 0)
        self.assertEqual(eth.get_packet(), raw)

    def test_tcp_roundtrip(self):
        tcp = TCP()
        tcp.set_th_sport(12345)
        tcp.set_th_dport(80)
        tcp.set_th_seq(0x11223344)
        tcp.set_SYN()
        self._roundtrip(self._eth_ip(tcp, b'A' * 1401), TCP)

    def test_udp_roundtrip(self):
        udp = UDP()
        udp.set_uh_sport(5353)
        udp.set_uh_dport(53)
        self._roundtrip(self._eth_ip(udp, bytes(range(256)) * 3 + b'x'), UDP)


if __name__ == '__main__':
    unittest.main(verbosity=1)
