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

import base64
import io
import sys
import unittest
import xml.etree.ElementTree as ET

from impacket.examples.ntlmrelayx.attacks.winrmattack import WinRMShell


class FakeResponse:
    def __init__(self, body):
        self._body = body.encode()

    def read(self):
        return self._body


class FakeTcpShell:
    def __init__(self):
        self.stdin = sys.stdin
        self.stdout = io.StringIO()


class FakeClient:
    """Captures every outgoing request body; returns scripted responses for the
    shell-creation / Command / Receive round trip WinRMShell performs."""

    def __init__(self):
        self.sent_bodies = []
        self._step = 0

    def request(self, method, path, headers=None, body=None):
        self.sent_bodies.append(body)
        self._step += 1

    def getresponse(self):
        if self._step == 1:
            return FakeResponse('<w:Selector Name="ShellId">FAKE-SHELL-ID</w:Selector>')
        elif self._step == 2:
            return FakeResponse('<rsp:CommandId>FAKE-CMD-ID</rsp:CommandId>')
        else:
            out = base64.b64encode(b"irrelevant").decode()
            return FakeResponse(f'<rsp:Stream Name="stdout">{out}</rsp:Stream>')


class WinRMShellCommandEscapingTests(unittest.TestCase):
    def send_command(self, command):
        real_stdout = sys.stdout
        client = FakeClient()
        tcp_shell = FakeTcpShell()
        shell = WinRMShell(tcp_shell, client)  # reassigns sys.stdout internally
        shell.onecmd(command)
        sys.stdout = real_stdout
        # sent_bodies[0] is the shell-creation request, [1] is the Command request
        return client.sent_bodies[1]

    def test_safe_command_produces_well_formed_xml(self):
        body = self.send_command("whoami").strip()
        ET.fromstring(body)  # must not raise

    def test_command_with_xml_metacharacters_is_escaped(self):
        # A quoted path plus a shell '&' is an extremely common command
        # shape (e.g. `dir "C:\Program Files" & echo done`). Before the fix
        # this was interpolated into <rsp:Command> verbatim, producing
        # invalid XML that the target's WinRM endpoint would reject.
        command = 'dir "C:\\Program Files" & echo done'
        body = self.send_command(command).strip()
        root = ET.fromstring(body)  # must not raise ET.ParseError
        ns = {
            "rsp": "http://schemas.microsoft.com/wbem/wsman/1/windows/shell",
        }
        command_element = root.find(".//rsp:Command", ns)
        self.assertEqual(command_element.text, command)

    def test_command_with_angle_brackets_is_escaped(self):
        command = "echo 1 > out.txt 2<&1"
        body = self.send_command(command).strip()
        ET.fromstring(body)  # must not raise


if __name__ == "__main__":
    unittest.main(verbosity=1)
