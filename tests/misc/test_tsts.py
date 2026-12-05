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
# Description:
#   Tests for [MS-TSTS] Terminal Services Terminal Server Runtime Interface Protocol
#
import unittest

from impacket.dcerpc.v5 import tsts


class TSTSTests(unittest.TestCase):
    SYSTEM_SID = bytes([1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0])
    RPC_SHADOW2_ACCESS_DENIED_RESPONSE = bytes.fromhex(
        '0000abab0020000000000000010000000000bfbf05000780'
    )

    def test_binary_sid_to_string_returns_canonical_sid(self):
        self.assertEqual(tsts.binary_sid_to_string(self.SYSTEM_SID), 'S-1-5-18')

    def test_get_all_processes_info_get_sid_with_populated_pointer(self):
        resp = tsts.RpcWinStationGetAllProcessesResponse()
        resp['pResult'] = 0
        resp['pNumberOfProcesses'] = 1

        entry = tsts.TS_ALL_PROCESSES_INFO()
        entry.fields['pTsProcessInfo'].fields['Data']['UniqueProcessId'] = 123
        entry.fields['pTsProcessInfo'].fields['Data']['SessionId'] = 1
        entry['SizeOfSid'] = 12
        entry.fields['pSid'].fields['Data']['Data'] = self.SYSTEM_SID

        resp.fields['ppTsAllProcessesInfo'].fields['Data']['Data'] = [entry]
        resp['ErrorCode'] = 1

        parsed = tsts.RpcWinStationGetAllProcessesResponse(resp.getData())

        self.assertEqual(parsed['ppTsAllProcessesInfo'][0].getSid(), 'SYSTEM')

    def test_rpc_shadow2_access_denied_response_is_not_an_invitation(self):
        """An error response may contain ALLOW and a one-NUL placeholder."""
        parsed = tsts.RpcShadow2Response(self.RPC_SHADOW2_ACCESS_DENIED_RESPONSE)

        self.assertEqual(
            parsed['pePermission'],
            tsts.SHADOW_REQUEST_RESPONSE.enumItems.SHADOW_REQUEST_RESPONSE_ALLOW.value,
        )
        self.assertEqual(parsed['pszInvitation'], '\0')
        self.assertEqual(parsed['ErrorCode'], 0x80070005)
        self.assertEqual(parsed.getData(), self.RPC_SHADOW2_ACCESS_DENIED_RESPONSE)

    def test_hrpc_shadow2_keeps_rpc_error_checking_enabled(self):
        class FakeDCE:
            check_error = None

            def request(self, request, checkError=True):
                self.check_error = checkError
                response = tsts.RpcShadow2Response(
                    TSTSTests.RPC_SHADOW2_ACCESS_DENIED_RESPONSE
                )
                if checkError and response['ErrorCode']:
                    raise tsts.DCERPCSessionError(
                        error_code=response['ErrorCode'], packet=response
                    )
                return response

        dce = FakeDCE()
        with self.assertRaisesRegex(tsts.DCERPCSessionError, 'ERROR_ACCESS_DENIED'):
            tsts.hRpcShadow2(
                dce,
                2,
                tsts.SHADOW_CONTROL_REQUEST.enumItems.SHADOW_CONTROL_REQUEST_TAKECONTROL,
                tsts.SHADOW_PERMISSION_REQUEST.enumItems.SHADOW_PERMISSION_REQUEST_SILENT,
                8192,
            )

        self.assertIs(dce.check_error, True)


if __name__ == '__main__':
    unittest.main(verbosity=1)
