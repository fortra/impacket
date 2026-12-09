# Impacket - Collection of Python classes for working with network protocols.
#
# Copyright Fortra, LLC and its affiliated companies
#
# This software is provided under a slightly modified version
# of the Apache Software License. See the accompanying LICENSE file
# for more information.
#
"""Regression tests for NTLM-hash argument parsing in the example scripts.

Verified against the pre-fix code:

1. ``impacket.examples.utils.parse_identity`` crashed with
   ``ValueError: not enough values to unpack`` when ``-hashes`` carried a
   bare 32-hex NTHASH (no colon), and with ``too many values to unpack``
   on multi-colon values. A bare NTHASH is the natural way people paste
   a hash; it is now padded with the empty LM hash, and multi-colon
   input raises a clear "expected LMHASH:NTHASH" error.

2. ``examples/GetNPUsers.py`` (GetUserNoPreAuth), ``examples/getPac.py``
   (S4U2SELF) and ``examples/secretsdump.py`` (DumpSecrets) each
   re-split the raw ``-hashes`` string in their constructors, crashing
   on a bare NTHASH even after parse_identity was fixed. They now share
   the same ``parse_hashes`` normalization.
"""
import os
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'examples'))

from impacket.examples.utils import EMPTY_LM_HASH, parse_hashes, parse_identity

NTHASH = '8846F7EAEE8FB117AD06BDD830B7586C'
LMHASH = 'AAD3B435B51404EEAAD3B435B51404EE'


class ParseHashesTests(unittest.TestCase):
    def test_bare_nthash_pads_lm(self):
        self.assertEqual(parse_hashes(NTHASH), (EMPTY_LM_HASH, NTHASH))

    def test_lm_nt_pair_unchanged(self):
        self.assertEqual(parse_hashes(f'{LMHASH}:{NTHASH}'), (LMHASH, NTHASH))

    def test_empty_lm_padded(self):
        self.assertEqual(parse_hashes(f':{NTHASH}'), (EMPTY_LM_HASH, NTHASH))

    def test_multi_colon_raises_clear_error(self):
        with self.assertRaises(ValueError) as ctx:
            parse_hashes('aa:bb:cc')
        self.assertIn('LMHASH:NTHASH', str(ctx.exception))

    def test_none(self):
        self.assertEqual(parse_hashes(None), ('', ''))

    def test_parse_identity_bare_nthash(self):
        domain, username, password, lmhash, nthash, k = parse_identity(
            'CORP/alice', hashes=NTHASH, no_pass=True)
        self.assertEqual((lmhash, nthash), (EMPTY_LM_HASH, NTHASH))

    def test_parse_identity_multi_colon_clear_error(self):
        with self.assertRaises(ValueError) as ctx:
            parse_identity('CORP/alice', hashes='aa:bb:cc', no_pass=True)
        self.assertIn('LMHASH:NTHASH', str(ctx.exception))


class GetNPUsersTests(unittest.TestCase):
    def _options(self, hashes):
        return SimpleNamespace(
            no_pass=True, outputfile=None, format='hashcat', usersfile=None,
            aesKey=None, k=False, request=False, dc_ip=None, dc_host=None,
            ldaps=False, hashes=hashes)

    def test_bare_nthash(self):
        from GetNPUsers import GetUserNoPreAuth
        obj = GetUserNoPreAuth('alice', '', 'CORP', self._options(NTHASH))
        self.assertEqual(obj._GetUserNoPreAuth__lmhash, EMPTY_LM_HASH)
        self.assertEqual(obj._GetUserNoPreAuth__nthash, NTHASH)

    def test_lm_nt_pair(self):
        from GetNPUsers import GetUserNoPreAuth
        obj = GetUserNoPreAuth('alice', '', 'CORP', self._options(f'{LMHASH}:{NTHASH}'))
        self.assertEqual(obj._GetUserNoPreAuth__lmhash, LMHASH)
        self.assertEqual(obj._GetUserNoPreAuth__nthash, NTHASH)


class GetPacTests(unittest.TestCase):
    def test_bare_nthash(self):
        from getPac import S4U2SELF
        obj = S4U2SELF('bob', 'alice', '', 'CORP', NTHASH)
        self.assertEqual(obj._S4U2SELF__lmhash, EMPTY_LM_HASH)
        self.assertEqual(obj._S4U2SELF__nthash, NTHASH)

    def test_lm_nt_pair(self):
        from getPac import S4U2SELF
        obj = S4U2SELF('bob', 'alice', '', 'CORP', f'{LMHASH}:{NTHASH}')
        self.assertEqual(obj._S4U2SELF__lmhash, LMHASH)
        self.assertEqual(obj._S4U2SELF__nthash, NTHASH)


class SecretsDumpTests(unittest.TestCase):
    def _options(self, hashes):
        attrs = dict(
            use_vss=False, use_keylist=False, target_ip=None, dc_ip=None,
            use_remoteSSWMI=False, use_remoteSSWMI_NTDS=False,
            remoteSSWMI_remote_volume=False, remoteSSWMI_local_path=None,
            aesKey=None, bootkey=None, history=False, just_dc=False,
            just_dc_ntlm=False, just_dc_user=None, just_trust_keys=False,
            k=False, ldapfilter=None, ldaps=False, ntds=None, outputfile=None,
            pwd_last_set=False, resumefile=None, rodcKey=None, rodcNo=None,
            sam=False, security=False, skip_sam=False, skip_security=False,
            skip_user=False, system=False, trust_keys=False, user_status=False,
            hashes=hashes)
        return SimpleNamespace(**attrs)

    def test_bare_nthash(self):
        from secretsdump import DumpSecrets
        obj = DumpSecrets('CORP/alice@dc01', 'alice', '', 'CORP', self._options(NTHASH))
        self.assertEqual(obj._DumpSecrets__lmhash, EMPTY_LM_HASH)
        self.assertEqual(obj._DumpSecrets__nthash, NTHASH)

    def test_lm_nt_pair(self):
        from secretsdump import DumpSecrets
        obj = DumpSecrets('CORP/alice@dc01', 'alice', '', 'CORP', self._options(f'{LMHASH}:{NTHASH}'))
        self.assertEqual(obj._DumpSecrets__lmhash, LMHASH)
        self.assertEqual(obj._DumpSecrets__nthash, NTHASH)


if __name__ == '__main__':
    unittest.main()
