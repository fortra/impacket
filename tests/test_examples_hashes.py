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


class NumericArgsSweepTests(unittest.TestCase):
    """Remaining free-form numeric options rejected by argparse.

    Pre-fix these converted with int() deep in the flow and crashed with
    ValueError (or a cryptic line from the generic handler):
    esentutl -page, ticketer -duration, netview -delay/-max-connections,
    mssqlinstance -timeout, wmipersist -timer, services change
    -service_type/-start_type.
    """

    CASES = [
        ('esentutl.py', ['info', '-page', 'abc', 'dummy.ese']),
        ('ticketer.py', ['-nthash', NTHASH, '-domain-sid', 'S-1-5-21-1-2-3',
                         '-domain', 'corp.local', '-duration', 'abc', 'baduser']),
        ('netview.py', ['10.0.0.1', '-delay', 'abc']),
        ('netview.py', ['10.0.0.1', '-max-connections', 'abc']),
        ('mssqlinstance.py', ['10.0.0.1', '-timeout', 'abc']),
        ('wmipersist.py', ['10.0.0.1', 'install', '-timer', 'abc']),
        ('services.py', ['corp/alice:pw@10.0.0.1', 'change', '-name', 'svc', '-service_type', 'abc']),
        ('services.py', ['corp/alice:pw@10.0.0.1', 'change', '-name', 'svc', '-start_type', 'abc']),
    ]

    def test_numeric_args_rejected_by_argparse(self):
        import subprocess
        examples = os.path.join(os.path.dirname(__file__), '..', 'examples')
        for script, argv in self.CASES:
            with self.subTest(script=script, argv=argv):
                proc = subprocess.run([sys.executable, os.path.join(examples, script), *argv],
                                      capture_output=True, text=True, cwd=examples)
                output = proc.stderr + proc.stdout
                self.assertEqual(proc.returncode, 2, output)
                self.assertIn('invalid int value', output)
                self.assertNotIn('Traceback', output)
        try:
            os.unlink(os.path.join(examples, 'baduser.ccache'))
        except OSError:
            pass


class PortParsingTests(unittest.TestCase):
    """-port must be rejected by argparse, not crash with ValueError.

    Pre-fix: checkMSSQLStatus.py and mqtt_check.py printed a cryptic
    '[-] invalid literal for int()' via their generic exception handler,
    and mssqlclient.py dumped a full ValueError traceback. All three now
    fail at argument parsing with 'invalid int value' and exit code 2.
    """

    CASES = [
        ('checkMSSQLStatus.py', ['corp.local/alice@10.0.0.1', '-port', 'abc', '-no-pass']),
        ('mssqlclient.py', ['corp.local/alice@10.0.0.1', '-port', 'abc', '-no-pass']),
        ('mqtt_check.py', ['10.0.0.1', '-port', 'abc']),
    ]

    def test_port_rejected_by_argparse(self):
        import subprocess
        examples = os.path.join(os.path.dirname(__file__), '..', 'examples')
        for script, argv in self.CASES:
            with self.subTest(script=script):
                proc = subprocess.run([sys.executable, os.path.join(examples, script), *argv],
                                      capture_output=True, text=True, cwd=examples)
                output = proc.stderr + proc.stdout
                self.assertEqual(proc.returncode, 2, output)
                self.assertIn('invalid int value', output)
                self.assertNotIn('Traceback', output)


class TicketerCliTests(unittest.TestCase):
    """ticketer.py argument validation (CLI level, fail-first verified).

    Pre-fix output for these inputs was a bare unpack/int traceback line:
      -spn cifs          -> 'list index out of range'
      -groups ''         -> "invalid literal for int() with base 10: ''"
      -user-id abc       -> "invalid literal for int() with base 10: 'abc'"
    """

    BASE = ['-nthash', NTHASH, '-domain-sid', 'S-1-5-21-1-2-3',
            '-domain', 'corp.local']

    def _run(self, extra):
        import subprocess
        examples = os.path.join(os.path.dirname(__file__), '..', 'examples')
        proc = subprocess.run(
            [sys.executable, os.path.join(examples, 'ticketer.py'),
             *self.BASE, *extra, 'baduser'],
            capture_output=True, text=True, cwd=examples)
        for artifact in ('baduser.ccache',):
            try:
                os.unlink(os.path.join(examples, artifact))
            except OSError:
                pass
        return proc

    def test_spn_without_slash_clear_error(self):
        proc = self._run(['-spn', 'cifs'])
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn('service/server', proc.stderr + proc.stdout)

    def test_groups_non_numeric_clear_error(self):
        proc = self._run(['-groups', 'abc'])
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn('group ids', proc.stderr + proc.stdout)

    def test_user_id_non_numeric_clear_error(self):
        proc = self._run(['-user-id', 'abc'])
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn('user id', proc.stderr + proc.stdout)

    def test_empty_groups_defaults_and_mints_ticket(self):
        proc = self._run(['-groups', ''])
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)

    def test_default_invocation_still_works(self):
        proc = self._run([])
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)


class ExecToolsSweepTests(unittest.TestCase):
    """Every example script normalizes -hashes through parse_hashes."""

    EXAMPLES = [
        'GetADComputers.py', 'GetADUsers.py', 'GetLAPSPassword.py',
        'GetUserSPNs.py', 'addcomputer.py', 'atexec.py', 'attrib.py',
        'badsuccessor.py', 'dcomexec.py', 'dpapi.py', 'dpapidump.py',
        'exchanger.py', 'filetime.py', 'findDelegation.py', 'getST.py',
        'getTGT.py', 'goldenPac.py', 'keylistattack.py', 'lookupsid.py',
        'machine_role.py', 'mimikatz.py', 'net.py', 'netview.py',
        'psexec.py', 'raiseChild.py', 'rdp_check.py', 'reg.py',
        'regsecrets.py', 'rpcdump.py', 'rpcmap.py', 'sambaPipe.py',
        'samrdump.py', 'services.py', 'smbclient.py', 'smbexec.py',
        'smbserver.py', 'ticketer.py', 'tstool.py', 'wmiexec.py',
        'wmipersist.py', 'wmiquery.py',
    ]

    def _examples_dir(self):
        return os.path.join(os.path.dirname(__file__), '..', 'examples')

    def test_no_raw_hash_split_remains(self):
        for fname in self.EXAMPLES:
            with open(os.path.join(self._examples_dir(), fname)) as f:
                self.assertNotIn("hashes.split(':')", f.read(), fname)

    def test_all_use_parse_hashes(self):
        for fname in self.EXAMPLES:
            with open(os.path.join(self._examples_dir(), fname)) as f:
                self.assertIn('parse_hashes(', f.read(), fname)

    def test_psexec_bare_nthash(self):
        from psexec import PSEXEC
        obj = PSEXEC('', None, None, None, hashes=NTHASH)
        self.assertEqual(obj._PSEXEC__lmhash, EMPTY_LM_HASH)
        self.assertEqual(obj._PSEXEC__nthash, NTHASH)

    def test_wmiexec_bare_nthash(self):
        from wmiexec import WMIEXEC
        obj = WMIEXEC(hashes=NTHASH)
        self.assertEqual(obj._WMIEXEC__lmhash, EMPTY_LM_HASH)
        self.assertEqual(obj._WMIEXEC__nthash, NTHASH)


if __name__ == '__main__':
    unittest.main()
