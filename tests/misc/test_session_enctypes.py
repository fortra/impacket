# Impacket - Collection of Python classes for working with network protocols.
#
# Copyright Fortra, LLC and its affiliated companies
# All rights reserved.
#
# This software is provided under a slightly modified version
# of the Apache Software License. See the accompanying LICENSE file
# for more information.

import datetime
import runpy
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest
from pyasn1.codec.der import decoder, encoder

from impacket.examples.utils import SESSION_KEY_ENCTYPES
from impacket.krb5 import constants
from impacket.krb5.asn1 import AS_REQ, AS_REP, TGS_REQ, TGS_REP, EncASRepPart, EncTGSRepPart, \
    ETYPE_INFO2, METHOD_DATA, KRB_ERROR, EncryptedData, PA_ENC_TS_ENC, seq_set
from impacket.krb5.ccache import CCache
from impacket.krb5.crypto import Key, _enctype_table
from impacket.krb5.kerberosv5 import getKerberosTGT, getKerberosTGS, KerberosError, DEFAULT_TGS_ENCTYPES
from impacket.krb5.types import Principal, KerberosTime
from impacket.ntlm import compute_nthash


AES128 = constants.EncryptionTypes.aes128_cts_hmac_sha1_96.value
AES256 = constants.EncryptionTypes.aes256_cts_hmac_sha1_96.value
RC4 = constants.EncryptionTypes.rc4_hmac.value
ENCTYPES = (AES256, AES128, RC4)
REALM = 'EXAMPLE.COM'
USER = Principal('user', type=constants.PrincipalNameType.NT_PRINCIPAL.value)
PASSWORD = 'synthetic-test-password'
SALT = REALM + 'user'
ROOT = Path(__file__).resolve().parents[2]


def make_key(enctype):
    return Key(enctype, b'\x11' * _enctype_table[enctype].keysize)


def reply(reply_key, session_enctype, service='krbtgt/EXAMPLE.COM', as_reply=True, salt=True, params=None):
    message = AS_REP() if as_reply else TGS_REP()
    part = EncASRepPart() if as_reply else EncTGSRepPart()
    part['key']['keytype'] = session_enctype
    part['key']['keyvalue'] = make_key(session_enctype).contents
    part['last-req'][0]['lr-type'] = 0
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    part['last-req'][0]['lr-value'] = KerberosTime.to_asn1(now)
    part['nonce'] = 1
    part['flags'] = constants.encodeFlags([constants.TicketFlags.forwardable.value])
    for field in ['authtime', 'starttime', 'endtime', 'renew-till']:
        part[field] = KerberosTime.to_asn1(now)
    part['srealm'] = REALM
    seq_set(part, 'sname', Principal(service, type=constants.PrincipalNameType.NT_SRV_INST.value).components_to_asn1)
    message['pvno'] = 5
    message['msg-type'] = (constants.ApplicationTagNumbers.AS_REP.value if as_reply else
                           constants.ApplicationTagNumbers.TGS_REP.value)
    message['crealm'] = REALM
    seq_set(message, 'cname', USER.components_to_asn1)
    message['ticket']['tkt-vno'] = 5
    message['ticket']['realm'] = REALM
    seq_set(message['ticket'], 'sname', Principal(service, type=constants.PrincipalNameType.NT_SRV_INST.value).components_to_asn1)
    # Deliberately distinct from the reply and session key enctypes.
    message['ticket']['enc-part']['etype'] = AES256
    message['ticket']['enc-part']['cipher'] = b'opaque-ticket'
    message['enc-part']['etype'] = reply_key.enctype
    message['enc-part']['cipher'] = _enctype_table[reply_key.enctype].encrypt(
        reply_key, 3 if as_reply else 8, encoder.encode(part), None)
    if as_reply and salt:
        info = etype_info((reply_key.enctype,), SALT if salt is True else salt, params)
        message['padata'][0]['padata-type'] = constants.PreAuthenticationDataTypes.PA_ETYPE_INFO2.value
        message['padata'][0]['padata-value'] = encoder.encode(info)
    return encoder.encode(message)


def etype_info(enctypes, salt=SALT, params=None):
    info = ETYPE_INFO2()
    for i, enctype in enumerate(enctypes):
        info[i]['etype'] = enctype
        if salt is not None:
            info[i]['salt'] = salt
        if params is not None:
            info[i]['s2kparams'] = params
    return info


def preauth(enctypes, salt=SALT, params=None):
    methods = METHOD_DATA()
    methods[0]['padata-type'] = constants.PreAuthenticationDataTypes.PA_ETYPE_INFO2.value
    methods[0]['padata-value'] = encoder.encode(etype_info(enctypes, salt, params))
    error = KRB_ERROR()
    error['pvno'] = 5
    error['msg-type'] = constants.ApplicationTagNumbers.KRB_ERROR.value
    error['stime'] = KerberosTime.to_asn1(datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc))
    error['susec'] = 0
    error['error-code'] = constants.ErrorCodes.KDC_ERR_PREAUTH_REQUIRED.value
    error['realm'] = REALM
    seq_set(error, 'sname', Principal('krbtgt/' + REALM, type=constants.PrincipalNameType.NT_SRV_INST.value).components_to_asn1)
    error['e-data'] = encoder.encode(methods)
    return encoder.encode(error)


@pytest.mark.parametrize('enctype', ENCTYPES)
@pytest.mark.parametrize('with_preauth', [False, True])
@pytest.mark.parametrize('credentials', ['password', 'key'])
def test_tgt_request_response_and_cache(enctype, with_preauth, credentials):
    key = _enctype_table[enctype].string_to_key(PASSWORD, SALT, None)
    args = {'password': PASSWORD, 'nthash': b'', 'aesKey': b''}
    if credentials == 'key':
        args['password'] = ''
        args['nthash' if enctype == RC4 else 'aesKey'] = key.contents
    encoded = reply(key, enctype)
    responses = [preauth((enctype,)), encoded] if with_preauth else [encoded]
    with mock.patch('impacket.krb5.kerberosv5.sendReceive', side_effect=responses) as send:
        tgt, cipher, old_key, session_key = getKerberosTGT(USER, domain=REALM, lmhash=b'',
                                                         etypes=(enctype,), **args)
    assert session_key.enctype == cipher.enctype == enctype
    assert old_key.contents == key.contents
    for call in send.call_args_list:
        request = decoder.decode(call.args[0], asn1Spec=AS_REQ())[0]
        assert tuple(map(int, request['req-body']['etype'])) == (enctype,)
    if with_preauth:
        timestamp = decoder.decode(request['padata'][0]['padata-value'], asn1Spec=EncryptedData())[0]
        plaintext = _enctype_table[enctype].decrypt(key, 1, timestamp['cipher'])
        assert decoder.decode(plaintext, asn1Spec=PA_ENC_TS_ENC())[0]['patimestamp'].hasValue()
    cache = CCache()
    cache.fromTGT(tgt, old_key, session_key)
    restored = CCache(cache.getData())
    assert restored.credentials[0]['key']['keytype'] == enctype
    assert restored.credentials[0]['key']['keyvalue'] == session_key.contents


@pytest.mark.parametrize('with_preauth', [False, True])
@pytest.mark.parametrize('reply_enctype', [AES128, AES256])
def test_aes_selection_preserves_order_and_uses_actual_reply_key(with_preauth, reply_enctype):
    key = _enctype_table[reply_enctype].string_to_key(PASSWORD, SALT, None)
    responses = [reply(key, AES128)]
    if with_preauth:
        responses.insert(0, preauth((AES256, AES128)))
    with mock.patch('impacket.krb5.kerberosv5.sendReceive', side_effect=responses) as send:
        result = getKerberosTGT(USER, PASSWORD, REALM, b'', b'', etypes=(AES256, AES128))
    assert result[2].enctype == reply_enctype
    assert result[3].enctype == AES128
    for call in send.call_args_list:
        req = decoder.decode(call.args[0], asn1Spec=AS_REQ())[0]
        assert tuple(map(int, req['req-body']['etype'])) == (AES256, AES128)


@pytest.mark.parametrize('with_preauth', [False, True])
def test_tgt_rejects_unrequested_session_key(with_preauth):
    key = _enctype_table[AES256].string_to_key(PASSWORD, SALT, None)
    responses = [reply(key, RC4)]
    if with_preauth:
        responses.insert(0, preauth((AES256,)))
    with mock.patch('impacket.krb5.kerberosv5.sendReceive', side_effect=responses):
        with pytest.raises(ValueError, match='session key enctype'):
            getKerberosTGT(USER, PASSWORD, REALM, b'', b'', etypes=(AES256,))


@pytest.mark.parametrize('stage', ['initial', 'preauth', 'salt'])
def test_explicit_tgt_never_falls_back(stage):
    error = KerberosError(constants.ErrorCodes.KDC_ERR_ETYPE_NOSUPP.value)
    responses = [error] if stage == 'initial' else [preauth((RC4,) if stage == 'salt' else (AES256,)), error]
    with mock.patch('impacket.krb5.kerberosv5.sendReceive', side_effect=responses) as send:
        with pytest.raises((ValueError, KerberosError)):
            getKerberosTGT(USER, PASSWORD, REALM, b'', b'', etypes=(AES256,))
    assert send.call_count == (2 if stage == 'preauth' else 1)
    for call in send.call_args_list:
        req = decoder.decode(call.args[0], asn1Spec=AS_REQ())[0]
        assert tuple(map(int, req['req-body']['etype'])) == (AES256,)


@pytest.mark.parametrize('nthash,aes_key,etypes', [
    (b'\x11' * 16, b'', (AES128, AES256)),
    (b'', b'\x11' * 16, (AES256,)),
    (b'', b'\x11' * 32, (AES128,)),
    (b'', b'\x11' * 32, (RC4,)),
])
def test_incompatible_credentials_fail_before_network(nthash, aes_key, etypes):
    with mock.patch('impacket.krb5.kerberosv5.sendReceive') as send:
        with pytest.raises(ValueError, match='authentication key'):
            getKerberosTGT(USER, '', REALM, b'', nthash, aes_key, etypes=etypes)
    send.assert_not_called()


@pytest.mark.parametrize('stage', ['initial', 'preauth', 'salt'])
def test_auto_retains_rc4_fallback(stage):
    key = Key(RC4, compute_nthash(PASSWORD))
    error = KerberosError(constants.ErrorCodes.KDC_ERR_ETYPE_NOSUPP.value)
    responses = {'initial': [error, reply(key, RC4)],
                 'preauth': [preauth((AES256,)), error, reply(key, RC4)],
                 'salt': [preauth((RC4,)), reply(key, RC4)]}[stage]
    with mock.patch('impacket.krb5.kerberosv5.sendReceive', side_effect=responses) as send:
        result = getKerberosTGT(USER, PASSWORD, REALM, b'', b'')
    assert len(result) == 4
    assert result[3].enctype == RC4
    assert tuple(map(int, decoder.decode(send.call_args_list[-1].args[0], asn1Spec=AS_REQ())[0]['req-body']['etype'])) == (RC4,)


@pytest.mark.parametrize('salt,params', [(None, None), (SALT, b'\x00\x00\x00\x02')])
def test_explicit_password_uses_default_salt_and_s2kparams(salt, params):
    key = _enctype_table[AES128].string_to_key(PASSWORD, SALT, params)
    with mock.patch('impacket.krb5.kerberosv5.sendReceive', side_effect=[preauth((AES128,), salt, params), reply(key, AES128, params=params)]):
        assert getKerberosTGT(USER, PASSWORD, REALM, b'', b'', etypes=(AES128,))[3].enctype == AES128


def test_no_preauth_default_salt():
    key = _enctype_table[AES128].string_to_key(PASSWORD, SALT, None)
    with mock.patch('impacket.krb5.kerberosv5.sendReceive', return_value=reply(key, AES128, salt=False)):
        assert getKerberosTGT(USER, PASSWORD, REALM, b'', b'', etypes=(AES128,))[3].enctype == AES128


@pytest.mark.parametrize('enctype', ENCTYPES)
@pytest.mark.parametrize('renew', [False, True])
def test_tgs_independent_session_key_and_cache(enctype, renew):
    key = make_key(RC4)
    encoded = reply(key, enctype, 'cifs/server', as_reply=False)
    with mock.patch('impacket.krb5.kerberosv5.sendReceive', return_value=encoded) as send:
        result = getKerberosTGS(Principal('cifs/server', type=constants.PrincipalNameType.NT_SRV_INST.value), REALM, None, reply(key, RC4),
                                _enctype_table[RC4], key, renew, (enctype,))
    request = decoder.decode(send.call_args.args[0], asn1Spec=TGS_REQ())[0]
    assert tuple(map(int, request['req-body']['etype'])) == (enctype,)
    assert bool(request['req-body']['kdc-options'][constants.KDCOptions.renew.value]) == renew
    assert result[1].enctype == result[3].enctype == enctype
    cache = CCache()
    cache.fromTGS(result[0], result[2], result[3])
    assert CCache(cache.getData()).credentials[0]['key']['keytype'] == enctype


def test_tgs_referral_preserves_constraint_but_allows_different_intermediate_key():
    key = make_key(RC4)
    intermediate = make_key(AES128)
    responses = [reply(key, AES128, 'krbtgt/OTHER.COM', as_reply=False),
                 reply(intermediate, AES256, 'cifs/server', as_reply=False)]
    with mock.patch('impacket.krb5.kerberosv5.sendReceive', side_effect=responses) as send:
        result = getKerberosTGS(Principal('cifs/server', type=constants.PrincipalNameType.NT_SRV_INST.value), REALM, None, reply(key, RC4),
                                _enctype_table[RC4], key, etypes=(AES256,))
    assert result[3].enctype == AES256
    assert send.call_count == 2
    for call in send.call_args_list:
        assert tuple(map(int, decoder.decode(call.args[0], asn1Spec=TGS_REQ())[0]['req-body']['etype'])) == (AES256,)


def test_tgs_rejects_unrequested_final_key():
    key = make_key(RC4)
    with mock.patch('impacket.krb5.kerberosv5.sendReceive', return_value=reply(key, RC4, 'cifs/server', as_reply=False)):
        with pytest.raises(ValueError, match='session key enctype'):
            getKerberosTGS(Principal('cifs/server', type=constants.PrincipalNameType.NT_SRV_INST.value), REALM, None, reply(key, RC4),
                           _enctype_table[RC4], key, etypes=(AES256,))


@pytest.mark.parametrize('script', ['getTGT.py', 'getST.py'])
def test_cli_help_and_invalid_choice(script):
    command = [sys.executable, str(ROOT / 'examples' / script)]
    help_result = subprocess.run(command + ['-h'], capture_output=True, text=True)
    assert help_result.returncode == 0
    assert '-session-etype {auto,aes,aes128,aes256,rc4}' in help_result.stdout
    invalid = subprocess.run(command + ['-session-etype', 'invalid', 'EXAMPLE.COM/user'], capture_output=True, text=True)
    assert invalid.returncode == 2
    assert 'invalid choice' in invalid.stderr


def st_options(selection='auto', **kwargs):
    options = dict(aesKey=None, dc_ip=None, force_forwardable=False, additional_ticket=None,
                   dmsa=False, no_s4u2proxy=False, hashes=None, altservice=None,
                   impersonate=None, renew=False, spn='cifs/server', u2u=False, tgt=None, nospn=None,
                   session_etype=selection)
    options.update(kwargs)
    return SimpleNamespace(**options)


@pytest.mark.parametrize('selection', SESSION_KEY_ENCTYPES)
def test_getst_forwards_only_to_final_tgs(selection):
    namespace = runpy.run_path(str(ROOT / 'examples/getST.py'))
    instance = namespace['GETST']('user', PASSWORD, REALM, st_options(selection))
    key = make_key(RC4)
    with mock.patch.object(CCache, 'parseFile', return_value=(REALM, 'user', None, None)), \
            mock.patch.dict(namespace['GETST'].run.__globals__, {
                'getKerberosTGT': mock.Mock(return_value=(reply(key, RC4), _enctype_table[RC4], key, key)),
                'getKerberosTGS': mock.Mock(return_value=(b'tgs', _enctype_table[RC4], key, key))}), \
            mock.patch.object(instance, 'saveTicket') as save:
        instance.run()
        globals_ = namespace['GETST'].run.__globals__
        assert 'etypes' not in globals_['getKerberosTGT'].call_args.kwargs
        assert globals_['getKerberosTGS'].call_args.kwargs['etypes'] == SESSION_KEY_ENCTYPES[selection]
        save.assert_called_once()


@pytest.mark.parametrize('selection', SESSION_KEY_ENCTYPES)
def test_gettgt_passes_selection(selection):
    namespace = runpy.run_path(str(ROOT / 'examples/getTGT.py'))
    options = SimpleNamespace(aesKey=None, dc_ip=None, service=None, hashes=None,
                              session_etype=selection, principalType=constants.PrincipalNameType.NT_PRINCIPAL)
    instance = namespace['GETTGT']('user', PASSWORD, REALM, options)
    acquire = mock.Mock(return_value=(b'tgt', None, None, None))
    with mock.patch.dict(namespace['GETTGT'].run.__globals__, {'options': options, 'getKerberosTGT': acquire}), \
            mock.patch.object(instance, 'saveTicket'):
        instance.run()
    assert acquire.call_args.kwargs['etypes'] == SESSION_KEY_ENCTYPES[selection]


@pytest.mark.parametrize('enctype', ENCTYPES)
def test_getst_save_checks_decrypted_cache_key(enctype, tmp_path):
    namespace = runpy.run_path(str(ROOT / 'examples/getST.py'))
    instance = namespace['GETST']('user', PASSWORD, REALM, st_options('aes256'))
    instance._GETST__saveFileName = str(tmp_path / 'ticket')
    key = make_key(RC4)
    encoded = reply(key, enctype, 'cifs/server', as_reply=False)
    if enctype == AES256:
        instance.saveTicket(encoded, key)
        cache = CCache.loadFile(str(next(tmp_path.glob('*.ccache'))))
        assert cache.credentials[0]['key']['keytype'] == AES256
    else:
        with pytest.raises(ValueError, match='session key enctype'):
            instance.saveTicket(encoded, key)
        assert not list(tmp_path.glob('*.ccache'))


@pytest.mark.parametrize('self_only', [False, True])
def test_s4u_requests_constrain_only_the_final_ticket(self_only):
    namespace = runpy.run_path(str(ROOT / 'examples/getST.py'))
    options = st_options('aes128', impersonate='other', no_s4u2proxy=self_only)
    instance = namespace['GETST']('user', PASSWORD, REALM, options)
    key = make_key(RC4)
    encoded = reply(key, AES256, 'user', as_reply=False)
    with mock.patch.dict(namespace['GETST'].doS4U.__globals__, {'sendReceive': mock.Mock(return_value=encoded)}) as globals_:
        instance.doS4U(reply(key, RC4), _enctype_table[RC4], key, key, b'', b'', None)
        calls = globals_['sendReceive'].call_args_list
    expected = [(AES128,)] if self_only else [DEFAULT_TGS_ENCTYPES, (AES128,)]
    assert [tuple(map(int, decoder.decode(call.args[0], asn1Spec=TGS_REQ())[0]['req-body']['etype']))
            for call in calls] == expected


def test_additional_ticket_proxy_request(tmp_path):
    namespace = runpy.run_path(str(ROOT / 'examples/getST.py'))
    instance = namespace['GETST']('user', PASSWORD, REALM, st_options('aes256', impersonate='other'))
    key = make_key(RC4)
    cache = CCache()
    cache.fromTGS(reply(key, AES128, 'user', as_reply=False), key, key)
    path = str(tmp_path / 'additional.ccache')
    cache.saveFile(path)
    send = mock.Mock(return_value=b'reply')
    with mock.patch.dict(namespace['GETST'].doS4U2ProxyWithAdditionalTicket.__globals__, {'sendReceive': send}):
        instance.doS4U2ProxyWithAdditionalTicket(reply(key, RC4), _enctype_table[RC4], key, key, b'', b'', None, path)
    request = decoder.decode(send.call_args.args[0], asn1Spec=TGS_REQ())[0]
    assert tuple(map(int, request['req-body']['etype'])) == (AES256,)
    assert len(request['req-body']['additional-tickets']) == 1


@pytest.mark.parametrize('script', ['getTGT.py', 'getST.py'])
@pytest.mark.parametrize('selection', [None] + list(SESSION_KEY_ENCTYPES))
def test_cli_parses_and_forwards_selection(script, selection):
    key = make_key(RC4)
    command = [script, '-no-pass', REALM + '/user']
    if script == 'getST.py':
        command += ['-spn', 'cifs/server']
    if selection is not None:
        command += ['-session-etype', selection]
    expected = SESSION_KEY_ENCTYPES[selection or 'auto']
    result_type = expected[0] if expected else RC4
    tgt_result = (reply(key, result_type), _enctype_table[result_type], key, make_key(result_type))
    tgs_result = (reply(key, result_type, 'cifs/server', as_reply=False), _enctype_table[result_type], key, make_key(result_type))
    with mock.patch.object(sys, 'argv', command), \
            mock.patch('impacket.krb5.kerberosv5.getKerberosTGT', return_value=tgt_result) as tgt, \
            mock.patch('impacket.krb5.kerberosv5.getKerberosTGS', return_value=tgs_result) as tgs, \
            mock.patch.object(CCache, 'parseFile', return_value=(REALM, 'user', None, None)), \
            mock.patch.object(CCache, 'saveFile') as save:
        runpy.run_path(str(ROOT / 'examples' / script), run_name='__main__')
    if script == 'getTGT.py':
        assert tgt.call_args.kwargs['etypes'] == expected
    else:
        assert tgs.call_args.kwargs['etypes'] == expected
        assert 'etypes' not in tgt.call_args.kwargs
    save.assert_called_once()


@pytest.mark.parametrize('selection', [None, (AES256,), (AES128,), (RC4,)])
@pytest.mark.parametrize('returned', ENCTYPES)
def test_pkinit_reuses_existing_enctype_api_and_checks_result(selection, returned):
    key = make_key(returned)
    result = (b'tgt', _enctype_table[returned], key, key)
    with mock.patch('impacket.krb5.pkinit.getKerberosTGTPKINIT', return_value=result) as pkinit:
        if selection is not None and returned not in selection:
            with pytest.raises(ValueError, match='session key enctype'):
                getKerberosTGT(USER, '', REALM, b'', b'', certificate=object(), etypes=selection)
        else:
            assert getKerberosTGT(USER, '', REALM, b'', b'', certificate=object(), etypes=selection) == result
    assert pkinit.call_args.kwargs['supportedCiphers'] == selection


@pytest.mark.parametrize('with_preauth', [False, True])
def test_combined_hash_and_aes_key_can_use_the_matching_key(with_preauth):
    key = make_key(AES128)
    responses = [reply(key, AES128)]
    if with_preauth:
        responses.insert(0, preauth((AES128,)))
    with mock.patch('impacket.krb5.kerberosv5.sendReceive', side_effect=responses):
        result = getKerberosTGT(USER, '', REALM, b'', make_key(RC4).contents, key.contents, etypes=(AES128,))
    assert result[3].enctype == AES128


@pytest.mark.parametrize('etypes', [(), (9999,)])
def test_invalid_as_enctypes_fail_locally(etypes):
    with mock.patch('impacket.krb5.kerberosv5.sendReceive') as send:
        with pytest.raises(ValueError):
            getKerberosTGT(USER, PASSWORD, REALM, b'', b'', etypes=etypes)
    send.assert_not_called()


def test_explicit_as_does_not_return_an_undecrypted_roast_result():
    key = make_key(AES128)
    with mock.patch('impacket.krb5.kerberosv5.sendReceive', return_value=reply(key, AES128)):
        with pytest.raises(Exception, match='failed to decrypt session key'):
            getKerberosTGT(USER, 'wrong-password', REALM, b'', b'', kerberoast_no_preauth=True, etypes=(AES128,))


def test_aes_key_is_never_reinterpreted_as_an_rc4_reply_key():
    key = make_key(AES128)
    rc4_key = Key(RC4, key.contents)
    with mock.patch('impacket.krb5.kerberosv5.sendReceive', side_effect=[
            preauth((AES128, RC4)), reply(rc4_key, RC4)]):
        with pytest.raises(ValueError, match='cannot decrypt'):
            getKerberosTGT(USER, '', REALM, b'', b'', key.contents, etypes=(AES128, RC4))


def test_getst_cached_tgt_does_not_constrain_final_st():
    namespace = runpy.run_path(str(ROOT / 'examples/getST.py'))
    instance = namespace['GETST']('user', PASSWORD, REALM, st_options('aes256'))
    key = make_key(RC4)
    cache = CCache()
    cache.fromTGT(reply(key, RC4), key, key)
    cached = cache.credentials[0].toTGT()
    # CCache.parseFile includes the cache client principal.
    cached['client'] = cache.principal
    acquire_tgt = mock.Mock()
    acquire_st = mock.Mock(return_value=(reply(key, AES256, 'cifs/server', as_reply=False),
                                        _enctype_table[AES256], key, make_key(AES256)))
    with mock.patch.object(CCache, 'parseFile', return_value=(REALM, 'user', cached, None)), \
            mock.patch.dict(namespace['GETST'].run.__globals__, {
                'getKerberosTGT': acquire_tgt, 'getKerberosTGS': acquire_st}), \
            mock.patch.object(instance, 'saveTicket') as save:
        instance.run()
    acquire_tgt.assert_not_called()
    assert acquire_st.call_args.args[5].enctype == RC4
    assert acquire_st.call_args.kwargs['etypes'] == (AES256,)
    save.assert_called_once()


@pytest.mark.parametrize('selection', ['auto', 'aes256'])
def test_u2u_preserves_additional_ticket_and_rejects_mismatched_final_key(selection, tmp_path):
    namespace = runpy.run_path(str(ROOT / 'examples/getST.py'))
    instance = namespace['GETST']('user', PASSWORD, REALM,
                                st_options(selection, impersonate='other', no_s4u2proxy=True, u2u=True))
    instance._GETST__saveFileName = str(tmp_path / 'u2u')
    key = make_key(RC4)
    response = reply(key, RC4, 'user', as_reply=False)
    send = mock.Mock(return_value=response)
    with mock.patch.dict(namespace['GETST'].doS4U.__globals__, {'sendReceive': send}):
        result = instance.doS4U(reply(key, RC4), _enctype_table[RC4], key, key, b'', b'', None)
    request = decoder.decode(send.call_args.args[0], asn1Spec=TGS_REQ())[0]
    assert bool(request['req-body']['kdc-options'][constants.KDCOptions.enc_tkt_in_skey.value])
    assert len(request['req-body']['additional-tickets']) == 1
    assert tuple(map(int, request['req-body']['etype'])) == (DEFAULT_TGS_ENCTYPES if selection == 'auto' else (AES256,))
    if selection == 'aes256':
        with pytest.raises(ValueError, match='session key enctype'):
            instance.saveTicket(result[0], result[2])
        assert not list(tmp_path.glob('*.ccache'))
    else:
        instance.saveTicket(result[0], result[2])
        assert len(list(tmp_path.glob('*.ccache'))) == 1


def test_raw_aes128_key_does_not_require_an_aes128_salt_hint():
    key = make_key(AES128)
    with mock.patch('impacket.krb5.kerberosv5.sendReceive', side_effect=[
            preauth((AES256,)), reply(key, AES256)]) as send:
        result = getKerberosTGT(USER, '', REALM, b'', b'', key.contents, etypes=(AES256, AES128))
    assert result[2].enctype == AES128
    assert result[3].enctype == AES256
    req = decoder.decode(send.call_args.args[0], asn1Spec=AS_REQ())[0]
    timestamp = decoder.decode(req['padata'][0]['padata-value'], asn1Spec=EncryptedData())[0]
    assert int(timestamp['etype']) == AES128
    assert tuple(map(int, req['req-body']['etype'])) == (AES256, AES128)


@pytest.mark.parametrize('with_preauth', [False, True])
def test_as_rejects_unrequested_reply_encryption(with_preauth):
    responses = [reply(make_key(RC4), AES256)]
    if with_preauth:
        responses.insert(0, preauth((AES256,)))
    with mock.patch('impacket.krb5.kerberosv5.sendReceive', side_effect=responses):
        with pytest.raises(ValueError, match='AS reply enctype outside'):
            getKerberosTGT(USER, PASSWORD, REALM, b'', b'', etypes=(AES256,))


@pytest.mark.parametrize('initial,returned', [(AES128, RC4), (RC4, AES128)])
def test_as_reply_can_select_another_supplied_authentication_key(initial, returned):
    keys = {AES128: make_key(AES128), RC4: make_key(RC4)}
    with mock.patch('impacket.krb5.kerberosv5.sendReceive', side_effect=[
            preauth((initial,)), reply(keys[returned], AES128)]):
        result = getKerberosTGT(USER, '', REALM, b'', keys[RC4].contents, keys[AES128].contents,
                                etypes=(initial, returned))
    assert result[2].enctype == returned
    assert result[2].contents == keys[returned].contents
    assert result[3].enctype == AES128


def test_no_preauth_reply_requires_a_usable_authentication_key():
    with mock.patch('impacket.krb5.kerberosv5.sendReceive', return_value=reply(make_key(AES256), AES128)):
        with pytest.raises(ValueError, match='authentication key cannot decrypt'):
            getKerberosTGT(USER, '', REALM, b'', b'', make_key(AES128).contents, etypes=(AES256, AES128))


def test_empty_password_can_derive_a_different_as_reply_key():
    key = _enctype_table[AES128].string_to_key('', SALT, None)
    with mock.patch('impacket.krb5.kerberosv5.sendReceive', side_effect=[
            preauth((AES256, AES128)), reply(key, AES256)]):
        result = getKerberosTGT(USER, '', REALM, b'', b'', etypes=(AES256, AES128))
    assert result[2].enctype == AES128
    assert result[3].enctype == AES256


@pytest.mark.parametrize('reply_enctype', [AES128, AES256])
@pytest.mark.parametrize('params', [None, b'\x00\x00\x00\x02'])
def test_as_reply_supplies_its_own_key_derivation_hints(reply_enctype, params):
    salt = 'reply-specific-salt'
    key = _enctype_table[reply_enctype].string_to_key(PASSWORD, salt, params)
    with mock.patch('impacket.krb5.kerberosv5.sendReceive', side_effect=[
            preauth((AES256,)), reply(key, AES256, salt=salt, params=params)]):
        result = getKerberosTGT(USER, PASSWORD, REALM, b'', b'', etypes=(AES256, AES128))
    assert result[2].enctype == reply_enctype
    assert result[2].contents == key.contents
    assert result[3].enctype == AES256


@pytest.mark.parametrize('password', [PASSWORD, ''])
def test_as_reply_can_use_default_derivation_without_an_enctype_hint(password):
    key = _enctype_table[AES128].string_to_key(password, SALT, None)
    with mock.patch('impacket.krb5.kerberosv5.sendReceive', side_effect=[
            preauth((AES256,)), reply(key, AES256, salt=False)]):
        result = getKerberosTGT(USER, password, REALM, b'', b'', etypes=(AES256, AES128))
    assert result[2].enctype == AES128
    assert result[2].contents == key.contents
    assert result[3].enctype == AES256


@pytest.mark.parametrize('with_preauth', [False, True])
def test_default_reply_salt_uses_the_returned_client_principal(with_preauth):
    key = _enctype_table[AES128].string_to_key(PASSWORD, REALM + 'canonical', None)
    encoded = decoder.decode(reply(key, AES256, salt=False), asn1Spec=AS_REP())[0]
    encoded['cname']['name-string'][0] = 'canonical'
    responses = [encoder.encode(encoded)]
    if with_preauth:
        responses.insert(0, preauth((AES256,)))
    with mock.patch('impacket.krb5.kerberosv5.sendReceive', side_effect=responses):
        result = getKerberosTGT(USER, PASSWORD, REALM, b'', b'', etypes=(AES256, AES128))
    assert result[2].contents == key.contents
