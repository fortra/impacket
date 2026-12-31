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
#   Basic unit tests for the SMB Server.
#
# Author:
#   Martin Gallo (@martingalloar)
#
# TODO:
#     The following are all the commands implemented by SMBServer:
#     [ ] TRANSCommands
#         [ ] lanMan
#         [ ] transactNamedPipe
#     [ ] TRANS2Commands
#         [x] setPathInformation
#         [ ] setFileInformation
#         [ ] queryPathInformation
#         [ ] queryFileInformation
#         [ ] queryFsInformation
#         [ ] findNext2
#         [x] findFirst2
#     [ ] SMBCommands
#         [ ] smbTransaction
#         [ ] smbNTTransact
#         [ ] smbTransaction2
#         [ ] smbComLockingAndX
#         [ ] smbComClose
#         [ ] smbComWrite
#         [ ] smbComFlush
#         [ ] smbComCreateDirectory
#         [ ] smbComRename
#         [ ] smbComDelete
#         [ ] smbComDeleteDirectory
#         [ ] smbComWriteAndX
#         [ ] smbComRead
#         [ ] smbComReadAndX
#         [ ] smbQueryInformation
#         [ ] smbQueryInformationDisk
#         [ ] smbComEcho
#         [ ] smbComTreeDisconnect
#         [ ] smbComLogOffAndX
#         [ ] smbComQueryInformation2
#         [ ] smbComNtCreateAndX
#         [ ] smbComOpenAndX
#         [ ] smbComTreeConnectAndX
#         [ ] smbComSessionSetupAndX
#         [ ] smbComNegotiate
#     [ ] SMB2Commands
#         [ ] smb2Negotiate
#         [ ] smb2SessionSetup
#         [ ] smb2TreeConnect
#         [ ] smb2Create
#         [ ] smb2Close
#         [ ] smb2QueryInfo
#         [ ] smb2SetInfo
#         [ ] smb2Write
#         [ ] smb2Read
#         [ ] smb2Flush
#         [x] smb2QueryDirectory
#         [ ] smb2ChangeNotify
#         [ ] smb2Echo
#         [ ] smb2TreeDisconnect
#         [ ] smb2Logoff
#         [ ] smb2Ioctl
#         [ ] smb2Lock
#         [ ] smb2Cancel
#
import os
import unittest
from time import sleep
from os.path import exists, getmtime, join
from os import mkdir, rmdir, remove, urandom
from multiprocessing import Process
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock

from six import StringIO, BytesIO, b, assertRaisesRegex, assertCountEqual

from impacket import smb, wintime
from impacket.smb import SMB_DIALECT
from impacket.smbserver import (
    normalize_path, isInFileJail, openFile, SimpleSMBServer, SMBSERVER, SMBCommands, SMB2Commands, TRANS2Commands,
)
from impacket.smbconnection import SMBConnection, SessionError, compute_lmhash, compute_nthash
from impacket.nt_errors import (
    STATUS_ACCESS_DENIED, STATUS_NETWORK_NAME_DELETED, STATUS_NOT_SUPPORTED, STATUS_NO_SUCH_FILE,
    STATUS_OBJECT_PATH_SYNTAX_BAD, STATUS_SUCCESS,
)
from impacket import smb3structs as smb2
from threading import Thread

import select
import socket

class StoppableMixin():
    def serve_forever(self):
        self.must_serve = True
        self.timeout = 0.1

        while self.must_serve:
            self.handle_request()

    def close_request(self,request):
        if self.must_serve:
            request.close()

    def get_request(self):
        timeout = 0.1
        while self.must_serve:
            _read,_,_ = select.select([self.socket],[],[],timeout)
            
            if _read and self.must_serve:
                return self.socket.accept()
        raise socket.error

class SMBSERVERForTests(StoppableMixin,SMBSERVER):
    pass

class SMBServerUnitTests(unittest.TestCase):
    """Unit tests for the SMBServer
    """

    def test_normalize_path(self):
        """Test file path normalization.
        """
        self.assertEqual(normalize_path("filepath"), "filepath")
        self.assertEqual(normalize_path("filepath\\"), "filepath")
        self.assertEqual(normalize_path("filepath\\\\"), "filepath")
        self.assertEqual(normalize_path("\\filepath\\"), "filepath")
        self.assertEqual(normalize_path("\\\\filepath\\"), "/filepath")
        self.assertEqual(normalize_path(".\\filepath"), "filepath")
        self.assertEqual(normalize_path(".\\.\\filepath"), "filepath")
        self.assertEqual(normalize_path("..\\.\\filepath"), "../filepath")
        self.assertEqual(normalize_path("..\\filepath\\..\\..\\filepath"), "../../filepath")
        self.assertEqual(normalize_path("/filepath"), "filepath")
        self.assertEqual(normalize_path("//filepath"), "/filepath")
        self.assertEqual(normalize_path("./filepath"), "filepath")
        self.assertEqual(normalize_path("././filepath"), "filepath")
        self.assertEqual(normalize_path(".././filepath"), "../filepath")
        self.assertEqual(normalize_path("../filepath/../../filepath"), "../../filepath")

        self.assertEqual(normalize_path("filepath", ''), "filepath")
        self.assertEqual(normalize_path("/filepath", ''), "/filepath")
        self.assertEqual(normalize_path("//filepath", ''), "//filepath")
        self.assertEqual(normalize_path("filepath", 'path'), "filepath")
        self.assertEqual(normalize_path("/filepath", 'path'), "filepath")
        self.assertEqual(normalize_path("//filepath", 'path'), "/filepath")

    def test_isInFileJail(self):
        """Test validation of common path.
        """
        jail_path = "/tmp/jail_path"
        self.assertTrue(isInFileJail(jail_path, "filename"))
        self.assertTrue(isInFileJail(jail_path, "./filename"))
        self.assertTrue(isInFileJail(jail_path, "../jail_path/filename"))

        self.assertFalse(isInFileJail(jail_path, "../jail_path_secret/filename"))
        self.assertFalse(isInFileJail(jail_path, "../jail_path2/filename"))
        self.assertFalse(isInFileJail(jail_path, "/filename"))
        self.assertFalse(isInFileJail(jail_path, "/tmp/filename"))
        self.assertFalse(isInFileJail(jail_path, "../filename"))
        self.assertFalse(isInFileJail(jail_path, "../../filename"))

        jail_path = ""
        self.assertTrue(isInFileJail(jail_path, "filename"))
        self.assertTrue(isInFileJail(jail_path, "./filename"))

        self.assertFalse(isInFileJail(jail_path, "../jail_path/filename"))
        self.assertFalse(isInFileJail(jail_path, "/filename"))
        self.assertFalse(isInFileJail(jail_path, "/tmp/filename"))
        self.assertFalse(isInFileJail(jail_path, "../filename"))
        self.assertFalse(isInFileJail(jail_path, "../../filename"))


class SMBServerPathlessShareTests(unittest.TestCase):
    """Check that trees without a filesystem path do not resolve against the server cwd."""

    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        (self.root / 'local.txt').write_text('local content')
        old_cwd = os.getcwd()
        os.chdir(self.root)
        self.addCleanup(os.chdir, old_cwd)
        self.connection = {
            'ConnectedShares': {1: {'path': '', 'read only': 'yes', 'shareName': 'IPC$'}},
            'OpenedFiles': {},
            'SIDs': {},
        }
        self.server = Mock(spec=SMBSERVER)
        self.server.getConnectionData.return_value = self.connection
        self.server.getRegisteredNamedPipes.return_value = {}

    def test_open_file_rejects_pathless_share(self):
        opened, _, _, status = openFile('', 'local.txt', 0, 0, 0, True)
        self.assertEqual(status, STATUS_NO_SUCH_FILE)
        self.assertEqual(opened, 0)

    def test_smb1_query_path_information_rejects_pathless_share(self):
        flags = smb.SMB.FLAGS2_UNICODE
        parameters = smb.SMBQueryPathInformation_Parameters(flags)
        parameters['InformationLevel'] = smb.SMB_QUERY_FILE_BASIC_INFO
        parameters['FileName'] = 'local.txt'.encode('utf-16le')
        _, response_parameters, response_data, status = TRANS2Commands.queryPathInformation(
            'test', self.server, {'Tid': 1, 'Flags2': flags}, parameters.getData(), b'', 4096)
        self.assertEqual(status, STATUS_NO_SUCH_FILE)
        self.assertEqual(response_parameters, b'')
        self.assertEqual(response_data, b'')

    def test_smb1_query_information_rejects_pathless_share(self):
        flags = smb.SMB.FLAGS2_UNICODE
        query = smb.SMBQueryInformation_Data(flags=flags)
        query['FileName'] = 'local.txt'.encode('utf-16le')
        commands, _, status = SMBCommands.smbQueryInformation(
            'test', self.server, {'Parameters': b'', 'Data': query.getData()}, {'Tid': 1, 'Flags2': flags})
        self.assertEqual(status, STATUS_NO_SUCH_FILE)
        self.assertEqual(commands[0]['Parameters'], b'')
        self.assertEqual(commands[0]['Data'], b'')


class SMBServerDirectorySearchTests(unittest.TestCase):
    """Exercise server-side directory searches without opening a socket."""

    tree_id = 1
    file_id = b'\x01' * 16

    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        # A Windows TEMP path can contain a DOS short-name alias.
        root = Path(temp.name).resolve()
        self.share = root / 'share'
        self.subdir = self.share / 'subdir'
        self.subdir.mkdir(parents=True)
        (self.share / 'root.txt').touch()
        (self.subdir / 'inside.txt').touch()
        self.outside = root / 'share-outside'
        self.outside.mkdir()
        (self.outside / 'outside.txt').touch()
        self.connection = {'ConnectedShares': {self.tree_id: {'path': str(self.share)}}, 'SIDs': {}}
        self.server = Mock(spec=SMBSERVER)
        self.server.getConnectionData.return_value = self.connection

    def _query_directory(self, directory, pattern, tree_id=None):
        self.connection['OpenedFiles'] = {
            self.file_id: {'FileName': str(directory), 'Open': {
                'EnumerationLocation': 0, 'EnumerationSearchPattern': '',
            }},
        }
        request = smb2.SMB2QueryDirectory()
        request['FileInformationClass'] = smb2.FILE_DIRECTORY_INFORMATION
        request['FileID'] = self.file_id
        request['OutputBufferLength'] = 4096
        request['Buffer'] = pattern.encode('utf-16le')
        request['FileNameLength'] = len(request['Buffer'])
        return SMB2Commands.smb2QueryDirectory(
            'test', self.server, {'TreeID': self.tree_id if tree_id is None else tree_id, 'Data': request.getData()})

    def _entry_names(self, response):
        return [entry['FileName'].decode('utf-16le') for entry in self._directory_entries(response['Buffer'])]

    def _directory_entries(self, data):
        while data:
            entry = smb.SMBFindFileDirectoryInfo(flags=smb.SMB.FLAGS2_UNICODE, data=data)
            yield entry
            offset = entry['NextEntryOffset']
            if offset == 0:
                break
            self.assertLess(offset, len(data))
            data = data[offset:]

    def _find_first2(self, pattern):
        flags = smb.SMB.FLAGS2_UNICODE
        request = smb.SMBFindFirst2_Parameters(flags)
        request['SearchAttributes'] = smb.ATTR_DIRECTORY
        request['SearchCount'] = 10
        request['Flags'] = 0
        request['InformationLevel'] = smb.SMB_FIND_FILE_DIRECTORY_INFO
        request['SearchStorageType'] = 0
        request['FileName'] = pattern.encode('utf-16le')
        _, _, data, status = TRANS2Commands.findFirst2(
            'test', self.server, {'Tid': self.tree_id, 'Flags2': flags}, request.getData(), b'', 4096)
        return data, status

    def _link_directory(self, name, target):
        link = self.share / name
        if os.name == 'nt':
            # NTFS directory junctions do not require symlink privileges.
            try:
                from _winapi import CreateJunction
            except ImportError:
                self.skipTest('Windows directory junctions are unavailable')
            try:
                CreateJunction(str(target), str(link))
            except OSError as exc:
                if exc.winerror not in (1, 5, 50, 1314):
                    raise
                self.skipTest('Cannot create a directory junction: %s' % exc)
            self.addCleanup(link.rmdir)
        else:
            link.symlink_to(target, target_is_directory=True)

    def test_smb2_query_directory_rejects_escaping_patterns(self):
        for directory, pattern in (
            (self.share, '../share-outside/*'),
            (self.share, r'..\share-outside\*.txt'),
            (self.share, '../missing/*'),
            (self.subdir, '../../share-outside/outside.txt'),
            (self.share, str(self.outside / '*')),
            (self.share, str(self.share / '*')),
            (self.share, r'\share-outside\*'),
            (self.share, r'C:share-outside\*'),
            (self.share, '[!\x00]*.txt'),
        ):
            with self.subTest(directory=directory, pattern=pattern):
                commands, _, status = self._query_directory(directory, pattern)
                self.assertEqual(status, STATUS_OBJECT_PATH_SYNTAX_BAD)
                self.assertIsInstance(commands[0], smb2.SMB2Error)

    def test_smb2_query_directory_rejects_link_outside_share(self):
        self._link_directory('linked', self.outside)
        for pattern in ('linked/*.txt', 'linked/[!\x00]*.txt'):
            with self.subTest(pattern=pattern):
                commands, _, status = self._query_directory(self.share, pattern)
                self.assertEqual(status, STATUS_OBJECT_PATH_SYNTAX_BAD)
                self.assertIsInstance(commands[0], smb2.SMB2Error)

    @unittest.skipIf(os.name == 'nt', 'Windows filenames cannot contain wildcards')
    def test_smb2_query_directory_checks_directory_not_literal_mask_target(self):
        # The literal mask resolves back into the share, but listdir would run
        # on the outside directory and disclose the other matching file.
        (self.outside / '*.txt').symlink_to(self.share / 'root.txt')
        commands, _, status = self._query_directory(self.share, '../share-outside/*.txt')
        self.assertEqual(status, STATUS_OBJECT_PATH_SYNTAX_BAD)
        self.assertIsInstance(commands[0], smb2.SMB2Error)

    def test_smb2_query_directory_skips_match_pointing_outside(self):
        self._link_directory('linked', self.outside)
        self._link_directory('linked-inside', self.subdir)
        commands, _, status = self._query_directory(self.share, '*')
        self.assertEqual(status, STATUS_SUCCESS)
        self.assertCountEqual(self._entry_names(commands[0]), ['root.txt', 'subdir', 'linked-inside'])

    def test_smb2_query_directory_does_not_return_share_parent(self):
        for pattern in ('./*', '*'):
            with self.subTest(pattern=pattern):
                commands, _, status = self._query_directory(self.share, pattern)
                self.assertEqual(status, STATUS_SUCCESS)
                names = self._entry_names(commands[0])
                self.assertNotIn('..', names)
                self.assertIn('root.txt', names)
                self.assertIn('subdir', names)

        empty = self.share.parent / 'empty-share'
        empty.mkdir()
        self.connection['ConnectedShares'][self.tree_id]['path'] = str(empty)
        commands, _, status = self._query_directory(empty, '*')
        self.assertEqual(status, STATUS_SUCCESS)
        self.assertEqual(self._entry_names(commands[0]), ['.'])
        (empty / 'only.txt').touch()
        commands, _, status = self._query_directory(empty, '*')
        self.assertEqual(status, STATUS_SUCCESS)
        self.assertEqual(self._entry_names(commands[0]), ['only.txt'])

    def test_smb2_query_directory_rejects_tree_without_path(self):
        # A handle opened on the disk share paired with a pathless tree or IPC$.
        other_tree = self.tree_id + 1
        for share in ({}, {'path': '', 'shareName': 'IPC$'}):
            with self.subTest(share=share):
                self.connection['ConnectedShares'][other_tree] = share
                commands, _, status = self._query_directory(self.subdir, '*.txt', tree_id=other_tree)
                self.assertEqual(status, STATUS_NETWORK_NAME_DELETED)
                self.assertIsInstance(commands[0], smb2.SMB2Error)

    def test_smb2_query_directory_lists_inside_share(self):
        for directory, pattern, expected in (
            (self.share, '', 'root.txt'),
            (self.share, 'root.txt', 'root.txt'),
            (self.subdir, '*.txt', 'inside.txt'),
            (self.share, r'subdir\*.txt', 'inside.txt'),
            (self.subdir, '../*.txt', 'root.txt'),
        ):
            with self.subTest(directory=directory, pattern=pattern):
                commands, _, status = self._query_directory(directory, pattern)
                self.assertEqual(status, STATUS_SUCCESS)
                names = self._entry_names(commands[0])
                self.assertIn(expected, names)
                self.assertNotIn('outside.txt', names)

    def test_smb1_find_first2_rejects_escaping_pattern(self):
        data, status = self._find_first2(r'..\share-outside\*.txt')
        self.assertEqual(status, STATUS_OBJECT_PATH_SYNTAX_BAD)
        self.assertEqual(data, b'')

    @unittest.skipIf(os.name == 'nt', 'Windows filenames cannot contain wildcards')
    def test_smb1_find_first2_checks_directory_not_literal_mask_target(self):
        (self.outside / '*.txt').symlink_to(self.share / 'root.txt')
        data, status = self._find_first2('../share-outside/*.txt')
        self.assertEqual(status, STATUS_OBJECT_PATH_SYNTAX_BAD)
        self.assertEqual(data, b'')

    def test_smb1_find_first2_skips_match_pointing_outside(self):
        self._link_directory('linked', self.outside)
        self._link_directory('linked-inside', self.subdir)
        data, status = self._find_first2('*')
        self.assertEqual(status, STATUS_SUCCESS)
        self.assertCountEqual(
            (entry['FileName'].decode('utf-16le') for entry in self._directory_entries(data)),
            ['.', '..', 'root.txt', 'subdir', 'linked-inside'],
        )

    def test_smb1_find_first2_keeps_dot_entries_inside_share(self):
        share_time = 1680000000
        os.utime(self.share, (share_time, share_time))
        os.utime(self.share.parent, (1690000000, 1690000000))
        for pattern in ('*', 'subdir/*'):
            with self.subTest(pattern=pattern):
                data, status = self._find_first2(pattern)
                self.assertEqual(status, STATUS_SUCCESS)
                entries = {entry['FileName'].decode('utf-16le'): entry for entry in self._directory_entries(data)}
                self.assertIn('.', entries)
                self.assertEqual(wintime.filetime_to_posix(entries['..']['LastWriteTime']), share_time)

    def test_smb1_find_first2_rejects_tree_without_path(self):
        for share in ({}, {'path': '', 'shareName': 'IPC$'}):
            with self.subTest(share=share):
                self.connection['ConnectedShares'][self.tree_id] = share
                data, status = self._find_first2('*')
                self.assertEqual(status, STATUS_ACCESS_DENIED)
                self.assertEqual(data, b'')


class SimpleSMBServerFuncTests(unittest.TestCase):
    """Pseudo functional tests for the SimpleSMBServer.

    These are pseudo functional as we're using our own SMBConnection classes. For a complete functional test
    we should (and can) use for example Samba's smbclient or similar.
    """
    server = None
    server_smb2_support = False
    client_preferred_dialect = None

    address = "127.0.0.1"
    port = 1445
    username = "UserName"
    password = "Password"
    domain = "DOMAIN"
    lmhash = compute_lmhash(password)
    nthash = compute_nthash(password)

    unicode_share_file = "test\u202Etest"
    unicode_username = "User\u202EName"

    share_name = "share"
    share_path = "jail_dir"
    share_file = "jail_file"
    share_new_file = "jail_new_file"
    share_unjailed_file = "unjailed_file"
    share_unjailed_new_file = "unjailed_new_file"
    share_prefixed_directory = share_path + "_secret"
    share_prefixed_file = "prefixed_file"
    share_prefixed_new_file = "prefixed_new_file"
    share_new_content = "some content"

    share_directory = "directory"
    share_new_directory = "new_directory"
    share_unjailed_directory = "unjailed_directory"
    share_unjailed_new_directory = "unjailed_new_directory"

    # When listing files in a share, SMB1 response includes "." and ".."
    share_list = [".", "..", share_file, share_directory, unicode_share_file]

    def setUp(self):
        """Creates folders and files required for testing the list, put and get functionality.
        """
        self.server_process = None
        for d in [self.share_path,
                  self.share_prefixed_directory,
                  self.share_unjailed_directory,
                  join(self.share_path, self.share_directory)]:
            if not exists(d):
                mkdir(d)
        for f in [self.share_unjailed_file,
                  join(self.share_prefixed_directory, self.share_prefixed_file),
                  join(self.share_path, self.share_file),
                  join(self.share_path, self.unicode_share_file)]:
            if not exists(f):
                with open(f, "a") as fd:
                    fd.write(self.share_new_content)

    def tearDown(self):
        """Removes folders and files used for testing.
        """
        for f in [self.share_unjailed_file,
                  self.share_unjailed_new_file,
                  join(self.share_prefixed_directory, self.share_prefixed_file),
                  join(self.share_prefixed_directory, self.share_prefixed_new_file),
                  join(self.share_path, self.share_file),
                  join(self.share_path, self.unicode_share_file),
                  join(self.share_path, self.share_new_file)]:
            if exists(f):
                remove(f)
        for d in [self.share_unjailed_directory,
                  self.share_unjailed_new_directory,
                  self.share_prefixed_directory,
                  join(self.share_path, self.share_directory),
                  join(self.share_path, self.share_new_directory),
                  self.share_path]:
            if exists(d):
                rmdir(d)
        self.stop_smbserver()

    def get_smbserver(self, add_credential=True, add_share=True):
        #smbserver = SimpleSMBServerForTests(listenAddress=self.address, listenPort=int(self.port))
        # smbserver should be run in a host thread and also be able to be terminated in order to run several times
        # different configurations.
        smbserver = SimpleSMBServer(listenAddress=self.address, listenPort=int(self.port),smbserverclass=SMBSERVERForTests)
        if add_credential:
            smbserver.addCredential(self.username, 0, self.lmhash, self.nthash)
        if add_share:
            smbserver.addShare(self.share_name, self.share_path)
        if self.server_smb2_support is not None:
            smbserver.setSMB2Support(self.server_smb2_support)
        return smbserver

    def get_smbclient(self):
        smbclient = SMBConnection(self.address, self.address, sess_port=int(self.port),
                                  preferredDialect=self.client_preferred_dialect)
        return smbclient

    def set_smb1_path_mtime(self, client, tree_id, file_name, timestamp):
        smb_client = client.getSMBServer()
        flags2 = smb_client.get_flags()[1]
        parameters = smb.SMBSetPathInformation_Parameters(flags=flags2)
        parameters['InformationLevel'] = smb.SMB_SET_FILE_BASIC_INFO
        parameters['Reserved'] = 0
        if flags2 & smb.SMB.FLAGS2_UNICODE:
            parameters['FileName'] = file_name.encode('utf-16le')
        else:
            parameters['FileName'] = file_name

        file_info = smb.SMBSetFileBasicInfo()
        file_info['CreationTime'] = 0
        file_info['LastAccessTime'] = smb.POSIXtoFT(timestamp)
        file_info['LastWriteTime'] = smb.POSIXtoFT(timestamp)
        file_info['ChangeTime'] = 0
        file_info['ExtFileAttributes'] = 0
        file_info['Reserved'] = 0

        smb_client.send_trans2(tree_id, smb.SMB.TRANS2_SET_PATH_INFORMATION, '\x00',
                               parameters.getData(), file_info.getData())
        response = smb_client.recvSMB()
        response.isValidAnswer(smb.SMB.SMB_COM_TRANSACTION2)

    def start_smbserver(self, server):
        """Starts the SimpleSMBServer process.
        """
        self.server = server
        #self.server_process = Process(target=server.start)
        # avoid using Process beacuse of bug in python3.13 https://github.com/python/cpython/issues/134381
        # TODO: remove these changes once a bugfix gets backported.
        self.server_process = Thread(target=server.start)
        self.server_process.daemon = True
        self.server_process.start()

    def stop_smbserver(self):
        """Stops the SimpleSMBServer process and wait for insider threads to join.
        """
        if self.server:
            self.server.stop()
            self.server.getServer().must_serve=False
            self.server = None
        if self.server_process:
            #self.server_process.terminate()
            #self.server_process._stop()
            sleep(0.1)
            self.server_process.join()
            self.server_process = None

    def test_smbserver_login_valid(self):
        """Test authentication using valid password and LM/NTHash.
        """
        server = self.get_smbserver(add_share=False)
        self.start_smbserver(server)

        # Valid password login
        client = self.get_smbclient()
        client.login(self.username, self.password)
        client.close()

        # Valid hash login
        client = self.get_smbclient()
        client.login(self.username, '', lmhash=self.lmhash, nthash=self.nthash)
        client.close()

    def test_smbserver_login_invalid(self):
        """Test authentication using invalid password and LM/NTHash.
        """
        server = self.get_smbserver(add_share=False)
        self.start_smbserver(server)

        # Invalid password login
        client = self.get_smbclient()
        with assertRaisesRegex(self, SessionError, "STATUS_LOGON_FAILURE"):
            client.login(self.username, 'SomeInvalidPassword')
        client.close()

        # Invalid username login
        client = self.get_smbclient()
        with assertRaisesRegex(self, SessionError, "STATUS_LOGON_FAILURE"):
            client.login("InvalidUser", "", lmhash=self.lmhash, nthash=self.nthash)
        client.close()

        # Invalid hash login
        client = self.get_smbclient()
        with assertRaisesRegex(self, SessionError, "STATUS_LOGON_FAILURE"):
            client.login(self.username, "", lmhash=self.nthash, nthash=self.lmhash)
        client.close()

    def test_smbserver_unicode_login(self):
        """Test authentication using a unicode username.
        """
        server = self.get_smbserver(add_credential=False, add_share=False)
        server.addCredential(self.unicode_username, 0, self.lmhash, self.nthash)
        self.start_smbserver(server)

        # Valid Unicode username login
        client = self.get_smbclient()
        client.login(self.unicode_username, self.password)
        client.close()

    def test_smbserver_list_shares(self):
        """Test listing shares.
        """
        server = self.get_smbserver()
        self.start_smbserver(server)

        client = self.get_smbclient()

        # Check unauthenticated list shares
        with assertRaisesRegex(self, SessionError, "STATUS_ACCESS_DENIED"):
            client.listShares()

        # Check authenticated list shares
        client.login(self.username, self.password)
        shares = client.listShares()
        shares_names = [share['shi1_netname'][:-1] for share in shares]
        assertCountEqual(self, [self.share_name.upper(), "IPC$"], shares_names)

        client.close()

    def test_smbserver_connect_disconnect_tree(self):
        """Test connecting/disconnecting to a share tree.
        """
        server = self.get_smbserver()
        self.start_smbserver(server)

        client = self.get_smbclient()

        # Check unauthenticated connect tree
        with assertRaisesRegex(self, SessionError, "STATUS_ACCESS_DENIED"):
            client.connectTree(self.share_name)

        # Check authenticated list shares
        client.login(self.username, self.password)
        tree_id = client.connectTree(self.share_name)

        # Check disconnect tree
        client.disconnectTree(tree_id)

        # Check unexistent share
        with assertRaisesRegex(self, SessionError, "STATUS_OBJECT_PATH_NOT_FOUND"):
            client.connectTree("unexistent")

        client.close()

    def test_smbserver_ipc_share_restricted_to_named_pipes(self):
        """Test that IPC$ cannot open local files while named pipes still work.
        """
        server = self.get_smbserver()
        self.start_smbserver(server)

        client = self.get_smbclient()
        try:
            client.login(self.username, self.password)
            tree_id = client.connectTree("IPC$")

            with self.assertRaises(SessionError) as context:
                client.openFile(tree_id, self.share_unjailed_file)
            self.assertEqual(context.exception.getErrorCode(), STATUS_NO_SUCH_FILE)

            local_file = BytesIO()
            with self.assertRaises(SessionError) as context:
                client.getFile("IPC$", self.share_unjailed_file, local_file.write)
            self.assertEqual(context.exception.getErrorCode(), STATUS_NO_SUCH_FILE)
            self.assertEqual(local_file.getvalue(), b(""))

            pipe_id = client.openFile(tree_id, "srvsvc")
            client.closeFile(tree_id, pipe_id)
            client.disconnectTree(tree_id)
        finally:
            client.close()

    def test_smbserver_list_path(self):
        """Test listing files in a shared folder.
        """
        server = self.get_smbserver()
        self.start_smbserver(server)

        client = self.get_smbclient()

        # Check unauthenticated list path
        with assertRaisesRegex(self, SessionError, "STATUS_ACCESS_DENIED"):
            client.listPath(self.share_name, "/")

        # Check authenticated list path
        client.login(self.username, self.password)

        files = client.listPath(self.share_name, self.share_file)
        assertCountEqual(self, [f.get_longname() for f in files],
                         [self.share_file])
        files = client.listPath(self.share_name, self.share_directory)
        assertCountEqual(self, [f.get_longname() for f in files],
                         [self.share_directory])
        files = client.listPath(self.share_name, self.unicode_share_file)
        assertCountEqual(self, [f.get_longname() for f in files],
                         [self.unicode_share_file])

        # Check list with pattern of files
        files = client.listPath(self.share_name, "*")
        assertCountEqual(self, [f.get_longname() for f in files], self.share_list)

        # Check path traversal in list as in #1066
        with assertRaisesRegex(self, SessionError, "STATUS_OBJECT_PATH_SYNTAX_BAD"):
            client.listPath(self.share_name, join("..", self.share_unjailed_file))

        # Check unexistent file
        with assertRaisesRegex(self, SessionError, "STATUS_NO_SUCH_FILE"):
            client.listPath(self.share_name, "unexistent")

        client.close()

    def test_smbserver_put(self):
        """Test writing files to a shared folder.
        """
        server = self.get_smbserver()
        self.start_smbserver(server)

        client = self.get_smbclient()

        # Check unauthenticated put
        local_file = StringIO(self.share_new_content)
        with assertRaisesRegex(self, SessionError, "STATUS_ACCESS_DENIED"):
            client.putFile(self.share_name, self.share_new_file, local_file.read)
        self.assertFalse(exists(join(self.share_path, self.share_new_file)))

        # Check authenticated put
        local_file = StringIO(self.share_new_content)
        client.login(self.username, self.password)
        client.putFile(self.share_name, self.share_new_file, local_file.read)
        self.assertTrue(exists(join(self.share_path, self.share_new_file)))
        with open(join(self.share_path, self.share_new_file), "r") as fd:
            self.assertEqual(fd.read(), self.share_new_content)

        # Check path traversal in put as in #1066
        local_file = StringIO(self.share_new_content)
        with assertRaisesRegex(self, SessionError, "STATUS_OBJECT_PATH_SYNTAX_BAD"):
            client.putFile(self.share_name, join("..", self.share_unjailed_new_file), local_file.read)
        self.assertFalse(exists(self.share_unjailed_new_file))

        # A sibling whose name starts with the share name is outside the share.
        local_file = StringIO(self.share_new_content)
        prefixed_file = join(self.share_prefixed_directory, self.share_prefixed_new_file)
        with assertRaisesRegex(self, SessionError, "STATUS_OBJECT_PATH_SYNTAX_BAD"):
            client.putFile(self.share_name, join("..", prefixed_file), local_file.read)
        self.assertFalse(exists(prefixed_file))

        client.close()

    def test_smbserver_get_file(self):
        """Test reading files from a shared folder.
        """
        server = self.get_smbserver()
        self.start_smbserver(server)

        client = self.get_smbclient()

        # Check unauthenticated get
        local_file = BytesIO()
        with assertRaisesRegex(self, SessionError, "STATUS_ACCESS_DENIED"):
            client.getFile(self.share_name, self.share_file, local_file.write)

        # Check authenticated get
        local_file = BytesIO()
        client.login(self.username, self.password)
        client.getFile(self.share_name, self.share_file, local_file.write)
        local_file.seek(0)
        self.assertEqual(local_file.read(), b(self.share_new_content))

        # Check path traversal in get as in #1066
        local_file = BytesIO()
        with assertRaisesRegex(self, SessionError, "STATUS_OBJECT_PATH_SYNTAX_BAD"):
            client.getFile(self.share_name, join("..", self.share_unjailed_file), local_file.write)
        local_file.seek(0)
        self.assertEqual(local_file.read(), b(""))

        # A sibling whose name starts with the share name is outside the share.
        local_file = BytesIO()
        prefixed_file = join(self.share_prefixed_directory, self.share_prefixed_file)
        with assertRaisesRegex(self, SessionError, "STATUS_OBJECT_PATH_SYNTAX_BAD"):
            client.getFile(self.share_name, join("..", prefixed_file), local_file.write)
        self.assertEqual(local_file.getvalue(), b(""))

        # Check unexistent get file
        with assertRaisesRegex(self, SessionError, "STATUS_NO_SUCH_FILE"):
            client.getFile(self.share_name, "unexistent", local_file.write)

        client.close()

    def test_smbserver_get_unicode_file(self):
        """Test reading unicode files from a shared folder.
        """
        server = self.get_smbserver()
        self.start_smbserver(server)

        client = self.get_smbclient()
        local_file = BytesIO()
        client.login(self.username, self.password)
        client.getFile(self.share_name, self.unicode_share_file, local_file.write)
        local_file.seek(0)
        self.assertEqual(local_file.read(), b(self.share_new_content))

        client.close()

    def test_smbserver_set_path_information(self):
        """Test SMB1 path metadata updates honor the share jail."""
        server = self.get_smbserver()
        self.start_smbserver(server)

        client = self.get_smbclient()
        try:
            if client.getDialect() != SMB_DIALECT:
                self.skipTest("TRANS2_SET_PATH_INFORMATION is an SMB1 operation")

            client.login(self.username, self.password)
            tree_id = client.connectTree(self.share_name)
            timestamp = 946684800

            self.set_smb1_path_mtime(client, tree_id, self.share_file, timestamp)
            self.assertAlmostEqual(getmtime(join(self.share_path, self.share_file)), timestamp, delta=1)

            prefixed_file = join(self.share_prefixed_directory, self.share_prefixed_file)
            original_mtime = getmtime(prefixed_file)
            with self.assertRaises(smb.SessionError) as context:
                self.set_smb1_path_mtime(client, tree_id, join("..", prefixed_file), timestamp)
            self.assertEqual(context.exception.get_error_code(), STATUS_OBJECT_PATH_SYNTAX_BAD)
            self.assertEqual(getmtime(prefixed_file), original_mtime)

            client.disconnectTree(tree_id)
        finally:
            client.close()

    def test_smbserver_delete_file(self):
        """Test deleting files from a shared folder.
        """
        server = self.get_smbserver()
        self.start_smbserver(server)

        client = self.get_smbclient()

        # Check unauthenticated delete
        with assertRaisesRegex(self, SessionError, "STATUS_ACCESS_DENIED"):
            client.deleteFile(self.share_name, self.share_file)
        self.assertTrue(exists(join(self.share_path, self.share_file)))

        # Check path traversal in delete as in #1066
        client.login(self.username, self.password)
        with assertRaisesRegex(self, SessionError, "STATUS_OBJECT_PATH_SYNTAX_BAD"):
            client.deleteFile(self.share_name, join("..", self.share_unjailed_file))
        self.assertTrue(exists(self.share_unjailed_file))

        # Check authenticated delete
        client.deleteFile(self.share_name, self.share_file)
        self.assertFalse(exists(join(self.share_path, self.share_file)))

        # Check unexistent file
        with assertRaisesRegex(self, SessionError, "STATUS_NO_SUCH_FILE"):
            client.deleteFile(self.share_name, "unexistent")

        client.close()

    def test_smbserver_create_directory(self):
        """Test creating a directory on a shared folder.
        """
        server = self.get_smbserver()
        self.start_smbserver(server)

        client = self.get_smbclient()

        # Check unauthenticated create directory
        with assertRaisesRegex(self, SessionError, "STATUS_ACCESS_DENIED"):
            client.createDirectory(self.share_name, self.share_new_directory)
        self.assertFalse(exists(join(self.share_path, self.share_new_directory)))

        # Check authenticated create directory
        client.login(self.username, self.password)
        client.createDirectory(self.share_name, self.share_new_directory)
        self.assertTrue(exists(join(self.share_path, self.share_new_directory)))

        # Check path traversal in create directory as in #1066
        with assertRaisesRegex(self, SessionError, "STATUS_OBJECT_PATH_SYNTAX_BAD"):
            client.createDirectory(self.share_name, join("..", self.share_unjailed_new_directory))
        self.assertFalse(exists(self.share_unjailed_new_directory))

        client.close()

    def test_smbserver_rename_file(self):
        """Test renaming files in a shared folder.
        """
        server = self.get_smbserver()
        self.start_smbserver(server)

        client = self.get_smbclient()

        # Check unauthenticated rename file
        with assertRaisesRegex(self, SessionError, "STATUS_ACCESS_DENIED"):
            client.rename(self.share_name, self.share_file, self.share_new_file)
        self.assertTrue(exists(join(self.share_path, self.share_file)))
        self.assertFalse(exists(join(self.share_path, self.share_new_file)))

        # Check path traversal in rename file as in #1066
        client.login(self.username, self.password)
        with assertRaisesRegex(self, SessionError, "STATUS_OBJECT_PATH_SYNTAX_BAD"):
            client.rename(self.share_name, self.share_file, join("..", self.share_unjailed_new_file))
        self.assertTrue(exists(join(self.share_path, self.share_file)))
        self.assertFalse(exists(self.share_unjailed_new_file))

        with assertRaisesRegex(self, SessionError, "STATUS_OBJECT_PATH_SYNTAX_BAD"):
            client.rename(self.share_name, join("..", self.share_unjailed_file), self.share_new_file)
        self.assertTrue(exists(self.share_unjailed_file))
        self.assertFalse(exists(self.share_new_file))

        with assertRaisesRegex(self, SessionError, "STATUS_OBJECT_PATH_SYNTAX_BAD"):
            client.rename(self.share_name, join("..", self.share_unjailed_file), join("..", self.share_unjailed_new_file))
        self.assertTrue(exists(self.share_unjailed_file))
        self.assertFalse(exists(self.share_unjailed_new_file))

        # Check authenticated rename file
        client.rename(self.share_name, self.share_file, self.share_new_file)
        self.assertFalse(exists(join(self.share_path, self.share_file)))
        self.assertTrue(exists(join(self.share_path, self.share_new_file)))
        with open(join(self.share_path, self.share_new_file), "r") as fd:
            self.assertEqual(fd.read(), self.share_new_content)

        # Check unexistent rename file
        with assertRaisesRegex(self, SessionError, "STATUS_NO_SUCH_FILE"):
            client.rename(self.share_name, "unexistent", self.share_new_file)

        client.close()

    def test_smbserver_open_close_file(self):
        """Test opening and closing files in a shared folder.
        """
        server = self.get_smbserver()
        self.start_smbserver(server)

        client = self.get_smbclient()

        # Check authenticated open file
        client.login(self.username, self.password)
        tree_id = client.connectTree(self.share_name)
        file_id = client.openFile(tree_id, self.share_file)

        # Check path traversal in open file as in #1066
        with assertRaisesRegex(self, SessionError, "STATUS_OBJECT_PATH_SYNTAX_BAD"):
            client.openFile(tree_id, join("..", self.share_unjailed_file))

        # Check authenticated open unexistent file
        with assertRaisesRegex(self, SessionError, "STATUS_NO_SUCH_FILE"):
            client.openFile(tree_id, "unexistent")

        # Check close invalid tree or file ids
        with self.assertRaises(SessionError):
            client.closeFile(tree_id, 123)
        with self.assertRaises(SessionError):
            client.closeFile(123, file_id)
        with self.assertRaises(SessionError):
            client.closeFile("123", file_id)

        # Check close valid file
        client.closeFile(tree_id, file_id)

        # Now close the tree and client
        client.disconnectTree(tree_id)
        client.close()

    def test_smbserver_open_existing_directory_with_write_access(self):
        """Test opening an existing directory with write-capable SMB access."""
        server = self.get_smbserver()
        self.start_smbserver(server)

        client = self.get_smbclient()
        try:
            client.login(self.username, self.password)
            tree_id = client.connectTree(self.share_name)
            directory_id = client.openFile(
                tree_id, self.share_directory,
                desiredAccess=smb2.FILE_READ_DATA | smb2.FILE_WRITE_DATA,
                creationOption=smb2.FILE_DIRECTORY_FILE,
                creationDisposition=smb2.FILE_OPEN,
            )
            client.closeFile(tree_id, directory_id)
            client.disconnectTree(tree_id)
        finally:
            client.close()

    def test_smbserver_query_info_file(self):
        """Test query info on a file in a shared folder.
        """
        server = self.get_smbserver()
        self.start_smbserver(server)

        client = self.get_smbclient()
        client.login(self.username, self.password)

        # Check query info on file
        tree_id = client.connectTree(self.share_name)
        file_id = client.openFile(tree_id, self.share_file)
        file_info = client.queryInfo(tree_id, file_id)
        self.assertEqual(file_info["AllocationSize"], len(self.share_new_content))
        self.assertEqual(file_info["EndOfFile"], len(self.share_new_content))
        self.assertEqual(file_info["Directory"], 0)

        # Now close everything
        client.closeFile(tree_id, file_id)
        client.disconnectTree(tree_id)
        client.close()

    @unittest.skip("Query directory not implemented on client")
    def test_smbserver_query_info_directory(self):
        """Test query info on a directory in a shared folder.
        """
        server = self.get_smbserver()
        self.start_smbserver(server)

        client = self.get_smbclient()
        client.login(self.username, self.password)

        # Check query info on directory
        tree_id = client.connectTree(self.share_name)
        directory_id = client.openFile(tree_id, self.share_directory)
        directory_info = client.queryInfo(tree_id, directory_id)
        self.assertEqual(directory_info["AllocationSize"], len(self.share_new_content))
        self.assertEqual(directory_info["EndOfFile"], len(self.share_new_content))
        self.assertEqual(directory_info["Directory"], 1)

        # Now close everything
        client.closeFile(tree_id, directory_id)
        client.disconnectTree(tree_id)
        client.close()


class SimpleSMBServer2FuncTestsClientFallBack(SimpleSMBServerFuncTests):

    server_smb2_support = True
    client_preferred_dialect = SMB_DIALECT


class SimpleSMBServer2FuncTests(SimpleSMBServerFuncTests):

    server_smb2_support = True
    client_preferred_dialect = smb2.SMB2_DIALECT_002

    # When listing files in a share, SMB2 response doesn't include "." and ".."
    share_list = [SimpleSMBServerFuncTests.share_file,
                  SimpleSMBServerFuncTests.share_directory,
                  SimpleSMBServerFuncTests.unicode_share_file]

    def test_smbserver_delete_directory(self):
        """Test deleting directories from a shared folder.

        This is only tested in SMB2 as SMB_COM_CHECK_DIRECTORY is not
        implemented yet in SMB, the SMB2 client uses a query info instead.
        """
        server = self.get_smbserver()
        self.start_smbserver(server)

        client = self.get_smbclient()

        # Check unauthenticated delete directory
        with assertRaisesRegex(self, SessionError, "STATUS_ACCESS_DENIED"):
            client.deleteDirectory(self.share_name, self.share_directory)
        self.assertTrue(exists(join(self.share_path, self.share_directory)))

        # Check path traversal in delete directory as in #1066
        client.login(self.username, self.password)
        with assertRaisesRegex(self, SessionError, "STATUS_OBJECT_PATH_SYNTAX_BAD"):
            client.deleteDirectory(self.share_name, join("..", self.share_unjailed_directory))

        # Check authenticated delete directory
        client.deleteDirectory(self.share_name, self.share_directory)
        self.assertFalse(exists(join(self.share_path, self.share_directory)))

        # Check unexistent directory directory
        with assertRaisesRegex(self, SessionError, "STATUS_NO_SUCH_FILE"):
            client.deleteDirectory(self.share_name, "unexistent")

        client.close()


class SimpleSMBServer21FuncTests(SimpleSMBServer2FuncTests):

    client_preferred_dialect = smb2.SMB2_DIALECT_21


class SimpleSMBServer311FuncTests(SimpleSMBServer2FuncTests):
    """Runs the full SimpleSMBServerFuncTests/SimpleSMBServer2FuncTests suite over SMB 3.1.1.

    impacket's own SMBConnection client only ever negotiates AES-128-CCM (see smb3.py's
    SMB2EncryptionCapabilities), so this exercises the encrypted request/response path with
    that cipher end to end: negotiate, session setup, encrypted reads/writes/deletes and the
    LOGOFF at teardown all flow through _encryptSMB3/_decryptSMB3 and the compound-response
    finalization in processRequest. AES-128-GCM and the byte-level transform header checks
    are covered separately in SMB2Server311UnitTests, since the client can't negotiate GCM.
    """

    server_smb2_support = True
    client_preferred_dialect = smb2.SMB2_DIALECT_311


class SMB2Server311UnitTests(unittest.TestCase):
    """Unit tests for the SMB 3.1.1 additions to SMB2Commands and SMBSERVER.

    These call the negotiate handler and the transform header encrypt/decrypt methods
    directly against a live SMBSERVER instance, without going over the network, so they
    can exercise both ciphers and inject malformed input that a real client wouldn't send.
    """

    address = "127.0.0.1"
    port = 14461
    conn_id = "unit-test-connection"

    def setUp(self):
        self.smbserver = SimpleSMBServer(listenAddress=self.address, listenPort=self.port,
                                         smbserverclass=SMBSERVERForTests)
        self.smbserver.setSMB2Support(True)
        self.server = self.smbserver.getServer()
        self.server.addConnection(self.conn_id, self.address, 55555)

    def tearDown(self):
        self.smbserver.stop()

    def _connData(self):
        return self.server.getConnectionData(self.conn_id, False)

    @staticmethod
    def _negotiateRequest(dialects, dialectCount=None):
        negotiate = smb2.SMB2Negotiate()
        negotiate['SecurityMode'] = 0
        negotiate['Capabilities'] = 0
        negotiate['ClientGuid'] = b'\x00' * 16
        negotiate['ClientStartTime'] = b'\x00' * 8
        negotiate['DialectCount'] = len(dialects) if dialectCount is None else dialectCount
        negotiate['Dialects'] = dialects

        packet = smb2.SMB2Packet()
        packet['Command'] = smb2.SMB2_NEGOTIATE
        packet['MessageID'] = 0
        packet['Data'] = negotiate.getData()
        return packet

    def test_negotiate_rejects_dialect_the_client_never_offered(self):
        """A request offering only an unsupported dialect must get STATUS_NOT_SUPPORTED,
        not a silent downgrade to 2.002 (see fortra/impacket#2216 review comment).
        """
        recvPacket = self._negotiateRequest([smb2.SMB2_DIALECT_30])

        respCommands, respPackets, errorCode = SMB2Commands.smbNegotiate(
            self.conn_id, self.server, recvPacket, isSMB1=False)

        self.assertIsNone(respCommands)
        self.assertEqual(errorCode, STATUS_NOT_SUPPORTED)
        self.assertEqual(len(respPackets), 1)
        self.assertEqual(respPackets[0]['Status'], STATUS_NOT_SUPPORTED)

    def test_negotiate_ignores_dialects_leaking_past_dialect_count(self):
        """SMB2Negotiate.Dialects is a greedy array that consumes all remaining bytes,
        including the SMB 3.1.1 negotiate contexts appended after it. A request declaring
        one unsupported dialect, followed by bytes that happen to look like a supported
        one, must still be rejected: only DialectCount entries are real dialects.
        """
        recvPacket = self._negotiateRequest([smb2.SMB2_DIALECT_30, smb2.SMB2_DIALECT_311], dialectCount=1)

        respCommands, respPackets, errorCode = SMB2Commands.smbNegotiate(
            self.conn_id, self.server, recvPacket, isSMB1=False)

        self.assertEqual(errorCode, STATUS_NOT_SUPPORTED)

    def test_encrypt_transform_flags_are_always_0x0001(self):
        """The transform header's Flags/EncryptionAlgorithm field is fixed at 0x0001 for
        SMB 3.1.1 regardless of the negotiated cipher: the cipher itself is carried in the
        connection state, not in this field (MS-SMB2 3.1.4.3, 3.1.4.1.1).
        """
        for cipherId in (smb2.SMB2_ENCRYPTION_AES128_CCM, smb2.SMB2_ENCRYPTION_AES128_GCM):
            with self.subTest(cipherId=cipherId):
                connData = self._connData()
                connData['SessionEncryptionKey'] = urandom(16)
                connData['CipherId'] = cipherId
                self.server.setConnectionData(self.conn_id, connData)

                wireData = self.server._encryptSMB3(self.conn_id, b'plaintext SMB2 payload', 0xAABBCCDD)
                transform = smb2.SMB2_TRANSFORM_HEADER(wireData)

                self.assertEqual(transform['EncryptionAlgorithm'], 0x0001)
                self.assertEqual(transform['SessionID'], 0xAABBCCDD)

    def test_encrypt_decrypt_round_trip_both_ciphers(self):
        """A message encrypted for a given cipher must decrypt back to the same plaintext."""
        for cipherId in (smb2.SMB2_ENCRYPTION_AES128_CCM, smb2.SMB2_ENCRYPTION_AES128_GCM):
            with self.subTest(cipherId=cipherId):
                key = urandom(16)
                connData = self._connData()
                connData['SessionEncryptionKey'] = key
                connData['SessionDecryptionKey'] = key
                connData['CipherId'] = cipherId
                connData['Uid'] = 0x1122334455667788
                self.server.setConnectionData(self.conn_id, connData)

                plainText = b'legitimate SMB2 response payload'
                wireData = self.server._encryptSMB3(self.conn_id, plainText, connData['Uid'])
                recovered = self.server._decryptSMB3(self.conn_id, wireData)

                self.assertEqual(recovered, plainText)

    def test_decrypt_rejects_corrupted_ciphertext(self):
        """A single flipped bit in the ciphertext must be rejected, not silently decrypted
        into garbage and processed further (MS-SMB2 3.3.5.2.1: signature verification).
        """
        key = urandom(16)
        connData = self._connData()
        connData['SessionEncryptionKey'] = key
        connData['SessionDecryptionKey'] = key
        connData['CipherId'] = smb2.SMB2_ENCRYPTION_AES128_GCM
        connData['Uid'] = 0x1122334455667788
        self.server.setConnectionData(self.conn_id, connData)

        wireData = self.server._encryptSMB3(self.conn_id, b'legitimate SMB2 response payload', connData['Uid'])

        tampered = bytearray(wireData)
        tampered[-1] ^= 0xFF

        with self.assertRaises(ValueError):
            self.server._decryptSMB3(self.conn_id, bytes(tampered))

    def test_compound_response_uses_a_single_transform_header(self):
        """An encrypted compound response must be one TRANSFORM_HEADER wrapping the whole
        chain, not one TRANSFORM_HEADER per command (MS-SMB2 3.1.4.3): decrypting the wire
        data once should yield both SMB2 responses, linked by NextCommand.
        """
        connData = self._connData()
        key = urandom(16)
        connData['Authenticated'] = True
        connData['SignatureEnabled'] = False
        connData['SessionEncryptionKey'] = key
        connData['SessionDecryptionKey'] = key
        connData['CipherId'] = smb2.SMB2_ENCRYPTION_AES128_GCM
        connData['EncryptData'] = True
        connData['Dialect'] = smb2.SMB2_DIALECT_311
        connData['Uid'] = 0x99
        self.server.setConnectionData(self.conn_id, connData)

        def echoRequest(messageId):
            packet = smb2.SMB2Packet()
            packet['Command'] = smb2.SMB2_ECHO
            packet['MessageID'] = messageId
            packet['CreditCharge'] = 1
            packet['CreditRequestResponse'] = 1
            packet['Data'] = smb2.SMB2Echo()
            return packet

        first = echoRequest(0)
        firstBytes = first.getData()
        padLen = (-len(firstBytes)) % 8
        first['NextCommand'] = len(firstBytes) + padLen
        firstBytes = first.getData() + padLen * b'\x00'

        secondBytes = echoRequest(1).getData()

        responses = self.server.processRequest(self.conn_id, firstBytes + secondBytes)

        self.assertEqual(len(responses), 1)
        self.assertEqual(responses[0][:4], b'\xfdSMB')

        plainText = self.server._decryptSMB3(self.conn_id, responses[0])
        firstResponse = smb2.SMB2Packet(plainText)
        self.assertEqual(firstResponse['Command'], smb2.SMB2_ECHO)
        self.assertNotEqual(firstResponse['NextCommand'], 0)

        secondResponse = smb2.SMB2Packet(plainText[firstResponse['NextCommand']:])
        self.assertEqual(secondResponse['Command'], smb2.SMB2_ECHO)

    def test_encrypted_logoff_response_keeps_the_real_session_id(self):
        """smb2Logoff() clears connData['Uid'] before the response is encrypted later in
        processRequest, so an encrypted LOGOFF response used to carry SessionId 0 in its
        transform header instead of the session that was actually logged off.
        """
        sessionId = 0x1122334455667788
        connData = self._connData()
        key = urandom(16)
        connData['Authenticated'] = True
        connData['SignatureEnabled'] = False
        connData['SessionEncryptionKey'] = key
        connData['SessionDecryptionKey'] = key
        connData['CipherId'] = smb2.SMB2_ENCRYPTION_AES128_GCM
        connData['EncryptData'] = True
        connData['Dialect'] = smb2.SMB2_DIALECT_311
        connData['Uid'] = sessionId
        self.server.setConnectionData(self.conn_id, connData)

        logoffRequest = smb2.SMB2Packet()
        logoffRequest['Command'] = smb2.SMB2_LOGOFF
        logoffRequest['MessageID'] = 0
        logoffRequest['SessionID'] = sessionId
        logoffRequest['Data'] = smb2.SMB2Logoff()

        responses = self.server.processRequest(self.conn_id, logoffRequest.getData())

        self.assertEqual(len(responses), 1)
        self.assertEqual(responses[0][:4], b'\xfdSMB')

        # connData['Uid'] is 0 by now (smb2Logoff already cleared it), so the transform
        # header is checked directly rather than through _decryptSMB3's own session
        # lookup, which is written for validating incoming requests against live sessions.
        transform = smb2.SMB2_TRANSFORM_HEADER(responses[0])
        self.assertEqual(transform['SessionID'], sessionId)
        self.assertEqual(self._connData()['Uid'], 0)


if __name__ == "__main__":
    unittest.main(verbosity=1)
