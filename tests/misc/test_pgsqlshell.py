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

import contextlib
import io
import os
import tempfile
import unittest

from impacket.examples.pgsqlshell import PGSQLSHELL
from impacket.postgresql import PGResult, PGRowField, PostgreSQLError


def result(names, rows, tag=None):
    columns = []
    for name in names:
        column = PGRowField()
        column['Name'] = name
        columns.append(column)
    answer = PGResult(columns)
    answer.rows = rows
    answer.tag = tag
    return answer


class FakeConnection:
    def __init__(self, version='PostgreSQL 17.12 on x86_64-pc-linux-gnu, compiled by gcc'):
        self.socket = object()
        self.version = version
        self.queries = []
        self.notices = []
        self.answers = {}
        self.errors = {}
        self.parameters = {'server_version': '17.12'}
        self.error = None

    def _answer(self, sql):
        if self.error is not None:
            raise self.error
        for prefix, error in self.errors.items():
            if sql.startswith(prefix):
                raise error
        if sql == 'select session_user, current_user':
            return [result(['session_user', 'current_user'], [['postgres', 'postgres']])]
        if sql == 'select version()':
            return [result(['version'], [[self.version]])]
        for prefix, answer in self.answers.items():
            if sql.startswith(prefix):
                return answer
        return [result([], [], 'OK')]

    def query(self, sql):
        self.queries.append((sql, None))
        return self._answer(sql)

    def execute(self, sql, parameters=()):
        self.queries.append((sql, list(parameters)))
        return self._answer(sql)[0]


def run(shell, line):
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        stop = shell.onecmd(line)
    return stop, output.getvalue()


class PGSQLShellTests(unittest.TestCase):
    def setUp(self):
        self.connection = FakeConnection()
        self.shell = PGSQLSHELL(self.connection, 'db')
        self.connection.queries.clear()

    def test_prompt_shows_role_and_database(self):
        self.assertEqual(self.shell.prompt, 'SQL (postgres@db)> ')

    def test_escaping(self):
        self.assertEqual(PGSQLSHELL.escape_sql_literal("a'b\\c"), "E'a''b\\\\c'")
        self.assertEqual(PGSQLSHELL.escape_sql_identifier('ro"le'), '"ro""le"')

    def test_split_arguments_keeps_windows_paths(self):
        self.assertEqual(PGSQLSHELL.split_arguments('C:\\Temp\\a.bin "C:\\Program Files\\b"', 2),
                         ['C:\\Temp\\a.bin', 'C:\\Program Files\\b'])
        with self.assertRaises(ValueError):
            PGSQLSHELL.split_arguments('only', 2)

    def test_raw_sql_is_printed_as_a_table(self):
        self.connection.answers['select 1'] = [result(['a', 'b'], [['1', None]], 'SELECT 1')]
        stop, output = run(self.shell, 'select 1')
        self.assertFalse(stop)
        self.assertEqual(output.splitlines(), ['a   b   ', '-   ----', '1   NULL', 'SELECT 1'])

    def test_sql_error_keeps_the_shell_open(self):
        self.connection.error = PostgreSQLError('ERROR: 42703 - nope')
        with self.assertLogs(level='ERROR'):
            self.assertFalse(run(self.shell, 'select nope')[0])

    def test_lost_connection_stops_the_shell(self):
        self.connection.error = PostgreSQLError('Not connected')
        self.connection.socket = None
        with self.assertLogs(level='ERROR'):
            self.assertTrue(run(self.shell, 'select 1')[0])
        self.connection.socket = object()
        self.connection.error = ConnectionResetError('reset')
        with self.assertLogs(level='ERROR'):
            self.assertTrue(run(self.shell, 'enum_db')[0])

    def test_exec_as_role_quotes_the_identifier(self):
        run(self.shell, 'exec_as_role we"ird')
        run(self.shell, 'exec_as_role none')
        self.assertEqual([query for query, _ in self.connection.queries if query.startswith('set role')],
                         ['set role "we""ird"', 'set role none'])

    @staticmethod
    def _program_answer(output):
        empty = result([], [], 'OK')
        return [empty, empty, result(['line'], [[' ' + output[:4].hex(' ')], [None], [output[4:].hex()]]), empty]

    def test_copy_program_wraps_the_command_for_the_server_shell(self):
        self.connection.answers['create temp table impacket_'] = self._program_answer('uid=0\n\x00caf\u00e9'.encode('utf-8'))
        stop, output = run(self.shell, "copy_program id 'x' # note")
        self.assertFalse(stop)
        query = self.connection.queries[-1][0]
        self.assertIn("from program E'(id ''x'' # note\n) 2>&1 | od -An -v -tx1; true'; select line from impacket_", query)
        self.assertTrue(query.endswith('; drop table ' + query.split()[3]))
        self.assertEqual(output, 'uid=0\n\x00caf\u00e9\n')

    def test_copy_program_on_windows_uses_cmd_syntax_and_the_codec(self):
        connection = FakeConnection('PostgreSQL 17.6 on x86_64-windows, compiled by msvc-19.44.35213, 64-bit')
        shell = PGSQLSHELL(connection, 'db', codec='cp850')
        connection.answers['create temp table impacket_'] = self._program_answer('r\u00e9seau\r\n'.encode('cp850'))
        output = run(shell, 'copy_program dir C:\\')[1]
        query = connection.queries[-1][0]
        self.assertIn("from program E'(dir C:\\\\) > \"%TEMP%\\\\impacket_", query)
        self.assertIn('certutil -f -encodehex', query)
        self.assertIn("& exit 0'; select line", query)
        self.assertEqual(output, 'r\u00e9seau\r\n')

    def test_copy_program_without_output_prints_nothing(self):
        self.connection.answers['create temp table impacket_'] = self._program_answer(b'')
        self.assertEqual(run(self.shell, 'copy_program true')[1], '')

    def test_enum_impersonate_follows_the_server_version(self):
        for version, privilege in (('17.6', "'SET'"), ('16.1', "'SET'"), ('15.4', "'MEMBER'"), ('', "'MEMBER'")):
            self.connection.parameters = {'server_version': version}
            run(self.shell, 'enum_impersonate')
            self.assertIn('pg_has_role(session_user, oid, %s)' % privilege, self.connection.queries[-1][0])

    def test_quoted_paths_are_unquoted(self):
        self.assertEqual(PGSQLSHELL.split_arguments("'/var/my file' \"C:\\Program Files\\x\"", 2),
                         ['/var/my file', 'C:\\Program Files\\x'])
        run(self.shell, 'pg_ls_dir "C:\\Program Files"')
        self.assertEqual(self.connection.queries[-1][1], ['C:\\Program Files'])
        run(self.shell, 'pg_ls_dir /var/lib/my dir')
        self.assertEqual(self.connection.queries[-1][1], ['/var/lib/my dir'])

    def test_prompt_is_kept_when_it_cannot_be_refreshed(self):
        self.connection.error = PostgreSQLError('ERROR: 25P02 - current transaction is aborted')
        self.shell.set_prompt()
        self.assertEqual(self.shell.prompt, 'SQL (postgres@db)> ')

    def test_upload_reports_the_export_error_not_the_cleanup_one(self):
        with tempfile.NamedTemporaryFile() as local_file:
            local_file.write(b'data')
            local_file.flush()
            self.connection.answers['select lo_from_bytea'] = [result(['oid'], [['7']])]
            self.connection.errors = {'select lo_export': PostgreSQLError('ERROR: 42501 - permission denied'),
                                      'select lo_unlink': PostgreSQLError('ERROR: 25P02 - aborted')}
            with self.assertLogs(level='ERROR') as logs:
                run(self.shell, 'upload %s /root/x' % local_file.name)
            self.assertIn('42501', logs.output[0])

    def test_parameters_are_bound_not_interpolated(self):
        run(self.shell, "pg_ls_dir /tmp/it's")
        self.assertEqual(self.connection.queries[-1], ('select name from pg_ls_dir($1) as name order by 1', ["/tmp/it's"]))

    def test_download_and_upload(self):
        with tempfile.TemporaryDirectory() as directory:
            local_path = os.path.join(directory, 'out.bin')
            self.connection.answers['select encode(pg_read_binary_file'] = [result(['f'], [['00ff10']])]
            with self.assertLogs(level='INFO'):
                run(self.shell, 'download /etc/x %s' % local_path)
            with open(local_path, 'rb') as local_file:
                self.assertEqual(local_file.read(), b'\x00\xff\x10')
            self.connection.queries.clear()
            self.connection.answers['select lo_from_bytea'] = [result(['oid'], [['4242']])]
            with self.assertLogs(level='INFO'):
                run(self.shell, 'upload %s /tmp/up.bin' % local_path)
            self.assertEqual(self.connection.queries[:3], [
                ('select lo_from_bytea(0, $1)', [b'\x00\xff\x10']),
                ('select lo_export($1::oid, $2)', ['4242', '/tmp/up.bin']),
                ('select lo_unlink($1::oid)', ['4242'])])

    def test_notices_are_printed_once(self):
        self.connection.notices.append({'S': 'WARNING', 'M': 'there is no transaction in progress'})
        self.assertIn('WARNING: there is no transaction in progress', run(self.shell, 'commit')[1].splitlines())
        self.assertEqual(self.connection.notices, [])

    def test_any_socket_error_stops_the_shell(self):
        self.connection.error = OSError('EOF occurred in violation of protocol')
        with self.assertLogs(level='ERROR'):
            self.assertTrue(run(self.shell, 'select 1')[0])

    def test_missing_local_file_is_reported(self):
        with self.assertLogs(level='ERROR'):
            self.assertFalse(run(self.shell, 'upload /nonexistent/file /tmp/x')[0])
        with self.assertLogs(level='ERROR'):
            self.assertFalse(run(self.shell, 'download onlyone')[0])


if __name__ == "__main__":
    unittest.main(verbosity=1)
