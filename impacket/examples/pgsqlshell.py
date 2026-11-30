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
#   Interactive shell for the PostgreSQL client, the counterpart of mssqlshell.py.
#
# Author:
#   Giovanni A. (@azoxlpf)
#

import cmd
import functools
import hashlib
import logging
import os
import shlex

from impacket.postgresql import PG_FIELD_MESSAGE, PG_FIELD_SEVERITY, PostgreSQLError

# Server builds whose COPY FROM PROGRAM goes through cmd.exe instead of /bin/sh
WINDOWS_BUILD_MARKERS = ('windows', 'msvc', 'visual c++', 'mingw')


class ShellError(ValueError):
    """A local failure (arguments, local file): reported, never ends the session."""


def print_result(result):
    if result.copy_data:
        print(result.copy_data.decode('utf-8', 'replace'), end='')
    if result.columns:
        names = result.column_names()
        widths = [len(name) for name in names]
        for row in result.rows:
            for index, value in enumerate(row):
                widths[index] = max(widths[index], len('NULL' if value is None else str(value)))
        line = '   '.join('%%-%ds' % width for width in widths)
        print(line % tuple(names))
        print('   '.join('-' * width for width in widths))
        for row in result.rows:
            print(line % tuple('NULL' if value is None else str(value) for value in row))
    if result.tag:
        print(result.tag)


def print_text(text):
    print(text, end='' if text.endswith('\n') else '\n')


def reports_errors(command):
    """Reports the error of a shell command, if any, and tells cmd to stop when the connection is gone."""
    @functools.wraps(command)
    def wrapper(self, line):
        try:
            command(self, line)
        except ShellError as e:
            logging.error(str(e))
        except PostgreSQLError as e:
            logging.error(str(e))
            return self.connection.socket is None
        except OSError as e:
            logging.error('Connection lost: %s' % e)
            return True
        except KeyboardInterrupt:
            # The answer may be half read: the connection cannot be reused once the statement is cancelled
            logging.warning('Interrupted, cancelling the statement and closing the connection')
            self.cancel_and_disconnect()
            return True
        finally:
            self.print_notices()
        return False
    return wrapper


class PGSQLSHELL(cmd.Cmd):
    def __init__(self, connection, database, show_queries=False, codec='utf-8'):
        cmd.Cmd.__init__(self)
        self.connection = connection
        self.database = database
        self.show_queries = show_queries
        self.codec = codec
        self.prompt = 'SQL (-@%s)> ' % database
        self.prompt_stale = True
        self.set_prompt()
        self.intro = '[!] Press help for extra shell commands'

    @staticmethod
    def escape_sql_literal(value):
        """Returns value as an E'' string literal, valid whatever standard_conforming_strings is set to."""
        return "E'%s'" % value.replace('\\', '\\\\').replace("'", "''")

    @staticmethod
    def escape_sql_identifier(value):
        return '"%s"' % value.replace('"', '""')

    @staticmethod
    def unquote(value):
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in '"\'':
            return value[1:-1]
        return value

    @classmethod
    def split_arguments(cls, line, count):
        arguments = [cls.unquote(argument) for argument in shlex.split(line, posix=False)]
        if len(arguments) != count:
            raise ShellError('Invalid arguments: expected %d argument(s), got %d' % (count, len(arguments)))
        return arguments

    def do_help(self, line):
        print("""
    lcd {path}                 - changes the current local directory to {path}
    exit                       - terminates the session
    enum_db                    - enum databases
    enum_tables                - enum tables in the current database
    enum_roles                 - enum roles and their attributes
    enum_members               - enum role memberships
    enum_impersonate           - check roles that can be impersonated
    enum_hba                   - enum the authentication rules (pg_hba.conf)
    exec_as_role {role}        - impersonate with set role (exec_as_role none to go back)
    copy_program {cmd}         - executes cmd on the server using copy from program
    pg_ls_dir {path}           - lists the server directory {path}
    pg_read_file {path}        - prints the server text file {path}
    ! {cmd}                    - executes a local shell cmd
    upload {from} {to}         - uploads file {from} to the PostgreSQL host {to}
    download {from} {to}       - downloads file from the PostgreSQL host {from} to {to}
    show_query                 - show query
    mask_query                 - mask query
    """)

    def postcmd(self, stop, line):
        # The role can only change through a statement: local commands leave the prompt as it is
        if not stop and self.prompt_stale:
            self.set_prompt()
        return stop

    def set_prompt(self):
        try:
            session_user, current_user = self.connection.query('select session_user, current_user')[0].rows[0]
        except (PostgreSQLError, OSError, IndexError) as e:
            # Typically a failed transaction block: the last known prompt is still right
            logging.debug('Could not refresh the prompt: %s' % e)
            return
        username = current_user if current_user == session_user else '%s>%s' % (session_user, current_user)
        self.prompt = 'SQL (%s@%s)> ' % (username, self.database)
        self.prompt_stale = False

    def sql_query(self, query, parameters=None):
        """Runs query, with the extended protocol when parameters are given, and returns its results."""
        self.prompt_stale = True
        if self.show_queries:
            print('[%%] %s' % query)
        if parameters is None:
            return self.connection.query(query)
        return [self.connection.execute(query, parameters)]

    def scalar(self, query, parameters=None):
        return self.sql_query(query, parameters)[0].rows[0][0]

    def print_query(self, query, parameters=None):
        for result in self.sql_query(query, parameters):
            print_result(result)

    def cancel_and_disconnect(self):
        try:
            self.connection.cancel()
        except (PostgreSQLError, OSError) as e:
            logging.debug('Could not cancel the statement: %s' % e)
        self.connection.disconnect()

    def print_notices(self):
        for fields in self.connection.notices:
            print('%s: %s' % (fields.get(PG_FIELD_SEVERITY, 'NOTICE'), fields.get(PG_FIELD_MESSAGE, '')))
        self.connection.notices.clear()

    def do_show_query(self, line):
        self.show_queries = True

    def do_mask_query(self, line):
        self.show_queries = False

    def do_shell(self, line):
        os.system(line)

    def do_lcd(self, line):
        if line == '':
            print(os.getcwd())
            return
        try:
            os.chdir(self.unquote(line))
        except OSError as e:
            logging.error(str(e))

    @reports_errors
    def do_enum_db(self, line):
        self.print_query(
            "select datname as name, pg_get_userbyid(datdba) as owner, pg_encoding_to_char(encoding) as encoding, "
            "datallowconn as allow_conn, has_database_privilege(datname, 'CONNECT') as can_connect "
            "from pg_database order by 1")

    @reports_errors
    def do_enum_tables(self, line):
        self.print_query(
            "select table_schema as schema, table_name as name, table_type as type from information_schema.tables "
            "where table_schema not in ('pg_catalog', 'information_schema') order by 1, 2")

    @reports_errors
    def do_enum_roles(self, line):
        self.print_query(
            "select rolname as name, rolsuper as superuser, rolcreaterole as create_role, rolcreatedb as create_db, "
            "rolcanlogin as login, rolreplication as replication, rolbypassrls as bypass_rls "
            "from pg_roles where rolname !~ '^pg_' order by 1")

    @reports_errors
    def do_enum_members(self, line):
        self.print_query(
            "select granted.rolname as role, member.rolname as member, membership.admin_option "
            "from pg_auth_members membership join pg_roles granted on granted.oid = membership.roleid "
            "join pg_roles member on member.oid = membership.member order by 1, 2")

    @reports_errors
    def do_enum_impersonate(self, line):
        # Since PostgreSQL 16 a membership granted WITH SET FALSE does not allow SET ROLE
        major = self.connection.parameters.get('server_version', '').split('.')[0]
        privilege = 'SET' if major.isdigit() and int(major) >= 16 else 'MEMBER'
        self.print_query(
            "select rolname as role, rolsuper as superuser from pg_roles "
            "where pg_has_role(session_user, oid, '%s') and rolname <> session_user order by 1" % privilege)

    @reports_errors
    def do_enum_hba(self, line):
        self.print_query(
            "select line_number as line, type, database, user_name, address, auth_method, options, error "
            "from pg_hba_file_rules order by 1")

    @reports_errors
    def do_exec_as_role(self, line):
        role = line.strip()
        self.print_query('set role %s' % ('none' if role.lower() == 'none' else self.escape_sql_identifier(role)))

    @reports_errors
    def do_pg_ls_dir(self, line):
        self.print_query('select name from pg_ls_dir($1) as name order by 1', [self.unquote(line)])

    def read_remote_file(self, remote_path):
        # encode() makes the answer independent from the bytea_output setting of the role
        return bytes.fromhex(self.scalar("select encode(pg_read_binary_file($1), 'hex')", [remote_path]))

    def write_remote_file(self, data, remote_path):
        # A large object is the only way to write arbitrary bytes to a server file
        oid = self.scalar('select lo_from_bytea(0, $1)', [data])
        try:
            self.sql_query('select lo_export($1::oid, $2)', [oid, remote_path])
        finally:
            try:
                self.sql_query('select lo_unlink($1::oid)', [oid])
            except (PostgreSQLError, OSError) as e:
                # Must not hide the lo_export error that is propagating
                logging.debug('Could not remove the large object %s: %s' % (oid, e))

    @reports_errors
    def do_pg_read_file(self, line):
        print_text(self.read_remote_file(self.unquote(line)).decode(self.codec, 'replace'))

    @functools.cached_property
    def is_windows(self):
        build = self.connection.query('select version()')[0].rows[0][0].lower()
        return any(marker in build for marker in WINDOWS_BUILD_MARKERS)

    def run_program(self, command):
        """Runs command on the server with COPY FROM PROGRAM and returns its raw output, stderr included."""
        name = 'impacket_%s' % os.urandom(4).hex()
        # The output comes back hex encoded: COPY rejects NUL bytes, mixed line endings and foreign encodings
        if self.is_windows:
            wrapped = ('({command}) > "{temp}.out" 2>&1 & certutil -f -encodehex "{temp}.out" "{temp}.hex" 12 > nul 2>&1'
                       ' & type "{temp}.hex" 2> nul & del "{temp}.out" "{temp}.hex" > nul 2>&1 & exit 0'
                       ).format(command=command, temp='%TEMP%\\' + name)
        else:
            # The newline keeps a trailing # comment from swallowing the closing parenthesis
            wrapped = '(%s\n) 2>&1 | od -An -v -tx1; true' % command
        # A single query string is one transaction: the table never outlives a failure or a role change
        results = self.sql_query('create temp table {name} (line text); copy {name} from program {program}; '
                                 'select line from {name}; drop table {name}'.format(
                                     name=name, program=self.escape_sql_literal(wrapped)))
        return bytes.fromhex(''.join(line or '' for (line,) in results[2].rows))

    @reports_errors
    def do_copy_program(self, line):
        output = self.run_program(line).decode(self.codec, 'replace')
        if output:
            print_text(output)

    @reports_errors
    def do_download(self, line):
        remote_path, local_path = self.split_arguments(line, 2)
        data = self.read_remote_file(remote_path)
        try:
            with open(local_path, 'wb') as local_file:
                local_file.write(data)
        except OSError as e:
            raise ShellError('Could not write %s: %s' % (local_path, e))
        logging.info('Downloaded %d bytes with MD5: %s' % (len(data), hashlib.md5(data).hexdigest()))

    @reports_errors
    def do_upload(self, line):
        local_path, remote_path = self.split_arguments(line, 2)
        try:
            with open(local_path, 'rb') as local_file:
                data = local_file.read()
        except OSError as e:
            raise ShellError('Could not read the local file: %s' % e)
        self.write_remote_file(data, remote_path)
        logging.info('Uploaded %d bytes with MD5: %s' % (len(data), hashlib.md5(data).hexdigest()))

    @reports_errors
    def default(self, line):
        self.print_query(line)

    def emptyline(self):
        pass

    def do_exit(self, line):
        return True

    do_EOF = do_exit
