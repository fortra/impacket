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
#   PostgreSQL client example. Supports the password based methods (cleartext, md5,
#   SCRAM-SHA-256), NTLM (sspi) and Kerberos (gss/sspi) authentication, over TLS or GSSAPI encryption.
#
# Author:
#   Giovanni A. (@azoxlpf)
#

import argparse
import cmd
import logging
import sys
from getpass import getpass

from impacket import version
from impacket.examples import logger
from impacket.examples.utils import parse_target
from impacket.krb5.kerberosv5 import KerberosError
from impacket.postgresql import PostgreSQL, PostgreSQLError

TLS_MODES = {'prefer': None, 'require': True, 'disable': False, 'direct': True}


def print_result(result):
    if result.copy_data:
        print(result.copy_data.decode('utf-8', 'replace'), end='')
    if result.columns:
        names = result.column_names()
        rows = [['NULL' if value is None else value for value in row] for row in result.rows]
        widths = [max(len(cell) for cell in column) for column in zip(names, *rows)]
        line = '   '.join('%%-%ds' % width for width in widths)
        print(line % tuple(names))
        print('   '.join('-' * width for width in widths))
        for row in rows:
            print(line % tuple(row))
    if result.tag:
        print(result.tag)


class PGShell(cmd.Cmd):
    def __init__(self, connection, database):
        cmd.Cmd.__init__(self)
        self.connection = connection
        self.prompt = 'SQL (%s)> ' % database
        self.intro = '[!] Type any SQL statement, exit to quit'

    def emptyline(self):
        pass

    def default(self, line):
        try:
            for result in self.connection.query(line):
                print_result(result)
        except PostgreSQLError as e:
            logging.error(str(e))
            return self.connection.socket is None
        except OSError as e:
            logging.error('Connection lost: %s' % e)
            return True

    def do_exit(self, line):
        return True

    do_EOF = do_exit


if __name__ == '__main__':
    print(version.BANNER)

    parser = argparse.ArgumentParser(add_help=True, description="PostgreSQL client implementation (TLS supported).")

    parser.add_argument('target', action='store', help='[[domain/]username[:password]@]<targetName or address>')
    parser.add_argument('-db', action='store', default='postgres', help='database to connect to (default postgres)')
    parser.add_argument('-windows-auth', action='store_true', default=False, help='only accept NTLM (sspi): never '
                        'send the password to a server asking for a password method (default False)')
    parser.add_argument('-role', action='store', help='database role to log in as, when it differs from the '
                                                      'username (NTLM/Kerberos user name maps)')
    parser.add_argument('-tls', choices=sorted(TLS_MODES), default='prefer', help='TLS mode, direct skips the SSLRequest negotiation '
                                                                                          '(PostgreSQL 17+) (default prefer)')
    parser.add_argument('-debug', action='store_true', help='Turn DEBUG output ON')
    parser.add_argument('-ts', action='store_true', help='Adds timestamp to every logging output')
    parser.add_argument('-command', action='extend', nargs='*', help='SQL statements to execute. Multiple '
                                                                     'statements can be passed.')
    parser.add_argument('-file', type=argparse.FileType('r'), help='input file with SQL statements to execute')

    group = parser.add_argument_group('authentication')

    group.add_argument('-hashes', action="store", metavar="LMHASH:NTHASH", help='NTLM hashes, format is LMHASH:NTHASH')
    group.add_argument('-no-pass', action="store_true", help='don\'t ask for password (useful for -k)')
    group.add_argument('-k', action="store_true", help='Use Kerberos authentication. Grabs credentials from ccache file '
                       '(KRB5CCNAME) based on target parameters. If valid credentials cannot be found, it will use the '
                       'ones specified in the command line')
    group.add_argument('-aesKey', action="store", metavar="hex key", help='AES key to use for Kerberos Authentication '
                                                                          '(128 or 256 bits)')
    group.add_argument('-gssenc', action='store_true', help='Encrypt the session with GSSAPI (Kerberos) instead of TLS. '
                                                            'Implies -k')
    group.add_argument('-service', action='store', default='postgres', help='service class of the Kerberos SPN '
                                                                            '(default postgres)')

    group = parser.add_argument_group('connection')

    group.add_argument('-dc-ip', action='store', metavar="ip address", help='IP Address of the domain controller. If '
                       'ommited it use the domain part (FQDN) specified in the target parameter')
    group.add_argument('-target-ip', action='store', metavar="ip address",
                       help='IP Address of the target machine. If omitted it will use whatever was specified as target. '
                            'This is useful when target is the NetBIOS name and you cannot resolve it')
    group.add_argument('-port', action='store', default='5432', help='target PostgreSQL port (default 5432)')

    if len(sys.argv) == 1:
        parser.print_help()
        sys.exit(1)

    options = parser.parse_args()
    logger.init(options.ts, options.debug)

    domain, username, password, remoteName = parse_target(options.target)

    if password == '' and username != '' and options.hashes is None and options.no_pass is False and options.aesKey is None:
        password = getpass("Password:")

    if options.target_ip is None:
        options.target_ip = remoteName

    if options.aesKey is not None or options.gssenc:
        options.k = True

    if options.gssenc:
        options.tls = 'disable'

    connection = PostgreSQL(options.target_ip, int(options.port), remoteName, TLS_MODES[options.tls],
                            krbService=options.service, tlsDirect=options.tls == 'direct')
    try:
        connection.connect()
        if options.gssenc:
            connection.gssEncrypt(username, password, domain, options.hashes, options.aesKey, kdcHost=options.dc_ip)
        if options.k is True:
            connection.kerberosLogin(options.db, username, password, domain, options.hashes, options.aesKey,
                                     kdcHost=options.dc_ip, role=options.role)
        else:
            connection.login(options.db, username, password, domain, options.hashes, role=options.role,
                             allowedMethods=('sspi',) if options.windows_auth else None)
    except (PostgreSQLError, KerberosError, OSError) as e:
        logging.debug("Exception:", exc_info=True)
        logging.error(str(e))
        sys.exit(1)

    # The connection timeout must not abort long running statements
    connection.settimeout(None)

    encryption = ' (TLS)' if connection.tls else ' (GSSAPI encryption)' if connection.gss else ''
    logging.info('Connected to PostgreSQL %s%s' % (connection.parameters.get('server_version', ''), encryption))
    shell = PGShell(connection, options.db)
    if options.file:
        for line in options.file:
            print("SQL> %s" % line, end=' ')
            if shell.onecmd(line):
                break
    elif options.command:
        for command in options.command:
            print("SQL> %s" % command)
            if shell.onecmd(command):
                break
    else:
        shell.cmdloop()
    connection.disconnect()
