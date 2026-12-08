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
#   Enumerate the principals affected by a Fine-Grained Password Policy
#   (FGPP / PSO). Designed to work from a standard (non-privileged) domain
#   user: it reads the msDS-PSOApplied back-link carried by user/group objects
#   (readable by Authenticated Users in a default configuration) and expands
#   PSO-applied groups to their transitive members via the IN_CHAIN matching
#   rule (1.2.840.113556.1.4.1941).
#
#   The PSO settings themselves (minimum length, lockout, ...) live in the
#   Password Settings Container, whose ACL grants read to Domain Admins only by
#   default. They are therefore read on a best-effort basis and simply omitted
#   when the account cannot access them - the list of affected principals is
#   still produced.
#
# Author:
#   @TheProtyro
#
# Reference for:
#   LDAP
#   MS-ADTS fine-grained password policies (msDS-PasswordSettings)
#

import argparse
import logging
import sys
from getpass import getpass

from impacket import version
from impacket.examples import logger
from impacket.examples.utils import parse_credentials
from impacket.ldap import ldap, ldapasn1

# LDAP_MATCHING_RULE_IN_CHAIN: transitive (nested) group-membership match.
IN_CHAIN = "1.2.840.113556.1.4.1941"

# Windows FILETIME sentinel used by AD for "never" on duration attributes.
FILETIME_NEVER = -0x8000000000000000

PSO_ATTRIBUTES = [
    "cn",
    "msDS-PasswordSettingsPrecedence",
    "msDS-MinimumPasswordLength",
    "msDS-PasswordComplexityEnabled",
    "msDS-PasswordReversibleEncryptionEnabled",
    "msDS-PasswordHistoryLength",
    "msDS-MinimumPasswordAge",
    "msDS-MaximumPasswordAge",
    "msDS-LockoutThreshold",
    "msDS-LockoutObservationWindow",
    "msDS-LockoutDuration",
]


def attr_type(attribute):
    return str(attribute["type"])


def first_value(attribute):
    return attribute["vals"][0].asOctets().decode("utf-8", "replace")


def all_values(attribute):
    return [v.asOctets().decode("utf-8", "replace") for v in attribute["vals"]]


def rdn_value(dn):
    """Extract the leaf RDN value of a DN, e.g. CN=Foo,... -> Foo."""
    head = dn.split(",", 1)[0]
    return head.split("=", 1)[-1] if "=" in head else head


def escape_filter(value):
    """RFC 4515 escaping for a value injected into an LDAP search filter."""
    replacements = {"\\": "\\5c", "*": "\\2a", "(": "\\28", ")": "\\29", "\x00": "\\00"}
    return "".join(replacements.get(ch, ch) for ch in value)


def duration_to_str(raw):
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return str(raw)
    if value == 0:
        return "None (0)"
    if value == FILETIME_NEVER:
        return "Never"
    seconds = abs(value) / 10000000
    if seconds % 86400 == 0:
        return "%d day(s)" % (seconds // 86400)
    if seconds >= 86400:
        return "%.1f day(s)" % (seconds / 86400)
    if seconds >= 3600:
        return "%.0f hour(s)" % (seconds / 3600)
    return "%.0f minute(s)" % (seconds / 60)


def max_age_to_str(raw):
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return str(raw)
    if value in (0, FILETIME_NEVER):
        return "Never (no expiry)"
    return duration_to_str(raw)


class FGPPEnumerator:
    def __init__(self, username, password, domain, options):
        self.username = username
        self.password = password
        self.domain = domain
        self.options = options

        self.lmhash = ""
        self.nthash = ""
        if options.hashes is not None:
            self.lmhash, self.nthash = options.hashes.split(":")

        self.baseDN = ",".join("dc=%s" % part for part in domain.split("."))
        self.psoContainer = "CN=Password Settings Container,CN=System,%s" % self.baseDN

        if options.dc_host is not None:
            self.target = options.dc_host
        elif options.dc_ip is not None:
            self.target = options.dc_ip
        else:
            self.target = domain

        self.kdcHost = options.dc_host if options.dc_host is not None else options.dc_ip
        self.connection = None
        self.affected_users = set()  # unique sAMAccountNames across all PSOs

    # -- output ------------------------------------------------------------

    def emit(self, line=""):
        print(line)

    def flush_users(self):
        if self.options.output:
            with open(self.options.output, "w") as fd:
                fd.write("\n".join(sorted(self.affected_users, key=str.lower)))
                if self.affected_users:
                    fd.write("\n")
            logging.info(
                "%d affected user(s) written to %s"
                % (len(self.affected_users), self.options.output)
            )

    # -- connection --------------------------------------------------------

    def connect(self):
        scheme = "ldaps" if self.options.ldaps else "ldap"
        try:
            self.connection = ldap.LDAPConnection(
                "%s://%s" % (scheme, self.target), self.baseDN, self.options.dc_ip
            )
            self._login()
        except ldap.LDAPSessionError as e:
            if not self.options.ldaps and "strongerAuthRequired" in str(e):
                logging.warning("LDAP signing enforced, falling back to LDAPS (636)")
                self.connection = ldap.LDAPConnection(
                    "ldaps://%s" % self.target, self.baseDN, self.options.dc_ip
                )
                self._login()
            else:
                raise
        logging.info("Bound to %s as %s\\%s" % (self.target, self.domain, self.username))

    def _login(self):
        if self.options.k:
            self.connection.kerberosLogin(
                self.username, self.password, self.domain,
                self.lmhash, self.nthash, self.options.aesKey, kdcHost=self.kdcHost,
            )
        else:
            self.connection.login(
                self.username, self.password, self.domain, self.lmhash, self.nthash
            )

    def paged_search(self, search_base, search_filter, attributes, callback):
        control = ldap.SimplePagedResultsControl(criticality=True, size=1000)
        self.connection.search(
            searchBase=search_base,
            searchFilter=search_filter,
            attributes=attributes,
            sizeLimit=0,
            searchControls=[control],
            perRecordCallback=callback,
        )

    # -- core: principals carrying a PSO (works unprivileged) --------------

    def fetch_applied_principals(self):
        """Find every user/group with msDS-PSOApplied set (the back-link).

        Returns a list of dicts: {name, type, dn, psos:[pso_dn, ...]}."""
        principals = []

        def record(item):
            if not isinstance(item, ldapasn1.SearchResultEntry):
                return
            entry = {"name": None, "type": "object", "dn": str(item["objectName"]),
                     "psos": [], "enabled": True}
            for attribute in item["attributes"]:
                t = attr_type(attribute)
                if t == "sAMAccountName":
                    entry["name"] = first_value(attribute)
                elif t == "userAccountControl":
                    try:
                        entry["enabled"] = not (int(first_value(attribute)) & 2)
                    except ValueError:
                        entry["enabled"] = True
                elif t == "objectClass":
                    classes = [c.lower() for c in all_values(attribute)]
                    if "group" in classes:
                        entry["type"] = "group"
                    elif "computer" in classes:
                        entry["type"] = "computer"
                    elif "user" in classes:
                        entry["type"] = "user"
                elif t == "msDS-PSOApplied":
                    entry["psos"] = all_values(attribute)
            if entry["name"] is None:
                entry["name"] = rdn_value(entry["dn"])
            principals.append(entry)

        # msDS-PSOApplied is a real linked attribute -> usable in a filter.
        self.paged_search(
            self.baseDN,
            "(msDS-PSOApplied=*)",
            ["sAMAccountName", "objectClass", "msDS-PSOApplied", "userAccountControl"],
            record,
        )
        return principals

    def expand_group(self, group_dn):
        """Transitive user members of a group via IN_CHAIN (unprivileged).

        objectCategory=person keeps computer accounts out of the list."""
        members = []

        def record(item):
            if not isinstance(item, ldapasn1.SearchResultEntry):
                return
            for attribute in item["attributes"]:
                if attr_type(attribute) == "sAMAccountName":
                    members.append(first_value(attribute))

        uac = "(!(userAccountControl:1.2.840.113556.1.4.803:=2))" if self.options.enabled_only else ""
        filt = "(&(objectCategory=person)(objectClass=user)%s(memberOf:%s:=%s))" % (
            uac, IN_CHAIN, escape_filter(group_dn))
        self.paged_search(self.baseDN, filt, ["sAMAccountName"], record)
        return members

    # -- best-effort: PSO settings (needs privileged read) -----------------

    def try_fetch_settings(self):
        """Attempt to read PSO objects. Returns {pso_dn: settings} or {}.

        Silently degrades if the account cannot read the container."""
        settings = {}

        def record(item):
            if not isinstance(item, ldapasn1.SearchResultEntry):
                return
            dn = str(item["objectName"])
            s = {}
            for attribute in item["attributes"]:
                t = attr_type(attribute)
                if t == "msDS-PasswordSettingsPrecedence":
                    s["precedence"] = int(first_value(attribute))
                elif t == "msDS-MinimumPasswordLength":
                    s["minLength"] = int(first_value(attribute))
                elif t == "msDS-PasswordComplexityEnabled":
                    s["complexity"] = first_value(attribute).upper() == "TRUE"
                elif t == "msDS-PasswordReversibleEncryptionEnabled":
                    s["reversible"] = first_value(attribute).upper() == "TRUE"
                elif t == "msDS-PasswordHistoryLength":
                    s["history"] = int(first_value(attribute))
                elif t == "msDS-MinimumPasswordAge":
                    s["minAge"] = first_value(attribute)
                elif t == "msDS-MaximumPasswordAge":
                    s["maxAge"] = first_value(attribute)
                elif t == "msDS-LockoutThreshold":
                    s["lockoutThreshold"] = int(first_value(attribute))
                elif t == "msDS-LockoutObservationWindow":
                    s["lockoutWindow"] = first_value(attribute)
                elif t == "msDS-LockoutDuration":
                    s["lockoutDuration"] = first_value(attribute)
            settings[dn] = s

        try:
            self.paged_search(
                self.psoContainer, "(objectClass=msDS-PasswordSettings)", PSO_ATTRIBUTES, record
            )
        except ldap.LDAPSearchError as e:
            logging.debug("Cannot read PSO settings: %s" % str(e))
            return {}
        return settings

    # -- rendering ---------------------------------------------------------

    def render_settings(self, s):
        if not s:
            return
        self.emit("    Settings (readable with this account):")
        self.emit("        Precedence            : %s" % s.get("precedence", "?"))
        self.emit("        Min password length   : %s" % s.get("minLength", "?"))
        self.emit("        Complexity enabled    : %s" % s.get("complexity", "?"))
        self.emit("        Reversible encryption : %s" % s.get("reversible", "?"))
        self.emit("        History length        : %s" % s.get("history", "?"))
        self.emit("        Min password age      : %s" % duration_to_str(s.get("minAge")))
        self.emit("        Max password age      : %s" % max_age_to_str(s.get("maxAge")))
        self.emit("        Lockout threshold     : %s" % s.get("lockoutThreshold", "?"))
        self.emit("        Lockout observation   : %s" % duration_to_str(s.get("lockoutWindow")))
        self.emit("        Lockout duration      : %s" % duration_to_str(s.get("lockoutDuration")))
        notes = []
        if s.get("lockoutThreshold") == 0:
            notes.append("no lockout -> password spraying viable")
        if isinstance(s.get("minLength"), int) and s["minLength"] < 14:
            notes.append("short min length (%d)" % s["minLength"])
        if s.get("reversible") is True:
            notes.append("reversible encryption ON")
        if notes:
            self.emit("        [!] " + "; ".join(notes))

    def render(self, principals, settings):
        if not principals:
            self.emit("[-] No principal carries an applied PSO (msDS-PSOApplied).")
            self.emit("    Possible reasons: no FGPP is linked to any principal, or the")
            self.emit("    msDS-PSOApplied attribute has been made confidential in this domain.")
            return

        # Group the applied principals by the PSO they are linked to.
        by_pso = {}
        for p in principals:
            for pso_dn in p["psos"]:
                by_pso.setdefault(pso_dn, []).append(p)

        self.emit("[+] %d PSO(s) linked to at least one principal" % len(by_pso))
        if not settings:
            self.emit("[*] PSO settings not readable from this account "
                      "(PSO object read is DA-only by default) - showing affected principals only.")
        self.emit("")

        for pso_dn, applied in sorted(by_pso.items()):
            self.emit("=" * 70)
            self.emit("[+] PSO: %s" % rdn_value(pso_dn))
            self.emit("    DN: %s" % pso_dn)
            self.render_settings(settings.get(pso_dn, {}))

            # Build the effective user set: direct users + nested group members.
            effective = {}  # sAMAccountName -> origin label
            self.emit("    Directly applied to %d principal(s):" % len(applied))
            for p in applied:
                if p["type"] == "group":
                    members = self.expand_group(p["dn"])
                    self.emit("        - %-30s [group] -> %d member(s)" % (p["name"], len(members)))
                    for m in members:
                        effective.setdefault(m, "via %s" % p["name"])
                else:
                    label = p["type"] if p["enabled"] else p["type"] + ", disabled"
                    self.emit("        - %-30s [%s]" % (p["name"], label))
                    # Keep machine accounts (and, in enabled-only mode, disabled
                    # accounts) off the sprayable user list.
                    if p["type"] == "computer":
                        continue
                    if self.options.enabled_only and not p["enabled"]:
                        continue
                    effective[p["name"]] = "direct"

            self.affected_users.update(effective)
            self.emit("    Effective affected users (unique): %d" % len(effective))
            for name in sorted(effective):
                self.emit("        - %-30s (%s)" % (name, effective[name]))
            self.emit("")

    # -- orchestration -----------------------------------------------------

    def run(self):
        self.connect()
        principals = self.fetch_applied_principals()
        settings = self.try_fetch_settings()
        self.render(principals, settings)
        self.flush_users()


def main():
    print(version.BANNER)

    parser = argparse.ArgumentParser(
        add_help=True,
        description="Enumerate principals affected by a Fine-Grained Password Policy (PSO), "
                    "working from a standard domain user.",
    )
    parser.add_argument("target", action="store", help="[[domain/]username[:password]")
    parser.add_argument("-o", "--output", action="store",
                        help="write the unique affected usernames (sorted, one per line) to this file")
    parser.add_argument("--enabled-only", action="store_true", dest="enabled_only",
                        help="exclude disabled accounts from the affected-user list (useful for spraying)")
    parser.add_argument("--ldaps", action="store_true",
                        help="use LDAPS (636) instead of LDAP (389)")
    parser.add_argument("-ts", action="store_true", help="adds timestamp to every logging output")
    parser.add_argument("-debug", action="store_true", help="turn DEBUG output ON")

    group = parser.add_argument_group("authentication")
    group.add_argument("-hashes", action="store", metavar="LMHASH:NTHASH", help="NTLM hashes, format is LMHASH:NTHASH")
    group.add_argument("-no-pass", action="store_true", help="don't ask for password (useful for -k)")
    group.add_argument("-k", action="store_true",
                       help="Use Kerberos authentication. Grabs credentials from ccache file "
                            "(KRB5CCNAME) based on target parameters. If valid credentials cannot be found, it will "
                            "use the ones specified in the command line")
    group.add_argument("-aesKey", action="store", metavar="hex key",
                       help="AES key to use for Kerberos Authentication (128 or 256 bits)")

    group = parser.add_argument_group("connection")
    group.add_argument("-dc-ip", action="store", metavar="ip address",
                       help="IP Address of the domain controller")
    group.add_argument("-dc-host", action="store", metavar="hostname",
                       help="FQDN of the domain controller (needed for Kerberos SPN and LDAPS certificate)")

    if len(sys.argv) == 1:
        parser.print_help()
        sys.exit(1)

    options = parser.parse_args()
    logger.init(options.ts)
    logging.getLogger().setLevel(logging.DEBUG if options.debug else logging.INFO)

    domain, username, password = parse_credentials(options.target)
    if domain == "":
        logging.critical("Domain should be specified!")
        sys.exit(1)

    if options.aesKey is not None:
        options.k = True

    needs_password = (password == "" and username != "" and
                      options.hashes is None and not options.no_pass and
                      options.aesKey is None)
    if needs_password:
        password = getpass("Password:")

    try:
        FGPPEnumerator(username, password, domain, options).run()
    except ldap.LDAPSessionError as e:
        logging.error("LDAP error: %s" % str(e))
        if "invalidCredentials" in str(e):
            logging.error("Check credentials, and clock sync if using Kerberos.")
        sys.exit(1)
    except Exception as e:
        if options.debug:
            raise
        logging.error(str(e))
        sys.exit(1)


if __name__ == "__main__":
    main()
