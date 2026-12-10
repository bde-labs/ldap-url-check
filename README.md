An offline checker for one saved LDAP URL: which host, which entry, which attributes, how deep to search, and the optional extensions.

[![Checks](https://github.com/bde-labs/ldap-url-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/ldap-url-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

```sh
uvx --from git+https://github.com/bde-labs/ldap-url-check ldap-url-check samples/clean.txt
pipx install git+https://github.com/bde-labs/ldap-url-check
python3 -B -m ldap_url_check samples/clean.txt
```

`samples/clean.txt` exits 0 and prints:

```
ldap-url-check scheme=ldap host="" port=389 dn="o=University of Michigan,c=US" attributes="*" scope=base filter="(objectClass=*)" extensions=""
```

`samples/bad.txt` exits 1 and prints `error bad-scope` on stderr.

## What it checks

The command reads one file and splits it the way RFC 4516 splits an LDAP URL. It fills in the defaults from section 3: port 389, an empty distinguished name, all user attributes, scope `base`, and the filter `(objectClass=*)`. It percent-decodes the printed examples once. `LDAP` and `ONE` are accepted and printed in lower case. A leading `!` on an extension is critical.

## Scope and non-goals

This tool does not open a directory connection. It does not parse a distinguished name or a search filter beyond percent-decoding. It does not accept `ldaps`, an IPv6 literal, or non-ASCII bytes. A dotted host such as `127.0.0.1` is only checked as a hostname, not as a numeric address. The prose reading that `An Example\2C Inc.` means `An Example, Inc.` is not applied.

## Contributing

Issues, fixtures, and pull requests are welcome. Open an issue at https://github.com/bde-labs/ldap-url-check/issues. Run `bash check` from this directory. It stays offline and uses only the Python standard library.
