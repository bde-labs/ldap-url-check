from __future__ import annotations

import io
import os
import random
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from ldap_url_check.cli import (
    CAP,
    HELP,
    USAGE,
    Unreadable,
    classify,
    main,
    read_file,
)

ROOT = Path(__file__).resolve().parents[1]
CODES = {
    "unreadable",
    "too-large",
    "bad-char",
    "bad-scheme",
    "bad-structure",
    "bad-host",
    "bad-port",
    "bad-escape",
    "bad-attribute",
    "bad-scope",
    "bad-extension",
}


def run(argv, raw=b"", reader=None):
    out = io.StringIO()
    err = io.StringIO()
    seen = []

    def fake(path):
        seen.append(path)
        if reader is not None:
            return reader(path)
        return raw

    code = main(argv, out, err, fake)
    return code, out.getvalue(), err.getvalue(), seen


_SKIP_DIRS = frozenset({
    ".git",
    ".github",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".venv",
    "__pycache__",
    "build",
    "dist",
})


def project_texts(root):
    # Skip VCS and repository admin metadata. A public checkout adds those.
    root = Path(root)
    for current, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            name
            for name in sorted(dirnames)
            if name not in _SKIP_DIRS and not name.endswith(".egg-info")
        ]
        current_path = Path(current)
        for name in sorted(filenames):
            if name == "CODEOWNERS":
                continue
            path = current_path / name
            if path.is_file():
                yield path


class LdapUrlCheckTest(unittest.TestCase):
    def test_help_h(self):
        code, out, err, seen = run(["-h"])
        self.assertEqual(code, 0)
        self.assertEqual(out, HELP)
        self.assertEqual(err, "")
        self.assertEqual(seen, [])

    def test_help_long(self):
        code, out, err, seen = run(["--help"])
        self.assertEqual(code, 0)
        self.assertEqual(out, HELP)
        self.assertEqual(seen, [])
        self.assertEqual(err, "")

    def test_help_bytes(self):
        self.assertEqual(len(HELP.encode()), 104)

    def test_usage_bytes(self):
        self.assertEqual(len(USAGE.encode()), 41)

    def test_help_with_file_is_usage(self):
        code, out, err, seen = run(["-h", "samples/clean.txt"])
        self.assertEqual((code, out, err, seen), (2, "", USAGE, []))

    def test_no_args_usage(self):
        code, out, err, seen = run([])
        self.assertEqual((code, out, err, seen), (2, "", USAGE, []))

    def test_two_files_usage(self):
        code, out, err, seen = run(["a", "b"])
        self.assertEqual((code, out, err, seen), (2, "", USAGE, []))

    def test_unknown_flag_usage(self):
        code, out, err, seen = run(["--bogus"])
        self.assertEqual((code, out, err, seen), (2, "", USAGE, []))

    def test_newline_flag_usage_is_fixed(self):
        code, out, err, seen = run(["--bogus\nbar"])
        self.assertEqual((code, out, err, seen), (2, "", USAGE, []))
        self.assertNotIn("bar", err)

    def test_dash_filename_unreadable(self):
        def reader(path):
            self.assertEqual(path, "-")
            raise Unreadable()

        code, out, err, seen = run(["-"], reader=reader)
        self.assertEqual((code, out, err), (1, "", "error unreadable\n"))

    def test_missing_unreadable(self):
        code, out, err = main(
            ["samples/missing-url.txt"], io.StringIO(), io.StringIO(), read_file
        )[:3] if False else (None, None, None)
        out_b = io.StringIO()
        err_b = io.StringIO()
        code = main(["/tmp/ldap-url-no-such-file"], out_b, err_b, read_file)
        self.assertEqual((code, out_b.getvalue(), err_b.getvalue()), (1, "", "error unreadable\n"))

    def test_directory_unreadable(self):
        out_b = io.StringIO()
        err_b = io.StringIO()
        code = main([str(ROOT / "samples")], out_b, err_b, read_file)
        self.assertEqual((code, out_b.getvalue(), err_b.getvalue()), (1, "", "error unreadable\n"))

    def test_read_oserror_unreadable(self):
        def reader(path):
            raise Unreadable()

        code, out, err, seen = run(["file"], reader=reader)
        self.assertEqual((code, out, err), (1, "", "error unreadable\n"))

    def test_too_large(self):
        code, out, err, seen = run(["f"], raw=b"A" * (CAP + 1))
        self.assertEqual((code, out, err), (1, "", "error too-large\n"))

    def test_too_large_before_bad_char(self):
        self.assertEqual(classify(b" " * (CAP + 1)), "too-large")

    def test_cap_exact_not_too_large(self):
        self.assertEqual(classify(b"A" * CAP), "bad-scheme")

    def test_stdout_empty_on_error(self):
        code, out, err, seen = run(["f"], raw=b"ldap://h/??tree\n")
        self.assertEqual(out, "")
        self.assertEqual(err, "error bad-scope\n")
        self.assertEqual(code, 1)

    def test_empty_bad_scheme(self):
        self.assertEqual(classify(b""), "bad-scheme")

    def test_lone_lf_bad_scheme(self):
        self.assertEqual(classify(b"\n"), "bad-scheme")

    def test_crlf_bad_char(self):
        self.assertEqual(classify(b"ldap://h/\r\n"), "bad-char")

    def test_space_bad_char(self):
        self.assertEqual(classify(b"ldap://h/o=a b"), "bad-char")

    def test_hash_bad_char(self):
        self.assertEqual(classify(b"ldap://h/" + b"#"), "bad-char")

    def test_bracket_bad_char(self):
        self.assertEqual(classify(b"ldap://[::1]/"), "bad-char")

    def test_at_bad_char(self):
        self.assertEqual(classify(b"ldap://user" + bytes([64]) + b"h/"), "bad-char")

    def test_ldaps_bad_scheme(self):
        self.assertEqual(classify(b"ldaps://h/"), "bad-scheme")

    def test_http_bad_scheme(self):
        self.assertEqual(classify(b"http://h/"), "bad-scheme")

    def test_one_slash_bad_scheme(self):
        self.assertEqual(classify(b"ldap:/h"), "bad-scheme")

    def test_question_before_slash(self):
        self.assertEqual(classify(b"ldap://h?cn"), "bad-structure")

    def test_fifth_question(self):
        self.assertEqual(classify(b"ldap://h/?????"), "bad-structure")

    def test_four_questions_match_bare(self):
        self.assertEqual(classify(b"ldap://h"), classify(b"ldap://h/????"))

    def test_bad_percent(self):
        self.assertEqual(classify(b"ldap://h/o=%zz"), "bad-escape")

    def test_signed_percent_escape(self):
        self.assertEqual(classify(b"ldap://h/????a=%+0"), "bad-escape")
        self.assertEqual(classify(b"ldap://h/????a=%-0"), "bad-escape")

    def test_truncated_percent(self):
        self.assertEqual(classify(b"ldap://h/o=%2"), "bad-escape")

    def test_nul_in_dn(self):
        self.assertEqual(classify(b"ldap://h/o=%00"), "bad-escape")

    def test_nul_in_attribute(self):
        self.assertEqual(classify(b"ldap://h/?%00"), "bad-escape")

    def test_nul_in_scope(self):
        self.assertEqual(classify(b"ldap://h/??%00"), "bad-escape")

    def test_nul_in_filter(self):
        self.assertEqual(classify(b"ldap://h/???%00"), "bad-escape")

    def test_nul_in_extension_value(self):
        got = classify(b"ldap:///??sub??e-x=%00")
        self.assertIn('extensions="e-x=\\x00"', got)

    def test_non_ascii_bad_escape(self):
        self.assertEqual(classify(b"ldap://h/o=%c3%a9"), "bad-escape")

    def test_plus_not_space(self):
        got = classify(b"ldap://h/o=a+b")
        self.assertIn('dn="o=a+b"', got)

    def test_percent_once(self):
        got = classify(b"ldap://h/o=%253f")
        self.assertIn('dn="o=%3f"', got)

    def test_host_rules(self):
        self.assertEqual(classify(b"ldap://a..b/"), "bad-host")
        self.assertEqual(classify(b"ldap://-a/"), "bad-host")
        self.assertEqual(classify(b"ldap://a-/"), "bad-host")
        self.assertEqual(classify(b"ldap://a_b/"), "bad-host")
        self.assertEqual(classify(b"ldap://a%2eb/"), "bad-host")
        self.assertEqual(classify(b"ldap://:389/"), "bad-host")
        self.assertEqual(classify(b"ldap://h:1:2/"), "bad-host")
        self.assertEqual(classify(b"ldap://" + b"a" * 64 + b"/"), "bad-host")
        self.assertTrue(classify(b"ldap://" + b"a" * 63 + b"/").startswith("ldap-url-check "))
        got = classify(b"ldap://LDAP1.Example.Net/")
        self.assertIn('host="LDAP1.Example.Net"', got)

    def test_host_length(self):
        good = b"a" * 61 + b"." + b"a" * 63 + b"." + b"a" * 63 + b"." + b"a" * 63
        self.assertEqual(len(good), 253)
        self.assertTrue(classify(b"ldap://" + good).startswith("ldap-url-check "))
        bad = b"a" * 62 + good[61:]
        self.assertEqual(len(bad), 254)
        self.assertEqual(classify(b"ldap://" + bad), "bad-host")

    def test_port_rules(self):
        self.assertEqual(classify(b"ldap://h:bad/"), "bad-port")
        self.assertEqual(classify(b"ldap://h:/"), "bad-port")
        self.assertEqual(classify(b"ldap://h:0/"), "bad-port")
        self.assertEqual(classify(b"ldap://h:00/"), "bad-port")
        self.assertEqual(classify(b"ldap://h:0389/"), "bad-port")
        self.assertEqual(classify(b"ldap://h:65536/"), "bad-port")
        self.assertEqual(classify(b"ldap://h:123456/"), "bad-port")
        got = classify(b"ldap://h:65535/")
        self.assertIn(" port=65535 ", got)

    def test_scope_one(self):
        got = classify(b"LDAP://ldap1.example.com/c=GB?objectClass?ONE")
        self.assertIn(" scope=one ", got)
        self.assertIn('attributes="objectClass"', got)

    def test_scope_percent(self):
        got = classify(b"ldap://h/??%6f%6e%65")
        self.assertIn(" scope=one ", got)

    def test_scope_tree(self):
        self.assertEqual(classify(b"ldap://ldap.example.net/??tree"), "bad-scope")

    def test_attributes_star_and_list(self):
        self.assertIn('attributes="*"', classify(b"ldap://h/?"))
        self.assertIn('attributes="*"', classify(b"ldap://h/?*"))
        self.assertIn('attributes="cn,mail"', classify(b"ldap://h/?cn,mail"))

    def test_attributes_mixed(self):
        self.assertEqual(classify(b"ldap://h/?*,cn"), "bad-attribute")
        self.assertEqual(classify(b"ldap://h/?cn,"), "bad-attribute")
        self.assertEqual(classify(b"ldap://h/?1mail"), "bad-attribute")
        self.assertEqual(classify(b"ldap://h/?*,cn?%zz"), "bad-escape")
        self.assertEqual(classify(b"ldap://h/?,%zz"), "bad-escape")

    def test_extension_bind_and_critical(self):
        plain = classify(b"ldap:///??sub??e-bindname=cn=Manager%2cdc=example%2cdc=com")
        crit = classify(b"ldap:///??sub??!e-bindname=cn=Manager%2cdc=example%2cdc=com")
        self.assertIn('extensions="e-bindname=cn=Manager,dc=example,dc=com"', plain)
        self.assertIn('extensions="!e-bindname=cn=Manager,dc=example,dc=com"', crit)
        self.assertIn(" scope=sub ", plain)

    def test_extension_equals_in_value(self):
        got = classify(b"ldap://h/????a=b=c")
        self.assertIn('extensions="a=b=c"', got)
        self.assertIn('extensions="a,!b=c"', classify(b"ldap://h/????a,!b=c"))
        self.assertIn('extensions="e-bindname"', classify(b"ldap://h/????e-bindname"))

    def test_extension_empty_equals(self):
        self.assertEqual(classify(b"ldap://h/????a="), "bad-extension")
        self.assertEqual(classify(b"ldap://h/????!"), "bad-extension")
        self.assertEqual(classify(b"ldap://h/????a,,b"), "bad-extension")
        self.assertEqual(classify(b"ldap://h/????e--x"), "bad-extension")
        self.assertEqual(classify(b"ldap://h/????=value"), "bad-extension")
        self.assertEqual(classify(b"ldap://h/????e--x,b=%zz"), "bad-escape")
        self.assertEqual(classify(b"ldap://h/????e--x=%zz"), "bad-escape")

    def test_extension_oid(self):
        self.assertIn('extensions="1.2.3.4"', classify(b"ldap://h/????1.2.3.4"))
        self.assertIn('extensions="0.9"', classify(b"ldap://h/????0.9"))
        self.assertEqual(classify(b"ldap://h/????01.2"), "bad-extension")
        self.assertIn(
            'extensions="myLDAPURLExtension"',
            classify(b"ldap://h/????myLDAPURLExtension"),
        )

    def test_extra_slash_dn(self):
        got = classify(b"ldap:////")
        self.assertIn('dn="/"', got)

    def test_ipv4_labels(self):
        got = classify(b"ldap://127.0.0.1/")
        self.assertIn('host="127.0.0.1"', got)

    def test_filter_default_spelling(self):
        got = classify(b"ldap://h")
        self.assertIn('filter="(objectClass=*)"', got)

    def test_filter_keeps_case(self):
        got = classify(b"ldap://h/???(objectclass=*)")
        self.assertIn('filter="(objectclass=*)"', got)
        self.assertIn('filter="()"', classify(b"ldap://h/???()"))

    def test_rfc_examples(self):
        uni = classify(b"ldap:///o=University%20of%20Michigan,c=US")
        self.assertIn('host=""', uni)
        self.assertIn(" port=389 ", uni)
        self.assertIn('dn="o=University of Michigan,c=US"', uni)
        self.assertIn(" scope=base ", uni)
        postal = classify(
            b"ldap://ldap1.example.net/o=University%20of%20Michigan,c=US?postalAddress"
        )
        self.assertIn('attributes="postalAddress"', postal)
        port = classify(
            b"ldap://ldap1.example.net:6666/o=University%20of%20Michigan,c=US??sub?(cn=Babs%20Jensen)"
        )
        self.assertIn(" port=6666 ", port)
        self.assertIn('filter="(cn=Babs Jensen)"', port)
        self.assertIn(" scope=sub ", port)
        question = classify(b"ldap://ldap2.example.com/o=Question%3f,c=US?mail")
        self.assertIn('dn="o=Question?,c=US"', question)
        self.assertIn('attributes="mail"', question)
        four = classify(
            b"ldap://ldap3.example.com/o=Babsco,c=US???(four-octet=%5c00%5c00%5c00%5c04)"
        )
        upper = classify(
            b"ldap://ldap3.example.com/o=Babsco,c=US???(four-octet=%5C00%5C00%5C00%5C04)"
        )
        self.assertEqual(four, upper)
        self.assertIn('filter="(four-octet=\\\\00\\\\00\\\\00\\\\04)"', four)
        company = classify(b"ldap://ldap.example.com/o=An%20Example%5C2C%20Inc.,c=US")
        self.assertIn('dn="o=An Example\\\\2C Inc.,c=US"', company)

    def test_three_equivalent(self):
        one = classify(b"ldap://ldap.example.net")
        two = classify(b"ldap://ldap.example.net/")
        three = classify(b"ldap://ldap.example.net/?")
        self.assertEqual(one, two)
        self.assertEqual(two, three)

    def test_samples_cli(self):
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        clean = subprocess.run(
            [sys.executable, "-B", "-m", "ldap_url_check", "samples/clean.txt"],
            cwd=ROOT,
            env=env,
            capture_output=True,
        )
        self.assertEqual(clean.returncode, 0)
        self.assertEqual(clean.stderr, b"")
        self.assertTrue(clean.stdout.startswith(b"ldap-url-check "))
        bad = subprocess.run(
            [sys.executable, "-B", "-m", "ldap_url_check", "samples/bad.txt"],
            cwd=ROOT,
            env=env,
            capture_output=True,
        )
        self.assertEqual(bad.returncode, 1)
        self.assertEqual(bad.stdout, b"")
        self.assertEqual(bad.stderr, b"error bad-scope\n")

    def test_both_modules(self):
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        for mod in ("ldap_url_check", "ldap_url_check.cli"):
            done = subprocess.run(
                [sys.executable, "-B", "-m", mod, "samples/clean.txt"],
                cwd=ROOT,
                env=env,
                capture_output=True,
            )
            self.assertEqual(done.returncode, 0, mod)
            self.assertTrue(done.stdout.startswith(b"ldap-url-check "), mod)

    def test_fuzz_seed_4516(self):
        rng = random.Random(4516)
        alphabet = bytes(sorted(set(b"!%()*+,-./:=?_~") | set(range(48, 58)) | set(range(65, 91)) | set(range(97, 123))))
        for _ in range(80):
            blob = b"ldap://" + bytes(alphabet[rng.randrange(len(alphabet))] for _ in range(rng.randrange(0, 40)))
            got = classify(blob)
            if got.startswith("ldap-url-check "):
                self.assertTrue(got.endswith("\n"))
                self.assertNotIn("\n", got[:-1])
            else:
                self.assertIn(got, CODES)

    def test_export_hygiene(self):
        banned_words = ("software" + "-factory", "big" + "degen" + "energy")
        for path in project_texts(ROOT):
            text = path.read_text(encoding="utf-8")
            for word in banned_words:
                self.assertNotIn(word, text)
            self.assertNotIn("super" + "ficial", text.lower())
            for index, ch in enumerate(text):
                if ch == "#" and index + 1 < len(text) and text[index + 1].isdigit():
                    self.fail("hash digit in " + path.name)
                if ch == "&" and index + 1 < len(text) and text[index + 1] == "#":
                    self.fail("numeric ref in " + path.name)
            self.assertNotIn(chr(64), text)

    def test_export_hygiene_skips_checkout_metadata(self):
        banned = "big" + "degen" + "energy"
        owner_line = "* " + chr(64) + banned + "\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            git_dir = root / ".git"
            git_dir.mkdir()
            (git_dir / "index").write_bytes(b"\0")
            (root / "CODEOWNERS").write_text(owner_line, encoding="utf-8")
            github = root / ".github"
            github.mkdir()
            (github / "CODEOWNERS").write_text(owner_line, encoding="utf-8")
            (root / "README.md").write_text("ldap url checker\n", encoding="utf-8")
            texts = [path.read_text(encoding="utf-8") for path in project_texts(root)]
            self.assertEqual(texts, ["ldap url checker\n"])


if __name__ == "__main__":
    unittest.main()
