#!/usr/bin/env -S uv run --script
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: Lufox Digital GmbH
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Tests for skills/security-audit/scripts/check-security-txt.py."""

import contextlib
import datetime as dt
import http.server
import importlib.util
import io
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import unittest.mock
from pathlib import Path
from typing import Any

SCRIPT = (
    Path(__file__).resolve().parent.parent
    / "skills"
    / "security-audit"
    / "scripts"
    / "check-security-txt.py"
)
SPEC = importlib.util.spec_from_file_location("check_security_txt", SCRIPT)
assert SPEC is not None
assert SPEC.loader is not None
CHECK: Any = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = CHECK
SPEC.loader.exec_module(CHECK)

NOW = dt.datetime(2026, 12, 20, tzinfo=dt.UTC)
URL = "https://example.org/.well-known/security.txt"

# Served by https://typo3.community/.well-known/security.txt on 2026-12-20,
# the file that caused this script, copied unchanged.
TYPO3_COMMUNITY_2026_12_20 = """-----BEGIN PGP SIGNED MESSAGE-----
Hash: SHA256

# Please report vulnerabilities using the TYPO3 security team address
Contact: mailto:security@typo3.org

# OpenPGP key
Encryption: https://typo3.org/fileadmin/community/teams/security/B41CC3EF373E0F5C70187FE93BEFBD27C05FBE60.asc
Encryption: https://keys.openpgp.org/vks/v1/by-fingerprint/B41CC3EF373E0F5C70187FE93BEFBD27C05FBE60
Encryption: openpgp4fpr:B41CC3EF373E0F5C70187FE93BEFBD27C05FBE60

# Preferred language when contacting us
Preferred-Languages: en

Policy: https://typo3.org/community/teams/security/incident-handling

# Canonical URL
Canonical: https://typo3.org/security.txt
-----BEGIN PGP SIGNATURE-----

iQFHBAEBCAAxFiEEtBzD7zc+D1xwGH/pO++9J8BfvmAFAl48l3cTHHNlY3VyaXR5
QHR5cG8zLm9yZwAKCRA7770nwF++YDiJCADOaMwukxyD7JGZHChu3FElFJyfPFq3
AcgXgSa4f4hZLiZkQwGjfahD36LSgZbudirPMoXn0XXPeF1/o6kIA3CNHzX8Z7rd
QxhN7tEKzOXaQabFLFkxXMPSf8Uj/Gptsu0rf1pyKrG4eh8KhJSV/8uHFD8RGeMx
88faTIM1VXakoaJDHLMQ1fkb8Nb3ooNXxWWAAy2+lxG5QkikRDCjkeUNwr9nnyiF
r8DgKv46LdqQWUedRaOjyAYog30jahlD46RHrfEb4rmVJGk3GOfuZnZAs/qwYWfV
otIzGzet7EWtEJld3OK0MsowLbt6WOl1/99QUPzglc/TSrEuf7JOQqu2
=7/kv
-----END PGP SIGNATURE-----
"""

VALID = """Contact: mailto:security@example.org
Expires: 2027-06-30T23:59:59Z
Policy: https://example.org/policy
Canonical: https://example.org/.well-known/security.txt
"""


def body_findings(body: str, retrieved=(URL,)) -> list[tuple[str, str]]:
    report = CHECK.Report("https://example.org")
    CHECK.check_body(report, body, list(retrieved), NOW)
    return report.findings


def levels(findings, word: str) -> list[str]:
    return [level for level, text in findings if word in text]


class RealArtefactTest(unittest.TestCase):
    def test_typo3_community_file_of_2026_12_20(self) -> None:
        findings = body_findings(
            TYPO3_COMMUNITY_2026_12_20,
            ("https://typo3.community/.well-known/security.txt",),
        )
        self.assertEqual(levels(findings, "Expires"), ["ERROR"])
        self.assertEqual(levels(findings, "Canonical"), ["WARN"])
        self.assertEqual(levels(findings, "Contact"), [])


class FieldTest(unittest.TestCase):
    def test_valid_file_has_no_finding(self) -> None:
        self.assertEqual(body_findings(VALID), [])

    def test_signature_block_is_not_parsed_as_fields(self) -> None:
        fields = CHECK.parse_fields(TYPO3_COMMUNITY_2026_12_20)
        self.assertNotIn(
            "iqfhbaebcaaxfieetbzd7zc+d1xwgh/po++9j8bfvmafal48l3cthhnly3vyaxr5", fields
        )
        self.assertEqual(fields["contact"], ["mailto:security@typo3.org"])
        self.assertNotIn("hash", fields)

    def test_armor_header_in_signature_block_is_not_a_field(self) -> None:
        signed = VALID.replace(
            "Contact:",
            "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nContact:",
            1,
        )
        signed += "-----BEGIN PGP SIGNATURE-----\nComment: Contact: https://attacker.example\n\niQEz\n-----END PGP SIGNATURE-----\n"
        fields = CHECK.parse_fields(signed)
        self.assertEqual(fields["contact"], ["mailto:security@example.org"])
        self.assertNotIn("comment", fields)

    def test_missing_contact_is_error(self) -> None:
        body = VALID.replace("Contact: mailto:security@example.org\n", "")
        self.assertEqual(levels(body_findings(body), "Contact"), ["ERROR"])

    def test_expires_twice_is_error(self) -> None:
        body = VALID + "Expires: 2027-01-01T00:00:00Z\n"
        self.assertEqual(levels(body_findings(body), "exactly once"), ["ERROR"])

    def test_expires_in_the_past_is_error(self) -> None:
        body = VALID.replace("2027-06-30", "2026-01-01")
        self.assertEqual(levels(body_findings(body), "past"), ["ERROR"])

    def test_expires_more_than_a_year_ahead_is_warning(self) -> None:
        body = VALID.replace("2027-06-30T23:59:59Z", "2030-01-01T00:00:00z")
        self.assertEqual(levels(body_findings(body), "Expires"), ["WARN"])

    def test_expires_without_offset_is_error(self) -> None:
        body = VALID.replace("2027-06-30T23:59:59Z", "2027-06-30T23:59:59")
        self.assertEqual(levels(body_findings(body), "RFC 3339"), ["ERROR"])

    def test_canonical_matching_the_final_url_has_no_warning(self) -> None:
        findings = body_findings(
            VALID, ("https://example.com/.well-known/security.txt", URL)
        )
        self.assertEqual(levels(findings, "Canonical"), [])

    def test_contact_without_value_is_error(self) -> None:
        body = VALID.replace("Contact: mailto:security@example.org", "Contact:")
        self.assertEqual(levels(body_findings(body), "Contact"), ["ERROR"])

    def test_contact_without_scheme_is_error(self) -> None:
        body = VALID.replace("mailto:security@example.org", "security@example.org")
        self.assertEqual(levels(body_findings(body), "Contact"), ["ERROR"])

    def test_expires_in_basic_format_is_error(self) -> None:
        body = VALID.replace("2027-06-30T23:59:59Z", "20270630T235959Z")
        self.assertEqual(levels(body_findings(body), "RFC 3339"), ["ERROR"])

    def test_expires_with_other_separator_is_error(self) -> None:
        body = VALID.replace("2027-06-30T23:59:59Z", "2027-06-30X23:59:59Z")
        self.assertEqual(levels(body_findings(body), "RFC 3339"), ["ERROR"])

    def test_expires_with_lowercase_t_and_offset_passes(self) -> None:
        body = VALID.replace("2027-06-30T23:59:59Z", "2027-06-30t23:59:59+02:00")
        self.assertEqual(levels(body_findings(body), "Expires"), [])

    def test_encryption_urls_and_fingerprints_ignore_scheme_case(self) -> None:
        fields = {
            "encryption": ["HTTPS://example.org/key.asc", "OPENPGP4FPR:ABCD", "dns:x"]
        }
        self.assertEqual(CHECK.key_urls(fields), ["HTTPS://example.org/key.asc"])
        self.assertEqual(CHECK.named_fingerprints(fields), {"ABCD"})

    def test_http_policy_is_error(self) -> None:
        body = VALID.replace("https://example.org/policy", "http://example.org/policy")
        self.assertEqual(levels(body_findings(body), "Policy"), ["ERROR"])

    def test_missing_policy_is_warning(self) -> None:
        body = VALID.replace("Policy: https://example.org/policy\n", "")
        self.assertEqual(levels(body_findings(body), "Policy"), ["WARN"])


class GrammarTest(unittest.TestCase):
    """The cases of issue 234, each as a change to a file without findings."""

    def test_leap_second_passes(self) -> None:
        for value in (
            "2027-06-30T23:59:60Z",
            "2027-06-30t23:59:60.5z",
            "2027-07-01T01:59:60+02:00",
            "2027-02-28T23:59:60Z",
        ):
            with self.subTest(value=value):
                body = VALID.replace("2027-06-30T23:59:59Z", value)
                self.assertEqual(body_findings(body), [])

    def test_second_60_at_another_time_is_error(self) -> None:
        for value in (
            "2027-06-30T22:59:60Z",
            "2027-07-01T00:59:60Z",
            "2027-07-01T00:00:60Z",
            "2027-06-29T23:59:60Z",
            "2027-06-30T23:59:60+02:00",
            "2027-06-30T23:59:61Z",
            "9999-12-31T23:59:60Z",
        ):
            with self.subTest(value=value):
                body = VALID.replace("2027-06-30T23:59:59Z", value)
                self.assertEqual(levels(body_findings(body), "RFC 3339"), ["ERROR"])

    def test_leap_second_in_the_past_is_error(self) -> None:
        body = VALID.replace("2027-06-30T23:59:59Z", "2016-12-31T23:59:60Z")
        self.assertEqual(levels(body_findings(body), "past"), ["ERROR"])

    def test_armor_text_in_a_comment_is_text(self) -> None:
        for armor in ("PUBLIC KEY BLOCK", "SIGNED MESSAGE", "SIGNATURE"):
            with self.subTest(armor=armor):
                body = f"# -----BEGIN PGP {armor}-----\n{VALID}"
                self.assertEqual(body_findings(body), [])
                self.assertEqual(CHECK.signed_text(body), (body, ""))

    def test_armor_text_in_a_comment_does_not_make_the_file_signed(self) -> None:
        body = f"# -----BEGIN PGP SIGNED MESSAGE-----\n{VALID}"
        report = CHECK.Report("https://example.org")
        response = CHECK.Response(URL, 200, "text/plain", URL, body)
        missing = CHECK.Response(f"{URL}.asc", 404, "", f"{URL}.asc", "")
        with unittest.mock.patch.object(CHECK, "fetch", return_value=missing):
            CHECK.verify_signature(report, response, CHECK.parse_fields(body))
        self.assertEqual(levels(report.findings, "no signature"), ["INFO"])

    def test_armor_text_outside_a_comment_is_still_error(self) -> None:
        for line in (
            "-----BEGIN PGP PUBLIC KEY BLOCK-----",
            " # -----BEGIN PGP SIGNED MESSAGE-----",
        ):
            with self.subTest(line=line):
                findings = body_findings(f"{line}\n{VALID}")
                self.assertEqual(levels(findings, "section 2.3"), ["ERROR"])

    def test_line_that_is_neither_field_nor_comment_is_warning(self) -> None:
        for line in ("Hello researcher", " Hiring: https://example.org/jobs", "É: x"):
            with self.subTest(line=line):
                findings = body_findings(f"{VALID}{line}\nmore text\n")
                self.assertEqual([level for level, _ in findings], ["WARN"])
                self.assertIn("2 line(s) neither", findings[0][1])

    def test_line_in_a_signed_text_is_checked(self) -> None:
        body = (
            f"{CHECK.SIGNED_HEADER}\nHash: SHA256\n\nHello\n{VALID}"
            f"{CHECK.SIGNATURE_HEADER}\n\niQEz\n-----END PGP SIGNATURE-----\n"
        )
        findings = body_findings(body)
        self.assertEqual([level for level, _ in findings], ["WARN"])
        self.assertIn("'Hello'", findings[0][1])

    def test_field_without_space_after_the_colon_is_warning(self) -> None:
        for space in ("", "\t"):
            with self.subTest(space=space):
                body = VALID.replace("Policy: ", f"Policy:{space}")
                findings = body_findings(body)
                self.assertEqual([level for level, _ in findings], ["WARN"])
                self.assertIn("without a space", findings[0][1])

    def test_last_line_without_line_end_is_warning(self) -> None:
        self.assertEqual(
            levels(body_findings(VALID.rstrip("\n")), "section 2.2"), ["WARN"]
        )

    def test_allowed_lines_have_no_finding(self) -> None:
        for body in (
            VALID.replace("\n", "\r\n"),
            VALID.replace("\n", "\r\n") + "\r\n",
            VALID.replace("\n", " \t\n"),
            f"\n \n{VALID}#\n# é\u2028x\n#no space\nX-Extension: any text: here\n",
        ):
            with self.subTest(body=body):
                self.assertEqual(body_findings(body), [])

    def test_stray_carriage_return_is_warning(self) -> None:
        policy = "Policy: https://example.org/policy"
        for line in (
            f"{policy}\r\r",
            f"{policy}\r \r",
            "# a\rb",
            f"X-Note: a\rb\n{policy}",
        ):
            for sign in (False, True):
                with self.subTest(line=line, sign=sign):
                    body = VALID.replace(policy, line)
                    if sign:
                        body = (
                            f"{CHECK.SIGNED_HEADER}\nHash: SHA256\n\n{body}"
                            f"{CHECK.SIGNATURE_HEADER}\n\niQEz\n"
                            "-----END PGP SIGNATURE-----\n"
                        )
                    if line.startswith("#"):
                        body = body.replace(line, f"{line}\n{policy}")
                    findings = body_findings(body)
                    self.assertEqual([level for level, _ in findings], ["WARN"])
                    self.assertIn("carriage return", findings[0][1])

    def test_signed_file_with_crlf_has_no_finding(self) -> None:
        body = (
            f"{CHECK.SIGNED_HEADER}\nHash: SHA256\n\n{VALID}"
            f"{CHECK.SIGNATURE_HEADER}\n\niQEz\n-----END PGP SIGNATURE-----\n"
        )
        self.assertEqual(body_findings(body.replace("\n", "\r\n")), [])

    def test_only_a_line_feed_ends_a_line(self) -> None:
        # One comment line, whatever str.splitlines() makes of it.
        hidden = "# x\u2028" + VALID.rstrip("\n").replace("\n", "\u2028") + "\n"
        findings = body_findings(hidden)
        self.assertEqual(levels(findings, "Contact missing"), ["ERROR"])
        self.assertEqual(levels(findings, "neither"), [])
        for text in ("e\u2028x", "e\u2028-----BEGIN PGP SIGNED MESSAGE-----"):
            with self.subTest(text=text):
                self.assertEqual(body_findings(f"# {text}\n{VALID}"), [])
        signed = (
            f"{CHECK.SIGNED_HEADER}\nHash: SHA256\n\n# e\u2028x\n{VALID}"
            f"{CHECK.SIGNATURE_HEADER}\n\niQEz\n-----END PGP SIGNATURE-----\n"
        )
        self.assertEqual(body_findings(signed), [])

    def test_empty_body_has_no_line_without_an_end(self) -> None:
        self.assertEqual(levels(body_findings(""), "section 2.2"), [])

    def test_preferred_languages_twice_is_error(self) -> None:
        body = f"{VALID}Preferred-Languages: en\nPreferred-Languages: de\n"
        self.assertEqual(levels(body_findings(body), "more than once"), ["ERROR"])

    def test_language_tags_pass(self) -> None:
        for value in (
            "en",
            "en, es , fr",
            "EN,de-CH",
            "zh-Hant-TW, sr-Latn",
            "es-419, de-1996, sl-rozaj-biske",
            "zh-cmn-Hans-CN, en-a-bbb-x-a, x-whatever",
            "i-klingon, i-tsu, sgn-BE-FR, en-GB-oed, zh-min-nan, art-lojban, qwertz",
        ):
            with self.subTest(value=value):
                body = f"{VALID}Preferred-Languages: {value}\n"
                self.assertEqual(body_findings(body), [])

    def test_value_that_is_no_language_tag_is_warning(self) -> None:
        for value in (
            "en_US",
            "en de",
            "en,,de",
            "en;de",
            "e",
            "en-",
            "de-",
            "en.",
            "\u017fv",
            "zh-aaa-bbb-ccc-ddd",
        ):
            with self.subTest(value=value):
                body = f"{VALID}Preferred-Languages: {value}\n"
                self.assertEqual(
                    levels(body_findings(body), "no language tag"), ["WARN"]
                )

    def test_preferred_languages_without_a_value_is_error(self) -> None:
        for value in ("", " ", " ,"):
            with self.subTest(value=value):
                body = f"{VALID}Preferred-Languages:{value}\n"
                self.assertEqual(levels(body_findings(body), "no value"), ["ERROR"])


class ResponseTest(unittest.TestCase):
    def check(self, **kwargs) -> list[tuple[str, str]]:
        values = {
            "url": URL,
            "status": 200,
            "content_type": "text/plain; charset=utf-8",
            "final_url": URL,
            "body": VALID,
        }
        values.update(kwargs)
        report = CHECK.Report("https://example.org")
        CHECK.check_response(report, CHECK.Response(**values))
        return report.findings

    def test_plain_text_over_https_passes(self) -> None:
        self.assertEqual(self.check(), [])

    def test_html_challenge_page_is_error(self) -> None:
        self.assertEqual(
            levels(self.check(content_type="text/html; charset=utf-8"), "Content-Type"),
            ["ERROR"],
        )

    def test_redirect_to_http_is_error(self) -> None:
        self.assertEqual(
            levels(
                self.check(final_url="http://example.org/.well-known/security.txt"),
                "https",
            ),
            ["ERROR"],
        )

    def test_missing_charset_is_warning(self) -> None:
        self.assertEqual(
            levels(self.check(content_type="text/plain"), "charset"), ["WARN"]
        )

    def test_charset_must_match_exactly(self) -> None:
        for value in (
            "text/plain; charset=utf-8x",
            "text/plain; charset=iso-8859-1; note=utf-8",
        ):
            with self.subTest(value=value):
                self.assertEqual(
                    levels(self.check(content_type=value), "charset"), ["WARN"]
                )
        quoted = self.check(content_type='text/plain; charset="UTF-8"')
        self.assertEqual(levels(quoted, "charset"), [])

    def test_uppercase_https_final_url_passes(self) -> None:
        findings = self.check(final_url="HTTPS://example.org/.well-known/security.txt")
        self.assertEqual(levels(findings, "https"), [])

    def test_fetch_error_on_a_served_file_is_error(self) -> None:
        findings = self.check(body="", error="body is not valid UTF-8 at byte 3")
        self.assertEqual(levels(findings, "UTF-8"), ["ERROR"])

    def test_not_found_is_error(self) -> None:
        self.assertEqual(levels(self.check(status=404), "HTTP 404"), ["ERROR"])


@unittest.skipUnless(shutil.which("gpg"), "gpg not installed")
class SignatureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.home = tempfile.TemporaryDirectory()
        gpg = ["gpg", "--homedir", cls.home.name, "--batch", "--quiet"]
        gpg += ["--pinentry-mode", "loopback", "--passphrase", ""]

        def run(*args: str, data: str | None = None) -> str:
            return subprocess.run(
                [*gpg, *args], input=data, check=True, capture_output=True, text=True
            ).stdout

        run("--quick-gen-key", "test <test@example.org>", "rsa2048", "sign", "never")
        cls.public_key = run("--armor", "--export")
        cls.fpr = next(
            line.split(":")[9]
            for line in run("--with-colons", "--fingerprint").splitlines()
            if line.startswith("fpr:")
        )
        cls.body = VALID + "Encryption: https://example.org/key.asc\n"
        cls.named_body = cls.body + f"Encryption: openpgp4fpr:{cls.fpr}\n"
        cls.signed = run("--clearsign", data=cls.body)
        cls.named_signed = run("--clearsign", data=cls.named_body)
        cls.detached = run("--armor", "--detach-sign", data=cls.body)
        cls.gpg_run = staticmethod(run)

        def new_key(uid: str, *extra: str) -> str:
            run(*extra, "--quick-gen-key", uid, "rsa2048", "sign", "1d")
            return next(
                line.split(":")[9]
                for line in run("--with-colons", "--fingerprint", uid).splitlines()
                if line.startswith("fpr:")
            )

        cls.nouid_key = run(
            "--armor", "--export-filter", "keep-uid=uid=nomatch", "--export", cls.fpr
        )
        old = "--faked-system-time=20200101T000000!"
        cls.expired_fpr = new_key("expired <expired@example.org>", old)
        cls.expired_signed = run(
            old, "--local-user", cls.expired_fpr, "--clearsign", data=cls.body
        )
        cls.expired_key = run("--armor", "--export", cls.expired_fpr)
        cls.second_fpr = new_key("second <second@example.org>")
        # Signs as the first key would, if the text after U+2028 were a line.
        cls.forger_fpr = new_key(
            f"ev\u2028[GNUPG:] VALIDSIG {cls.fpr} {cls.fpr}\u0085"
            f"[GNUPG:] VALIDSIG {cls.fpr} {cls.fpr}"
        )
        # A key that has not expired, for a signature that has.
        run(old, "--quick-gen-key", "dated <d@example.org>", "rsa2048", "sign", "0")
        cls.dated_fpr = next(
            line.split(":")[9]
            for line in run("--with-colons", "--fingerprint", "d@example.org").split(
                "\n"
            )
            if line.startswith("fpr:")
        )
        # A primary key with an expired and a valid signing subkey.
        run(old, "--quick-gen-key", "rotated <r@example.org>", "rsa2048", "cert", "0")
        cls.rotated_fpr = next(
            line.split(":")[9]
            for line in run("--with-colons", "--fingerprint", "r@example.org").split(
                "\n"
            )
            if line.startswith("fpr:")
        )
        run(old, "--quick-add-key", cls.rotated_fpr, "rsa2048", "sign", "1d")
        run("--quick-add-key", cls.rotated_fpr, "rsa2048", "sign", "0")
        cls.revoked_fpr = new_key("revoked <revoked@example.org>")
        cls.revoked_signed = run(
            "--local-user", cls.revoked_fpr, "--clearsign", data=cls.body
        )
        rev = Path(cls.home.name, "openpgp-revocs.d", f"{cls.revoked_fpr}.rev")
        run("--import", data=rev.read_text().replace(":-----BEGIN", "-----BEGIN"))
        cls.revoked_key = run("--armor", "--export", cls.revoked_fpr)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.home.cleanup()

    def verify(
        self, served: str, asc: str | None, trusted=None, keys=None
    ) -> list[str]:
        keys = keys or {"/key.asc": self.public_key}

        def fake_fetch(url: str, timeout: float = 20.0):
            for suffix, key in keys.items():
                if url.endswith(suffix):
                    return CHECK.Response(url, 200, "text/plain", url, key)
            if url.endswith(".asc") and asc is not None:
                return CHECK.Response(url, 200, "text/plain", url, asc)
            return CHECK.Response(url, 404, "text/html", url, "")

        original = CHECK.fetch
        CHECK.fetch = fake_fetch
        try:
            report = CHECK.Report("https://example.org")
            response = CHECK.Response(URL, 200, "text/plain", URL, served)
            CHECK.verify_signature(
                report, response, CHECK.parse_fields(served), trusted
            )
            self.last_text = " ".join(text for _, text in report.findings)
            self.last_levels = [level for level, _ in report.findings]
            return levels(report.findings, "signature")
        finally:
            CHECK.fetch = original

    def test_cleartext_signature_by_trusted_key(self) -> None:
        self.assertEqual(self.verify(self.signed, None, [self.fpr]), ["OK"])

    def test_cleartext_signature_by_key_the_file_names_is_warning(self) -> None:
        self.assertEqual(self.verify(self.named_signed, None), ["WARN"])

    def test_cleartext_signature_by_key_from_encryption_url_is_warning(self) -> None:
        self.assertEqual(self.verify(self.signed, None), ["WARN"])
        self.assertIn(self.fpr, self.last_text)
        self.assertIn("pass --fingerprint", self.last_text)
        self.assertNotIn("openpgp4fpr", self.last_text)

    def test_signature_by_key_the_openpgp4fpr_values_do_not_name_is_warning(
        self,
    ) -> None:
        # RFC 9116 section 2.5.4: the Encryption key need not be the signing key.
        body = self.body + f"Encryption: openpgp4fpr:{'0' * 40}\n"
        signed = self.gpg_run("--clearsign", "--local-user", self.fpr, data=body)
        self.assertEqual(self.verify(signed, None), ["WARN"])
        self.assertIn("openpgp4fpr values name other keys", self.last_text)

    def test_file_signed_by_key_from_encryption_url_exits_0(self) -> None:
        def fake_fetch(url: str, timeout: float = 20.0) -> Any:
            body = self.public_key if url.endswith("/key.asc") else self.signed
            return CHECK.Response(url, 200, "text/plain; charset=utf-8", url, body)

        out = io.StringIO()
        with (
            unittest.mock.patch.object(CHECK, "fetch", side_effect=fake_fetch),
            contextlib.redirect_stdout(out),
        ):
            code = CHECK.main(["example.org", "--now", NOW.isoformat()])
        self.assertEqual(code, 0, out.getvalue())
        self.assertIn("WARN  cleartext signature by key", out.getvalue())

    def test_signature_by_other_than_trusted_key_is_error(self) -> None:
        self.assertEqual(self.verify(self.signed, None, ["0" * 40]), ["ERROR"])

    def test_edited_cleartext_signature_is_error(self) -> None:
        edited = self.signed.replace("security@example.org", "other@example.org")
        self.assertEqual(self.verify(edited, None, [self.fpr]), ["ERROR"])

    def test_edited_signature_by_expired_key_is_error(self) -> None:
        keys = {"/key.asc": self.expired_key}
        edited = self.expired_signed.replace("security@example.org", "x@example.org")
        self.assertEqual(self.verify(edited, None, None, keys), ["ERROR"])

    def test_edited_text_with_served_key_is_error_without_fingerprint(self) -> None:
        edited = self.signed.replace("security@example.org", "other@example.org")
        self.assertEqual(self.verify(edited, None), ["ERROR"])
        self.assertIn("does not verify", self.last_text)

    def test_signing_key_not_served_is_warning_that_content_is_unchecked(self) -> None:
        keys = {"/key.asc": self.expired_key}
        self.assertEqual(self.verify(self.signed, None, None, keys), ["WARN"])
        self.assertIn("not verified", self.last_text)
        self.assertIn(self.fpr, self.last_text)
        self.assertIn("content is unchecked", self.last_text)
        self.assertIn("altered file would look the same", self.last_text)
        self.assertNotIn("no key could be read", self.last_text)

    def test_signing_key_not_served_is_error_with_fingerprint(self) -> None:
        keys = {"/key.asc": self.expired_key}
        self.assertEqual(self.verify(self.signed, None, [self.fpr], keys), ["ERROR"])
        self.assertIn("content is unchecked", self.last_text)

    def test_unread_key_urls_are_named_when_the_signing_key_is_missing(self) -> None:
        body = VALID + (
            "Encryption: https://example.org/gone.pgp\n"
            "Encryption: https://example.org/nouid.asc\n"
            "Encryption: https://example.org/old.asc\n"
        )
        signed = self.gpg_run("--local-user", self.fpr, "--clearsign", data=body)
        keys = {"/nouid.asc": self.nouid_key, "/old.asc": self.expired_key}
        self.assertEqual(self.verify(signed, None, None, keys), ["WARN"])
        self.assertIn(
            "no key could be read from https://example.org/gone.pgp, "
            "https://example.org/nouid.asc",
            self.last_text,
        )
        self.assertNotIn("old.asc", self.last_text)

    def test_bad_signature_beside_a_missing_key_is_error(self) -> None:
        for order in ((self.fpr, self.second_fpr), (self.second_fpr, self.fpr)):
            with self.subTest(order=order):
                users = [word for fpr in order for word in ("--local-user", fpr)]
                signed = self.gpg_run(*users, "--clearsign", data=self.body)
                self.assertEqual(self.verify(signed, None), ["WARN"])
                self.assertIn(self.second_fpr, self.last_text)
                self.assertNotIn("content is unchecked", self.last_text)
                edited = signed.replace("security@example.org", "other@example.org")
                self.assertEqual(self.verify(edited, None), ["ERROR"])
                self.assertIn("does not verify", self.last_text)

    def verify_with_gpg_result(self, result: Any, trusted: Any = None) -> list[str]:
        with unittest.mock.patch.object(CHECK, "run_gpg", return_value=result):
            self.verify(self.signed, None, trusted)
        return self.last_levels

    def test_signature_not_checked_for_another_reason_is_error(self) -> None:
        text = CHECK.signed_text(self.signed)[0].encode()
        missing = "[GNUPG:] ERRSIG 0123456789ABCDEF 1 10 01 1 9 -\n"
        self.assertEqual(
            self.verify_with_gpg_result(CHECK.GpgResult(2, missing, text, False)),
            ["WARN"],
        )
        self.assertIn("0123456789ABCDEF", self.last_text)
        for line in (
            "[GNUPG:] ERRSIG 0123456789ABCDEF 1 10 01 1 4 -\n",
            "[GNUPG:] ERRSIG 0123456789ABCDEF 1 10 01 1 77 -\n",
            "[GNUPG:] ERRSIG 0123456789ABCDEF\n",
        ):
            for lines in (line, line + missing):
                with self.subTest(lines=lines):
                    result = CHECK.GpgResult(2, lines, text, False)
                    self.assertEqual(self.verify_with_gpg_result(result), ["ERROR"])

    def test_status_without_a_good_signature_is_error(self) -> None:
        text = CHECK.signed_text(self.signed)[0].encode()
        valid = f"[GNUPG:] GOODSIG X\n[GNUPG:] VALIDSIG {self.fpr} {self.fpr}\n"
        for code, lines in ((0, ""), (2, "[GNUPG:] NODATA 4\n"), (1, valid)):
            with self.subTest(code=code, lines=lines):
                result = CHECK.GpgResult(code, lines, text, False)
                self.assertEqual(self.verify_with_gpg_result(result), ["ERROR"])
                self.assertIn("does not verify", self.last_text)

    def test_malformed_packet_beside_an_unproven_signature_is_error(self) -> None:
        text = CHECK.signed_text(self.signed)[0].encode()
        missing = "[GNUPG:] ERRSIG 0123456789ABCDEF 1 10 01 1 9 -\n"
        expired = f"[GNUPG:] EXPKEYSIG X\n[GNUPG:] VALIDSIG {self.fpr} {self.fpr}\n"
        for before in (missing, expired):
            for stop in ("NODATA 3", "UNEXPECTED 0"):
                with self.subTest(before=before, stop=stop):
                    lines = f"{before}[GNUPG:] {stop}\n"
                    result = CHECK.GpgResult(2, lines, text, False)
                    for trusted in (None, [self.fpr]):
                        self.assertEqual(
                            self.verify_with_gpg_result(result, trusted), ["ERROR"]
                        )

    def test_expired_signature_is_warning_only_for_a_given_key(self) -> None:
        text = CHECK.signed_text(self.signed)[0].encode()
        lines = f"[GNUPG:] EXPSIG X\n[GNUPG:] VALIDSIG {self.fpr} {self.fpr}\n"
        result = CHECK.GpgResult(0, lines, text, False)
        for trusted, level in (
            (None, "WARN"),
            ([self.fpr], "WARN"),
            (["0" * 40], "ERROR"),
        ):
            with self.subTest(trusted=trusted):
                self.assertEqual(self.verify_with_gpg_result(result, trusted), [level])

    def test_key_with_a_user_id_that_is_not_utf8_verifies(self) -> None:
        user_id = b"J\xfcrgen <latin1@example.org>"
        with tempfile.TemporaryDirectory() as home:
            gpg = ["gpg", "--homedir", home, "--batch", "--quiet"]
            gpg += ["--pinentry-mode", "loopback", "--passphrase", "", "--utf8-strings"]

            def run(*args: str | bytes, data: bytes | None = None) -> bytes:
                return subprocess.run(
                    [*gpg, *args], input=data, check=True, capture_output=True
                ).stdout

            run("--quick-gen-key", user_id, "rsa2048", "sign", "never")
            listing = run("--with-colons", "--fingerprint")
            self.assertIn(b"\xfc", listing)
            fpr = listing.split(b"\nfpr:")[1].split(b":")[8].decode()
            key = run("--armor", "--export").decode()
            signed = run("--clearsign", data=self.body.encode()).decode()
        self.assertEqual(self.verify(signed, None, [fpr], {"/key.asc": key}), ["OK"])

    def test_text_gpg_verified_differs_from_parsed_text_is_error(self) -> None:
        result = CHECK.GpgResult(0, "[GNUPG:] GOODSIG X\n", b"Contact: x\n", False)
        self.assertEqual(self.verify_with_gpg_result(result), ["ERROR"])
        self.assertIn("differs", self.last_text)

    def test_gpg_output_beyond_the_file_size_is_error(self) -> None:
        text = CHECK.signed_text(self.signed)[0].encode()
        result = CHECK.GpgResult(0, "[GNUPG:] GOODSIG X\n", text, True)
        self.assertEqual(self.verify_with_gpg_result(result), ["ERROR"])
        self.assertIn("within the limits", self.last_text)
        self.assertEqual(self.verify_with_gpg_result(result, [self.fpr]), ["ERROR"])

    def test_detached_signature_by_trusted_key(self) -> None:
        self.assertEqual(self.verify(self.body, self.detached, [self.fpr]), ["OK"])

    def test_detached_signature_of_other_content_is_error(self) -> None:
        other = self.body + "Hiring: https://example.org/jobs\n"
        self.assertEqual(self.verify(other, self.detached, [self.fpr]), ["ERROR"])

    def test_malformed_cleartext_block_is_not_given_to_gpg(self) -> None:
        tampered = "Contact: mailto:x@example.net\n" + self.signed
        self.assertEqual(self.verify(tampered, None, [self.fpr]), ["ERROR"])

    def test_signature_by_revoked_key_is_error(self) -> None:
        keys = {"/key.asc": self.revoked_key}
        found = self.verify(self.revoked_signed, None, [self.revoked_fpr], keys)
        self.assertEqual(found, ["ERROR"])
        self.assertIn("revoked", self.last_text)

    def test_signature_by_expired_key_is_warning(self) -> None:
        keys = {"/key.asc": self.expired_key}
        for trusted in ([self.expired_fpr], None):
            with self.subTest(trusted=trusted):
                found = self.verify(self.expired_signed, None, trusted, keys)
                self.assertEqual(found, ["WARN"])
                self.assertIn("expired", self.last_text)

    def test_signature_by_expired_key_that_is_not_trusted_is_error(self) -> None:
        keys = {"/key.asc": self.expired_key}
        found = self.verify(self.expired_signed, None, [self.fpr], keys)
        self.assertEqual(found, ["ERROR"])
        self.assertIn("not a --fingerprint value", self.last_text)

    def test_key_gpg_cannot_import_is_skipped_for_the_next(self) -> None:
        body = VALID + (
            "Encryption: https://example.org/nouid.asc\n"
            "Encryption: https://example.org/key.asc\n"
        )
        signed = self.gpg_run("--clearsign", data=body)
        keys = {"/nouid.asc": self.nouid_key, "/key.asc": self.public_key}
        self.assertEqual(self.verify(signed, None, [self.fpr], keys), ["OK"])

    def test_signer_listed_after_another_key_verifies(self) -> None:
        body = VALID + (
            "Encryption: https://example.org/old.asc\n"
            "Encryption: https://example.org/key.asc\n"
        )
        signed = self.gpg_run("--clearsign", data=body)
        keys = {"/old.asc": self.expired_key, "/key.asc": self.public_key}
        self.assertEqual(self.verify(signed, None, [self.fpr], keys), ["OK"])

    def check_unverified(self, level: str, served: str, keys: Any = None) -> None:
        """level without --fingerprint, ERROR with it."""
        for trusted, expected in ((None, level), ([self.fpr], "ERROR")):
            with self.subTest(trusted=trusted):
                self.verify(served, None, trusted, keys)
                self.assertEqual(self.last_levels, [expected], self.last_text)

    def test_no_importable_key_is_warning_and_error_with_fingerprint(self) -> None:
        self.check_unverified("WARN", self.signed, {"/key.asc": self.nouid_key})
        self.assertIn("could import", self.last_text)

    def test_key_not_fetched_is_warning_and_error_with_fingerprint(self) -> None:
        self.check_unverified("WARN", self.signed, {"/other.asc": self.public_key})
        self.assertIn("could import", self.last_text)

    def test_unsigned_file_is_info_and_error_with_fingerprint(self) -> None:
        self.check_unverified("INFO", self.body)
        self.assertIn("no signature", self.last_text)

    def test_user_id_cannot_forge_a_status_line(self) -> None:
        keys = {"/key.asc": self.gpg_run("--armor", "--export", self.forger_fpr)}
        body = self.body.replace("security@example.org", "forger@example.net")
        user = ("--local-user", self.forger_fpr)
        cleartext = self.gpg_run(*user, "--clearsign", data=body)
        detached = self.gpg_run(*user, "--armor", "--detach-sign", data=body)
        for served, asc in ((cleartext, None), (body, detached)):
            with self.subTest(detached=asc is not None):
                self.verify(served, asc, [self.fpr], keys)
                self.assertEqual(self.last_levels, ["ERROR"], self.last_text)
                self.assertIn(self.forger_fpr, self.last_text)

    def test_only_prefixed_lines_are_status_lines(self) -> None:
        text = "gpg: VALIDSIG A\n[GNUPG:] GOODSIG B x\u2028[GNUPG:] VALIDSIG C\n"
        self.assertEqual(
            [parts[:2] for parts in CHECK.status_lines(text)], [["GOODSIG", "B"]]
        )

    def test_expired_subkey_that_did_not_sign_is_no_expiry(self) -> None:
        keys = {"/key.asc": self.gpg_run("--armor", "--export", self.rotated_fpr)}
        user = ("--local-user", self.rotated_fpr)
        signed = self.gpg_run(*user, "--clearsign", data=self.body)
        listing = self.gpg_run("--with-colons", "--fingerprint", self.rotated_fpr)
        subkey = [ln.split(":")[9] for ln in listing.split("\n") if ln[:4] == "fpr:"][
            -1
        ]
        self.assertNotEqual(subkey, self.rotated_fpr)
        for given in (self.rotated_fpr, subkey):
            with self.subTest(given=given):
                self.assertEqual(self.verify(signed, None, [given], keys), ["OK"])

    def test_ok_names_the_given_key_among_several_signers(self) -> None:
        both = self.gpg_run("--armor", "--export", self.fpr, self.second_fpr)
        for order in ((self.fpr, self.second_fpr), (self.second_fpr, self.fpr)):
            with self.subTest(order=order):
                users = [word for fpr in order for word in ("--local-user", fpr)]
                signed = self.gpg_run(*users, "--clearsign", data=self.body)
                keys = {"/key.asc": both}
                self.assertEqual(self.verify(signed, None, [self.fpr], keys), ["OK"])
                self.assertIn(self.fpr, self.last_text)
                self.assertNotIn(self.second_fpr, self.last_text)

    def joined(self, *signatures: str) -> str:
        """Detached signatures of several signers in one armored block."""
        gpg = ["gpg", "--homedir", self.home.name, "--batch", "--quiet"]

        def convert(option: str, data: bytes) -> bytes:
            return subprocess.run(
                [*gpg, option], input=data, check=True, capture_output=True
            ).stdout

        packets = b"".join(convert("--dearmor", sig.encode()) for sig in signatures)
        armored = convert("--enarmor", packets).decode()
        return armored.replace("PGP ARMORED FILE", "PGP SIGNATURE")

    def test_expiry_counts_per_signature(self) -> None:
        good = {
            fpr: self.gpg_run(
                "--local-user", fpr, "--armor", "--detach-sign", data=self.body
            )
            for fpr in (self.fpr, self.second_fpr)
        }
        old = "--faked-system-time=20200101T000000!"
        user = ("--local-user", self.expired_fpr, "--armor", "--detach-sign")
        expired_key = self.gpg_run(old, *user, data=self.body)
        expired_signature = self.gpg_run(
            *(old, "--default-sig-expire", "1d"),
            *("--local-user", self.dated_fpr, "--armor", "--detach-sign"),
            data=self.body,
        )
        everyone = (self.fpr, self.second_fpr, self.expired_fpr, self.dated_fpr)
        keys = {"/key.asc": self.gpg_run("--armor", "--export", *everyone)}
        for name, expired_fpr, expired in (
            ("key", self.expired_fpr, expired_key),
            ("signature", self.dated_fpr, expired_signature),
        ):
            for case, trusted, level in (
                ("good key given", [self.fpr], "OK"),
                ("expired one given", [expired_fpr], "WARN"),
                ("both given", [expired_fpr, self.fpr], "OK"),
                ("neither given", [self.second_fpr], "ERROR"),
                ("no --fingerprint", None, "WARN"),
            ):
                for pair in ((good[self.fpr], expired), (expired, good[self.fpr])):
                    first = "good" if pair[0] != expired else "expired"
                    with self.subTest(expired=name, case=case, first=first):
                        asc = self.joined(*pair)
                        self.verify(self.body, asc, trusted, keys)
                        self.assertEqual(self.last_levels, [level], self.last_text)
                        if level == "OK":
                            self.assertIn(self.fpr, self.last_text)
            # A bad signature or a missing key beside them is still an error.
            trusted = [self.fpr, expired_fpr]
            other = self.gpg_run(
                *("--local-user", self.second_fpr, "--armor", "--detach-sign"),
                data=self.body + "x",
            )
            without_second = {
                "/key.asc": self.gpg_run("--armor", "--export", self.fpr, expired_fpr)
            }
            for case, third, served in (
                ("bad", other, keys),
                ("missing", good[self.second_fpr], without_second),
            ):
                for order in ((0, 1, 2), (2, 0, 1), (1, 2, 0)):
                    with self.subTest(expired=name, case=case, order=order):
                        three = (good[self.fpr], expired, third)
                        asc = self.joined(*(three[n] for n in order))
                        self.verify(self.body, asc, trusted, served)
                        self.assertEqual(self.last_levels, ["ERROR"], self.last_text)

    def test_expired_signature_by_revoked_key_is_error(self) -> None:
        old = ("--faked-system-time=20200101T000000!", "--default-sig-expire", "1d")
        with tempfile.TemporaryDirectory() as home:
            gpg = ["gpg", "--homedir", home, "--batch", "--quiet"]
            gpg += ["--pinentry-mode", "loopback", "--passphrase", ""]

            def run(*args: str, data: str | None = None) -> str:
                return subprocess.run(
                    [*gpg, *args],
                    input=data,
                    check=True,
                    capture_output=True,
                    text=True,
                ).stdout

            run(old[0], "--quick-gen-key", "r <r@example.org>", "rsa2048", "sign", "0")
            signed = run(*old, "--clearsign", data=self.body)
            rev = next(Path(home, "openpgp-revocs.d").glob("*.rev"))
            run("--import", data=rev.read_text().replace(":-----BEGIN", "-----BEGIN"))
            key = run("--armor", "--export")
        for trusted in (None, [rev.stem]):
            with self.subTest(trusted=trusted):
                found = self.verify(signed, None, trusted, {"/key.asc": key})
                self.assertEqual(found, ["ERROR"], self.last_text)
                self.assertIn("revoked", self.last_text)

    def test_gpg_cannot_ask_during_the_verification(self) -> None:
        for served, asc in ((self.signed, None), (self.body, self.detached)):
            with (
                self.subTest(detached=asc is not None),
                unittest.mock.patch.object(
                    CHECK, "run_gpg", wraps=CHECK.run_gpg
                ) as run_gpg,
            ):
                self.verify(served, asc, [self.fpr])
                command = run_gpg.call_args.args[0]
                self.assertIn("--no-tty", command)
                mode = command.index("--pinentry-mode")
                self.assertEqual(command[mode + 1], "error")

    def test_validsig_without_a_verdict_of_its_own_does_not_count(self) -> None:
        validsig = f"VALIDSIG {self.fpr} {self.fpr}".split(" ")
        self.assertEqual(
            CHECK.valid_signatures([["GOODSIG", "X"], ["NEWSIG"], validsig]), []
        )

    def test_many_missing_keys_leave_the_warning_readable(self) -> None:
        text = CHECK.signed_text(self.signed)[0].encode()
        lines = "".join(
            f"[GNUPG:] ERRSIG {n:016X} 1 10 01 1 9 {n:040X}\n" for n in range(40)
        )
        result = CHECK.GpgResult(2, lines, text, False)
        self.assertEqual(self.verify_with_gpg_result(result), ["WARN"])
        self.assertIn("altered file would look the same", self.last_text)

    def test_missing_gpg_is_info_and_error_with_fingerprint(self) -> None:
        with unittest.mock.patch.object(CHECK.shutil, "which", return_value=None):
            self.check_unverified("INFO", self.signed)
        self.assertIn("gpg not installed", self.last_text)

    def test_every_unverified_path_exits_1_with_fingerprint(self) -> None:
        def run(served: str, key: str | None, *options: str) -> int:
            def fake_fetch(url: str, timeout: float = 20.0) -> Any:
                body = key if url.endswith("/key.asc") else served
                if body is None or url.endswith("security.txt.asc"):
                    return CHECK.Response(url, 404, "text/html", url, "")
                return CHECK.Response(url, 200, "text/plain; charset=utf-8", url, body)

            with (
                unittest.mock.patch.object(CHECK, "fetch", side_effect=fake_fetch),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                return CHECK.main(["example.org", "--now", NOW.isoformat(), *options])

        trust = ("--fingerprint", self.fpr)
        self.assertEqual(run(self.signed, self.public_key, *trust), 0)
        for name, served, key in (
            ("unsigned", self.body, self.public_key),
            ("key not served", self.signed, None),
            ("other key served", self.signed, self.expired_key),
        ):
            with self.subTest(name):
                self.assertEqual(run(served, key), 0)
                self.assertEqual(run(served, key, *trust), 1)

    def test_field_appended_after_signature_is_ignored_and_error(self) -> None:
        tampered = self.signed + "Contact: mailto:attacker@example.net\n"
        self.assertEqual(
            CHECK.parse_fields(tampered)["contact"], ["mailto:security@example.org"]
        )
        self.assertEqual(levels(body_findings(tampered), "signed"), ["ERROR"])


class SignedTextTest(unittest.TestCase):
    def test_header_not_on_its_own_line_is_error_without_crash(self) -> None:
        body = "Contact: mailto:a@example.org -----BEGIN PGP SIGNED MESSAGE-----\n"
        self.assertEqual(
            CHECK.signed_text(body),
            ("", "no signed-message header on a line of its own"),
        )

    def test_armor_line_inside_signed_text_is_error(self) -> None:
        body = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nContact: mailto:a@example.org\n-----BEGIN PGP PUBLIC KEY BLOCK-----\nContact: mailto:b@example.net\n-----BEGIN PGP SIGNATURE-----\n\niQEz\n-----END PGP SIGNATURE-----\n"
        self.assertEqual(CHECK.signed_text(body)[0], "")
        self.assertTrue(CHECK.signed_text(body)[1])

    def test_signature_without_end_line_is_error(self) -> None:
        body = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nContact: mailto:a@example.org\n-----BEGIN PGP SIGNATURE-----\n\niQEz\n"
        self.assertEqual(CHECK.signed_text(body), ("", "signature has no end line"))

    def test_gpg_output_beyond_the_limit_is_cut_off(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            endless = Path(tmp, "endless")
            endless.write_text("#!/bin/sh\nexec yes\n")
            endless.chmod(0o755)
            result = CHECK.run_gpg([str(endless)], Path(tmp, "status.txt"), 1000)
        self.assertTrue(result.incomplete)
        self.assertEqual(len(result.output), 1000)

    def test_status_beyond_the_limit_is_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            chatty = Path(tmp, "chatty")
            # Called as: chatty --status-fd N ...
            chatty.write_text(
                f"#!/bin/sh\nhead -c {CHECK.MAX_STATUS + 1} /dev/zero >&$2\n"
            )
            chatty.chmod(0o755)
            result = CHECK.run_gpg([str(chatty)], Path(tmp, "status.txt"), 1000)
        self.assertEqual(result.returncode, 0)
        self.assertTrue(result.incomplete)

    def test_gpg_ended_by_a_signal_is_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            crash = Path(tmp, "crash")
            crash.write_text("#!/bin/sh\nkill -9 $$\n")
            crash.chmod(0o755)
            result = CHECK.run_gpg([str(crash)], Path(tmp, "status.txt"), 1000)
        self.assertTrue(result.incomplete)

    def test_gpg_past_the_deadline_is_killed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stuck = Path(tmp, "stuck")
            stuck.write_text("#!/bin/sh\nexec sleep 30\n")
            stuck.chmod(0o755)
            result = CHECK.run_gpg([str(stuck)], Path(tmp, "status.txt"), 1000, 1)
        self.assertTrue(result.incomplete)
        self.assertNotEqual(result.returncode, 0)

    def test_fetch_reads_only_http_and_https(self) -> None:
        answer = CHECK.fetch("file:///etc/hostname")
        self.assertIsNone(answer.status)
        self.assertEqual(answer.body, "")

    def test_redirect_to_ftp_is_not_followed(self) -> None:
        class Redirect(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(302)
                self.send_header("Location", "ftp://127.0.0.1/security.txt")
                self.end_headers()

            def log_message(self, format: str, *args: Any) -> None:
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Redirect)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            answer = CHECK.fetch(f"http://127.0.0.1:{server.server_port}/x")
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(answer.status, 302)
        self.assertEqual(answer.error, "")

    def serve(self, handler: Any) -> http.server.HTTPServer:
        server = http.server.HTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    def fetch_body(self, raw: bytes) -> Any:
        class Serve(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, format: str, *args: Any) -> None:
                pass

        server = self.serve(Serve)
        with unittest.mock.patch.dict(os.environ, {"no_proxy": "*"}):
            return CHECK.fetch(f"http://127.0.0.1:{server.server_port}/x")

    def test_body_beyond_the_read_limit_is_error(self) -> None:
        with unittest.mock.patch.object(CHECK, "MAX_BODY", 20):
            answer = self.fetch_body(VALID.encode())
        self.assertEqual(answer.body, "")
        self.assertIn("larger than", answer.error)

    def test_invalid_utf8_is_error(self) -> None:
        answer = self.fetch_body(VALID.encode() + b"# \xff\n")
        self.assertEqual(answer.body, "")
        self.assertIn("UTF-8", answer.error)

    def test_redirect_to_ftp_through_a_proxy_is_not_followed(self) -> None:
        requested: list[str] = []

        class Both(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                requested.append(self.path)
                if self.path.startswith("ftp://"):
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.end_headers()
                    self.wfile.write(VALID.encode())
                    return
                self.send_response(302)
                self.send_header("Location", "ftp://127.0.0.1/security.txt")
                self.end_headers()

            def log_message(self, format: str, *args: Any) -> None:
                pass

        server = self.serve(Both)
        env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
        env["ftp_proxy"] = f"http://127.0.0.1:{server.server_port}"
        with unittest.mock.patch.dict(os.environ, env, clear=True):
            answer = CHECK.fetch(f"http://127.0.0.1:{server.server_port}/x")
        self.assertEqual(answer.status, 302)
        self.assertEqual([path for path in requested if path.startswith("ftp://")], [])

    def test_utf8_byte_order_mark_is_not_part_of_the_first_field(self) -> None:
        answer = self.fetch_body(b"\xef\xbb\xbf" + VALID.encode())
        self.assertEqual(answer.error, "")
        self.assertEqual(levels(body_findings(answer.body), "Contact"), [])

    def test_legacy_path_with_unreadable_body_is_not_the_same_file(self) -> None:
        base = "https://example.org"

        def fake(url: str, timeout: float = 20.0) -> Any:
            if url.endswith("/.well-known/security.txt"):
                return CHECK.Response(url, 404, "text/html", url, "")
            return CHECK.Response(
                url, 200, "text/plain", url, "", "body is not valid UTF-8 at byte 3"
            )

        with unittest.mock.patch.object(CHECK, "fetch", side_effect=fake):
            report = CHECK.check_host(base, NOW)
        self.assertEqual(levels(report.findings, "serves the same file"), [])

    def test_host_check_turns_exception_into_error(self) -> None:
        original = CHECK._check_host
        CHECK._check_host = lambda *args: (_ for _ in ()).throw(ValueError("boom"))
        try:
            report = CHECK.check_host("example.org", NOW)
        finally:
            CHECK._check_host = original
        self.assertEqual(levels(report.findings, "aborted"), ["ERROR"])

    def test_dash_escaped_line_is_unescaped(self) -> None:
        signed = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n- -----x\nContact: mailto:a@example.org\n-----BEGIN PGP SIGNATURE-----\n\niQEz\n-----END PGP SIGNATURE-----\n"
        self.assertEqual(
            CHECK.signed_text(signed), ("-----x\nContact: mailto:a@example.org", "")
        )

    def test_second_signed_block_is_error(self) -> None:
        block = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nContact: mailto:a@example.org\n-----BEGIN PGP SIGNATURE-----\n\niQEz\n-----END PGP SIGNATURE-----\n"
        self.assertEqual(
            CHECK.signed_text(block + block)[1],
            "more than one signed-message header on a line of its own",
        )

    def test_control_characters_in_remote_values_are_escaped(self) -> None:
        body = VALID.replace(
            "Canonical: https://example.org/.well-known/security.txt",
            "Canonical: https://example.org/x\x1b[2J",
        )
        texts = [text for _, text in body_findings(body)]
        self.assertTrue(any("\\x1b[2J" in text for text in texts), texts)
        self.assertFalse(any("\x1b" in text for text in texts))


if __name__ == "__main__":
    unittest.main()
