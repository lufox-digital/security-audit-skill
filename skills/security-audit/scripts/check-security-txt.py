#!/usr/bin/env -S uv run --script
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: Lufox Digital GmbH
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Check the security.txt of one or more hosts against RFC 9116.

A HOST is a host name (example.org) or a base URL (https://example.org).
For each host the script reads /.well-known/security.txt and the legacy
/security.txt, follows redirects, and checks the fields RFC 9116 defines.
When gpg is installed, it verifies a clear-signed file, or a detached
signature at <file URL>.asc, with the keys from the https Encryption
fields. A good signature by such a key is a warning, because the file
vouches for its own key: pass --fingerprint with a fingerprint from a
source you trust. It is also a warning when no Encryption URL serves the
signing key: the content is then unchecked. With --fingerprint, everything
except a good signature by one of the given keys is an error: also a file
without a signature, a key that could not be read, and a missing gpg. A
good signature by a given key that has expired is a warning. For a
clear-signed file only the signed text counts. A bot wall can answer
differently per user agent: compare two runs with different --user-agent
values before a finding rests on one.
Exit status: 0 when no host has an error, 1 otherwise, 2 for usage.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import resource
import shutil
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from http.client import HTTPMessage
from pathlib import Path
from typing import IO

WELL_KNOWN = "/.well-known/security.txt"
LEGACY = "/security.txt"
URI_FIELDS = {
    "acknowledgments",
    "canonical",
    "contact",
    "encryption",
    "hiring",
    "policy",
}
ONE_YEAR = dt.timedelta(days=365)
MAX_BODY = 1_000_000
MAX_STATUS = 100_000
RFC3339 = re.compile(
    r"\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})"
)
URI = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:\S+")
# RFC 5322 section 3.6.8: printable ASCII without the colon.
FIELD_LINE = re.compile(r"[!-9;-~]+:(.*)")
# RFC 5646 section 2.1. The regular grandfathered tags match the first pattern.
LANGUAGE_TAG = re.compile(
    r"(?:[a-z]{2,3}(?:-[a-z]{3}){0,3}|[a-z]{4,8})"
    r"(?:-[a-z]{4})?(?:-(?:[a-z]{2}|[0-9]{3}))?"
    r"(?:-(?:[a-z0-9]{5,8}|[0-9][a-z0-9]{3}))*"
    r"(?:-[0-9a-wyz](?:-[a-z0-9]{2,8})+)*"
    r"(?:-x(?:-[a-z0-9]{1,8})+)?"
    r"|x(?:-[a-z0-9]{1,8})+"
    r"|en-gb-oed|sgn-(?:be-fr|be-nl|ch-de)"
    r"|i-(?:ami|bnn|default|enochian|hak|klingon|lux|mingo|navajo|pwn|tao|tay|tsu)",
    re.ASCII | re.IGNORECASE,
)
USER_AGENT = ["check-security-txt/1.0"]


@dataclass
class Response:
    url: str
    status: int | None
    content_type: str
    final_url: str
    body: str
    error: str = ""


@dataclass
class Report:
    host: str
    findings: list[tuple[str, str]] = field(default_factory=list)

    def add(self, level: str, text: str) -> None:
        self.findings.append((level, clean(text, 400)))

    @property
    def has_error(self) -> bool:
        return any(level == "ERROR" for level, _ in self.findings)


HTTPS = "https://"
WEB_SCHEMES = ("http://", HTTPS)


class WebRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only to http or https, also when a proxy would carry it."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        if not newurl.lower().startswith(WEB_SCHEMES):
            return None  # the 3xx then reaches the caller as an HTTPError
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def web_opener() -> urllib.request.OpenerDirector:
    """An opener with HTTP and HTTPS only, so no redirect reaches ftp: or file:."""
    opener = urllib.request.OpenerDirector()
    for handler in (
        urllib.request.ProxyHandler(),
        urllib.request.HTTPHandler(),
        urllib.request.HTTPSHandler(),
        WebRedirectHandler(),
        urllib.request.HTTPDefaultErrorHandler(),
        urllib.request.HTTPErrorProcessor(),
    ):
        opener.add_handler(handler)
    return opener


def fetch(url: str, timeout: float = 20.0) -> Response:
    if not url.lower().startswith(WEB_SCHEMES):
        return Response(url, None, "", url, "", "only http and https URLs are read")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT[0]})
    try:
        with web_opener().open(request, timeout=timeout) as answer:
            raw = answer.read(MAX_BODY + 1)
            served = (
                url,
                answer.status,
                answer.headers.get("Content-Type", ""),
                answer.url,
            )
    except urllib.error.HTTPError as error:
        try:
            return Response(
                url, error.code, error.headers.get("Content-Type", ""), error.url, ""
            )
        finally:
            error.close()
    except OSError as error:  # URLError is a subclass of OSError
        return Response(url, None, "", url, "", str(getattr(error, "reason", error)))
    if len(raw) > MAX_BODY:
        return Response(
            *served, "", f"body larger than {MAX_BODY:,} bytes; not checked"
        )
    try:
        return Response(
            *served, raw.decode("utf-8-sig")
        )  # a leading BOM is no field text
    except UnicodeDecodeError as error:
        return Response(
            *served, "", f"body is not valid UTF-8 at byte {error.start} (section 3)"
        )


SIGNED_HEADER = "-----BEGIN PGP SIGNED MESSAGE-----"
SIGNATURE_HEADER = "-----BEGIN PGP SIGNATURE-----"
CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def clean(value: str, limit: int = 200) -> str:
    """Return remote text safe to print: control characters escaped, length capped."""
    shown = CONTROL.sub(lambda match: f"\\x{ord(match.group()):02x}", value)
    return shown if len(shown) <= limit else shown[:limit] + "..."


def lines_of(body: str) -> list[str]:
    """The lines without their end. Only LF or CRLF ends a line (section 2.2).

    str.splitlines() also splits at characters that a comment may hold, such as
    U+2028.
    """
    return [line.removesuffix("\r").rstrip(" \t") for line in body.split("\n")]


def armor_in(body: str, armor: str) -> bool:
    """Whether a line holds the armor text. A comment line is text (section 2.1)."""
    return any(armor in line for line in lines_of(body) if not line.startswith("#"))


def signed_text(body: str) -> tuple[str, str]:
    """Return (text whose fields count, problem).

    For a cleartext-signed file only the signed part counts (RFC 9116
    section 2.3). Text outside it, a second signed block, or an armor line
    inside the signed part is a problem, because a reader and gpg could
    disagree on what the signature covers.
    """
    if not armor_in(body, "-----BEGIN PGP"):
        return body, ""
    lines = lines_of(body)
    starts = [i for i, line in enumerate(lines) if line == SIGNED_HEADER]
    if len(starts) != 1:
        found = "no" if not starts else "more than one"
        return "", f"{found} signed-message header on a line of its own"
    start = starts[0]
    ends = [i for i, line in enumerate(lines) if i > start and line == SIGNATURE_HEADER]
    if not ends:
        return "", "signed block has no signature"
    end = ends[0]
    first = start + 1
    while first < end and lines[first]:
        first += 1  # armor headers such as Hash: end at the first blank line
    part = lines[first + 1 : end]
    if any(line.startswith("-----") for line in part):
        return "", "armor line inside the signed text"
    signed = [line.removeprefix("- ") for line in part]
    sig_ends = [
        i
        for i, line in enumerate(lines)
        if i > end and line == "-----END PGP SIGNATURE-----"
    ]
    if not sig_ends:
        return "", "signature has no end line"
    sig_end = sig_ends[0]
    outside = [line for line in lines[:start] + lines[sig_end + 1 :] if line.strip()]
    if outside or len(ends) > 1:
        return "\n".join(signed), "content outside the signed block"
    return "\n".join(signed), ""


def parse_fields(body: str) -> dict[str, list[str]]:
    """Return the field values of a security.txt body; signed files count only signed text."""
    fields: dict[str, list[str]] = {}
    for line in lines_of(signed_text(body)[0]):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        name, sep, value = stripped.partition(":")
        if sep:
            fields.setdefault(name.strip().lower(), []).append(value.strip())
    return fields


def parse_time(value: str) -> dt.datetime | None:
    if not RFC3339.fullmatch(value):
        return None  # fromisoformat also reads forms RFC 3339 does not allow
    leap = value[17:19] == "60"  # datetime has no second 60
    if leap:
        value = value[:17] + "59" + value[19:]
    try:
        parsed = dt.datetime.fromisoformat(value.upper())
        if leap:
            parsed += dt.timedelta(seconds=1)
            # A leap second ends the last day of a month in UTC.
            after = parsed.astimezone(dt.UTC)
            if (after.day, after.hour, after.minute, after.second) != (1, 0, 0, 0):
                return None
    except (ValueError, OverflowError):
        return None
    return parsed if parsed.tzinfo else None


def check_response(report: Report, response: Response) -> bool:
    """Check transport and content type. Return True when a file was served."""
    if response.status is None:
        report.add("ERROR", f"{response.url}: no answer ({response.error})")
        return False
    where = (
        response.url
        if response.final_url == response.url
        else f"{response.url} -> {response.final_url}"
    )
    if response.status != 200:
        report.add("ERROR", f"{where}: HTTP {response.status}")
        return False
    if response.error:
        report.add("ERROR", f"{where}: {response.error}")
        return False
    if not response.final_url.lower().startswith(HTTPS):
        report.add("ERROR", f"{where}: served without https (RFC 9116 section 3)")
    media, _, params = response.content_type.partition(";")
    if media.strip().lower() != "text/plain":
        report.add(
            "ERROR",
            f"{where}: Content-Type {response.content_type or 'missing'}, needs text/plain (section 3)",
        )
        return False
    charsets = [
        value.strip().strip('"').lower()
        for name, _, value in (param.partition("=") for param in params.split(";"))
        if name.strip().lower() == "charset"
    ]
    if charsets != ["utf-8"]:
        report.add("WARN", f"{where}: Content-Type has no charset=utf-8 (section 3)")
    return True


def check_body(
    report: Report, body: str, retrieved_from: list[str], now: dt.datetime
) -> dict[str, list[str]]:
    problem = signed_text(body)[1]
    if problem:
        report.add("ERROR", f"{problem}; only the signed text counts (section 2.3)")
    check_lines(report, body)
    fields = parse_fields(body)
    if not fields.get("contact"):
        report.add("ERROR", "Contact missing (section 2.5.3)")
    expires = fields.get("expires", [])
    if len(expires) != 1:
        report.add(
            "ERROR",
            f"Expires must appear exactly once, found {len(expires)} (section 2.5.5)",
        )
    else:
        moment = parse_time(expires[0])
        if moment is None:
            report.add(
                "ERROR",
                f"Expires {expires[0]!r} is no RFC 3339 date-time (section 2.5.5)",
            )
        elif moment <= now:
            report.add(
                "ERROR", f"Expires {expires[0]} lies in the past (section 2.5.5)"
            )
        elif moment - now > ONE_YEAR:
            report.add(
                "WARN",
                f"Expires {expires[0]} is more than one year ahead (section 2.5.5 recommends less)",
            )
    check_languages(report, fields.get("preferred-languages", []))
    check_uris(report, fields)
    canonical = fields.get("canonical", [])
    if canonical and not set(retrieved_from) & set(canonical):
        report.add(
            "WARN",
            f"Canonical {', '.join(canonical)} does not list {retrieved_from[-1]}; "
            "section 2.5.2 says the contents SHOULD NOT be trusted",
        )
    if not fields.get("policy"):
        report.add(
            "WARN", "Policy missing; section 3.1 says organizations SHOULD use it"
        )
    return fields


def check_lines(report: Report, body: str) -> None:
    """Warn about lines that the grammar of section 4 does not allow."""
    if body and not body.endswith("\n"):
        report.add("WARN", "the last line has no line end (section 2.2)")
    text = signed_text(body)[0]
    # The signed part comes without its line ends, so there every CR is a stray one.
    if "\r" in (text.replace("\r\n", "\n") if text == body else text):
        report.add(
            "WARN", "a carriage return that is not part of a line end (section 2.2)"
        )
    unknown: list[str] = []
    no_space: list[str] = []
    for line in lines_of(text):
        if not line or line.startswith("#"):
            continue
        match = FIELD_LINE.fullmatch(line)
        if match is None:
            unknown.append(line)
        elif match[1] and not match[1].startswith(" "):
            no_space.append(line)
    for lines, problem in (
        (unknown, "neither a field nor a comment"),
        (no_space, "without a space after the colon"),
    ):
        if lines:
            report.add(
                "WARN",
                f"{len(lines)} line(s) {problem} (section 4), first: {clean(lines[0])!r}",
            )


def check_languages(report: Report, values: list[str]) -> None:
    if len(values) > 1:
        report.add(
            "ERROR", "Preferred-Languages appears more than once (section 2.5.8)"
        )
    for value in values:
        tags = [tag.strip() for tag in value.split(",")]
        if not any(tags):
            report.add("ERROR", "Preferred-Languages lists no value (section 2.5.8)")
            continue
        wrong = [tag for tag in tags if not LANGUAGE_TAG.fullmatch(tag)]
        if wrong:
            report.add(
                "WARN",
                f"Preferred-Languages: {wrong[0]!r} is no language tag (section 2.5.8)",
            )


def check_uris(report: Report, fields: dict[str, list[str]]) -> None:
    for name in sorted(URI_FIELDS):
        for value in fields.get(name, []):
            if not URI.fullmatch(value):
                report.add("ERROR", f"{name.title()} {value!r} is no URI (section 2.5)")
            elif value.split(":", 1)[0].lower() == "http":
                report.add("ERROR", f"{name.title()} {value} must use https")


def key_urls(fields: dict[str, list[str]]) -> list[str]:
    """The https Encryption values, whatever the case of their scheme."""
    return [
        value
        for value in fields.get("encryption", [])
        if value.lower().startswith(HTTPS)
    ]


def named_fingerprints(fields: dict[str, list[str]]) -> set[str]:
    """The fingerprints of the openpgp4fpr: Encryption values."""
    return {
        value.split(":", 1)[1]
        for value in fields.get("encryption", [])
        if value.lower().startswith("openpgp4fpr:")
    }


@dataclass
class GpgResult:
    returncode: int
    stdout: str  # the status lines (--status-fd)
    output: bytes
    incomplete: bool  # killed, or more output or status than the limits


def _limit_file_size() -> None:
    """Cap every file the child writes (the status file) at 1 MB."""
    resource.setrlimit(resource.RLIMIT_FSIZE, (1_000_000, 1_000_000))


def run_gpg(
    command: list[str], status_path: Path, limit: int, deadline: float = 60
) -> GpgResult:
    """Run gpg with one 60-second deadline, its output capped at limit bytes."""
    chunks: list[bytes] = []
    # The status lines get a descriptor of their own: stderr holds text for people,
    # in which gpg repeats user IDs that the owner of a key chooses.
    with (
        status_path.open("wb") as status,
        subprocess.Popen(
            [
                *command[:1],
                "--status-fd",
                str(status.fileno()),
                "--max-output",
                str(limit),
                *command[1:],
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            pass_fds=(status.fileno(),),
            preexec_fn=_limit_file_size,  # noqa: PLW1509 - no threads hold locks here
        ) as proc,
    ):
        assert proc.stdout is not None
        stdout = proc.stdout

        def read() -> None:
            chunks.append(stdout.read(limit))
            chunks.append(stdout.read(1))

        reader = threading.Thread(target=read, daemon=True)
        reader.start()
        reader.join(deadline)
        killed = reader.is_alive() or len(chunks) < 2 or bool(chunks[1])
        if killed:
            proc.kill()
        returncode = proc.wait()
        reader.join(5)
    output = chunks[0] if chunks else b""
    with status_path.open("rb") as handle:
        lines = handle.read(MAX_STATUS + 1)
    # A cut status can lack the line that reports a bad signature.
    incomplete = killed or returncode < 0 or len(lines) > MAX_STATUS
    return GpgResult(returncode, lines.decode("utf-8", "replace"), output, incomplete)


def status_lines(text: str) -> list[list[str]]:
    """The words of each gpg status line, without the [GNUPG:] prefix.

    Only a line feed ends a line. gpg escapes it in a user ID, but not U+2028
    or U+0085, at which str.splitlines() would also split.
    """
    prefix = "[GNUPG:] "
    return [
        line.removeprefix(prefix).split(" ")
        for line in text.split("\n")
        if line.startswith(prefix)
    ]


def fingerprints_from(values: list[str]) -> set[str]:
    return {value.replace(" ", "").upper() for value in values}


def import_keys(base: list[str], key_urls: list[str]) -> list[str]:
    """Import every key the https Encryption URLs serve; return the URLs gpg took."""
    imported: list[str] = []
    for url in key_urls:
        answer = fetch(url)
        if answer.status != 200 or "BEGIN PGP PUBLIC KEY" not in answer.body:
            continue
        result = subprocess.run(
            [*base, "--status-fd", "1", "--import"],
            input=answer.body.encode(),
            capture_output=True,
            check=False,
            timeout=60,
        )
        # Bytes, because gpg writes the user ID as it is, also when it is not UTF-8.
        if b"[GNUPG:] IMPORT_OK" in result.stdout:
            imported.append(url)
    return imported


@dataclass
class ValidSignature:
    keys: tuple[str, str]  # fingerprints of the signing key and its primary key
    expired: bool


def valid_signatures(status: list[list[str]]) -> list[ValidSignature]:
    """The cryptographically good signatures, each with its own expiry.

    For each signature gpg writes NEWSIG, then GOODSIG, EXPSIG or EXPKEYSIG,
    then VALIDSIG. KEYEXPIRED does not count: gpg also writes it for an expired
    subkey that did not make the signature.
    """
    valid: list[ValidSignature] = []
    verdict = ""
    for parts in status:
        if parts[0] == "NEWSIG":
            verdict = ""
        elif parts[0] in {"GOODSIG", "EXPSIG", "EXPKEYSIG"}:
            verdict = parts[0]
        elif parts[0] == "VALIDSIG" and verdict:
            keys = (parts[1].upper(), parts[-1].upper())
            valid.append(ValidSignature(keys, verdict != "GOODSIG"))
            verdict = ""
    return valid


def signatures_gpg_could_not_check(status: list[list[str]]) -> tuple[list[str], bool]:
    """The signing keys gpg does not have, and whether another reason occurred.

    gpg writes one line for each signature it could not check:
    ERRSIG <keyid> <pkalgo> <hashalgo> <sig_class> <time> <rc> <fpr>
    where rc 9 is a missing public key and fpr can be "-" or absent.
    """
    missing: list[str] = []
    other = False
    for parts in status:
        if parts[0] != "ERRSIG":
            continue
        if len(parts) > 6 and parts[6] == "9":
            has_fpr = len(parts) > 7 and parts[7] != "-"
            missing.append(parts[7] if has_fpr else parts[1])
        else:
            other = True
    return missing, other


def verify_signature(
    report: Report,
    response: Response,
    fields: dict[str, list[str]],
    trusted: list[str] | None = None,
) -> None:
    def unverified(level: str) -> str:
        """The level of a path on which no given key verified the parsed text."""
        return "ERROR" if trusted else level

    gpg = shutil.which("gpg")
    clear_signed = armor_in(response.body, SIGNED_HEADER)
    detached = None if clear_signed else fetch(response.final_url + ".asc")
    if detached is not None and (
        detached.status != 200 or "BEGIN PGP SIGNATURE" not in detached.body
    ):
        report.add(
            unverified("INFO"),
            "no signature (section 2.3 recommends an OpenPGP cleartext signature)",
        )
        return
    if gpg is None:
        report.add(
            unverified("INFO"), "signature present, not verified: gpg not installed"
        )
        return
    if clear_signed and signed_text(response.body)[1]:
        report.add("ERROR", "signature not verified: the cleartext block is malformed")
        return
    with tempfile.TemporaryDirectory() as home:
        base = [gpg, "--homedir", home, "--batch", "--quiet"]
        imported = import_keys(base, key_urls(fields))
        if not imported:
            report.add(
                unverified("WARN"),
                "signature present, not verified: no Encryption URL served a key "
                "that gpg could import",
            )
            return
        file_path = Path(home, "security.txt")
        file_path.write_text(response.body, encoding="utf-8")
        # Without --batch: with it, gpg exits at the first expired or bad signature
        # and leaves the ones after it unseen. The other options keep it from
        # asking, also for the passphrase of an encrypted packet in the file.
        verify = [gpg, "--homedir", home, "--no-batch", "--no-tty", "--quiet"]
        verify += ["--pinentry-mode", "error"]
        if detached is None:
            command = [*verify, "--output", "-", "--decrypt", str(file_path)]
        else:
            Path(home, "security.txt.asc").write_text(detached.body, encoding="utf-8")
            command = [
                *verify,
                "--verify",
                str(Path(home, "security.txt.asc")),
                str(file_path),
            ]
        # gpg's output is read through a pipe and capped at the size of the body:
        # a signature packet can hold compressed data that expands far beyond it.
        result = run_gpg(
            command, Path(home, "status.txt"), len(response.body.encode()) + 1
        )
    if result.incomplete:
        report.add(
            "ERROR", "signature not verified: gpg did not finish within the limits"
        )
        return
    if detached is None:
        ours = signed_text(response.body)[0].splitlines()
        theirs = result.output.decode("utf-8", "replace").splitlines()
        if [line.rstrip() for line in ours] != [line.rstrip() for line in theirs]:
            report.add(
                "ERROR",
                "the text gpg verified differs from the text this script parsed",
            )
            return
    kind = "detached" if detached is not None else "cleartext"
    status = status_lines(result.stdout)
    names = {parts[0] for parts in status}
    does_not_verify = (
        f"{kind} signature does not verify with the keys from {', '.join(imported)}"
    )
    if names & {"REVKEYSIG", "KEYREVOKED"}:
        report.add("ERROR", f"{kind} signature by a revoked key; not trusted")
        return
    unchecked, unchecked_for_other_reason = signatures_gpg_could_not_check(status)
    # At a malformed packet gpg stops, so a bad signature after it stays unseen.
    if names & {"BADSIG", "NODATA", "UNEXPECTED"} or unchecked_for_other_reason:
        report.add("ERROR", does_not_verify)
        return
    if unchecked:
        # Section 2.5.4: the signing key need not be an Encryption key.
        unread = [url for url in key_urls(fields) if url not in imported]
        reason = f"; no key could be read from {', '.join(unread)}" if unread else ""
        # A good signature beside it does cover the content.
        effect = (
            ""
            if "VALIDSIG" in names
            else "the content is unchecked and an altered file would look the same, "
            "because "
        )
        report.add(
            unverified("WARN"),
            f"{kind} signature not verified: {effect}no Encryption URL served the "
            f"signing key {', '.join(dict.fromkeys(unchecked))}{reason}",
        )
        return
    valid = valid_signatures(status)
    # gpg exits 1 for an expired signature, so its exit code counts only when
    # no expiry explains it.
    if result.returncode != 0 and not any(sig.expired for sig in valid):
        valid = []
    if not valid:
        report.add("ERROR", does_not_verify)
        return
    given = fingerprints_from(trusted or [])
    by_given_key = [sig for sig in valid if given.intersection(sig.keys)]
    # With --fingerprint only the signatures by given keys decide, and one that
    # has not expired is enough. Without it, any expiry is reported.
    current = [sig for sig in by_given_key if not sig.expired]
    expired = not current if trusted else any(sig.expired for sig in valid)
    signer = (current or by_given_key or valid)[0].keys[1]
    if trusted and not by_given_key:
        report.add(
            "ERROR",
            f"{kind} signature by key {signer}, which is not a --fingerprint value",
        )
    elif expired:
        report.add("WARN", f"{kind} signature or its key has expired; not trusted")
    elif trusted:
        report.add("OK", f"{kind} signature by the trusted key {signer}")
    else:
        # Section 2.5.4: an Encryption key need not be the signing key, so
        # openpgp4fpr values that name other keys are no error.
        named = fingerprints_from(list(named_fingerprints(fields)))
        others = named and not any(named.intersection(sig.keys) for sig in valid)
        note = " (the openpgp4fpr values name other keys)" if others else ""
        report.add(
            "WARN",
            f"{kind} signature by key {signer}, which the file's own Encryption "
            f"fields supply{note}; only self-consistent, pass --fingerprint with "
            "a fingerprint you trust",
        )


def _check_host(
    host: str, now: dt.datetime, trusted: list[str] | None = None
) -> Report:
    base = host.rstrip("/") if "://" in host else f"https://{host}"
    report = Report(base)
    main = fetch(base + WELL_KNOWN)
    if check_response(report, main):
        fields = check_body(report, main.body, [main.url, main.final_url], now)
        verify_signature(report, main, fields, trusted)
    legacy = fetch(base + LEGACY)
    if (
        legacy.status == 200
        and legacy.final_url != legacy.url
        and legacy.final_url == main.final_url
    ):
        report.add("OK", f"{LEGACY} redirects to the same file")
    elif (
        legacy.status == 200
        and legacy.content_type.lower().startswith("text/plain")
        and not legacy.error
        and not main.error
        and legacy.body == main.body
    ):
        report.add("OK", f"{LEGACY} serves the same file")
    elif legacy.status in (404, 410):
        report.add(
            "INFO", f"{LEGACY}: HTTP {legacy.status} (the legacy path is optional)"
        )
    else:
        report.add(
            "WARN",
            f"{LEGACY}: HTTP {legacy.status}, {legacy.content_type or 'no Content-Type'}, "
            f"final URL {legacy.final_url}; serve the same file, redirect, or answer 404",
        )
    if not report.has_error:
        report.add("OK", "no RFC 9116 error")
    return report


def check_host(host: str, now: dt.datetime, trusted: list[str] | None = None) -> Report:
    try:
        return _check_host(host, now, trusted)
    except Exception as error:  # noqa: BLE001 - a hostile answer must not stop the other hosts
        report = Report(host)
        report.add("ERROR", f"check aborted: {type(error).__name__}: {error}")
        return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("hosts", nargs="+", metavar="HOST")
    parser.add_argument("--json", action="store_true", help="print one JSON array")
    parser.add_argument(
        "--now", help="reference time for Expires (RFC 3339), default: now"
    )
    parser.add_argument(
        "--user-agent", default=USER_AGENT[0], help="User-Agent header of every request"
    )
    parser.add_argument(
        "--fingerprint",
        action="append",
        default=[],
        help="OpenPGP fingerprint you trust for the signature; repeat for several. "
        "Without a good signature by one of them, also when gpg is missing, "
        "the host has an error",
    )
    args = parser.parse_args(argv)
    USER_AGENT[0] = args.user_agent
    now = parse_time(args.now) if args.now else dt.datetime.now(dt.UTC)
    if now is None:
        parser.error("--now needs an RFC 3339 date-time with offset")
    reports = [check_host(host, now, args.fingerprint) for host in args.hosts]
    if args.json:
        print(
            json.dumps(
                [
                    {
                        "host": r.host,
                        "error": r.has_error,
                        "findings": [{"level": lv, "text": t} for lv, t in r.findings],
                    }
                    for r in reports
                ],
                indent=2,
            )
        )
    else:
        for r in reports:
            print(clean(r.host))
            for level, text in r.findings:
                print(f"  {level:5} {text}")
    return 1 if any(r.has_error for r in reports) else 0


if __name__ == "__main__":
    sys.exit(main())
