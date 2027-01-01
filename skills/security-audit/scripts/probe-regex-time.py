#!/usr/bin/env -S uv run --script
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: Lufox Digital GmbH
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Look for texts on which a regular expression takes far too long.

PATTERN is searched in many texts. Each text repeats a unit of one to three
characters up to --length characters and ends in a character that can make the
match fail. The units and the ends come from the characters in the pattern and
from one character of each common class. --before puts a fixed text in front of
each of them, for a pattern that starts with one, such as "id=" for
"^id=(\\w+\\s?)*$": without it, such a pattern never gets to its slow part. A text
that takes longer than --limit seconds is printed.

The pattern runs in the engine of Python. Other engines differ: PCRE stops at
pcre.backtrack_limit and then reports an error, which looks like "no match" to a
caller that does not ask. RE2 and the engine of Go need linear time.

"No slow text found" is no proof. It speaks for units of up to three characters
at this length only. So set --length to the longest text that the code hands to
the pattern.

Exit status: 0 no slow text found, 1 at least one slow text, 2 for usage.
"""

from __future__ import annotations

import argparse
import itertools
import re
import signal
import sys
import time
from collections.abc import Callable, Iterator

CLASSES = "aA0 -_./:"
ESCAPES = {"t": "\t", "n": "\n", "r": "\r", "f": "\f", "v": "\v"}
SYNTAX = set("\\^$*+?{}[]()|")
ENDS = ("", "!", "\n")
MOST_LENGTH = 10_000_000
MOST_SECONDS = 3600.0


class Slow(Exception):
    """The time for one text is over."""


def stop(_signal: int, _frame: object) -> None:
    raise Slow


def alphabet(pattern: str, limit: int) -> str:
    """The characters to build texts from, the plain ones of the pattern first.

    The signs of the syntax come last: in a class such as [*] they are characters.
    """
    escaped = [ESCAPES[c] for c in re.findall(r"\\([tnrfv])", pattern)]
    # Escapes such as \w, and the head of a group such as (?: or (?<name>.
    bare = re.sub(
        r"\\[A-Za-z]|\(\?(?:P?<[A-Za-z_]\w*>|P=\w+|<?[=!]|[:>]|[A-Za-z-]+[:)])",
        "",
        pattern,
    )
    plain = [c for c in bare if c not in SYNTAX]
    signs = [c for c in bare if c in SYNTAX]
    return "".join(dict.fromkeys([*escaped, *plain, *CLASSES, *signs]))[:limit]


def units(chars: str) -> Iterator[tuple[str, tuple[str, ...]]]:
    """Each unit to repeat, with the endings to try behind it."""
    for size in (1, 2, 3):
        # Which character makes the match fail depends on the pattern. Trying all
        # of them is cheap for the units of one character only.
        ends = tuple(dict.fromkeys([*ENDS, *chars])) if size == 1 else ENDS
        for unit in map("".join, itertools.product(chars, repeat=size)):
            # "aa" repeats "a": only the shortest unit of a text counts.
            if size == 1 or len(set(unit)) > 1:
                yield unit, ends


def is_slow(regex: re.Pattern[str], text: str, limit: float) -> bool:
    try:
        signal.setitimer(signal.ITIMER_REAL, limit)
        regex.search(text)
    except Slow:
        return True
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    return False


def slow_texts(
    regex: re.Pattern[str],
    chars: str,
    before: str,
    length: int,
    limit: float,
    most: int,
) -> tuple[int, list[str]]:
    """How many texts ran, and a description of the slow ones."""
    count = 0
    found: list[str] = []
    for unit, ends in units(chars):
        for end in ends:
            # The start and the ending belong to the length.
            room = length - len(before) - len(end)
            count += 1
            if is_slow(
                regex, before + (unit * (room // len(unit) + 1))[:room] + end, limit
            ):
                start = f"{before!r}, then " if before else ""
                found.append(
                    f"{start}{unit!r} repeated to {room} characters, then {end!r}"
                )
                break
        if len(found) >= most:
            break
    return count, found


def between(
    kind: Callable[[str], float], least: float, most: float
) -> Callable[[str], float]:
    def check(value: str) -> float:
        number = kind(value)
        # Written so that "nan" fails too.
        if not least <= number <= most:
            raise argparse.ArgumentTypeError(f"has to be between {least} and {most}")
        return number

    return check


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="probe-regex-time.py",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "pattern",
        help="the regular expression, without delimiters; write -- in front of one that starts with -",
    )
    parser.add_argument(
        "--length",
        type=between(int, 1, MOST_LENGTH),
        default=60,
        help="characters of each text (default: 60)",
    )
    parser.add_argument(
        "--limit",
        type=between(float, 0.01, MOST_SECONDS),
        default=0.5,
        help="seconds for one text (default: 0.5)",
    )
    parser.add_argument(
        "--before", default="", help="fixed text in front of each repeated text"
    )
    parser.add_argument("--ignore-case", action="store_true")
    parser.add_argument(
        "--dot-all", action="store_true", help="the dot matches a line break too"
    )
    parser.add_argument(
        "--multiline", action="store_true", help="^ and $ match at each line"
    )
    parser.add_argument(
        "--max-chars",
        type=between(int, 1, 1000),
        default=40,
        help="size of the alphabet (default: 40)",
    )
    args = parser.parse_args(argv)
    if not args.pattern:
        parser.error("the pattern is empty")
    flags = (
        re.IGNORECASE * args.ignore_case
        | re.DOTALL * args.dot_all
        | re.MULTILINE * args.multiline
    )
    if args.length < len(args.before) + 2:
        parser.error("--length leaves no room behind --before")
    try:
        regex: re.Pattern[str] = re.compile(str(args.pattern), flags)
    except re.error as error:
        print(
            f"{parser.prog}: error: Python cannot compile the pattern: {error}",
            file=sys.stderr,
        )
        return 2
    if not hasattr(signal, "setitimer"):
        parser.error("needs signal.setitimer, which Windows does not have")
    signal.signal(signal.SIGALRM, stop)
    chars = alphabet(args.pattern, args.max_chars)
    start = time.monotonic()
    count, found = slow_texts(regex, chars, args.before, args.length, args.limit, 5)
    print(
        f"{count} texts of {args.length} characters in {time.monotonic() - start:.1f} s, from: {chars!r}"
    )
    for text in found:
        print(f"SLOW, more than {args.limit} s: {text}")
    if not found:
        print("No slow text found.")
    return 1 if found else 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (
        ArithmeticError,
        MemoryError,
        OSError,
        RuntimeError,
        ValueError,
    ) as failure:  # exit 1 means "a slow text", so a crash needs 2
        print(
            f"probe-regex-time.py: {type(failure).__name__}: {failure}", file=sys.stderr
        )
        sys.exit(2)
