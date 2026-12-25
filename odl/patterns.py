"""Match the patterns of a probe's `expect`, without letting a slow one hold up the program.

Python cannot stop a running match. On Linux and Mac an alarm can, in the main thread only (see `probe._time_limit`).
Elsewhere a pattern that could take long is matched in a process of its own, which can be ended. This file is also the
program of that process, so it imports nothing from ODL.
"""
from __future__ import annotations

import functools
import json
import os
import re
import subprocess
import sys
from typing import Any

try:
    from re import _constants as _c, _parser as _p
except ImportError:         # before Python 3.11
    import sre_constants as _c  # type: ignore[no-redef]
    import sre_parse as _p      # type: ignore[no-redef]

FLAGS = re.I | re.M
_CHEAP_STEPS = 3e7
_REPEATS = {_c.MAX_REPEAT, _c.MIN_REPEAT, getattr(_c, "POSSESSIVE_REPEAT", None)}
_NEWLINE_KINDS = {_c.CATEGORY_NOT_WORD, _c.CATEGORY_NOT_DIGIT, _c.CATEGORY_SPACE}


def match(kind: str, pattern: str, text: str) -> int:
    """"count": how many matches; "find": where the first one starts, or -1."""
    if kind == "count":
        return len(re.findall(pattern, text, FLAGS))
    m = re.search(pattern, text, FLAGS)
    return m.start() if m else -1


def _crosses_lines(item: Any) -> bool:
    """Whether one step of a repeat can match a line end. Yes when in doubt."""
    if len(item) != 1:
        return True
    op, av = item[0]
    if op is _c.ANY:
        return False
    if op is _c.LITERAL:
        return av == 10
    if op is _c.IN:
        negated = av[0][0] is _c.NEGATE
        inside = False
        for what, arg in av[1:] if negated else av:
            inside |= (what is _c.LITERAL and arg == 10) or (what is _c.RANGE and arg[0] <= 10 <= arg[1]) or (what is _c.CATEGORY and arg in _NEWLINE_KINDS)
        return inside != negated
    return True


@functools.lru_cache(maxsize=4096)
def _shape(pattern: str) -> tuple[int, int, int] | None:
    """How often a match can start anew: (repeats within a line, repeats over lines, choices). None for a repeat in a repeat."""
    in_line = over = choices = 0

    def walk(items: Any, repeated: bool) -> bool:
        nonlocal in_line, over, choices
        for op, av in items:
            if op in _REPEATS:
                low, high, sub = av
                if low == high == 1 or high == 0:
                    pass
                elif high == 1 and not repeated:
                    choices += 1
                elif repeated:
                    return False
                elif _crosses_lines(sub):
                    over += 1
                else:
                    in_line += 1
                if not walk(sub, repeated or high != 1):
                    return False
            elif op is _c.BRANCH:
                choices += len(av[1])
                if repeated or not all(walk(x, repeated) for x in av[1]):
                    return False
            elif op is _c.SUBPATTERN:
                if av[1] or av[2] or not walk(av[3], repeated):         # flags for a part
                    return False
            elif op in (_c.ASSERT, _c.ASSERT_NOT):
                if not walk(av[1], repeated):
                    return False
            elif op not in (_c.LITERAL, _c.NOT_LITERAL, _c.IN, _c.ANY, _c.AT, _c.GROUPREF):
                return False
        return True

    tree = _p.parse(pattern, FLAGS)
    if tree.state.flags & re.S or not walk(tree, False):
        return None
    return in_line, over, choices


def is_cheap(pattern: str, text: str) -> bool:
    """Whether a match cannot take longer than a second or so, however badly pattern and text go together."""
    shape = _shape(pattern)
    if shape is None:
        return False
    in_line, over, choices = shape
    line = max(map(len, text.split("\n"))) + 1
    return (len(text) + 1.0) * line ** in_line * (len(text) + 1.0) ** over * 2.0 ** choices <= _CHEAP_STEPS


def match_apart(kind: str, pattern: str, text: str, seconds: float) -> int:
    """`match` in a process of its own; raises subprocess.TimeoutExpired."""
    p = subprocess.run(
        [sys.executable, "-I", "-S", "-B", os.path.abspath(__file__)], input=json.dumps([kind, pattern, text]), capture_output=True, text=True,
        encoding="ascii", timeout=max(0.1, seconds), creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), check=True,
    )
    return int(p.stdout)


if __name__ == "__main__":
    print(match(*json.load(sys.stdin)))
