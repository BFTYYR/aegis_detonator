"""Regex that compiles on first use.

The scanners define a few hundred module-level patterns; compiling all of them at import time costs more than a small
scan. ``lazy_re`` returns a drop-in proxy that calls ``re.compile`` the first time a method is used, so a command that
touches only a few rules (``--version``, ``explain``, a one-file scan) pays for just those.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from typing import Any


class LazyPattern:
    __slots__ = ("_args", "_compiled")

    def __init__(self, pattern: str, flags: int = 0) -> None:
        self._args = (pattern, flags)
        self._compiled: re.Pattern[str] | None = None

    def _get(self) -> re.Pattern[str]:
        compiled = self._compiled
        if compiled is None:
            compiled = self._compiled = re.compile(*self._args)
        return compiled

    @property
    def pattern(self) -> str:
        return self._args[0]

    @property
    def flags(self) -> int:
        return self._get().flags

    def search(self, string: str, *args: Any) -> re.Match[str] | None:
        return self._get().search(string, *args)

    def match(self, string: str, *args: Any) -> re.Match[str] | None:
        return self._get().match(string, *args)

    def fullmatch(self, string: str, *args: Any) -> re.Match[str] | None:
        return self._get().fullmatch(string, *args)

    def finditer(self, string: str, *args: Any) -> Iterator[re.Match[str]]:
        return self._get().finditer(string, *args)

    def findall(self, string: str, *args: Any) -> list[Any]:
        return self._get().findall(string, *args)

    def split(self, string: str, maxsplit: int = 0) -> list[str | Any]:
        return self._get().split(string, maxsplit)

    def sub(self, repl: str | Callable[[re.Match[str]], str], string: str, count: int = 0) -> str:
        return self._get().sub(repl, string, count)

    def subn(self, repl: str | Callable[[re.Match[str]], str], string: str, count: int = 0) -> tuple[str, int]:
        return self._get().subn(repl, string, count)

    def __repr__(self) -> str:
        return f"lazy_re({self._args[0]!r}, {self._args[1]})"


def lazy_re(pattern: str, flags: int = 0) -> LazyPattern:
    return LazyPattern(pattern, flags)
