"""Undo the encodings attackers use to hide a payload, before any rule or model looks at it."""
from __future__ import annotations

import html
import re
from urllib.parse import unquote

MAX_LENGTH = 8192  # nginx and Apache both refuse request lines longer than this by default
_MAX_ROUNDS = 3

_LOG_ESCAPE = re.compile(r"\\x([0-9a-fA-F]{2})")
_IIS_UNICODE = re.compile(r"%u00([0-9a-fA-F]{2})")
_OVERLONG = {"%c0%ae": ".", "%c0%af": "/", "%c1%9c": "\\", "%e0%80%ae": "."}
_OVERLONG_RE = re.compile("|".join(map(re.escape, _OVERLONG)), re.I)
# MySQL runs the text inside /*!50000 ... */, so it must be kept while other comments are dropped.
_MYSQL_COMMENT = re.compile(r"/\*!\d{0,6}(.*?)\*/", re.S)
_SQL_COMMENT = re.compile(r"/\*.*?\*/", re.S)
_SPACES = re.compile(r"[ \t\v\f\xa0]+")
_NEWLINES = re.compile(r"\s*[\r\n]\s*")  # kept, because a new line can start a second command or header


def decode(text: str) -> str:
    """Decode a request target repeatedly (attackers double-encode) and keep its case."""
    text = text[:MAX_LENGTH]
    # The log writer escaped these bytes; the web server received the originals.
    text = _LOG_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), text).replace('\\"', '"')
    path, sep, query = text.partition("?")
    text = path + sep + query.replace("+", " ")
    for _ in range(_MAX_ROUNDS):
        before = text
        text = _OVERLONG_RE.sub(lambda m: _OVERLONG[m.group(0).lower()], text)
        text = _IIS_UNICODE.sub(lambda m: chr(int(m.group(1), 16)), text)
        text = unquote(text, errors="replace")
        if text == before:
            break
    return html.unescape(text)


def canonical(decoded: str) -> str:
    """Lower-case and squeeze a decoded target so one regex covers many spellings of a payload."""
    text = _SQL_COMMENT.sub(" ", _MYSQL_COMMENT.sub(r" \1 ", decoded))
    return _SPACES.sub(" ", _NEWLINES.sub("\n", text)).lower()
