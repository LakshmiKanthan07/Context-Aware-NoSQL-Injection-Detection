"""Tolerant, side-effect-free parsing of request bodies and MongoDB command text.

Nothing here evaluates input. The relaxed parser is a small recursive-descent
reader for JSON plus the shell conventions that appear in command corpora
(single quotes, bare keys, regex literals, ObjectId(...), db.coll.find(...)).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, unquote_plus

MAX_PARSE_DEPTH = 64


@dataclass
class Parsed:
    value: object = None
    status: str = "unparsed"  # json | relaxed | shell | querystring | unparsed | empty
    duplicate_keys: list = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.status != "unparsed"


class _Fail(Exception):
    pass


def _strict_json(text: str) -> Parsed:
    duplicates: list = []

    def hook(pairs):
        out = {}
        for key, value in pairs:
            if key in out:
                duplicates.append(key)
                # Keep both so a hidden operator cannot be dropped silently.
                key = f"{key}#dup{len(duplicates)}"
            out[key] = value
        return out

    value = json.loads(text, object_pairs_hook=hook)
    return Parsed(value, "json", duplicates)


class _Relaxed:
    NUMBER = re.compile(r"-?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?")
    IDENT = re.compile(r"[A-Za-z_$][\w$.]*")

    def __init__(self, text: str):
        self.s = text
        self.i = 0
        self.duplicates: list = []

    def ws(self):
        while self.i < len(self.s):
            if self.s[self.i].isspace():
                self.i += 1
            elif self.s.startswith("//", self.i):
                end = self.s.find("\n", self.i)
                self.i = len(self.s) if end < 0 else end
            else:
                break

    def peek(self) -> str:
        self.ws()
        return self.s[self.i] if self.i < len(self.s) else ""

    def expect(self, ch: str):
        if self.peek() != ch:
            raise _Fail(ch)
        self.i += 1

    def value(self, depth: int = 0):
        if depth > MAX_PARSE_DEPTH:
            raise _Fail("depth")
        c = self.peek()
        if c == "{":
            return self.obj(depth)
        if c == "[":
            return self.arr(depth)
        if c in "\"'":
            return self.string()
        if c == "/":
            return self.regex()
        number = self.NUMBER.match(self.s, self.i)
        if number:
            self.i = number.end()
            text = number.group()
            return float(text) if any(x in text for x in ".eE") else int(text)
        return self.word(depth)

    def obj(self, depth):
        self.expect("{")
        out = {}
        while self.peek() != "}":
            if self.peek() in "\"'":
                key = self.string()
            else:
                match = self.IDENT.match(self.s, self.i)
                if not match:
                    raise _Fail("key")
                key, self.i = match.group(), match.end()
            self.expect(":")
            value = self.value(depth + 1)
            if key in out:
                self.duplicates.append(key)
                key = f"{key}#dup{len(self.duplicates)}"
            out[key] = value
            if self.peek() == ",":
                self.i += 1
            elif self.peek() != "}":
                raise _Fail("object")
        self.i += 1
        return out

    def arr(self, depth):
        self.expect("[")
        out = []
        while self.peek() != "]":
            out.append(self.value(depth + 1))
            if self.peek() == ",":
                self.i += 1
            elif self.peek() != "]":
                raise _Fail("array")
        self.i += 1
        return out

    def string(self):
        quote = self.s[self.i]
        self.i += 1
        chars = []
        escapes = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f"}
        while self.i < len(self.s):
            c = self.s[self.i]
            if c == quote:
                self.i += 1
                return "".join(chars)
            if c == "\\" and self.i + 1 < len(self.s):
                nxt = self.s[self.i + 1]
                hexa = self.s[self.i + 2 : self.i + 6]
                if nxt == "u" and re.fullmatch(r"[0-9a-fA-F]{4}", hexa):
                    chars.append(chr(int(hexa, 16)))
                    self.i += 6
                    continue
                chars.append(escapes.get(nxt, nxt))
                self.i += 2
                continue
            chars.append(c)
            self.i += 1
        raise _Fail("string")

    def regex(self):
        match = re.compile(r"/((?:\\.|[^/\\\n])*)/([a-z]*)").match(self.s, self.i)
        if not match:
            raise _Fail("regex")
        self.i = match.end()
        out = {"$regex": match.group(1)}
        if match.group(2):
            out["$options"] = match.group(2)
        return out

    def word(self, depth):
        match = self.IDENT.match(self.s, self.i)
        if not match:
            raise _Fail("value")
        word, self.i = match.group(), match.end()
        if word == "new":
            return self.value(depth + 1)
        literals = {"true": True, "false": False, "null": None, "undefined": None}
        if word in literals:
            return literals[word]
        if word == "function":
            return self.function_source(match.start())
        if self.peek() == "(":  # ObjectId("..."), ISODate(...), NumberInt(1)
            self.i += 1
            args = []
            while self.peek() != ")":
                args.append(self.value(depth + 1))
                if self.peek() == ",":
                    self.i += 1
            self.i += 1
            return args[0] if args else word
        raise _Fail("word")

    def function_source(self, start):
        brace = self.s.find("{", self.i)
        if brace < 0:
            raise _Fail("function")
        level = 0
        for j in range(brace, len(self.s)):
            level += {"{": 1, "}": -1}.get(self.s[j], 0)
            if level == 0:
                self.i = j + 1
                return self.s[start : j + 1]
        raise _Fail("function")


def _relaxed(text: str) -> Parsed:
    reader = _Relaxed(text)
    value = reader.value()
    reader.ws()
    if reader.i < len(reader.s) and reader.s[reader.i :].strip(" ;,"):
        raise _Fail("trailing")
    return Parsed(value, "relaxed", reader.duplicates)


SHELL_CALL = re.compile(
    r"^\s*db(?:\.[\w$]+|\[\s*['\"][^'\"]+['\"]\s*\])*?\.\s*(?P<method>[A-Za-z]+)\s*\(", re.S
)


def _shell(text: str) -> Parsed:
    """Parse db.collection.method(args...); the first argument is the filter."""
    match = SHELL_CALL.match(text)
    if not match:
        raise _Fail("shell")
    reader = _Relaxed(text)
    reader.i = match.end()
    args = []
    while reader.peek() not in (")", ""):
        args.append(reader.value())
        if reader.peek() == ",":
            reader.i += 1
        elif reader.peek() != ")":
            raise _Fail("args")
    reader.expect(")")
    tail = text[reader.i :].strip(" ;\n\t")
    # Chained cursor methods (.limit(1), .sort(...)) are allowed; anything else is not.
    if tail and not re.fullmatch(r"(?:\.[A-Za-z]+\([^()]*(?:\{[^{}]*\})?[^()]*\)\s*;?\s*)+", tail):
        raise _Fail("tail")
    value = args[0] if args else {}
    return Parsed(value, "shell", reader.duplicates)


def expand_brackets(pairs) -> dict:
    """username[$ne]=x -> {"username": {"$ne": "x"}} (as `qs`/PHP would)."""
    out: dict = {}
    for key, value in pairs:
        head = key.split("[", 1)[0]
        parts = [head] + re.findall(r"\[([^\[\]]*)\]", key[len(head) :])
        parts = parts[:MAX_PARSE_DEPTH]
        node = out
        for part in parts[:-1]:
            part = part or str(len(node))
            nxt = node.get(part)
            if not isinstance(nxt, dict):
                nxt = node[part] = {}
            node = nxt
        node[parts[-1] or str(len(node))] = value
    return _lists(out)


def _lists(node):
    if isinstance(node, dict):
        if node and all(k.isdigit() for k in node):
            return [_lists(node[k]) for k in sorted(node, key=int)]
        return {k: _lists(v) for k, v in node.items()}
    return node


def looks_like_querystring(text: str) -> bool:
    return bool(re.match(r"^\??[^\s{}=&]+=", text.strip()))


def url_decode(text: str, rounds: int = 2) -> str:
    """Undo up to `rounds` layers of percent-encoding."""
    for _ in range(rounds):
        if not re.search(r"%[0-9A-Fa-f]{2}", text):
            break
        text = unquote_plus(text)
    return text


def parse(text: str) -> Parsed:
    if text is None or not str(text).strip():
        return Parsed({}, "empty")
    text = str(text).strip()
    # Double-encoded form data (login%255B%2524gt%255D%3D...) has no literal "=".
    if re.match(r"^[^\s{}=&\"']*%[0-9A-Fa-f]{2}[^\s{}\"']*$", text):
        decoded = url_decode(text)
        if looks_like_querystring(decoded):
            text = decoded
    for attempt in (_strict_json, _shell, _relaxed):
        try:
            result = attempt(text)
            if attempt is _shell or isinstance(result.value, (dict, list)):
                return result
        except (ValueError, _Fail, IndexError, RecursionError):
            continue
    if looks_like_querystring(text):
        try:
            pairs = parse_qsl(text.lstrip("?"), keep_blank_values=True, max_num_fields=200)
            return Parsed(expand_brackets(pairs), "querystring")
        except ValueError:
            pass
    # A URL-encoded JSON body decodes to something the strict parser accepts.
    if "%7B" in text.upper() or "%22" in text:
        try:
            result = _strict_json(unquote_plus(text))
            if isinstance(result.value, (dict, list)):
                return result
        except (ValueError, RecursionError):
            pass
    return Parsed(None, "unparsed")
