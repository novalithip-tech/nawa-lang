#!/usr/bin/env python3
"""Core of the reading-list app, version 2.

Protocol: one JSON request per line on stdin, {"cmd": NAME, "args": {...}};
one JSON reply per line on stdout, flushed after each line:
{"ok": true, "result": VALUE} or {"ok": false, "error": "invalid_input"}.

Data shapes
    version 1 book: {"title": string, "tags": string}          comma-separated tags
    version 2 book: {"title": string, "tags": [string, ...], "rating": integer or null}

How the rules are applied (they are taken literally)
    R1  A title is valid when it is a string that is not "".
    R2  A rating is null or a real integer from 1 to 5 (true/false and 3.0 are
        not integers).
    R3  Upgrade splits the tags text on "," and does nothing else: no trimming,
        no removal of duplicates or empty pieces, no change of case. Empty text
        gives []. The rating starts as null.
    R4  Rollback joins the tags with ",". A version 2 book is valid only if
        upgrade(rollback(book)) gives the same title and the same tags. That
        excludes exactly two kinds of tag lists:
          * a tag that contains a comma (it would come back as several tags);
          * the list [""] (it rolls back to empty text, which means "no tags",
            and comes back as []).
        Such books are refused by `add` and quarantined by a version 2 `load`,
        so every stored book survives the round trip.
    R5  Because upgrade only splits and rollback only joins, every accepted old
        record is exported exactly as it was. A record with missing or extra
        fields could not come back exactly, so it is never accepted.
    R6  At load, every record that is malformed or is not a valid book is
        counted as quarantined and kept out of the stored books; the load goes
        on. loaded + quarantined is always the number of records given.

Requests are checked strictly: a request is an object with exactly the members
"cmd" and "args", and "args" holds exactly the arguments of the command.
Anything else is answered with {"ok": false, "error": "invalid_input"} and
changes nothing.
"""

import json
import os
import re
import sys
import time
from bisect import insort
from json.decoder import scanstring

ERROR_REPLY = b'{"ok": false, "error": "invalid_input"}\n'


class InvalidInput(Exception):
    """The request, or the data in it, is not acceptable."""


# --------------------------------------------------------------------------
# JSON reading
# --------------------------------------------------------------------------

class _Unusable:
    """Stands for a JSON value that can never be valid data in this app.

    Two things are turned into it while a line is parsed: an object in which a
    member name is repeated (its meaning would depend on the parser), and an
    integer with more digits than the interpreter converts. It is not a dict, a
    list, a string, a number or null, so every type check rejects it. Inside a
    `load` that means only the record concerned is quarantined.
    """

    __slots__ = ()


_UNUSABLE = _Unusable()


def _make_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        return _UNUSABLE
    return obj


def _make_int(text):
    try:
        return int(text)
    except ValueError:
        return _UNUSABLE


_DECODER = json.JSONDecoder(object_pairs_hook=_make_object, parse_int=_make_int)

_WHITESPACE = " \t\n\r"
_NUMBER = re.compile(r"(-?(?:0|[1-9][0-9]*))(\.[0-9]+)?([eE][-+]?[0-9]+)?")
_CONSTANTS = (
    ("null", None),
    ("true", True),
    ("false", False),
    ("NaN", float("nan")),
    ("Infinity", float("inf")),
    ("-Infinity", float("-inf")),
)


class _OpenObject:
    """A JSON object that the step-by-step reader has not closed yet."""

    __slots__ = ("pairs", "name")

    def __init__(self, name):
        self.pairs = []
        self.name = name


def _malformed():
    raise ValueError("malformed JSON")


def _decode_without_recursion(text):
    """Read one JSON document like `_DECODER.decode`, at any nesting depth.

    The standard decoder gives up on very deep nesting. Such a value can sit
    inside one record of a `load`, where it must be quarantined rather than
    make the whole request fail, so the line is read again here with an
    explicit stack.
    """
    length = len(text)

    def skip(pos):
        while pos < length and text[pos] in _WHITESPACE:
            pos += 1
        return pos

    def read_name(pos):
        # `pos` is where a member name must start; returns the name and the
        # position where its value starts.
        if pos >= length or text[pos] != '"':
            _malformed()
        name, pos = scanstring(text, pos + 1, True)
        pos = skip(pos)
        if pos >= length or text[pos] != ":":
            _malformed()
        return name, skip(pos + 1)

    stack = []  # open containers: a list for an array, an _OpenObject for an object
    pos = skip(0)
    while True:
        # Read the start of one value.
        if pos >= length:
            _malformed()
        char = text[pos]
        if char == "[":
            pos = skip(pos + 1)
            if pos < length and text[pos] == "]":
                value = []
                pos += 1
            else:
                stack.append([])
                continue
        elif char == "{":
            pos = skip(pos + 1)
            if pos < length and text[pos] == "}":
                value = _make_object([])
                pos += 1
            else:
                name, pos = read_name(pos)
                stack.append(_OpenObject(name))
                continue
        elif char == '"':
            value, pos = scanstring(text, pos + 1, True)
        else:
            for word, constant in _CONSTANTS:
                if text.startswith(word, pos):
                    value = constant
                    pos += len(word)
                    break
            else:
                match = _NUMBER.match(text, pos)
                if match is None:
                    _malformed()
                integer, fraction, exponent = match.groups()
                if fraction or exponent:
                    value = float(match.group())
                else:
                    value = _make_int(integer)
                pos = match.end()

        # The value is complete: hand it to the innermost open container, and
        # close every container that ends here.
        while stack:
            top = stack[-1]
            pos = skip(pos)
            if pos >= length:
                _malformed()
            char = text[pos]
            if type(top) is list:
                top.append(value)
                if char == ",":
                    pos = skip(pos + 1)
                    break
                if char != "]":
                    _malformed()
                value = top
            else:
                top.pairs.append((top.name, value))
                if char == ",":
                    top.name, pos = read_name(skip(pos + 1))
                    break
                if char != "}":
                    _malformed()
                value = _make_object(top.pairs)
            stack.pop()
            pos += 1
        else:
            if skip(pos) != length:
                _malformed()
            return value


def parse_json(text):
    """Parse one line of JSON text. Raises ValueError if it is not JSON."""
    try:
        return _DECODER.decode(text)
    except RecursionError:
        return _decode_without_recursion(text)


# --------------------------------------------------------------------------
# The two versions of a book
# --------------------------------------------------------------------------

def split_tags(text):
    """R3: version 1 tags text -> version 2 list of tags."""
    return text.split(",") if text else []


def join_tags(tags):
    """R4: version 2 list of tags -> version 1 tags text."""
    return ",".join(tags)


def check_v2(book):
    """Return (title, tags, rating) if `book` is a valid version 2 book, else None."""
    if type(book) is not dict or len(book) != 3:
        return None
    if "title" not in book or "tags" not in book or "rating" not in book:
        return None
    title = book["title"]
    tags = book["tags"]
    rating = book["rating"]
    if type(title) is not str or title == "":                    # R1
        return None
    if type(tags) is not list:
        return None
    for tag in tags:
        if type(tag) is not str:
            return None
    if rating is not None:                                       # R2
        if type(rating) is not int or rating < 1 or rating > 5:
            return None
    if split_tags(join_tags(tags)) != tags:                      # R4
        return None
    return (title, tuple(tags), rating)


def check_v1(record):
    """Return the upgraded (title, tags, None) of a version 1 record, else None."""
    if type(record) is not dict or len(record) != 2:
        return None
    if "title" not in record or "tags" not in record:
        return None
    title = record["title"]
    text = record["tags"]
    if type(title) is not str or type(text) is not str:
        return None
    if title == "":                                              # R1: no valid v2 form
        return None
    tags = split_tags(text)                                      # R3
    if join_tags(tags) != text:                                  # R5: comes back exactly
        return None
    if split_tags(join_tags(tags)) != tags:                      # R4: stays stable in v2
        return None
    return (title, tuple(tags), None)


# --------------------------------------------------------------------------
# The reading list
# --------------------------------------------------------------------------

def _arguments(args, *names):
    """Return the values of exactly the named arguments, or refuse the request."""
    if len(args) != len(names):
        raise InvalidInput
    for name in names:
        if name not in args:
            raise InvalidInput
    return [args[name] for name in names]


def _index_book(index, book):
    """Note the title of `book` under each of its tags, once per tag."""
    title = book[0]
    for tag in set(book[1]):
        titles = index.get(tag)
        if titles is None:
            index[tag] = [title]
        else:
            titles.append(title)


class ReadingList:
    def __init__(self):
        self._books = []            # (title, tuple of tags, rating), in stored order
        self._quarantine = []       # records refused by the last load, kept apart
        # Two views of the books, built when first asked for and then kept up
        # to date by `add`. They only make the two queries quick.
        self._sorted_titles = None  # all titles, sorted
        self._titles_by_tag = None  # tag -> titles of the books that have it
        self._commands = {
            "reset": self._reset,
            "load": self._load,
            "add": self._add,
            "list_titles": self._list_titles,
            "tagged": self._tagged,
            "export_v1": self._export_v1,
            "export_v2": self._export_v2,
        }

    def handle(self, request):
        """Run one request and return its result; raise InvalidInput if it is bad."""
        if type(request) is not dict or len(request) != 2:
            raise InvalidInput
        if "cmd" not in request or "args" not in request:
            raise InvalidInput
        name = request["cmd"]
        args = request["args"]
        if type(name) is not str or type(args) is not dict:
            raise InvalidInput
        command = self._commands.get(name)
        if command is None:
            raise InvalidInput
        return command(args)

    def _reset(self, args):
        _arguments(args)
        self._books = []
        self._quarantine = []
        self._sorted_titles = None
        self._titles_by_tag = None
        return None

    def _load(self, args):
        version, records = _arguments(args, "version", "books")
        if type(version) is not int or (version != 1 and version != 2):
            raise InvalidInput
        if type(records) is not list:
            raise InvalidInput
        check = check_v1 if version == 1 else check_v2
        books = []
        quarantine = []
        for record in records:
            book = check(record)
            if book is None:
                quarantine.append(record)                        # R6
            else:
                books.append(book)
        self._books = books
        self._quarantine = quarantine
        self._sorted_titles = None
        self._titles_by_tag = None
        return {"loaded": len(books), "quarantined": len(quarantine)}

    def _add(self, args):
        (candidate,) = _arguments(args, "book")
        book = check_v2(candidate)
        if book is None:
            raise InvalidInput
        self._books.append(book)
        try:
            if self._sorted_titles is not None:
                insort(self._sorted_titles, book[0])
            if self._titles_by_tag is not None:
                _index_book(self._titles_by_tag, book)
        except Exception:
            # The book is stored; the views can always be built again.
            self._sorted_titles = None
            self._titles_by_tag = None
        return len(self._books)

    def _list_titles(self, args):
        _arguments(args)
        if self._sorted_titles is None:
            # Python compares strings by Unicode code point.
            self._sorted_titles = sorted(book[0] for book in self._books)
        return self._sorted_titles

    def _tagged(self, args):
        (tag,) = _arguments(args, "tag")
        if type(tag) is not str:
            raise InvalidInput
        if self._titles_by_tag is None:
            index = {}
            for book in self._books:
                _index_book(index, book)
            self._titles_by_tag = index
        # A tag matches only if it is the very same string: no folding of
        # case, no trimming, no partial match.
        return sorted(self._titles_by_tag.get(tag, ()))

    def _export_v1(self, args):
        _arguments(args)
        return [{"title": title, "tags": join_tags(tags)}
                for title, tags, _rating in self._books]

    def _export_v2(self, args):
        _arguments(args)
        return [{"title": title, "tags": list(tags), "rating": rating}
                for title, tags, rating in self._books]


# --------------------------------------------------------------------------
# Lines in, lines out
# --------------------------------------------------------------------------

def reply_for(reading_list, raw_line):
    """Return the reply (bytes, with its newline) for one input line (bytes)."""
    try:
        request = parse_json(raw_line.decode("utf-8"))
        result = reading_list.handle(request)
        # ensure_ascii keeps the line plain ASCII: any language, emoji and even
        # unpaired surrogates are written as \u escapes and read back unchanged.
        reply = json.dumps({"ok": True, "result": result},
                           ensure_ascii=True, allow_nan=False)
        return reply.encode("ascii") + b"\n"
    except Exception:
        # Not UTF-8, not JSON, not a request, or not valid data. Every command
        # checks everything before it changes anything, so nothing has changed.
        return ERROR_REPLY


def _make_blocking(stream):
    """Make reads wait for data and writes wait for room, whatever was inherited."""
    try:
        os.set_blocking(stream.fileno(), True)
    except Exception:
        pass


def _write_all(sink, data):
    """Write all of `data` and flush it."""
    view = memoryview(data)
    while len(view):
        # An unbuffered stdout (python -u, PYTHONUNBUFFERED) may take only a
        # part of the data in one call; it says how much it took.
        written = sink.write(view)
        if written:
            view = view[written:]
        else:
            time.sleep(0.001)
    sink.flush()


def main():
    source = getattr(sys.stdin, "buffer", None)
    sink = getattr(sys.stdout, "buffer", None)
    if source is None:
        return 0
    _make_blocking(source)
    if sink is not None:
        _make_blocking(sink)
    reading_list = ReadingList()
    while True:
        try:
            raw_line = source.readline()
        except Exception:
            break                       # the input cannot be read any further
        if not raw_line:
            break                       # end of input
        # Every line gets exactly one reply, a blank line included.
        reply = reply_for(reading_list, raw_line)
        if sink is None:
            continue
        try:
            _write_all(sink, reply)
        except Exception:
            # Nobody is reading the replies any more. Point stdout at the null
            # device so that the interpreter can shut down quietly.
            try:
                os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
            except Exception:
                pass
            break
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
