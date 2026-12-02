#!/usr/bin/env python3
"""Core of the reading-list app, version 2.

Protocol: one JSON request per line on stdin, one JSON reply per line on stdout
(flushed after every reply).

    request  {"cmd": NAME, "args": {...}}
    reply    {"ok": true, "result": VALUE}  or  {"ok": false, "error": "invalid_input"}

Data
    version 1 book   {"title": string, "tags": "a,b"}        (empty text = no tags)
    version 2 book   {"title": string, "tags": ["a", "b"], "rating": integer or null}

How the rules are met
    R1  a version 2 title is a non-empty string.
    R2  a version 2 rating is null or an integer from 1 to 5.
    R3  upgrade: empty text -> [], any other text -> text.split(","), rating null.
    R4  rollback: tags -> ",".join(tags), the rating is dropped.  Only books whose
        tags come back unchanged from rollback followed by upgrade are ever stored,
        so a round trip v2 -> v1 -> v2 can change nothing but the rating.  Two kinds
        of tag lists fail that test and are refused: a tag containing a comma (it
        would come back as several tags) and the lone empty tag [""] (it rolls back
        to empty text, which means "no tags", and would come back as []).
    R5  the upgrade keeps the text of every tag untouched (no trimming, no
        de-duplication, no dropping of empty pieces, no re-ordering), so the join
        gives back exactly the old text.  Old records with missing or extra fields
        or wrong types cannot come back exactly, so they are never accepted.
    R6  at load every record is either stored or counted as quarantined; a bad
        record never makes the load fail and never disappears from the count.

Nothing is ever normalised: titles and tags are stored, compared and sorted as the
exact sequences of Unicode code points that were received.
"""

import json
import os
import re
import sys

ERROR_LINE = b'{"ok": false, "error": "invalid_input"}\n'


class InvalidInput(Exception):
    """The request is malformed or breaks a rule; nothing has been changed."""


# --------------------------------------------------------------------------- #
# Reading one request
# --------------------------------------------------------------------------- #

class _DuplicateKeys(object):
    """Stands in for a JSON object that used the same key twice.

    Such an object is ambiguous (which value is meant?) and could never be given
    back exactly as it was, so it is treated as a value of the wrong type wherever
    it shows up: a bad request, a bad book, or a record to quarantine.
    """
    __slots__ = ()


_DUPLICATE_KEYS = _DuplicateKeys()
_NOT_AN_ACCEPTABLE_INTEGER = float("inf")
_LONGEST_INTEGER_WORTH_READING = 20     # characters; real ratings and versions need 1


def _object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        return _DUPLICATE_KEYS
    return obj


def _integer(text):
    # JSON integers have no leading zeros, so a long literal is a huge number that
    # can be neither a version nor a rating.  Reading it as a (never accepted)
    # float keeps Python's limit on the size of integer literals from turning one
    # absurd number inside one record into a failure of the whole request.
    if len(text) > _LONGEST_INTEGER_WORTH_READING:
        return _NOT_AN_ACCEPTABLE_INTEGER
    return int(text)


_decode = json.JSONDecoder(object_pairs_hook=_object, parse_int=_integer).decode

# The deepest value that can be acceptable anywhere in a request sits five
# containers down (request > args > books > record > tags).  The parser itself
# gives up (RecursionError) on text nested thousands of levels deep, although such
# text can be perfectly valid JSON: for instance one absurd record inside an
# otherwise fine load, which R6 says must be quarantined without failing the load.
# For that case only, the text is checked without recursion and every container
# below _DEPTH_KEPT is swapped for a number, which is equally unacceptable in that
# place, before the text is parsed again.
_DEPTH_KEPT = 64
_DEEP_VALUE_STAND_IN = "1.5"
_JSON_SPACE = " \t\n\r"

_TOKEN = re.compile(
    r'[ \t\n\r]*(?:'
    r'(?P<s>"[^"\\\x00-\x1f]*(?:\\(?:["\\/bfnrt]|u[0-9A-Fa-f]{4})[^"\\\x00-\x1f]*)*")'
    r'|(?P<n>-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][-+]?[0-9]+)?)'
    r'|(?P<c>true|false|null|NaN|-?Infinity)'
    r'|(?P<p>[\[\]{},:])'
    r')'
)

_VALUE, _ARRAY_START, _OBJECT_START, _KEY, _COLON, _AFTER_VALUE = range(6)


def _flatten_deep_values(text):
    """Check the JSON syntax of `text` without recursion and return it with every
    container nested deeper than _DEPTH_KEPT replaced by a number.

    Raises ValueError when the text is not JSON (same grammar as the json module).
    """
    match = _TOKEN.match
    stack = []                  # True for an open object, False for an open array
    state = _VALUE
    pos = 0
    pieces = []
    copied = 0                  # text[:copied] is already represented in pieces
    cut = -1                    # where the container being replaced starts
    cut_depth = 0
    while True:
        found = match(text, pos)
        if found is None:
            break
        kind = found.lastgroup
        pos = found.end()
        char = text[pos - 1] if kind == "p" else ""
        closed = False
        if state == _VALUE or state == _ARRAY_START:
            if kind != "p":
                state = _AFTER_VALUE
            elif char == "[" or char == "{":
                stack.append(char == "{")
                if cut < 0 and len(stack) > _DEPTH_KEPT:
                    cut = pos - 1
                    cut_depth = len(stack) - 1
                state = _OBJECT_START if char == "{" else _ARRAY_START
            elif char == "]" and state == _ARRAY_START:
                closed = True
            else:
                raise ValueError("not JSON")
        elif state == _OBJECT_START or state == _KEY:
            if kind == "s":
                state = _COLON
            elif char == "}" and state == _OBJECT_START:
                closed = True
            else:
                raise ValueError("not JSON")
        elif state == _COLON:
            if char != ":":
                raise ValueError("not JSON")
            state = _VALUE
        else:                                           # _AFTER_VALUE
            if not stack or kind != "p":
                raise ValueError("not JSON")
            if char == ",":
                state = _KEY if stack[-1] else _VALUE
            elif char == ("}" if stack[-1] else "]"):
                closed = True
            else:
                raise ValueError("not JSON")
        if closed:
            stack.pop()
            state = _AFTER_VALUE
            if cut >= 0 and len(stack) == cut_depth:
                pieces.append(text[copied:cut])
                pieces.append(_DEEP_VALUE_STAND_IN)
                copied = pos
                cut = -1
    if state != _AFTER_VALUE or stack or text[pos:].strip(_JSON_SPACE):
        raise ValueError("not JSON")
    pieces.append(text[copied:])
    return "".join(pieces)


def parse_request_text(text):
    """JSON text -> Python value.  Raises an exception when it is not JSON."""
    try:
        return _decode(text)
    except RecursionError:
        return _decode(_flatten_deep_values(text))


# --------------------------------------------------------------------------- #
# The two data versions
# --------------------------------------------------------------------------- #
# A stored book is always a valid version 2 book that survives the round trip
# v2 -> v1 -> v2.  It is kept as the tuple (title, tags, rating), tags being a
# tuple of strings.

def split_tags(text):
    """R3: version 1 tag text -> version 2 tag list."""
    if text == "":
        return []
    return text.split(",")


def join_tags(tags):
    """R4: version 2 tag list -> version 1 tag text."""
    return ",".join(tags)


def book_from_v1(record):
    """Upgrade one old record.  Returns the stored book, or None for quarantine."""
    if type(record) is not dict or len(record) != 2:
        return None                                     # malformed: not exactly title + tags
    if "title" not in record or "tags" not in record:
        return None
    title = record["title"]
    tags = record["tags"]
    if type(title) is not str or type(tags) is not str:
        return None                                     # malformed: wrong types
    if title == "":
        return None                                     # R1: no valid version 2 form
    return (title, tuple(split_tags(tags)), None)


def book_from_v2(book):
    """Check one version 2 book.  Returns the stored book, or None when invalid."""
    if type(book) is not dict or len(book) != 3:
        return None                                     # wrong shape, extra or missing fields
    if "title" not in book or "tags" not in book or "rating" not in book:
        return None
    title = book["title"]
    tags = book["tags"]
    rating = book["rating"]
    if type(title) is not str or title == "":
        return None                                     # R1
    if type(tags) is not list:
        return None
    for tag in tags:
        if type(tag) is not str:
            return None
    if rating is not None:
        # type() and not isinstance(): true and false are not integers here.
        if type(rating) is not int or rating < 1 or rating > 5:
            return None                                 # R2
    if split_tags(join_tags(tags)) != tags:
        return None                                     # R4: would not survive v2 -> v1 -> v2
    return (title, tuple(tags), rating)


def v1_from_book(book):
    return {"title": book[0], "tags": join_tags(book[1])}


def v2_from_book(book):
    return {"title": book[0], "tags": list(book[1]), "rating": book[2]}


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #

def _require_args(args, *names):
    """The args object must hold exactly these keys."""
    if len(args) != len(names):
        raise InvalidInput()
    for name in names:
        if name not in args:
            raise InvalidInput()


class ReadingList(object):

    def __init__(self):
        self.books = []
        self.quarantined = 0        # records refused by the latest load

    def reset(self, args):
        _require_args(args)
        self.books = []
        self.quarantined = 0
        return None

    def load(self, args):
        _require_args(args, "version", "books")
        version = args["version"]
        records = args["books"]
        if type(version) is not int or (version != 1 and version != 2):
            raise InvalidInput()
        if type(records) is not list:
            raise InvalidInput()
        convert = book_from_v1 if version == 1 else book_from_v2
        books = []
        for record in records:
            book = convert(record)
            if book is not None:
                books.append(book)
        quarantined = len(records) - len(books)
        # Nothing above touched the stored data: the swap happens only now.
        self.books = books
        self.quarantined = quarantined
        return {"loaded": len(books), "quarantined": quarantined}

    def add(self, args):
        _require_args(args, "book")
        book = book_from_v2(args["book"])
        if book is None:
            raise InvalidInput()
        self.books.append(book)
        return len(self.books)

    def list_titles(self, args):
        _require_args(args)
        # Python orders strings by Unicode code point.
        return sorted([book[0] for book in self.books])

    def tagged(self, args):
        _require_args(args, "tag")
        tag = args["tag"]
        if type(tag) is not str:
            raise InvalidInput()
        # Membership in a tuple of strings: whole-tag, exact code point equality.
        return sorted([book[0] for book in self.books if tag in book[1]])

    def export_v1(self, args):
        _require_args(args)
        return [v1_from_book(book) for book in self.books]

    def export_v2(self, args):
        _require_args(args)
        return [v2_from_book(book) for book in self.books]

    COMMANDS = {
        "reset": reset,
        "load": load,
        "add": add,
        "list_titles": list_titles,
        "tagged": tagged,
        "export_v1": export_v1,
        "export_v2": export_v2,
    }

    def execute(self, request):
        """Run one parsed request and return the result value."""
        if type(request) is not dict:
            raise InvalidInput()
        _require_args(request, "cmd", "args")
        name = request["cmd"]
        args = request["args"]
        if type(name) is not str or type(args) is not dict:
            raise InvalidInput()
        command = self.COMMANDS.get(name)
        if command is None:
            raise InvalidInput()
        return command(self, args)

    def reply_line(self, raw_line):
        """One raw input line (bytes) -> one reply line (ASCII bytes, with newline)."""
        try:
            request = parse_request_text(raw_line.decode("utf-8"))
            result = self.execute(request)
            # Default json.dumps: ASCII only (non-ASCII text is \\u-escaped, so the
            # reply is one line whatever the text contains and whatever the
            # terminal encoding is) and "key: value, key: value" spacing.
            reply = json.dumps({"ok": True, "result": result})
            return reply.encode("ascii") + b"\n"
        except Exception:
            # Bad bytes, bad JSON, bad request, broken rule, or anything else:
            # the state is untouched (every command validates before it changes
            # anything) and the caller still gets a reply.
            return ERROR_LINE


# --------------------------------------------------------------------------- #
# Main loop
# --------------------------------------------------------------------------- #

def _silence_stdout():
    """After a broken pipe: keep the interpreter from complaining at exit."""
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
    except Exception:
        pass


def main():
    try:
        source = sys.stdin.buffer
        sink = sys.stdout.buffer
    except AttributeError:
        return 0                    # no stdin or no stdout: nothing to do
    app = ReadingList()
    while True:
        try:
            raw_line = source.readline()
        except KeyboardInterrupt:
            return 0
        except Exception:
            return 0                # stdin became unreadable
        if not raw_line:
            return 0                # end of input
        try:
            reply = app.reply_line(raw_line)
        except KeyboardInterrupt:
            return 0
        except BaseException:
            reply = ERROR_LINE
        try:
            sink.write(reply)
            sink.flush()
        except KeyboardInterrupt:
            return 0
        except Exception:
            _silence_stdout()       # nobody is listening any more
            return 0


if __name__ == "__main__":
    sys.exit(main())
