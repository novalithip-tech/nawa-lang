#!/usr/bin/env python3
"""Core of the "reading list" app, version 2.

Protocol: one JSON object per line on stdin, {"cmd": NAME, "args": {...}};
one JSON reply per line on stdout, written and flushed immediately:
{"ok": true, "result": VALUE} or {"ok": false, "error": "invalid_input"}.

Data model
----------
Version 1 book: {"title": string, "tags": string}      (comma-separated text)
Version 2 book: {"title": string, "tags": [string, ...], "rating": integer or null}

The two conversions are deliberately the plainest possible ones:

    upgrade  (v1 -> v2):  ""  -> []          otherwise  text.split(",")
    rollback (v2 -> v1):  ",".join(tags)

Nothing is trimmed, filtered, sorted, de-duplicated or normalised, because:

* R5 (v1 -> v2 -> v1 exact): ",".join(text.split(",")) == text for EVERY
  string, so every accepted old record comes back byte for byte, including
  odd ones such as " a , b ", "a,,b", "a," or ",".

* R4 (v2 -> v1 -> v2 keeps everything but the rating): this holds for a tag
  list unless (a) one of the tags contains a comma (it would come back as
  several tags) or (b) the list is exactly [""] (it rolls back to the empty
  text, which means "no tags" and comes back as []).  Such books are not valid
  version 2 books here: `add` refuses them and `load` quarantines them, so the
  store never holds a book that a rollback would damage.

Only U+002C is a separator.  Look-alikes (fullwidth comma, Arabic comma, ...)
are ordinary characters.
"""

import json
import os
import sys
import time

ERROR_REPLY = b'{"ok": false, "error": "invalid_input"}\n'


class InvalidInput(Exception):
    """The request (or the book given to `add`) is not acceptable."""


# --------------------------------------------------------------------------
# JSON decoding
# --------------------------------------------------------------------------

class _Unusable(object):
    """Stands in for a parsed JSON value that can never be valid input here.

    It is not a dict, list, str, int, float, bool or None, so every type check
    in this program rejects it.
    """

    __slots__ = ()

    def __repr__(self):
        return "<unusable JSON value>"


_UNUSABLE = _Unusable()


def _object_from_pairs(pairs):
    # An object that repeats a name is ambiguous (which value is meant?), so it
    # is treated as malformed instead of silently keeping one of the values.
    obj = {}
    for key, value in pairs:
        if key in obj:
            return _UNUSABLE
        obj[key] = value
    return obj


def _parse_int(literal):
    # No integer used by this protocol has more than one digit.  Absurdly long
    # literals are not converted at all: int() is slow for them and newer
    # Pythons refuse them with an exception, which would otherwise turn one
    # bad record into a failed request.
    if len(literal) > 20:
        return _UNUSABLE
    return int(literal)


_DECODER = json.JSONDecoder(object_pairs_hook=_object_from_pairs,
                            parse_int=_parse_int)


# --------------------------------------------------------------------------
# Conversions between the two shapes
# --------------------------------------------------------------------------

def tags_from_text(text):
    """Upgrade (R3): "a,b" -> ["a", "b"]; "" -> []."""
    if text == "":
        return []
    return text.split(",")


def text_from_tags(tags):
    """Rollback (R4): ["a", "b"] -> "a,b"; [] -> ""."""
    return ",".join(tags)


# A stored book is the tuple (title, tags, rating) with tags a tuple of str.

def book_from_v1(record):
    """Turn a version 1 record into a stored book, or return None (R6)."""
    if type(record) is not dict:
        return None
    if len(record) != 2 or "title" not in record or "tags" not in record:
        return None                       # missing or extra fields
    title = record["title"]
    text = record["tags"]
    if type(title) is not str or type(text) is not str:
        return None
    if title == "":
        return None                       # R1: no valid version 2 form exists
    tags = tags_from_text(text)
    if text_from_tags(tags) != text:
        return None                       # R5 guard; cannot happen with split/join
    return (title, tuple(tags), None)     # R3: the rating starts as null


def book_from_v2(record):
    """Turn a version 2 record into a stored book, or return None if invalid."""
    if type(record) is not dict:
        return None
    if (len(record) != 3 or "title" not in record or "tags" not in record
            or "rating" not in record):
        return None                       # missing or extra fields
    title = record["title"]
    tags = record["tags"]
    rating = record["rating"]
    if type(title) is not str or title == "":
        return None                       # R1
    if type(tags) is not list:
        return None
    for tag in tags:
        if type(tag) is not str:
            return None
    if rating is not None:
        # type() and not isinstance(): true/false are not ratings.
        if type(rating) is not int or rating < 1 or rating > 5:
            return None                   # R2
    for tag in tags:
        if "," in tag:
            return None                   # R4 (a): would be split on rollback
    if len(tags) == 1 and tags[0] == "":
        return None                       # R4 (b): rolls back to "no tags"
    # R4, checked literally as well: roll back, upgrade again, compare.
    survivor = book_from_v1({"title": title, "tags": text_from_tags(tags)})
    if survivor is None or survivor[0] != title or list(survivor[1]) != tags:
        return None
    return (title, tuple(tags), rating)


def book_to_v1(book):
    return {"title": book[0], "tags": text_from_tags(book[1])}


def book_to_v2(book):
    return {"title": book[0], "tags": list(book[1]), "rating": book[2]}


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------

class Store(object):
    def __init__(self):
        self.books = []        # stored books, in stored order
        self.quarantine = []   # records set aside by the most recent load


def _expect_args(args, names):
    """The args object must hold exactly the named members."""
    if len(args) != len(names):
        raise InvalidInput()
    for name in names:
        if name not in args:
            raise InvalidInput()


def cmd_reset(store, args):
    _expect_args(args, ())
    store.books = []
    store.quarantine = []
    return None


def cmd_load(store, args):
    _expect_args(args, ("version", "books"))
    version = args["version"]
    records = args["books"]
    if type(version) is not int or version not in (1, 2):
        raise InvalidInput()
    if type(records) is not list:
        raise InvalidInput()
    convert = book_from_v1 if version == 1 else book_from_v2
    loaded = []
    quarantined = []
    for record in records:
        book = convert(record)
        if book is None:
            quarantined.append(record)    # R6: counted, kept apart, not stored
        else:
            loaded.append(book)
    # Nothing has been touched until here, so a failure above changes nothing.
    store.books = loaded
    store.quarantine = quarantined
    return {"loaded": len(loaded), "quarantined": len(quarantined)}


def cmd_add(store, args):
    _expect_args(args, ("book",))
    book = book_from_v2(args["book"])
    if book is None:
        raise InvalidInput()
    store.books.append(book)
    return len(store.books)


def cmd_list_titles(store, args):
    _expect_args(args, ())
    # str comparison in Python is by Unicode code point.
    return sorted([book[0] for book in store.books])


def cmd_tagged(store, args):
    _expect_args(args, ("tag",))
    tag = args["tag"]
    if type(tag) is not str:
        raise InvalidInput()
    return sorted([book[0] for book in store.books if tag in book[1]])


def cmd_export_v1(store, args):
    _expect_args(args, ())
    return [book_to_v1(book) for book in store.books]


def cmd_export_v2(store, args):
    _expect_args(args, ())
    return [book_to_v2(book) for book in store.books]


COMMANDS = {
    "reset": cmd_reset,
    "load": cmd_load,
    "add": cmd_add,
    "list_titles": cmd_list_titles,
    "tagged": cmd_tagged,
    "export_v1": cmd_export_v1,
    "export_v2": cmd_export_v2,
}


def execute(store, request):
    """Run one decoded request; return the result or raise InvalidInput."""
    if type(request) is not dict:
        raise InvalidInput()
    if len(request) != 2 or "cmd" not in request or "args" not in request:
        raise InvalidInput()
    name = request["cmd"]
    args = request["args"]
    if type(name) is not str or type(args) is not dict:
        raise InvalidInput()
    command = COMMANDS.get(name)
    if command is None:
        raise InvalidInput()
    return command(store, args)


def reply_for_line(store, raw_line):
    """bytes of one request line -> bytes of one reply line.  Never raises."""
    try:
        request = _DECODER.decode(raw_line.decode("utf-8"))
        result = execute(store, request)
        # ensure_ascii (the default) keeps the reply pure ASCII, so it cannot
        # fail to encode whatever the text is (emoji, unpaired surrogates...).
        return (json.dumps({"ok": True, "result": result}) + "\n").encode("ascii")
    except Exception:
        # Bad UTF-8, bad JSON, absurd nesting, wrong shape, rule violation...
        return ERROR_REPLY


# --------------------------------------------------------------------------
# Line-oriented I/O on the raw descriptors
# --------------------------------------------------------------------------

def _fileno(stream, default):
    try:
        return stream.fileno()
    except Exception:
        return default


def _wait(fd, writing):
    try:
        import select
        if writing:
            select.select([], [fd], [])
        else:
            select.select([fd], [], [])
    except Exception:
        time.sleep(0.005)


def _read_chunk(fd):
    """Next bytes from fd as soon as any are available; b"" at end of input."""
    while True:
        try:
            return os.read(fd, 65536)
        except BlockingIOError:
            _wait(fd, False)
        except InterruptedError:
            continue
        except OSError:
            return b""


def _write_all(fd, data):
    """Write everything now (unbuffered).  Returns False if nobody listens."""
    view = memoryview(data)
    sent = 0
    while sent < len(view):
        try:
            sent += os.write(fd, view[sent:])
        except BlockingIOError:
            _wait(fd, True)
        except InterruptedError:
            continue
        except OSError:
            return False
    return True


def main():
    store = Store()
    in_fd = _fileno(sys.stdin, 0)
    out_fd = _fileno(sys.stdout, 1)

    def answer(line):
        # Every line gets exactly one reply, blank and undecodable ones too.
        return _write_all(out_fd, reply_for_line(store, line))

    pending = []                          # pieces of a line still being read
    while True:
        chunk = _read_chunk(in_fd)
        if not chunk:
            break
        if b"\n" not in chunk:
            pending.append(chunk)
            continue
        pieces = chunk.split(b"\n")
        pending.append(pieces[0])
        pieces[0] = b"".join(pending)
        pending = []
        tail = pieces.pop()
        for line in pieces:
            if not answer(line):
                return
        if tail:
            pending.append(tail)
    if pending:                           # last line without a newline
        answer(b"".join(pending))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
