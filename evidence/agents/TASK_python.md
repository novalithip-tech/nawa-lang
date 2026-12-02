# Task: the core of a "reading list" app

Build the core logic of a small reading-list app. Version 1 of the app has already shipped; you are
building version 2. Users will upgrade and bring their old data with them, and the company must be able
to roll the app back to version 1 if the release goes wrong. So data must be able to travel both ways.

## Data
Version 1 book: {"title": string, "tags": string}
  `tags` is comma-separated text such as "history,travel". Empty text means the book has no tags.
Version 2 book: {"title": string, "tags": list of strings, "rating": integer or null}

Rules:
R1. In version 2 the title is not empty.
R2. In version 2 the rating, when present, is between 1 and 5.
R3. Upgrade (v1 -> v2): "a,b" becomes ["a","b"]; empty text becomes []; the rating starts as null.
R4. Rollback (v2 -> v1) produces the old shape. In a round trip v2 -> v1 -> v2 the rating may be lost
    (it becomes null); NOTHING else may change. A version 2 book that could not survive this round trip
    must never be accepted by `add`.
R5. In a round trip v1 -> v2 -> v1, every old record that was accepted at upgrade must come back exactly
    as it was.
R6. An old record that cannot be represented as a valid version 2 book, or that is malformed, is put in
    quarantine at load: it is counted, it is not stored, it does not make the load fail, and it is never
    silently dropped (loaded + quarantined = number of records given).

## Commands
One JSON object per line on stdin: {"cmd": NAME, "args": {...}}. One JSON reply per line on stdout,
flushed after each line: {"ok": true, "result": VALUE} or {"ok": false, "error": "invalid_input"}.

- reset {}                 -> result null. Empties everything.
- load {"version": 1 or 2, "books": [...]} -> result {"loaded": n, "quarantined": m}.
                              Replaces the stored books with this saved data, which is at the stated
                              version, applying R3 and R6.
- add {"book": <v2 book>}  -> result = number of stored books after adding. Invalid input (wrong shape,
                              wrong types, extra or missing fields, or breaking R1, R2 or R4) gives the
                              error invalid_input and changes nothing.
- list_titles {}           -> all titles, sorted ascending by Unicode code point.
- tagged {"tag": string}   -> titles of the books that have exactly that tag, sorted the same way.
- export_v1 {}             -> all stored books in version 1 shape, in stored order.
- export_v2 {}             -> all stored books in version 2 shape, in stored order.

Any malformed request must produce a reply with "ok": false. The program must never crash.
Text can be in any language and can contain emoji.
