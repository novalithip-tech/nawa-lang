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

## Commands (interface contract)
Write the app in Nawa (see REFERENCE.md) as one genome. These names are required, because the test
harness uses them:
- schema `Book` with versions 1 and 2, with exactly the field names of the "Data" section
  (title, tags, rating);
- one truth variable `books: List[Book]`;
- command add(book: Book) -> Int            : result = number of stored books after adding.
- command list_titles() -> List[Str]        : all titles, sorted ascending by Unicode code point.
- command tagged(tag: Str) -> List[Str]     : titles of the books that have exactly that tag, sorted the same way.
- command export_v1() -> List[Book@1]       : all stored books in version 1 shape, in stored order.
- command export_v2() -> List[Book]         : all stored books in version 2 shape, in stored order.

`reset` and `load` are provided by the runtime (@reset and @load): @load takes saved data at version 1
or 2, applies your lens and quarantines records as R6 says. The runtime rejects an `add` whose book
breaks the types or the checks of schema Book version 2 with the error invalid_input, so R1, R2 and R4
have to be expressed as `check` lines of that schema.
Text can be in any language and can contain emoji.
