import sys
sys.path.insert(0, "shared_mind/kernel")
import isnad_verify as V
WS = [0x20, 9, 10, 13, 12, 11, 0x85, 0xa0, 0x1680] + list(range(0x2000, 0x200b)) + [0x2028, 0x2029, 0x202f, 0x205f, 0x3000]
ranges = ",\n    ".join("R{a: %d, b: %d}" % r for r in V._WORD_RANGES)
stops = ", ".join('"%s"' % w for w in sorted(V.STOPWORDS))
ws = ", ".join('"\\u{%X}"' % c for c in WS)
src = open("nawa_port/quote.nawa.in", encoding="utf-8").read()
src = src.replace("@RANGES@", ranges).replace("@STOPS@", stops).replace("@WS@", ws)
open("nawa_port/quote.nawa", "w", encoding="utf-8").write(src)
