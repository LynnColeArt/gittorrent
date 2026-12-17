#!/usr/bin/env python3
"""Generates the golden-vector fixture for src/bencode.zig.

Two independent bencode implementations must agree byte-for-byte: this
script encodes a corpus with its own reference implementation, and the
Zig test asserts that decoding reproduces the exact bytes under
canonical encoding. Invalid vectors ('!'-prefixed) must be *rejected*
by the Zig decoder.

Output: src/bencode_vectors.txt (checked in; regenerate, never edit).
Run:    python3 tools/gen_bencode_vectors.py > src/bencode_vectors.txt
"""


def enc_str(b: bytes) -> bytes:
    return str(len(b)).encode() + b":" + b


def enc_int(i: int) -> bytes:
    return b"i" + str(i).encode() + b"e"


def enc_list(items) -> bytes:
    return b"l" + b"".join(items) + b"e"


def enc_dict(pairs) -> bytes:
    pairs = sorted(pairs)  # canonical: lexicographic byte order on keys
    out = b"d"
    for k, v in pairs:
        assert isinstance(k, bytes)
        out += enc_str(k) + v
    return out + b"e"


V = []  # (data, note, valid)


def add(data: bytes, note: str, valid: bool = True) -> None:
    V.append((data, note, valid))


def prefix_list(base: bytes, count: int) -> bytes:
    for _ in range(count):
        base = enc_list([base])
    return base


# ints
add(enc_int(42), "integer 42")
add(enc_int(0), "integer zero")
add(enc_int(-7), "negative integer")
add(enc_int(2**32), "integer 2^32")
add(enc_int(2**63 - 1), "integer i64 max")
add(enc_int(-(2**63)), "integer i64 min")
add(enc_int(-(2**63) + 1), "integer i64 min + 1")
add(b"i00e", "leading zero int is invalid", valid=False)
add(b"i-0e", "negative zero is invalid", valid=False)
add(b"ie", "empty int is invalid", valid=False)
add(b"i+3e", "explicit plus sign is invalid", valid=False)
add(enc_int(2**63), "int beyond i64 is invalid", valid=False)

# strings
add(enc_str(b""), "empty string")
add(enc_str(b"hello"), "plain string")
add(enc_str(b"\x00\xff\xfe"), "non-utf8 bytes")
add(enc_str(bytes(256)), "256 NUL bytes")
add(enc_str("gittorrent".encode()), "utf8 string")
add(enc_str(b"torrent"), "keyword string")
add(b"3:abcde", "overlong string is invalid", valid=False)
add(b"999999999999999999999:x", "string len beyond usize is invalid", valid=False)

# lists and dicts
add(enc_list([]), "empty list")
add(enc_dict([]), "empty dict")
add(enc_list([enc_int(1), enc_str(b"a"), enc_list([enc_int(2)])]), "nested list")
add(enc_dict([(b"a", enc_int(1)), (b"b", enc_list([enc_int(2)]))]), "small dict")
add(
    enc_dict([(b"a", enc_str(b"x")), (b"ab", enc_int(2)), (b"b", enc_str(b"y"))]),
    "canonical key ordering",
)
add(
    enc_dict([(b"key", enc_int(-5)), (b"zz\x00", enc_str(b"nul key"))]),
    "keys with NUL sort after plain",
)
add(
    enc_list([enc_dict([(b"k", enc_list([enc_str(b"v")]))]), enc_int(3)]),
    "mixed nesting",
)
add(
    enc_dict(
        [
            (b"t", enc_str(b"12")),
            (b"y", enc_str(b"q")),
            (b"q", enc_str(b"ping")),
            (b"a", enc_dict([(b"id", enc_str(b"0" * 20))])),
        ]
    ),
    "krpc-shaped ping args",
)
add(enc_list([enc_int(0)] * 8), "list of zeros")

# depth: 60 stays under this port's max_depth of 64
add(prefix_list(enc_int(9), 60), "depth-60 nesting is accepted")
# 70-deep nesting must be rejected by the depth cap
add(prefix_list(enc_int(9), 70), "depth-70 nesting exceeds max_depth", valid=False)

add(b"i1ei2e", "trailing bytes are invalid", valid=False)
add(b"l1:a", "truncated list is invalid", valid=False)
add(b"d3:ke", "dict value missing is invalid", valid=False)
add(b"di1ei2ee", "dict int key is invalid", valid=False)
add(b"x", "unknown type byte is invalid", valid=False)
add(b"", "empty input is invalid", valid=False)

for data, note, valid in V:
    print(f"{'!' if not valid else ''}{data.hex()} # {note}")
