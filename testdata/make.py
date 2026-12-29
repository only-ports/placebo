#!/usr/bin/env python3
"""Writes protocol.json: the exact bytes of what docs/protocol.md describes.

It is written from the page alone and shares no code with the library, so that a mistake in one of them shows up.
Run it from anywhere, it needs nothing but Python 3.
"""

import base64
import hashlib
import hmac
import json
import pathlib

KEY = bytes(range(32))
NAME = bytes(range(0xC0, 0xD0))
BINDING = bytes(range(0x80, 0xA0))
PIN = bytes(range(0x40, 0x60))

TCP, UDP, CHECK, GOING_ON = 1, 2, 3, 4
DATA, CONTROL = 0, 1


def base64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def number(value, size):
    return value.to_bytes(size, "big")


def sign(text, *parts):
    """Returns what is signed and the signature."""
    signed = text.encode() + b"".join(parts)
    return signed, hmac.new(KEY, signed, hashlib.sha256).digest()


KEY_ID = hashlib.sha256(b"placebo key id" + KEY).digest()[:8]


# Requests


def request(name, code, message, note=None, **fields):
    signed, signature = sign("placebo request", BINDING, message)
    result = {"name": name}
    if note:
        result["note"] = note
    result.update(fields)
    result.update(
        message=message.hex(),
        signed=signed.hex(),
        signature=signature.hex(),
        cookie=base64url(message + signature),
        code=code,
    )
    return result


def start(version=2):
    return number(version, 1) + KEY_ID


def usual(name, code, kind, port, host, options=(), note=None):
    message = start() + number(kind, 1) + number(port, 2) + number(len(host), 1) + host.encode()
    for option, value in options:
        message += number(option, 1) + number(len(value), 2) + value
    return request(
        name,
        code,
        message,
        note,
        version=2,
        kind=kind,
        port=port,
        host=host,
        options=[{"number": option, "value": value.hex()} for option, value in options],
    )


REQUESTS = [
    usual("TCP to a name", 0, TCP, 443, "example.com"),
    usual("TCP to an IPv4 address", 0, TCP, 80, "192.0.2.1"),
    usual("UDP to an IPv6 address", 0, UDP, 53, "2001:db8::1"),
    usual("check", 0, CHECK, 0, "", [(1, number(100000, 4))], "the answer carries 100000 zero bytes"),
    usual("TCP with a name for the stream", 0, TCP, 443, "example.com", [(2, NAME)]),
    usual("going on", 11, GOING_ON, 0, "", [(2, NAME[::-1])], "refused, because no stream is called so"),
    usual("malformed: going on without a name", 4, GOING_ON, 0, ""),
    usual("unknown option that may be skipped", 0, TCP, 443, "example.com", [(127, b"abc")]),
    usual("unknown option that is required", 3, TCP, 443, "example.com", [(128, b"abc")]),
    request(
        "unsupported version",
        1,
        start(version=3) + b"\xff\xff",
        "only the version, the key id and the signature have a known place in another version",
        version=3,
    ),
    request(
        "malformed: the host is cut",
        4,
        start() + number(TCP, 1) + number(443, 2) + number(11, 1) + b"exam",
        "the length of the host is 11, but only 4 bytes follow",
        version=2,
        kind=TCP,
        port=443,
    ),
    usual("malformed: wrong option of a check", 4, CHECK, 0, "", [(1, number(1000, 2))], "2 bytes instead of 4"),
]


# Answers


def answer(name, code, newest=2, oldest=2, details=b"", valid=True, to="TCP to a name", bound=None, **fields):
    by_name = {r["name"]: r for r in REQUESTS}
    message = number(newest, 1) + number(oldest, 1) + number(code, 1) + details
    signed, signature = sign(
        "placebo answer", BINDING, bytes.fromhex(by_name[bound or to]["signature"]), message
    )
    return {
        "name": name,
        "request": to,
        "newest": newest,
        "oldest": oldest,
        "code": code,
        "details": details.hex(),
        **fields,
        "message": message.hex(),
        "signed": signed.hex(),
        "signature": signature.hex(),
        "cookie": base64url(message + signature),
        "valid": valid,
    }


ENDED = 1767225600  # 2026-01-01 00:00:00 UTC

ANSWERS = [
    answer("connected", 0),
    answer("version is not supported", 1, newest=5, oldest=3),
    answer("access has ended", 2, details=number(ENDED, 8), ended=ENDED),
    answer("target refused the connection", 7),
    answer("unknown code", 200, note="a refusal like any other"),
    answer("extra bytes instead of no details", 0, details=b"\x01\x02\x03", note="the extra bytes are ignored"),
    answer(
        "extra bytes after the details",
        2,
        details=number(ENDED, 8) + b"\x01\x02\x03",
        ended=ENDED,
        note="the extra bytes are ignored",
    ),
    answer(
        "answer to another request",
        0,
        bound="check",
        valid=False,
        note="signed for the request \"check\", so it must not be used",
    ),
]


# Frames


def header(kind, content, padding, reserved=0):
    return number(kind << 14 | content, 2) + number(reserved << 14 | padding, 2)


def frame(name, result, start, zeros=0, note=None, **fields):
    value = {"name": name, "bytes": start.hex()}
    if zeros:
        value["zeros"] = zeros
    if note:
        value["note"] = note
    value["result"] = result
    value.update(fields)
    return value


def whole(kind, content, padding=b""):
    return header(kind, len(content), len(padding)) + content + padding


FRAMES = [
    frame("data", "data", whole(DATA, b"hello"), content=b"hello".hex(), padding=0),
    frame("data with padding", "data", whole(DATA, b"hello", b"\xaa" * 7), content=b"hello".hex(), padding=7),
    frame("empty data", "data", whole(DATA, b""), content="", padding=0, note="an empty datagram, or nothing in TCP"),
    frame(
        "longest data",
        "data",
        header(DATA, 16380, 0),
        zeros=16380,
        content_length=16380,
        padding=0,
        note="the content is all zeros",
    ),
    frame("control: nothing", "skip", whole(CONTROL, b"\x00", b"\xaa" * 7)),
    frame("control: broken", "broken", whole(CONTROL, b"\x01\x06"), code=6),
    frame("control: moved", "invalid", whole(CONTROL, b"\x02", b"\xaa" * 3), note="without a request to go on elsewhere"),
    frame("control of an unknown type", "skip", whole(CONTROL, b"\x63abc")),
    frame("unknown kind", "invalid", header(2, 5, 0) + b"hello"),
    frame("reserved bit", "invalid", header(DATA, 5, 0, reserved=2) + b"hello"),
    frame("content is too long", "invalid", header(DATA, 16381, 0), zeros=16381),
]


# Links

KEY_TEXT = base64url(KEY)
PIN_TEXT = base64url(PIN)


def link(name, text, addresses, sni, pin="", browser="auto", title="", h3=()):
    return {
        "name": name,
        "text": text,
        "valid": True,
        "key": KEY_TEXT,
        "addresses": addresses,
        "h3": list(h3),
        "sni": sni,
        "pin": pin,
        "browser": browser,
        "title": title,
    }


def bad_link(name, text):
    return {"name": name, "text": text, "valid": False}


LINKS = [
    link(
        "full",
        f"placebo://{KEY_TEXT}@192.0.2.1:8443?sni=example.com&pin={PIN_TEXT}&h3=192.0.2.1:8443&at=192.0.2.2:443&fp=firefox#Home%20server",
        ["192.0.2.1:8443", "192.0.2.2:443"],
        "example.com",
        PIN_TEXT,
        "firefox",
        "Home server",
        h3=["192.0.2.1:8443"],
    ),
    link("minimal", f"placebo://{KEY_TEXT}@example.com", ["example.com:443"], "example.com"),
    link(
        "several addresses",
        f"placebo://{KEY_TEXT}@example.com:443?at=192.0.2.2:8443&at=[2001:db8::2]:443",
        ["example.com:443", "192.0.2.2:8443", "[2001:db8::2]:443"],
        "example.com",
    ),
    link(
        "IPv6 without a port",
        f"placebo://{KEY_TEXT}@[2001:db8::1]?sni=example.com&pin={PIN_TEXT}",
        ["[2001:db8::1]:443"],
        "example.com",
        PIN_TEXT,
    ),
    link("unknown browser", f"placebo://{KEY_TEXT}@example.com:443?fp=netscape", ["example.com:443"], "example.com"),
    link(
        "unknown parameter",
        f"placebo://{KEY_TEXT}@example.com:443?color=blue&fp=chrome",
        ["example.com:443"],
        "example.com",
        browser="chrome",
    ),
    bad_link("another scheme", f"https://{KEY_TEXT}@example.com:443"),
    bad_link("no key", "placebo://example.com:443"),
    bad_link("key is too short", f"placebo://{KEY_TEXT[:-2]}@example.com:443"),
    bad_link("no host", f"placebo://{KEY_TEXT}@"),
    bad_link("wrong pin", f"placebo://{KEY_TEXT}@example.com:443?pin=AAAA"),
]


VECTORS = {
    "about": [
        "Exact bytes for docs/protocol.md, written by make.py.",
        "Bytes are in hex, except for what the page calls Base64: cookies, keys and pins in links.",
        "message: the bytes before the signature. signed: everything that goes into HMAC-SHA256.",
        "cookie: the value of sid, the message and the signature together.",
        "requests: code is what a server answers when all targets can be reached.",
        "answers: valid tells whether the signature fits the request.",
        "frames: zeros is how many zero bytes follow after bytes. result is what a receiver makes of the frame:"
        " data, skip, broken (the sender says so) or invalid (the receiver breaks the stream).",
    ],
    "key": {"bytes": KEY.hex(), "text": KEY_TEXT, "id": KEY_ID.hex()},
    "binding": BINDING.hex(),
    "requests": REQUESTS,
    "answers": ANSWERS,
    "frames": FRAMES,
    "links": LINKS,
}

if __name__ == "__main__":
    path = pathlib.Path(__file__).with_name("protocol.json")
    path.write_text(json.dumps(VECTORS, indent=2) + "\n", encoding="ascii", newline="\n")
