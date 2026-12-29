# The Placebo protocol

This page is enough to write a client or a server from scratch. The exact bytes of everything described here are in
[testdata/protocol.json](../testdata/protocol.json).

The current version is **1**. Until the first stable release it may still change.

## Overview

A client opens an ordinary HTTPS connection to an ordinary website. Inside of it every proxied TCP connection or UDP flow
is one HTTP/2 stream: a `POST` request whose body carries data to the target and whose response carries data back. The
request holds a signed cookie. Whoever has no key, or sends anything unexpected, gets the website.

Numbers are big-endian. "Base64" means the URL-safe alphabet without padding.

## Connection

- TLS 1.3 with `h2` chosen by ALPN. Requests in early data (0-RTT) are not allowed.
- The client checks the certificate **before** it sends a request. Either the usual way, by the certificate authorities and
  the server name, or by a *pin*: SHA-256 of the SubjectPublicKeyInfo of the server certificate. With a pin nothing else
  about the certificate matters, so it can be renewed as long as its key stays.
- Both sides take a *binding* from the TLS connection: 32 bytes of exported keying material (RFC 8446, section 7.5) with
  the label `EXPORTER-placebo` and an empty context. A signature made for one connection is worth nothing on another, so
  a copied request can not be replayed and clocks do not matter. It also means that nothing between the client and the
  server may end TLS: no CDN and no web server in front.
- A connection belongs to the first key whose signature was right on it, even if the request was then refused. A request with
  another key is treated like one without.

## Keys

A key is 32 random bytes, written in Base64 as 43 characters. The *key id* is the first 8 bytes of SHA-256 over the text
`placebo key id` followed by the key. It lets the server find the key without trying all of them.

## Request

`POST /` with the server name as `:authority` and a cookie `sid`. The server does not look at the path. The value of the cookie
is Base64 of:

| Bytes | Field |
|---|---|
| 1 | version of the protocol, `1` |
| 8 | key id |
| 1 | kind: `1` TCP, `2` UDP, `3` check |
| 2 | port of the target |
| 1 | length of the host |
| 0-253 | host: a domain name, an IPv4 address or an IPv6 address without brackets, in ASCII |
| any | options |
| 32 | signature |

The signature is HMAC-SHA256 with the key over the text `placebo request`, the binding and all bytes before the signature.

An option is its number (1 byte), the length of its value (2 bytes) and the value. A server skips an option it does not
know if the number is below 128, and answers with code `3` if it is 128 or above.

| Option | Value |
|---|---|
| `1` | for a check: how many bytes to send back, 4 bytes, at most 1048576 |

In a request for TCP or UDP the port is not zero and the host is an IP address without a zone or a name made of letters,
digits, `.`, `-` and `_`. Anything else is malformed.

A **check** has no target: the port and the length of the host are zero. The server sends as many zero bytes as were asked
for in data frames and ends the stream. Without option `1` that is none, and more than the limit is malformed. This shows that the whole way works and not only the first packets.

## Answer

The server first decides who is asking. The request goes to the website as it is if it did not come by HTTP/2 over TLS 1.3, if
the method is not `POST`, if the cookie is missing, broken or shorter than 41 bytes, or if the key is not known or the
signature is wrong. For a stranger this must look like any other
visit, also by the time it takes.

Everything else gets status 200 and a header `Set-Cookie: sid=VALUE`. Attributes may follow after `;`. The value is Base64 of:

| Bytes | Field |
|---|---|
| 1 | the newest version the server speaks |
| 1 | the oldest version the server speaks |
| 1 | code |
| any | details, they depend on the code |
| 32 | signature |

The signature is HMAC-SHA256 with the key over the text `placebo answer`, the binding, the 32 bytes of the signature of the
request and all bytes before the signature. **A client must not use a response without a valid signature**: it comes from
the website, which means that the server does not know the key.

| Code | Meaning | Details |
|---|---|---|
| `0` | the target is connected, data follows | |
| `1` | the version of the request is not supported | |
| `2` | the access has ended | when: Unix time in seconds, 8 bytes |
| `3` | the kind or a required option is not supported | |
| `4` | the request is malformed | |
| `5` | the server does not connect to this address | |
| `6` | the target is unreachable, or connecting to it failed in a way that has no code of its own | |
| `7` | the target refused the connection | |
| `8` | the name of the target was not found | |
| `9` | the target did not answer in time | |
| `10` | too many UDP flows at once | |
| `11` | the server failed, or the connection to the target broke | |

The version is looked at first, then the end of the access, then the kind, then the rest. An unknown code is a refusal, unknown bytes at
the end of the details are ignored. After any code but `0` the body is empty.

## Data

The bodies of the request and of the response are sequences of frames:

| Bits | Field |
|---|---|
| 2 | kind: `0` data, `1` control |
| 14 | length of the content, at most 16380 |
| 2 | reserved, zero |
| 14 | length of the padding |
| | content |
| | padding, any bytes, ignored |

A frame with another kind, with a reserved bit, with longer content or with a control frame that is too short for its type
breaks the stream.

**TCP.** The contents of data frames make one sequence of bytes, the borders of frames mean nothing. The end of the
request body means that the client has nothing more to send, and the response goes on. The end of the response means that the
target has nothing more to send and ends the whole stream: what the client sends after that is lost.

**UDP.** Every data frame is one datagram, an empty one too. Datagrams that do not fit into a frame are dropped.
A flow ends when the client ends the request body, and answers still on the way are lost then. A server also ends a flow after
a while without datagrams, two minutes by default.

**Control frames** start with a byte that tells their type, so their content is never empty. A receiver skips types it does
not know.

| Type | Meaning |
|---|---|
| `0` | nothing, a frame made only for its padding |
| `1` | the stream is broken and nothing follows. The next byte is a code from the table of answers |

A stream that was reset or whose body ends inside a frame is broken too. A broken stream must not look like a clean end to
anybody: the client resets the connection of the application, and the server the connection to the target. A server that
meets a wrong frame says so with a control frame of type `1` before it ends the response.

### Before the answer

A client may send frames right after the request. The request may have to be repeated on another connection, so only what is
harmless to receive twice should go this early. In practice that is the TLS ClientHello of the application, which saves a
round trip for every HTTPS site.

### Padding

A TLS handshake inside of the tunnel can be recognized by the sizes of its messages. So the first 8 frames of each
direction carry padding of a random length: from 64 to 1087 bytes if the content is shorter than 4096 bytes, up to 255
bytes otherwise. This is advice, a receiver takes any padding.

## Versions

The first nine bytes of a request, the first three bytes of an answer, the place of both signatures and what they cover
never change. Everything else may, with a new version.

A client starts with the newest version it speaks. If the answer has code `1`, it repeats the request in the newest version
that both sides speak, or tells the user which side is too old.

## Link

A server is handed over as one line:

```
placebo://KEY@HOST:PORT?sni=NAME&pin=PIN&at=HOST:PORT&fp=BROWSER#TITLE
```

| Part | Meaning |
|---|---|
| `KEY` | the key |
| `HOST:PORT` | the address of the server. An IPv6 address stands in brackets, the port is 443 if it is left out |
| `sni` | the server name, the same as `HOST` if it is left out. A link to an IP address should always have it |
| `pin` | Base64 of the pin. Without it the certificate is checked the usual way |
| `at` | one more address of the same server, written like `HOST:PORT`, may be repeated, better ones come first |
| `fp` | the browser to look like: `chrome`, `firefox` or `auto`. Unknown names and no name mean `auto` |
| `TITLE` | a name for people, percent-encoded |

Unknown parameters are ignored, and an empty one is the same as none. A link without a valid key or with a wrong address, pin or
server name is not a link.
