# The Placebo protocol

This page is enough to write a client or a server from scratch. The exact bytes of everything described here are in
[testdata/protocol.json](../testdata/protocol.json).

The current version is **2**. Until the first stable release it may still change.

## Overview

A client opens an ordinary HTTPS connection to an ordinary website. Inside of it every proxied TCP connection or UDP flow
is one stream of HTTP/2 or HTTP/3: a `POST` request whose body carries data to the target and whose response carries data
back. The request holds a signed cookie. Whoever has no key, or sends anything unexpected, gets the website.

A lost packet or a full queue holds up everything in the same TCP connection. So a client keeps two connections: one for
everything, by HTTP/3 where the network lets it through, and one by HTTP/2 for big transfers, which costs far less work. A
stream that turns out to be a big transfer [moves](#going-on-in-another-connection) to the second without the application
noticing. Where HTTP/3 does not get through, the big transfer stays in the connection that it has got up to speed, and the
others move away from it.

Numbers are big-endian. "Base64" means the URL-safe alphabet without padding.

## Connection

- HTTP/2 over TLS 1.3 with `h2` chosen by ALPN, or HTTP/3 with `h3`. A server that speaks HTTP/3 should do so on the same
  port number and tell about it with `Alt-Svc`, like any website. Requests in early data (0-RTT) are not allowed.
- The client checks the certificate **before** it sends a request. Either the usual way, by the certificate authorities and
  the server name, or by a *pin*: SHA-256 of the SubjectPublicKeyInfo of the server certificate. With a pin nothing else
  about the certificate matters, so it can be renewed as long as its key stays.
- Both sides take a *binding* from the TLS connection, which in HTTP/3 is the one inside of QUIC: 32 bytes of exported keying material (RFC 8446, section 7.5) with
  the label `EXPORTER-placebo` and an empty context. A signature made for one connection is worth nothing on another, so
  a copied request can not be replayed and clocks do not matter. It also means that nothing between the client and the
  server may end TLS: no CDN and no web server in front.
- In HTTP/2 the first request of a connection decides whether it is one of a client. A server may give a connection that has
  begun with anything else to the website for good.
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
| 1 | version of the protocol, `2` |
| 8 | key id |
| 1 | kind: `1` TCP, `2` UDP, `3` check, `4` going on |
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
| `2` | for TCP, UDP and going on: the name of the stream, 16 bytes |
| `3` | for going on: the client has measured that this connection is faster, no value |

In a request for TCP or UDP the port is not zero and the host is an IP address without a zone or a name made of letters,
digits, `.`, `-` and `_`. Anything else is malformed.

A **check** has no target: the port and the length of the host are zero. The server sends as many zero bytes as were asked
for in data frames and ends the stream. Without option `1` that is none, and more than the limit is malformed. This shows that the whole way works and not only the first packets.

## Answer

The server first decides who is asking. The request goes to the website as it is if it did not come by HTTP/2 over TLS 1.3 or by HTTP/3, if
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

**UDP.** Every data frame is one datagram, an empty one too. In HTTP/3 both sides should send a datagram as an HTTP datagram
of the request (RFC 9297) instead if it fits into a packet: then it is not repeated when it is lost and does not hold up the
others. A receiver takes both. Such an HTTP datagram begins with a number of 2 bytes, one more for every next one in this direction.
Then come one or more datagrams, each as its length in 2 bytes and its content: first the one with this number, then the one
with the number before, and so on. That way a small datagram of a call can be repeated together with the next one. A receiver
passes on every number once. Datagrams that do not fit into a frame are dropped.
A flow ends when the client ends the request body, and answers still on the way are lost then. A server also ends a flow after
a while without datagrams, two minutes by default.

**Control frames** start with a byte that tells their type, so their content is never empty. A receiver skips types it does
not know.

| Type | Meaning |
|---|---|
| `0` | nothing, a frame made only for its padding |
| `1` | the stream is broken and nothing follows. The next byte is a code from the table of answers |
| `2` | this direction goes on in another connection, see [below](#going-on-in-another-connection) |

A stream that was reset or whose body ends inside a frame is broken too. A broken stream must not look like a clean end to
anybody: the client resets the connection of the application, and the server the connection to the target. A server that
meets a wrong frame says so with a control frame of type `1` before it ends the response.

### Before the answer

A client may send frames right after the request. The request may have to be repeated on another connection, so only what is
harmless to receive twice should go this early. In practice that is the TLS ClientHello of the application, which saves a
round trip for every HTTPS site, and the first datagrams of a UDP flow, which saves one for every question to a name server.
In HTTP/3 datagrams before the answer go in frames, because the server may not know yet what a loose one belongs to.

### Going on in another connection

A client that wants to be able to move a stream gives it a name in option `2`: 16 random bytes, not all of them zero. The
name is good for the key that has opened the stream, and only while the stream is open.

To move the stream, the client sends a request of kind `4` with the same name through another connection of the same key. The
port and the length of the host are zero. The server answers with code `0` if both directions may go on there, and with any
other code if the stream stays where it is. A stream can move once. Nobody may move without such an answer.

After that each side, when it is ready, sends a control frame of type `2` in the old stream as the last one of its direction,
ends that direction and goes on with frames in the new stream. The other side reads the old stream up to that frame and then
the new one, whichever comes first. The two directions do not wait for each other. An end of the old stream *without* such a
frame means what it always does. What ends the new stream ends all of it.

A side may use both streams for a while: the old one goes on with the next part of the data and ends with the frame, and what
comes after that part already goes through the new one. A new TCP connection needs some round trips to get up to speed, and
this way nobody waits for it. Four round trips of data are a good size for that part.

When to move is up to the client. In HTTP/2 a good moment is when a direction has carried 1 MB without a pause. In HTTP/3 it is
when all streams together have carried 4 MB and that has taken 10 round trips, because something short is over sooner where it is.
Then a stream may leave that has carried 1 MB itself, or 128 KB for ten round trips and at least half a second: many streams on a
slow line get little each. A client that has seen TCP carry much more than HTTP/3 on a network need not wait for the others there:
128 KB are enough until the network changes, or for some minutes. A server refuses with code `3` to take a stream from HTTP/3 to
HTTP/2 when that would make it slower: if its kernel has no BBR, if more than one of 200 packets is lost on a line of less than
150 Mbit/s, or if the line holds more than the buffer of a TCP connection. The last one does not count when the processor of the
server has nothing left: HTTP/3 can not fill such a line then either, and two connections of TCP carry more for less work.

For an upload the client decides that by itself. If its kernel has no BBR, TCP slows down after every lost packet and needs
seconds to recover, five to ten on a fast line. So the upload leaves only when it is faster than 150 Mbit/s, no packet was lost for that long, the losses
before were not more frequent, and the client can limit the speed of TCP to keep the queue short. Otherwise it stays in HTTP/3.
It does not use both streams for a while then: such a TCP takes the queue that they make together for the end of the line.

Some networks recognize QUIC and let only a little of it through, and that looks like a line that loses packets. The server tells
them apart by the start of a transfer: a limit drops most of what comes too fast and little of the rest, a bad line drops the
same part at any speed. Where there is a limit, the stream may leave.

A limit with a queue drops nothing, and with a few packets lost somewhere else it looks like a bad line to the end. So a client
that is refused may measure: it asks for a few megabytes by checks through the connection of HTTP/2, and if they come much
faster than what it gets by HTTP/3, it asks again with option `3`. Then the server does not count the lost packets. One
measurement is enough for all streams and for some minutes, until the network changes.

### Padding

A TLS handshake inside of the tunnel can be recognized by the sizes of its messages. So the first 8 frames of each
direction carry padding of a random length: from 64 to 1087 bytes if the content is shorter than 4096 bytes, up to 255
bytes otherwise. This is advice, a receiver takes any padding.

## Looking like a browser

The protocol does not depend on this page's advice here, but whoever writes a client should follow it: all of this is seen from
outside, without any key. The numbers are from connections of Chrome 159 to a test server.

- **TLS over TCP.** The ClientHello of a current browser, with everything that is random in it made anew. Records of full size
  from the start.
- **HTTP/2.** The preface, the settings (`HEADER_TABLE_SIZE` 65536, `ENABLE_PUSH` 0, `INITIAL_WINDOW_SIZE`,
  `MAX_HEADER_LIST_SIZE` 262144) and one window update for the connection go in one record of 92 bytes. Then the client sends
  window updates when it has read 3 MB of a stream or 7.5 MB of the connection, or after 5 seconds, each in a record of its
  own. That makes less than one record per 2 MB of a download. Usual HTTP libraries send more than a hundred, and nothing
  gives a client away as easily. The sizes of the windows are not visible, so they may be larger than those of the browser.
- **QUIC.** Only what Chrome does is known here, so a client that looks like another browser uses HTTP/2 alone. Two first
  packets of 1250 bytes with the numbers 1 and 2, connection IDs of 8 and 0 bytes. The first one has the first 55 to 86 bytes
  of the ClientHello and its end, half of it in all, the second one the middle, both in pieces, with 2 to 10 `PING` frames and
  padding between them in any order. The order of extensions and of transport parameters is random. The client does not
  acknowledge the first packet of the server on its own, never sends packets of more than 1250 bytes, and acknowledges every
  second packet at first and every tenth after a hundred.
- **The server.** Strangers can open a connection and read everything the server says first: the settings and windows of HTTP/2,
  the transport parameters of QUIC, and the order of all that. It should be what the usual server says that it pretends to be.
  If clients need larger windows, the server tells them after the first request with a valid signature.
- **HTTP/3 and HTTP/2.** A browser that has waited for HTTP/3 for a third of a second starts HTTP/2 next to it, uses what comes
  first, and changes to HTTP/3 when that comes later. If it does not come at all, it stays away from it for some minutes.
- **Connections.** Two at once to a server at most, and one by HTTP/3 next to them. Some networks stop a client that opens a
  fourth one by TCP within a minute.

## Versions

The first nine bytes of a request, the first three bytes of an answer, the place of both signatures and what they cover
never change. Everything else may, with a new version.

A client starts with the newest version it speaks. If the answer has code `1`, it repeats the request in the newest version
that both sides speak, or tells the user which side is too old.

## Link

A server is handed over as one line:

```
placebo://KEY@HOST:PORT?sni=NAME&pin=PIN&h3=HOST:PORT&at=HOST:PORT&fp=BROWSER#TITLE
```

| Part | Meaning |
|---|---|
| `KEY` | the key |
| `HOST:PORT` | the address of the server. An IPv6 address stands in brackets, the port is 443 if it is left out |
| `sni` | the server name, the same as `HOST` if it is left out. A link to an IP address should always have it |
| `pin` | Base64 of the pin. Without it the certificate is checked the usual way |
| `h3` | an address for HTTP/3 written like `HOST:PORT`, may be repeated. Without it the server speaks only HTTP/2 |
| `at` | one more address of the same server, written like `HOST:PORT`, may be repeated, better ones come first |
| `fp` | the browser to look like: `chrome`, `firefox` or `auto`. Unknown names and no name mean `auto` |
| `TITLE` | a name for people, percent-encoded |

Unknown parameters are ignored, and an empty one is the same as none. A link without a valid key or with a wrong address, pin or
server name is not a link.
