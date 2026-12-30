# Placebo

Open-source, speed-first censorship circumvention protocol that disguises proxy traffic as regular HTTPS traffic.

This repository has the [description of the protocol](docs/protocol.md), a Go library and a program with a server and a
SOCKS5 client.

> Placebo is young. The protocol may still change, and nobody outside of the project has reviewed it yet.

## How it works

- The server is a real HTTPS website. Whoever opens it without a key, a censor's scanner too, sees the site.
- The client connects like a current Chrome or Firefox: the first message of TLS is the same byte for byte, apart from the
  parts that are random in the browser too.
- Every connection of an application is a stream inside of two long connections. There is no new handshake with the server for
  every site, which is where most of the speed comes from.
- The first of them speaks HTTP/3, like browsers do with sites that offer it. There a lost packet stops only the stream it
  belongs to, and the packets of a call are not repeated in vain. Networks that block HTTP/3 are common, so after a third of a
  second without an answer the client goes on by HTTP/2.
- The second one speaks HTTP/2 and is for big transfers. A download that has carried a few megabytes moves there while it
  runs: the kernel does that work several times cheaper. The sender measures the line and sends as fast as it takes the data
  and no faster, so no queue forms and a call or a game next to a download feels nothing of it.
- The handshake of an application leaves together with the request to the server, so opening an HTTPS site costs one round
  trip less. So does the first datagram of a UDP flow, for example a question to a name server.
- When a connection freezes, the client notices it within seconds and goes on through the next port or address, and if
  needed with the look of another browser.

## Speed

Compared with VLESS + REALITY (Vision, BBR on both sides) in Docker over an emulated line of 100 Mbit/s and 60 ms:

| | Placebo | VLESS + REALITY |
|---|---|---|
| open an HTTPS site | 140 ms | 247 ms |
| a page with 40 pictures | 413 ms | 646 ms |
| the same with 1% of packets lost | 525 ms | 944 ms |
| download without a line, only the processor matters | 17 Gbit/s | 24 Gbit/s |
| memory of the server and of the client | 25 and 22 MB | 30 and 38 MB |

It is a synthetic test on one laptop. Repeat it with [bench/speed.sh](bench/speed.sh).

## Try it

You need Go 1.27 and a server outside of the censored network with free ports 443 and 8443, both for TCP and UDP.

1. Build the program for the server and copy it there:

   ```bash
   CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o build/placebo ./cmd/placebo
   ```

   ```bash
   scp build/placebo root@SERVER:/usr/local/bin/
   ```

2. On the server, create the config. The command prints a link, which is a secret:

   ```bash
   placebo init --address SERVER
   ```

3. Start the server:

   ```bash
   placebo server
   ```

4. On your computer, check the link and start the client:

   ```bash
   go run ./cmd/placebo check 'placebo://...'
   ```

   ```bash
   go run ./cmd/placebo client 'placebo://...'
   ```

5. Point an application to the SOCKS5 proxy at `127.0.0.1:1080`, for example:

   ```bash
   curl --proxy socks5h://127.0.0.1:1080 https://example.com
   ```

How to keep a server running, use a domain and give access to others: [docs/server.md](docs/server.md).

## Limits

- Where HTTP/3 is blocked, UDP goes through TCP. Calls work, but on a bad line they suffer.
- Big uploads from macOS and Windows stay in HTTP/3, or suffer from lost packets without it: only Linux lets a program choose
  BBR for TCP.
- Nothing may end TLS between the client and the server, so it does not work behind a CDN or a web server.
- The address of the server can still be blocked, like that of any website.
- The program is a SOCKS5 proxy. It does not catch the traffic of the whole computer.

## Library

```go
link, err := placebo.ParseLink(text)
client, err := placebo.NewClient(placebo.ClientFrom(link))
conn, err := client.DialContext(ctx, "tcp", "example.com:443")
```

The package documentation covers the rest: `go doc github.com/only-ports/placebo`.

## License

[MIT](LICENSE)
