# QUIC for this library

A copy of [uquic](https://github.com/refraction-networking/uquic) at commit `767bb34c5ce5` (2026-11-18), which is
[quic-go](https://github.com/quic-go/quic-go) with the handshake of browsers. It is here and not among the dependencies because
Go has no way to replace the congestion control of either of them from outside. Both are under the MIT license, see
[LICENSE](LICENSE).

What is different here:

- **BBR** instead of Reno (`internal/congestion/bbr_sender.go`). Reno takes a lost packet for a full queue, so on a line that
  loses 1% of packets it sends a few percent of what the line can carry. `bbr_sender_test.go` runs it over made-up lines.
- The sender can be told how fast the line is if another connection has found out (`Conn.SetLineSpeed`), and it knows when the
  application has nothing to send (`AppLimited`).
- It tells how long the line goes without a loss (`ConnectionStats.Calm`).
- It tells a network that drops what is above a limit from a line that loses packets by itself (`ConnectionStats.Limited`).
- A client acknowledges as rarely as Chrome does: every second packet at first, every tenth after a hundred
  (`received_packet_tracker.go`).
- A large window goes out evenly also at the start, because the socket of a receiver has little room, and pages that ask for the
  same amount again and again are not taken for the end of the line (`bbr_sender.go`).
- Packets of a peer that is known wait in a longer queue before any are dropped (`MaxTrustedUnprocessedPackets`).
- `Conn.Ping` asks the other side for a sign of life. `Conn.Trust` lets a peer send more than the transport parameters have said,
  which everybody sees.
- Fixed: a connection ended when a probe was due and all that could be repeated in it belonged to cancelled streams
  (`u_packet_packer.go`).
- The number of later packets that make a packet lost grows when it was wrong (`sent_packet_handler.go`).
- Nothing is written to the terminal, and sessions are not resumed.
- `clienthellod` is replaced by `u_parse_frames.go`, which is all that was needed of it.
- Tests, mocks, examples and tools of the original are left out.

To update it, take a newer uquic, repeat these changes and run the tests of the whole repository.
