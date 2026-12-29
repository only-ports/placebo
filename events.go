package placebo

import "time"

// EventKind is a code for programs and does not change.
type EventKind string

// Events of a client. They are about connections, errors of streams are returned.
const (
	Connected      EventKind = "connected"
	ConnectFailed  EventKind = "connect-failed"
	Disconnected   EventKind = "disconnected"    // the server or the network has closed a connection
	Unresponsive   EventKind = "unresponsive"    // a connection did not survive sleep or a change of network
	Frozen         EventKind = "frozen"          // data stopped passing: the address is avoided for a while
	Idle           EventKind = "idle"            // nobody used a connection, so it was closed
	BrowserChanged EventKind = "browser-changed" // the next connections look like another browser
)

// Events of a server.
const (
	ClientJoined EventKind = "client-joined" // a connection has shown a known key
	ClientLeft   EventKind = "client-left"   // and was closed
)

// Event tells a program what is going on. The library itself writes no log. Fields
// that make no sense for a kind are empty.
type Event struct {
	Kind    EventKind
	Address string // of the server for a client, of the client for a server
	Browser string
	Access  string // Access.Name of the client
	Took    time.Duration
	In, Out int64 // bytes of the connection that is gone
	Err     error
}
