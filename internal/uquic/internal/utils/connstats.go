package utils

import "sync/atomic"

// ConnectionStats stores stats for the connection. See the public
// ConnectionStats struct in connection.go for more information
type ConnectionStats struct {
	BytesSent       atomic.Uint64
	PacketsSent     atomic.Uint64
	BytesReceived   atomic.Uint64
	PacketsReceived atomic.Uint64
	BytesLost       atomic.Uint64
	PacketsLost     atomic.Uint64
	Bandwidth       atomic.Uint64
	LineLoss        atomic.Uint64 // in a million
	Calm            atomic.Int64  // nanoseconds
	Limited         atomic.Bool
}
