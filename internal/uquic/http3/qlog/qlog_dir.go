package qlog

import (
	"context"

	quic "github.com/only-ports/placebo/internal/uquic"
	"github.com/only-ports/placebo/internal/uquic/qlog"
	"github.com/only-ports/placebo/internal/uquic/qlogwriter"
)

const EventSchema = "urn:ietf:params:qlog:events:http3-12"

func DefaultConnectionTracer(ctx context.Context, isClient bool, connID quic.ConnectionID) qlogwriter.Trace {
	return qlog.DefaultConnectionTracerWithSchemas(ctx, isClient, connID, []string{qlog.EventSchema, EventSchema})
}
