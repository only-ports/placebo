// Package placebo carries TCP and UDP through connections that look like a browser
// visiting an ordinary HTTPS website. Whoever visits the server without a key gets
// the website.
//
// A server:
//
//	s, err := placebo.NewServer(placebo.ServerConfig{
//		TLS:    &tls.Config{Certificates: certs},
//		Access: []placebo.Access{{Name: "phone", Key: key}},
//		Dial: func(ctx context.Context, access, network, address string) (net.Conn, error) {
//			return dialer.DialContext(ctx, network, address)
//		},
//	})
//	...
//	err = s.Serve(listener)
//
// A client:
//
//	c, err := placebo.NewClient(placebo.ClientFrom(link))
//	...
//	conn, err := c.DialContext(ctx, "tcp", "example.com:443")
//
// The protocol is described in docs/protocol.md. Names and texts of reasons and
// events, the fields of the configs and the format of links are kept stable. What is
// called tuning is not.
package placebo
