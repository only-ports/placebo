// Command placebo is a server and a client of the Placebo protocol.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/only-ports/placebo"
)

const usage = `placebo: a proxy that looks like an ordinary HTTPS website

On the server:
  placebo init --address HOST [--domain NAME]   write server.json and print a link for the client
  placebo server                                run the server
  placebo access list                           who has access
  placebo access add NAME [--until 2027-12-31]  give access and print a link
  placebo access link NAME                      print the link again
  placebo access remove NAME                    take access away at once

On your computer:
  placebo client LINK                           run a SOCKS5 proxy on 127.0.0.1:1080
  placebo check LINK                            see whether the server works

A link is a secret. Instead of an argument it may stand in the variable PLACEBO_LINK.
Every command has more options, see placebo COMMAND --help.
`

var errUsage = errors.New("wrong usage")

type command struct {
	*flag.FlagSet
	out io.Writer
}

func newCommand(name, args string, out io.Writer) *command {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: placebo %s %s\n", name, args)
		fs.PrintDefaults()
	}
	return &command{fs, out}
}

// parse takes options before and after the arguments.
func (c *command) parse(args []string) ([]string, error) {
	var rest []string
	for {
		if err := c.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			return nil, errUsage // the package has printed the details
		}
		if c.NArg() == 0 {
			return rest, nil
		}
		rest = append(rest, c.Arg(0))
		args = c.Args()[1:]
	}
}

// want checks the number of arguments.
func (c *command) want(args []string, count int) error {
	if len(args) != count {
		c.Usage()
		return errUsage
	}
	return nil
}

func run(ctx context.Context, args []string, out io.Writer) error {
	commands := map[string]func(context.Context, []string, io.Writer) error{
		"init": runInit, "server": runServer, "access": runAccess, "client": runClient, "check": runCheck, "version": runVersion,
	}
	if len(args) > 0 {
		if do, ok := commands[args[0]]; ok {
			return do(ctx, args[1:], out)
		}
		if args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
			fmt.Fprint(out, usage)
			return nil
		}
	}
	fmt.Fprint(os.Stderr, usage)
	return errUsage
}

func runVersion(_ context.Context, _ []string, out io.Writer) error {
	version := "unknown"
	if info, ok := debug.ReadBuildInfo(); ok {
		version = info.Main.Version
	}
	fmt.Fprintln(out, "placebo", version)
	return nil
}

func say(out io.Writer, format string, args ...any) {
	fmt.Fprintf(out, time.Now().Format("15:04:05 ")+format+"\n", args...)
}

func main() {
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(50) // servers have little memory, and there is little garbage anyway
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	switch err := run(ctx, os.Args[1:], os.Stdout); {
	case err == nil, errors.Is(err, flag.ErrHelp):
	case errors.Is(err, errUsage):
		os.Exit(2)
	default:
		fmt.Fprintln(os.Stderr, "Error:", explain(err))
		os.Exit(1)
	}
}

var explanations = map[placebo.Reason]string{
	placebo.ReasonVersion:     "the server and this program speak different versions of the protocol, update the older one",
	placebo.ReasonEnded:       "the access has ended",
	placebo.ReasonUnsupported: "the server is too old for this, update it",
	placebo.ReasonMalformed:   "the server did not understand the request, update the older side",
	placebo.ReasonForbidden:   "the server does not connect to such addresses",
	placebo.ReasonUnreachable: "the address does not answer",
	placebo.ReasonRefused:     "the address refused the connection",
	placebo.ReasonNoName:      "there is no such name",
	placebo.ReasonTimeout:     "the address did not answer in time",
	placebo.ReasonBusy:        "too many UDP flows at once",
	placebo.ReasonFailed:      "something went wrong on the server",
	placebo.ReasonKey:         "the server does not know this key: the access was removed or the link is of another server",
	placebo.ReasonCertificate: "the certificate is not the right one: somebody is in the middle or the server was set up anew",
	placebo.ReasonServer:      "the server does not answer at any address",
	placebo.ReasonBroken:      "the connection broke",
}

// explain adds words for people to an error with a reason.
func explain(err error) string {
	var e *placebo.Error
	if !errors.As(err, &e) {
		return err.Error()
	}
	text, ok := explanations[e.Reason]
	if !ok {
		return err.Error()
	}
	if e.Reason == placebo.ReasonEnded && !e.Ended.IsZero() {
		text += " on " + e.Ended.Local().Format("2 January 2006")
	}
	if e.Err != nil {
		text += "\n" + e.Err.Error()
	}
	return text + " [" + string(e.Reason) + "]"
}
