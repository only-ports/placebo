//go:build !linux

package main

import "net"

func sendsWithBBR(net.Listener) bool { return true } // there is nothing to advise
