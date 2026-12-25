// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

//go:build android

// Package netif wraps network interface enumeration so Android 11+ builds
// route through github.com/wlynxg/anet (non-binding RTM_GETADDR) instead of
// stdlib net.Interfaces / Interface.Addrs, which fail under Android 11+
// SELinux netlink_route_socket bind restrictions.
package netif

import (
	"net"

	"github.com/wlynxg/anet"
)

func init() {
	// Enable anet's non-binding RTM_GETADDR path for both this package and
	// pion/transport/v3/stdnet (which delegates to the same anet package).
	anet.SetAndroidVersion(11)
}

// Interfaces returns the system's network interfaces via anet.
func Interfaces() ([]net.Interface, error) {
	return anet.Interfaces()
}

// InterfaceAddrs returns the unicast interface addresses for ifi via anet.
// Callers must use this helper rather than ifi.Addrs(), which still invokes
// stdlib netlink bind() on Android 11+.
func InterfaceAddrs(ifi *net.Interface) ([]net.Addr, error) {
	return anet.InterfaceAddrsByInterface(ifi)
}
