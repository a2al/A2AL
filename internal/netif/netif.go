// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

//go:build !android

// Package netif wraps network interface enumeration so Android 11+ builds
// route through github.com/wlynxg/anet (non-binding RTM_GETADDR) instead of
// stdlib net.Interfaces / Interface.Addrs, which fail under Android 11+
// SELinux netlink_route_socket bind restrictions.
package netif

import "net"

// Interfaces returns the system's network interfaces.
func Interfaces() ([]net.Interface, error) {
	return net.Interfaces()
}

// InterfaceAddrs returns the unicast interface addresses for ifi.
func InterfaceAddrs(ifi *net.Interface) ([]net.Addr, error) {
	return ifi.Addrs()
}
