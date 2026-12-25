// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package netif

import "testing"

func TestInterfacesAndAddrs(t *testing.T) {
	ifaces, err := Interfaces()
	if err != nil {
		t.Fatalf("Interfaces: %v", err)
	}
	for i := range ifaces {
		if _, err := InterfaceAddrs(&ifaces[i]); err != nil {
			t.Fatalf("InterfaceAddrs(%s): %v", ifaces[i].Name, err)
		}
	}
}
