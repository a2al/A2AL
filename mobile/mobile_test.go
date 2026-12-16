// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package mobile

import "testing"

func TestNotifyNetworkChanged_NoOpWhenStopped(t *testing.T) {
	// Must be safe before Start and after Stop.
	NotifyNetworkChanged()
	Stop()
	NotifyNetworkChanged()
}
