// Package wstvsa numbers wstunnel's RADIUS vendor-specific attributes, for the
// server and for radius-debug.
package wstvsa

import (
	"fmt"
	"strconv"
)

// The sub-attributes under the vendor ID; 5 is reserved for a tun tunnel.
const (
	Allow byte = 1 + iota
	Deny
	TunnelLocal
	TunnelRemote
)

// MaxVendorID is what the three usable octets of a Vendor-Id hold.
const MaxVendorID = 1<<24 - 1

// defaultVendorID is not registered with IANA and may change. It is a string so
// that a build can set it with -ldflags -X.
var defaultVendorID = "16080443"

// VendorID returns the configured ID, or the built-in one for 0.
func VendorID(configured uint32) (uint32, error) {
	id := uint64(configured)
	if id == 0 {
		var err error
		if id, err = strconv.ParseUint(defaultVendorID, 10, 32); err != nil || id == 0 {
			return 0, fmt.Errorf("built-in vendor ID %q is not a number from 1 to %d", defaultVendorID, MaxVendorID)
		}
	}
	if id > MaxVendorID {
		return 0, fmt.Errorf("vendor ID %d is above %d", id, MaxVendorID)
	}
	return uint32(id), nil
}
