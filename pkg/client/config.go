package client

import (
	"github.com/kad/wstunnel-go/internal/tunnelspec"
	"github.com/kad/wstunnel-go/pkg/protocol"
)

// ParseTunnelArg reads the argument of -L or, with isReverse, of -R.
func ParseTunnelArg(arg string, isReverse bool) (*protocol.LocalToRemote, error) {
	return tunnelspec.Parse(arg, isReverse)
}
