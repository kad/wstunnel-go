// Command radius-debug is a RADIUS server for trying out wstunnel-go logins and
// accounting before a real one is set up. Not for production.
//
//	radius-debug --secret testing --user alice:alice-pw
package main

import (
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"strings"

	"github.com/urfave/cli/v2"

	"github.com/kad/wstunnel-go/internal/radiusdebug"
	"github.com/kad/wstunnel-go/internal/wstvsa"
)

func main() {
	if err := newApp(serve).Run(os.Args); err != nil {
		log.Fatal(err)
	}
}

func newApp(serve func(listen []string, server *radiusdebug.Server) error) *cli.App {
	return &cli.App{
		Name:  "radius-debug",
		Usage: "RADIUS server for trying out wstunnel-go logins and accounting; not for production",
		// A comma belongs to a password, it does not separate two users.
		DisableSliceFlagSeparator: true,
		HideHelpCommand:           true,
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "listen", Value: "127.0.0.1:1812", Usage: "UDP address for logins"},
			&cli.StringFlag{Name: "acct-listen", Value: "127.0.0.1:1813", Usage: "UDP address for accounting"},
			&cli.StringFlag{Name: "secret", Usage: "shared secret", Required: true},
			&cli.StringSliceFlag{Name: "user", Usage: "name:password that may log in; repeat for more"},
			&cli.StringSliceFlag{Name: "allow", Usage: `name=rule sent as WST-Allow, e.g. "alice=tunnel tcp *:22"; repeat for more`},
			&cli.StringSliceFlag{Name: "deny", Usage: "name=rule sent as WST-Deny; repeat for more"},
			&cli.StringSliceFlag{Name: "tunnel-local", Usage: `name=spec sent as WST-Tunnel-Local, e.g. "alice=socks5://1080"; repeat for more`},
			&cli.StringSliceFlag{Name: "tunnel-remote", Usage: "name=spec sent as WST-Tunnel-Remote; repeat for more"},
			&cli.UintFlag{Name: "vendor-id", Usage: "vendor ID of those attributes (default: the built-in one)"},
		},
		Action: func(c *cli.Context) error {
			if c.Args().Present() {
				return fmt.Errorf("unexpected argument %q", c.Args().First())
			}
			users := map[string]string{}
			for _, v := range c.StringSlice("user") {
				name, password, ok := strings.Cut(v, ":")
				if !ok || name == "" || password == "" {
					return errors.New("--user: want name:password")
				}
				users[name] = password
			}
			vendor := c.Uint("vendor-id")
			if vendor > wstvsa.MaxVendorID {
				return fmt.Errorf("--vendor-id: want at most %d", wstvsa.MaxVendorID)
			}
			server := &radiusdebug.Server{
				Secret: []byte(c.String("secret")), Users: users, Out: os.Stdout, VendorID: uint32(vendor),
				Allow: map[string][]string{}, Deny: map[string][]string{},
				Local: map[string][]string{}, Remote: map[string][]string{},
			}
			for flag, into := range map[string]map[string][]string{
				"allow": server.Allow, "deny": server.Deny, "tunnel-local": server.Local, "tunnel-remote": server.Remote,
			} {
				for _, v := range c.StringSlice(flag) {
					name, rule, ok := strings.Cut(v, "=")
					if !ok || rule == "" || users[name] == "" {
						return fmt.Errorf("--%s: want name=rule for a --user", flag)
					}
					into[name] = append(into[name], rule)
				}
			}
			listen := []string{c.String("listen")}
			if acct := c.String("acct-listen"); acct != listen[0] {
				listen = append(listen, acct)
			}
			return serve(listen, server)
		},
	}
}

// serve answers on every address. Both kinds of request are answered on each, so
// pointing a client at the wrong one still shows what it sends.
func serve(listen []string, server *radiusdebug.Server) error {
	failed := make(chan error, len(listen))
	for _, addr := range listen {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return err
		}
		fmt.Printf("Listening on %v\n", pc.LocalAddr())
		go func() { failed <- server.Serve(pc) }()
	}
	fmt.Printf("%d user(s) may log in. For testing only.\n", len(server.Users))
	return <-failed
}
