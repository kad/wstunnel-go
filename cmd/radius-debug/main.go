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
)

func main() {
	if err := newApp(serve).Run(os.Args); err != nil {
		log.Fatal(err)
	}
}

func newApp(serve func(listen []string, secret string, users map[string]string) error) *cli.App {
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
			listen := []string{c.String("listen")}
			if acct := c.String("acct-listen"); acct != listen[0] {
				listen = append(listen, acct)
			}
			return serve(listen, c.String("secret"), users)
		},
	}
}

// serve answers on every address. Both kinds of request are answered on each, so
// pointing a client at the wrong one still shows what it sends.
func serve(listen []string, secret string, users map[string]string) error {
	server := &radiusdebug.Server{Secret: []byte(secret), Users: users, Out: os.Stdout}
	failed := make(chan error, len(listen))
	for _, addr := range listen {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return err
		}
		fmt.Printf("Listening on %v\n", pc.LocalAddr())
		go func() { failed <- server.Serve(pc) }()
	}
	fmt.Printf("%d user(s) may log in. For testing only.\n", len(users))
	return <-failed
}
