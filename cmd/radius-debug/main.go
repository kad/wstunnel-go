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

func newApp(serve func(listen, secret string, users map[string]string) error) *cli.App {
	return &cli.App{
		Name:  "radius-debug",
		Usage: "RADIUS server for trying out wstunnel-go logins and accounting; not for production",
		// A comma belongs to a password, it does not separate two users.
		DisableSliceFlagSeparator: true,
		HideHelpCommand:           true,
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "listen", Value: "127.0.0.1:1812", Usage: "UDP address for both logins and accounting"},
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
			return serve(c.String("listen"), c.String("secret"), users)
		},
	}
}

func serve(listen, secret string, users map[string]string) error {
	pc, err := net.ListenPacket("udp", listen)
	if err != nil {
		return err
	}
	fmt.Printf("Listening on %v with %d user(s). For testing only.\n", pc.LocalAddr(), len(users))
	return (&radiusdebug.Server{Secret: []byte(secret), Users: users, Out: os.Stdout}).Serve(pc)
}
