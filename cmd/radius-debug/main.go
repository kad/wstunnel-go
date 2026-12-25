// Command radius-debug is a RADIUS server for trying out wstunnel-go logins and
// accounting before a real one is set up. Not for production.
//
//	radius-debug -secret testing -user alice:alice-pw
package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"strings"

	"github.com/kad/wstunnel-go/internal/radiusdebug"
)

func main() {
	users := map[string]string{}
	listen := flag.String("listen", "127.0.0.1:1812", "UDP address for both logins and accounting")
	secret := flag.String("secret", "", "shared secret (required)")
	flag.Func("user", "name:password that may log in; repeat for more", func(v string) error {
		name, password, ok := strings.Cut(v, ":")
		if !ok || name == "" || password == "" {
			return errors.New("want name:password")
		}
		users[name] = password
		return nil
	})
	flag.Parse()
	if *secret == "" || flag.NArg() > 0 {
		flag.Usage()
		os.Exit(2)
	}

	pc, err := net.ListenPacket("udp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Listening on %v with %d user(s). For testing only.\n", pc.LocalAddr(), len(users))
	log.Fatal((&radiusdebug.Server{Secret: []byte(*secret), Users: users, Out: os.Stdout}).Serve(pc))
}
