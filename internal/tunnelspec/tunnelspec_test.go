package tunnelspec

import (
	"strings"
	"testing"
)

func TestParseServer(t *testing.T) {
	for _, tc := range []struct {
		reverse bool
		args    []string
	}{
		{false, []string{"tcp://127.0.0.1:1080:socks.corp:1080", "tcp://1080:10.0.0.5:22", "udp://[::1]:53:[fd00::1]:53?timeout_sec=0",
			"socks5://1080", "socks5://127.0.0.1:1080?login=a&password=b", "http://0.0.0.0:3128", "tcp://1:h:2?proxy_protocol", "tcp://1:h:2?proxy_protocol=true", "udp://1:h:2?timeout_sec=90",
			"tcp://1:DB.Corp.:2"}},
		{true, []string{"tcp://0.0.0.0:2222:localhost:22", "udp://5353:10.0.0.1:53", "socks5://[::]:1080", "http://8080?login=a&password=b"}},
	} {
		for _, arg := range tc.args {
			if _, err := ParseServer(arg, tc.reverse); err != nil {
				t.Errorf("reverse=%v %q: %v", tc.reverse, arg, err)
			}
		}
	}

	refused := []string{"", "tcp://", "tun://x", "unix:///run/s", "stdio://h:1", "tproxy+tcp://1", "tcp://1080", "tcp://1080:host",
		"tcp://0:h:1", "tcp://1:h:0", "tcp://1:h:65536", "tcp://x:h:1", "tcp://1:*:22", "tcp://*:1:h:22", "tcp://1::22",
		"tcp://1:10.0.0:22", "tcp://[::1:1:h:2", "tcp://fd00::1:1:h:2", "tcp://[h]:1:h:2", "socks5://1:h:2", "socks5://1?login=bob",
		"socks5://1?password=x", "socks5://1?login=&password=", "udp://1:h:2?timeout_sec=soon", "tcp://1:h:2?timeout_sec=1",
		"tcp://1:h:2?nope=1", "udp://1:h:2?timeout_sec=5m", "udp://1:h:2?timeout_sec=-5",
		"udp://1:h:2?timeout_sec=1.5", "tcp://1:h:2?proxy_protocol=false", "tcp://1:h:2?proxy_protocol=0", "socks5://1?login=a&login=b&password=c", "socks5://1?login=a&password=%zz"}
	for _, reverse := range []bool{false, true} {
		for _, arg := range refused {
			if _, err := ParseServer(arg, reverse); err == nil {
				t.Errorf("reverse=%v %q: accepted", reverse, arg)
			}
		}
	}
	if _, err := ParseServer("tcp://1:h:2?proxy_protocol", true); err == nil {
		t.Error("proxy_protocol on a reverse tunnel was accepted")
	}
}

func TestParseServerKeepsSecretsOut(t *testing.T) {
	for _, arg := range []string{
		"socks5://1:2:3?login=a&password=hunter2",
		"socks5://1?login=a&password=hunter2&nope=1",
		"socks5://1?password=hunter2",
		"socks5://1?login=a&password=hunter2%zz",
		"socks5://1?login=a&hunter2=x",
		"tun://x?password=hunter2",
	} {
		_, err := ParseServer(arg, false)
		if err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%q: err = %v", arg, err)
		}
	}
}
