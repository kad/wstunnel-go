package wstvsa

import (
	"os"
	"strings"
	"testing"
)

func TestVendorID(t *testing.T) {
	for configured, want := range map[uint32]uint32{0: 16080443, 42: 42, MaxVendorID: MaxVendorID} {
		if got, err := VendorID(configured); err != nil || got != want {
			t.Errorf("VendorID(%d) = %d, %v; want %d", configured, got, err, want)
		}
	}
	if _, err := VendorID(MaxVendorID + 1); err == nil {
		t.Error("an ID past 24 bits was accepted")
	}
	built := defaultVendorID
	defer func() { defaultVendorID = built }()
	for _, bad := range []string{"", "0", "x", "16777216"} {
		defaultVendorID = bad
		if _, err := VendorID(0); err == nil {
			t.Errorf("built-in default %q was accepted", bad)
		}
	}
}

func TestDefaultsAgree(t *testing.T) {
	read := func(path string) string {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	if !strings.Contains(read("../../Makefile"), "\nRADIUS_VENDOR_ID ?= "+defaultVendorID+"\n") {
		t.Errorf("the Makefile does not default to %s", defaultVendorID)
	}
	want := strings.ReplaceAll(read("../../docs/radius/dictionary.wstunnel.in"), "@VENDOR_ID@", defaultVendorID)
	if got := read("../../docs/radius/dictionary.wstunnel"); got != want {
		t.Errorf("dictionary.wstunnel differs from the template:\n%s", got)
	}
}
