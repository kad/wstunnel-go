package server

import (
	"fmt"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestUnknownKeyInUserEntryIsRejected(t *testing.T) {
	h, err := bcrypt.GenerateFromPassword([]byte("pw"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	doc := fmt.Sprintf("users:\n  - name: fkzl\n    password_hsh: %q\n", string(h))
	if _, err := loadHardeningDoc(t, doc); err == nil {
		t.Fatal("misspelled key inside a user entry accepted")
	}
}

func TestUnknownKeyInRestrictionEntryIsRejected(t *testing.T) {
	doc := "restrictions:\n  - name: r\n    mach: []\n    allow: []\n"
	if _, err := loadHardeningDoc(t, doc); err == nil {
		t.Fatal("misspelled key inside a restriction entry accepted")
	}
}
