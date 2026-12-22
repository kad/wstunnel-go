package client

import "testing"

func TestValidateConfigBearerNeedsPathPrefix(t *testing.T) {
	cases := []struct {
		name    string
		prefix  string
		creds   string
		wantErr bool
	}{
		{"bearer without prefix", "", "Bearer tok", true},
		{"bearer with only slashes", "/", "bearer tok", true},
		{"bearer with prefix", "xyz/fkzl", "Bearer tok", false},
		{"basic without prefix", "", "Basic dXNlcjpwYXNz", false},
		{"no credentials", "", "", false},
		{"unknown scheme without prefix", "", "Digest x", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateConfig(Config{PathPrefix: tc.prefix, HttpUpgradeCredentials: tc.creds})
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateConfig(prefix=%q, creds=%q) error = %v; wantErr %v", tc.prefix, tc.creds, err, tc.wantErr)
			}
		})
	}
}
