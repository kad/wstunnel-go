package client

import (
	"errors"
	"strings"
)

// IsBearerCredentials reports whether an http_upgrade_credentials value uses the
// Bearer scheme.
func IsBearerCredentials(credentials string) bool {
	scheme, _, _ := strings.Cut(strings.TrimSpace(credentials), " ")
	return strings.EqualFold(scheme, "Bearer")
}

// ValidateConfig rejects client settings that cannot work. A Bearer credential
// names its user in the request path, so it needs a path prefix.
func ValidateConfig(config Config) error {
	if IsBearerCredentials(config.HttpUpgradeCredentials) && strings.Trim(config.PathPrefix, "/") == "" {
		return errors.New("http_upgrade_credentials is Bearer, which names the user in the path: set http_upgrade_path_prefix, for example xyz/fkzl")
	}
	return nil
}
