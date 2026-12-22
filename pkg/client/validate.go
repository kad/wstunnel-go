package client

import (
	"errors"
	"strings"
)

// ValidateConfig rejects client settings that cannot work. A Bearer credential
// names its user in the request path, so it needs a path prefix.
func ValidateConfig(config Config) error {
	scheme, _, _ := strings.Cut(strings.TrimSpace(config.HttpUpgradeCredentials), " ")
	if strings.EqualFold(scheme, "Bearer") && strings.Trim(config.PathPrefix, "/") == "" {
		return errors.New("http_upgrade_credentials is Bearer, which names the user in the path: set http_upgrade_path_prefix, for example xyz/fkzl")
	}
	return nil
}
