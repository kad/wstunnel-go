package server

import (
	"fmt"
	"slices"

	"go.yaml.in/yaml/v3"

	"github.com/kad/wstunnel-go/pkg/auth"
)

// localProvider is the users section, which always comes first.
const localProvider = "local"

// namedProvider is one external provider's parsed section. listed means
// auth_providers names it, so it checks logins.
type namedProvider struct {
	name   string
	listed bool
	auth.Parsed
}

// providerNames are the section keys the restrictions file may carry for
// external providers, built into this binary or not.
func providerNames() []string {
	names := append(auth.Registered(), auth.Optional...)
	slices.Sort(names)
	return slices.Compact(names)
}

// parseProviders checks auth_providers against the provider sections. The
// result has the listed providers in their order, then those that only do
// accounting.
func parseProviders(listed []string, sections map[string]yaml.Node) ([]namedProvider, error) {
	seen := map[string]bool{}
	var out []namedProvider
	for i, name := range listed {
		if seen[name] {
			return nil, fmt.Errorf("auth_providers: %q is listed twice", name)
		}
		seen[name] = true
		if name == localProvider {
			if i != 0 {
				return nil, fmt.Errorf("auth_providers: %q always comes first", localProvider)
			}
			continue
		}
		section, ok := sections[name]
		if !ok {
			if err := buildable(name); err != nil {
				return nil, err
			}
			return nil, fmt.Errorf("auth_providers: %q has no %s section", name, name)
		}
		p, err := parseSection(name, &section)
		if err != nil {
			return nil, err
		}
		if !p.Authenticates {
			return nil, fmt.Errorf("auth_providers: the %s section does not configure authentication", name)
		}
		p.listed = true
		out = append(out, p)
	}
	for _, name := range providerNames() {
		section, ok := sections[name]
		if !ok || seen[name] {
			continue
		}
		p, err := parseSection(name, &section)
		if err != nil {
			return nil, err
		}
		if p.Authenticates {
			return nil, fmt.Errorf("%s: it configures authentication, so add it to auth_providers", name)
		}
		out = append(out, p)
	}
	return out, nil
}

// buildable reports why name cannot be used in this binary, or nil if it can.
func buildable(name string) error {
	if _, ok := auth.Lookup(name); ok {
		return nil
	}
	if slices.Contains(auth.Optional, name) {
		return fmt.Errorf("%s: not built into this binary", name)
	}
	return fmt.Errorf("auth_providers: unknown provider %q", name)
}

func parseSection(name string, section *yaml.Node) (namedProvider, error) {
	if err := buildable(name); err != nil {
		return namedProvider{}, err
	}
	parse, _ := auth.Lookup(name)
	p, err := parse(section)
	if err != nil {
		return namedProvider{}, fmt.Errorf("%s: %w", name, err)
	}
	return namedProvider{name: name, Parsed: p}, nil
}
