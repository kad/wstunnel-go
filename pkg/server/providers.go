package server

import (
	"context"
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

// startProviders starts the providers the rules configure, and attaches those
// that check logins to the rules. On an error nothing is left running.
func startProviders(rules *RestrictionsRules) (backends []auth.Backend, accounters []auth.Accounter, err error) {
	if rules == nil {
		return nil, nil, nil
	}
	var checkers []auth.Provider
	defer func() {
		if err == nil {
			rules.backends = checkers
			return
		}
		for _, b := range backends {
			_ = b.Close(context.Background())
		}
		backends, accounters = nil, nil
	}()
	for _, p := range rules.providers {
		b, err := p.New()
		if err != nil {
			return backends, nil, fmt.Errorf("%s: %w", p.name, err)
		}
		backends = append(backends, b)
		if p.listed {
			c, ok := b.(auth.Provider)
			if !ok {
				return backends, nil, fmt.Errorf("%s: cannot check logins", p.name)
			}
			checkers = append(checkers, c)
		}
		if p.Accounts {
			a, ok := b.(auth.Accounter)
			if !ok {
				return backends, nil, fmt.Errorf("%s: cannot do accounting", p.name)
			}
			accounters = append(accounters, a)
		}
	}
	return backends, accounters, nil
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
