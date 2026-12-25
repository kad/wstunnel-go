// Package yamlkeys rejects unknown keys in hand-decoded YAML mappings.
package yamlkeys

import (
	"fmt"

	"go.yaml.in/yaml/v3"
)

// Check rejects a mapping key that is not in allowed. Merge keys ("<<")
// are followed, so keys reached through an anchor are checked too. A custom
// decoder works through yaml.Node, which does not inherit KnownFields, so this
// is the only place its keys are checked.
func Check(n *yaml.Node, allowed ...string) error {
	return checkOn(n, map[*yaml.Node]bool{}, allowed)
}

// checkOn tracks the mappings being checked, so a merge that leads back to
// one of them is reported instead of recursing forever.
func checkOn(n *yaml.Node, active map[*yaml.Node]bool, allowed []string) error {
	n = resolveAlias(n)
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	if active[n] {
		return fmt.Errorf("line %d: merge key refers back to itself", n.Line)
	}
	active[n] = true
	defer delete(active, n)
	known := make(map[string]bool, len(allowed))
	for _, k := range allowed {
		known[k] = true
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if k.Tag == "!!merge" {
			sources := []*yaml.Node{v}
			if v = resolveAlias(v); v != nil && v.Kind == yaml.SequenceNode {
				sources = v.Content
			}
			for _, s := range sources {
				if err := checkOn(s, active, allowed); err != nil {
					return err
				}
			}
			continue
		}
		if !known[k.Value] {
			return fmt.Errorf("line %d: unknown key %q", k.Line, k.Value)
		}
	}
	return nil
}

func resolveAlias(n *yaml.Node) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	return n
}
