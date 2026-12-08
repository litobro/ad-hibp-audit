package config

import (
	"fmt"
	"reflect"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// KeyChange is one difference between two config files, by key path such as
// domains[0].dc.replicate.
type KeyChange struct {
	Path, Old, New string
	Added, Removed bool
}

// String renders "p: a → b", "+ p: v" or "- p: v".
func (k KeyChange) String() string {
	switch {
	case k.Added:
		return "+ " + k.Path + ": " + k.New
	case k.Removed:
		return "- " + k.Path + ": " + k.Old
	}
	return k.Path + ": " + k.Old + " → " + k.New
}

// Diff compares two raw config files as written (no defaults, comments and
// key order ignored) and returns the changed leaves sorted by path.
func Diff(a, b []byte) ([]KeyChange, error) {
	na, err := parseNode(a)
	if err != nil {
		return nil, fmt.Errorf("first config: %w", err)
	}
	nb, err := parseNode(b)
	if err != nil {
		return nil, fmt.Errorf("second config: %w", err)
	}
	var out []KeyChange
	diffNode("", na, nb, &out)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

func parseNode(raw []byte) (*yaml.Node, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if doc.Kind == yaml.DocumentNode && len(doc.Content) > 0 {
		return deref(doc.Content[0]), nil
	}
	return nil, nil
}

func deref(n *yaml.Node) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	return n
}

func join(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

func mapping(n *yaml.Node) (keys []string, vals map[string]*yaml.Node) {
	vals = map[string]*yaml.Node{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i].Value
		keys = append(keys, k)
		vals[k] = deref(n.Content[i+1])
	}
	return keys, vals
}

// leaves emits every leaf beneath n as added or removed.
func leaves(path string, n *yaml.Node, added bool, out *[]KeyChange) {
	n = deref(n)
	if n == nil {
		return
	}
	switch n.Kind {
	case yaml.MappingNode:
		keys, vals := mapping(n)
		for _, k := range keys {
			leaves(join(path, k), vals[k], added, out)
		}
	case yaml.SequenceNode:
		for i, c := range n.Content {
			leaves(fmt.Sprintf("%s[%d]", path, i), c, added, out)
		}
	default:
		if added {
			*out = append(*out, KeyChange{Path: path, New: n.Value, Added: true})
		} else {
			*out = append(*out, KeyChange{Path: path, Old: n.Value, Removed: true})
		}
	}
}

func diffNode(path string, a, b *yaml.Node, out *[]KeyChange) {
	switch {
	case a == nil && b == nil:
		return
	case a == nil:
		leaves(path, b, true, out)
		return
	case b == nil:
		leaves(path, a, false, out)
		return
	case a.Kind != b.Kind:
		leaves(path, a, false, out)
		leaves(path, b, true, out)
		return
	}
	switch a.Kind {
	case yaml.MappingNode:
		ka, va := mapping(a)
		kb, vb := mapping(b)
		seen := map[string]bool{}
		for _, k := range append(ka, kb...) {
			if seen[k] {
				continue
			}
			seen[k] = true
			diffNode(join(path, k), va[k], vb[k], out)
		}
	case yaml.SequenceNode:
		for i := 0; i < len(a.Content) || i < len(b.Content); i++ {
			p := fmt.Sprintf("%s[%d]", path, i)
			var x, y *yaml.Node
			if i < len(a.Content) {
				x = deref(a.Content[i])
			}
			if i < len(b.Content) {
				y = deref(b.Content[i])
			}
			diffNode(p, x, y, out)
		}
	default:
		if a.Value != b.Value {
			*out = append(*out, KeyChange{Path: path, Old: a.Value, New: b.Value})
		}
	}
}

// LeafPaths returns every leaf key of Config by yaml tag, with lists marked
// "[]", for example "domains[].dc.replicate".
func LeafPaths() []string {
	var out []string
	walkType("", reflect.TypeOf(Config{}), &out)
	sort.Strings(out)
	return out
}

var scalarTypes = map[reflect.Type]bool{
	reflect.TypeOf(Duration(0)): true,
	reflect.TypeOf(Severity(0)): true,
}

func walkType(path string, t reflect.Type, out *[]string) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() == reflect.Slice {
		e := t.Elem()
		for e.Kind() == reflect.Pointer {
			e = e.Elem()
		}
		if e.Kind() == reflect.Struct && !scalarTypes[e] {
			walkType(path+"[]", e, out)
		} else {
			*out = append(*out, path+"[]")
		}
		return
	}
	if t.Kind() != reflect.Struct || scalarTypes[t] {
		*out = append(*out, path)
		return
	}
	for i := 0; i < t.NumField(); i++ {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("yaml"), ",")
		if name == "" || name == "-" {
			continue
		}
		walkType(join(path, name), t.Field(i).Type, out)
	}
}
