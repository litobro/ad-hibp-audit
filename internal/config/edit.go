package config

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// pathStep is one segment of a key path such as domains[0].dc.replicate.
type pathStep struct {
	key string
	idx int // -1 when the segment has no index
}

func parsePath(path string) ([]pathStep, error) {
	var steps []pathStep
	for _, seg := range strings.Split(path, ".") {
		st := pathStep{key: seg, idx: -1}
		if i := strings.IndexByte(seg, '['); i >= 0 {
			if !strings.HasSuffix(seg, "]") {
				return nil, fmt.Errorf("bad path %q", path)
			}
			n, err := strconv.Atoi(seg[i+1 : len(seg)-1])
			if err != nil || n < 0 {
				return nil, fmt.Errorf("bad index in path %q", path)
			}
			st.key, st.idx = seg[:i], n
		}
		if st.key == "" {
			return nil, fmt.Errorf("bad path %q", path)
		}
		steps = append(steps, st)
	}
	return steps, nil
}

// find walks the steps from the document root. It returns the node, or the
// mapping that would hold a missing last key (parent, with node nil).
func find(root *yaml.Node, steps []pathStep) (node, parent *yaml.Node, err error) {
	cur := root
	for i, st := range steps {
		cur = deref(cur)
		if cur == nil || cur.Kind != yaml.MappingNode {
			return nil, nil, fmt.Errorf("%s is not a mapping", steps[i].key)
		}
		var child *yaml.Node
		for j := 0; j+1 < len(cur.Content); j += 2 {
			if cur.Content[j].Value == st.key {
				child = cur.Content[j+1]
				break
			}
		}
		last := i == len(steps)-1
		if child == nil {
			if last && st.idx < 0 {
				return nil, cur, nil
			}
			return nil, nil, fmt.Errorf("%s: no such key", st.key)
		}
		if st.idx >= 0 {
			child = deref(child)
			if child.Kind != yaml.SequenceNode || st.idx >= len(child.Content) {
				return nil, nil, fmt.Errorf("%s[%d]: no such list item", st.key, st.idx)
			}
			child = child.Content[st.idx]
		}
		cur = child
	}
	return cur, nil, nil
}

func docRoot(raw []byte) (*yaml.Node, *yaml.Node, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, nil, err
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return nil, nil, fmt.Errorf("empty config")
	}
	return &doc, doc.Content[0], nil
}

// GetPath returns the scalar at path.
func GetPath(raw []byte, path string) (string, bool) {
	_, root, err := docRoot(raw)
	steps, perr := parsePath(path)
	if err != nil || perr != nil {
		return "", false
	}
	n, _, err := find(root, steps)
	if err != nil || n == nil {
		return "", false
	}
	n = deref(n)
	if n.Kind != yaml.ScalarNode {
		return "", false
	}
	return n.Value, true
}

// GetList returns the items of the list at path. An item is a scalar, or the
// value of its "ou" key when it is a mapping.
func GetList(raw []byte, path string) ([]string, bool) {
	_, root, err := docRoot(raw)
	steps, perr := parsePath(path)
	if err != nil || perr != nil {
		return nil, false
	}
	n, _, err := find(root, steps)
	if err != nil || n == nil {
		return nil, false
	}
	n = deref(n)
	if n.Kind != yaml.SequenceNode {
		return nil, false
	}
	out := []string{}
	for _, c := range n.Content {
		c = deref(c)
		switch c.Kind {
		case yaml.ScalarNode:
			out = append(out, c.Value)
		case yaml.MappingNode:
			for j := 0; j+1 < len(c.Content); j += 2 {
				if c.Content[j].Value == "ou" {
					out = append(out, c.Content[j+1].Value)
				}
			}
		}
	}
	return out, true
}

// CanSet reports whether SetPath could write path: the key exists, or it is
// a missing key of an existing mapping.
func CanSet(raw []byte, path string) bool {
	_, root, err := docRoot(raw)
	steps, perr := parsePath(path)
	if err != nil || perr != nil {
		return false
	}
	n, p, err := find(root, steps)
	return err == nil && (n != nil || p != nil)
}

// SetPath sets the value at path and returns the new file. A scalar that
// replaces a one-line scalar is patched in the text, so everything else
// (comments, blank lines, order) is byte-for-byte unchanged. Other edits
// re-encode the tree, which keeps comments and key order. A missing last
// key is created in its existing parent mapping; a missing parent or list
// item is an error.
func SetPath(raw []byte, path string, value any) ([]byte, error) {
	doc, root, err := docRoot(raw)
	if err != nil {
		return nil, err
	}
	steps, err := parsePath(path)
	if err != nil {
		return nil, err
	}
	n, parent, err := find(root, steps)
	if err != nil {
		return nil, fmt.Errorf("set %s: %w", path, err)
	}
	var nv yaml.Node
	if err := nv.Encode(value); err != nil {
		return nil, err
	}
	if n != nil {
		if out, ok := patchScalar(raw, n, &nv); ok {
			return out, nil
		}
		nv.HeadComment, nv.LineComment, nv.FootComment = n.HeadComment, n.LineComment, n.FootComment
		*n = nv
	} else {
		key := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: steps[len(steps)-1].key}
		parent.Content = append(parent.Content, key, &nv)
	}
	return encodeDoc(doc, indentOf(raw))
}

func indentOf(raw []byte) int {
	for _, l := range strings.Split(string(raw), "\n") {
		t := strings.TrimLeft(l, " ")
		if n := len(l) - len(t); n > 0 && t != "" && !strings.HasPrefix(t, "#") && !strings.HasPrefix(t, "-") {
			return n
		}
	}
	return 4
}

func encodeDoc(doc *yaml.Node, indent int) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(indent)
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// patchScalar replaces the text of the one-line scalar old with nv.
func patchScalar(raw []byte, old, nv *yaml.Node) ([]byte, bool) {
	old = deref(old)
	if old.Kind != yaml.ScalarNode || nv.Kind != yaml.ScalarNode || old.Anchor != "" || old.Line < 1 {
		return nil, false
	}
	rendered, err := yaml.Marshal(nv)
	if err != nil {
		return nil, false
	}
	repl := strings.TrimRight(string(rendered), "\n")
	if repl == "" || strings.Contains(repl, "\n") {
		return nil, false
	}
	lines := strings.Split(string(raw), "\n")
	if old.Line > len(lines) {
		return nil, false
	}
	rs := []rune(lines[old.Line-1])
	start := old.Column - 1
	if start < 0 || start >= len(rs) {
		return nil, false
	}
	end := -1
	switch rs[start] {
	case '"':
		for i := start + 1; i < len(rs); i++ {
			if rs[i] == '\\' {
				i++
			} else if rs[i] == '"' {
				end = i + 1
				break
			}
		}
	case '\'':
		for i := start + 1; i < len(rs); i++ {
			if rs[i] == '\'' {
				if i+1 < len(rs) && rs[i+1] == '\'' {
					i++
					continue
				}
				end = i + 1
				break
			}
		}
	case '|', '>', '&', '*', '!', '[', '{':
		return nil, false
	default:
		v := []rune(old.Value)
		if start+len(v) <= len(rs) && string(rs[start:start+len(v)]) == old.Value && len(v) > 0 {
			end = start + len(v)
		}
	}
	if end < 0 {
		return nil, false
	}
	if rs[start] == '"' && nv.Tag == "!!str" && !strings.HasPrefix(repl, `"`) {
		repl = strconv.Quote(nv.Value) // keep the quoting the file used
	}
	lines[old.Line-1] = string(rs[:start]) + repl + string(rs[end:])
	return []byte(strings.Join(lines, "\n")), true
}
