//go:build !windows

package drift

// NormalizeSDDL returns s unchanged: only Windows renders descriptors.
func NormalizeSDDL(s string) (string, error) { return s, nil }
