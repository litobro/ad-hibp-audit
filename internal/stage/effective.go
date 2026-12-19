package stage

import "github.com/litobro/ad-hibp-audit/internal/ad"

// Effective returns s with, for every pending entry's change for role, the
// change's Attrs replaced by its Expected values. Callers pass only pending
// entries.
func Effective(role string, s ad.PSOSettings, pending []Entry) ad.PSOSettings {
	for _, e := range pending {
		for _, c := range e.PSOs {
			if c.Role != role {
				continue
			}
			for _, attr := range c.Attrs {
				if a, ok := accessors[attr]; ok {
					a.set(&s, a.get(c.Expected))
				}
			}
		}
	}
	return s
}
