package events

import (
	"encoding/json"
	"time"
)

type jsonEvent struct {
	ID       int               `json:"id"`
	Name     string            `json:"name"`
	Severity int               `json:"severity"`
	Time     string            `json:"time"`
	Account  string            `json:"account,omitempty"`
	Fields   map[string]string `json:"fields,omitempty"`
}

// JSON renders e as one JSON object (no trailing newline). Map keys are
// sorted by encoding/json, so output is deterministic.
func JSON(e Event) []byte {
	b, _ := json.Marshal(jsonEvent{e.ID, e.Name, e.Severity, e.Time.UTC().Format(time.RFC3339Nano), e.Account, e.Fields})
	return b
}
