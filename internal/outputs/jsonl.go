package outputs

import (
	"os"
	"path/filepath"
	"sync"

	"github.com/litobro/ad-hibp-audit/internal/events"
)

// jsonlSink appends one JSON object per line to events-YYYY-MM-DD.jsonl,
// starting a new file when the (UTC) event date changes.
type jsonlSink struct {
	dir string
	mu  sync.Mutex
	day string
	f   *os.File
}

func newJSONLSink(dir string) *jsonlSink { return &jsonlSink{dir: dir} }

func (s *jsonlSink) Write(e events.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	day := e.Time.UTC().Format("2006-01-02")
	if s.f == nil || day != s.day {
		if s.f != nil {
			_ = s.f.Close()
			s.f = nil
		}
		if err := os.MkdirAll(s.dir, 0o700); err != nil {
			return
		}
		f, err := os.OpenFile(filepath.Join(s.dir, "events-"+day+".jsonl"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return
		}
		s.f, s.day = f, day
	}
	_, _ = s.f.Write(append(events.JSON(e), '\n'))
}

func (s *jsonlSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		return nil
	}
	err := s.f.Close()
	s.f = nil
	return err
}
