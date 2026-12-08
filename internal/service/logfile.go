package service

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Diagnostic log rotation (test-run fix item 4): each service writes its
// log lines to <root>\logs\<service>\service.log, rotated at logMaxSize with
// logKeep files in all (service.log, service.log.1, service.log.2).
const (
	logMaxSize = 10 << 20
	logKeep    = 3
	logName    = "service.log"
)

// rotatingLog appends timestamped (UTC) lines to a file and rotates it by
// size. It also copies each line to a second writer (stderr), which is
// useful when the service runs in the foreground. It never fails the
// caller: a file that cannot be opened or written is skipped and retried on
// the next line. Lines must never carry secrets, hashes or passwords; the
// callers log account names at most.
type rotatingLog struct {
	mu     sync.Mutex
	path   string
	max    int64
	keep   int
	f      *os.File
	size   int64
	now    func() time.Time
	mirror io.Writer
}

func newRotatingLog(path string, max int64, keep int, mirror io.Writer) *rotatingLog {
	if keep < 1 {
		keep = 1
	}
	return &rotatingLog{path: path, max: max, keep: keep, now: time.Now, mirror: mirror}
}

// Printf writes one line.
func (l *rotatingLog) Printf(format string, args ...any) {
	msg := strings.TrimRight(fmt.Sprintf(format, args...), "\n")
	l.mu.Lock()
	defer l.mu.Unlock()
	line := l.now().UTC().Format("2006-01-02T15:04:05.000Z") + " " + msg + "\n"
	if l.mirror != nil {
		_, _ = io.WriteString(l.mirror, "adhibp: "+line)
	}
	if l.f != nil && l.size+int64(len(line)) > l.max && l.size > 0 {
		l.rotate()
	}
	if l.f == nil && !l.open() {
		return
	}
	n, err := l.f.WriteString(line)
	l.size += int64(n)
	if err != nil {
		_ = l.f.Close()
		l.f = nil
	}
}

func (l *rotatingLog) open() bool {
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return false
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return false
	}
	l.f, l.size = f, st.Size()
	if l.size >= l.max {
		l.rotate()
		return l.open2()
	}
	return true
}

// open2 opens a fresh file after a rotation done from open.
func (l *rotatingLog) open2() bool {
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return false
	}
	l.f, l.size = f, 0
	return true
}

// rotate shifts service.log.N up by one, dropping the oldest, and moves the
// current file to service.log.1. The next write opens a new file.
func (l *rotatingLog) rotate() {
	if l.f != nil {
		_ = l.f.Close()
		l.f = nil
	}
	l.size = 0
	if l.keep <= 1 {
		_ = os.Remove(l.path)
		return
	}
	_ = os.Remove(l.path + "." + strconv.Itoa(l.keep-1))
	for i := l.keep - 2; i >= 1; i-- {
		_ = os.Rename(l.path+"."+strconv.Itoa(i), l.path+"."+strconv.Itoa(i+1))
	}
	_ = os.Rename(l.path, l.path+".1")
}

// Close closes the file.
func (l *rotatingLog) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}

// serviceLog opens the diagnostic log of svc ("sync" or "audit") under root.
// apply creates the folder with its ACL; the service does not create it.
func serviceLog(root, svc string) *rotatingLog {
	return newRotatingLog(filepath.Join(Paths{Root: root}.Logs(svc), logName), logMaxSize, logKeep, os.Stderr)
}
