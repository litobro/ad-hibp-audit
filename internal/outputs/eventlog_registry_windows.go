//go:build windows

package outputs

import (
	"errors"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// EventLogRegistryRoot is the registry key that holds one key per log.
const EventLogRegistryRoot = `SYSTEM\CurrentControlSet\Services\EventLog\`

// ChannelRegistered reports whether log (LogOperational or LogAdmin) is
// registered: its source key exists and the log key has a File value. It
// reads the registry because a write to an unregistered source succeeds and
// lands in the Application log, so a write proves nothing.
func ChannelRegistered(log string) (bool, error) {
	src := SourceOf(log)
	if src == "" {
		return false, errors.New("outputs: not an adhibp log: " + log)
	}
	sk, err := registry.OpenKey(registry.LOCAL_MACHINE, EventLogRegistryRoot+log+`\`+src, registry.QUERY_VALUE)
	if notExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	sk.Close()
	lk, err := registry.OpenKey(registry.LOCAL_MACHINE, EventLogRegistryRoot+log, registry.QUERY_VALUE)
	if notExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer lk.Close()
	_, _, err = lk.GetStringValue("File")
	if notExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func notExist(err error) bool {
	return errors.Is(err, registry.ErrNotExist) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND)
}
