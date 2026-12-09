package plan

import "time"

// Rename retries for WriteFileAtomic: the sync service may hold
// desired.json open for a moment while it reads it.
const (
	moveRetries    = 10
	moveRetryDelay = 200 * time.Millisecond
)

// retryMove runs move, and while it fails with an error transient accepts
// retries it up to moveRetries times, moveRetryDelay apart. Any other error
// is returned at once.
func retryMove(move func() error, transient func(error) bool, sleep func(time.Duration)) error {
	err := move()
	for i := 0; i < moveRetries && err != nil && transient(err); i++ {
		sleep(moveRetryDelay)
		err = move()
	}
	return err
}
