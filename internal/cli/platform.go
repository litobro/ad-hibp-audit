package cli

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"golang.org/x/term"

	"github.com/litobro/ad-hibp-audit/internal/cli/wizard"
	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/hashstore"
	"github.com/litobro/ad-hibp-audit/internal/hibp"
	"github.com/litobro/ad-hibp-audit/internal/outputs"
	"github.com/litobro/ad-hibp-audit/internal/service"
	"github.com/litobro/ad-hibp-audit/internal/version"
)

func escapeFilter(s string) string { return ldap.EscapeFilter(s) }

func stdinIsTTY() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// readSecretNoEcho reads a password from the terminal without echo. When stdin
// is not a terminal (a pipe) it reads one line; the secret is never taken from
// argv.
func readSecretNoEcho(prompt string) (string, error) {
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		fmt.Fprint(os.Stderr, prompt)
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && (!errors.Is(err, io.EOF) || line == "") {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// checkLDAPS dials server on 636 and verifies the DC certificate against the
// system roots and the server name. AD returns msDS-ManagedPassword only over
// an encrypted channel, so the tool needs LDAPS to work.
func checkLDAPS(ctx context.Context, server string) error {
	d := tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 10 * time.Second},
		Config:    &tls.Config{ServerName: server, MinVersion: tls.VersionTLS12},
	}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(server, "636"))
	if err != nil {
		return fmt.Errorf("LDAPS %s:636: %w (is a certificate installed on the DC, and does this host trust its CA?)", server, err)
	}
	return c.Close()
}

// runWizard runs the Bubble Tea front end over the same options the flags fill.
func runWizard(o *initOptions, in io.Reader, out io.Writer) error {
	fields := o.fields()
	if err := wizard.Run(fields, in, out); err != nil {
		return err
	}
	o.setFields(fields)
	return nil
}

// runJobInProcess runs a sync-service job with the administrator's own
// identity. sync uses the sync service's code; hashes calls the store update
// directly so the unreadable-current override can be passed.
func runJobInProcess(ctx context.Context, e *env, cfg *config.Config, root, job string, o jobOptions) error {
	p := service.Paths{Root: root}
	switch job {
	case "hashes":
		return runHashes(ctx, e, cfg, p.Root, o)
	case "sync":
		loc, err := service.Location(cfg)
		if err != nil {
			return err
		}
		logf := func(f string, a ...any) { fmt.Fprintf(e.errOut, "adhibp: "+f+"\n", a...) }
		s := service.NewSyncService(cfg, p, cliBus{e}, nil, loc, logf)
		for _, j := range s.Jobs() {
			if j.Name == "sync" {
				return j.Run(ctx)
			}
		}
		return errors.New("sync job not found")
	}
	return fmt.Errorf("unknown job %q", job)
}

// cliBus adapts the CLI's emitter to the sync service's Bus.
type cliBus struct{ e *env }

func (b cliBus) Emit(ev events.Event) { b.e.emit(ev) }

// Digest is not sent from the CLI: only the sync service sends email.
func (cliBus) Digest(time.Time, outputs.DigestData) error { return nil }

func runHashes(ctx context.Context, e *env, cfg *config.Config, root string, o jobOptions) error {
	opts := hibp.Options{Concurrency: cfg.Hashes.Concurrency, UserAgent: "adhibp/" + version.Version}
	m, err := hashstore.UpdateWithOptions(ctx, root, hashstore.UpdateOptions{AllowUnreadableCurrent: o.AllowUnreadableCurrent},
		func(ctx context.Context, w *hashstore.Writer) error { return hibp.Fetch(ctx, w, opts) }, hashstore.FreeSpace)
	switch {
	case err == nil:
		fmt.Fprintf(e.out, "hash store %s: %d hashes\n", m.Version, m.Count)
	case errors.Is(err, hashstore.ErrNoSpace):
		e.send(events.EvStoreInvalid, map[string]string{"detail": "no_space"})
	case errors.Is(err, hashstore.ErrCurrentUnreadable), errors.Is(err, hashstore.ErrPreviousUnreadable):
		e.send(events.EvStoreInvalid, map[string]string{"detail": "current_unreadable"})
		fmt.Fprintln(e.errOut, "hashes: the current store is unreadable; check it, then retry with --allow-unreadable-current")
	default:
		e.send(events.EvDownloadFailed, map[string]string{"detail": "update_failed"})
	}
	return err
}
