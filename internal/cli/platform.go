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
	return o.setFields(fields)
}
