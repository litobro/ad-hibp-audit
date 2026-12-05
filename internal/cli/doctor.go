// Package cli holds the adhibp subcommand implementations.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/gmsa"
)

// openFunc connects to a directory server. Tests inject a fake.
type openFunc func(ctx context.Context, server, realm string) (ad.Directory, error)

// Doctor runs `adhibp doctor <check>` and returns the process exit code.
func Doctor(args []string, out, errOut io.Writer) int {
	return runDoctor(args, out, errOut, ad.Open)
}

func runDoctor(args []string, out, errOut io.Writer, open openFunc) int {
	if len(args) == 0 || args[0] != "gmsa-self" {
		fmt.Fprintln(errOut, "usage: adhibp doctor gmsa-self --gmsa <sam> --realm <realm> [--server <dc>] [--out <file>] [--as-service]")
		return 2
	}
	fs := flag.NewFlagSet("doctor gmsa-self", flag.ContinueOnError)
	fs.SetOutput(errOut)
	sam := fs.String("gmsa", "", "gMSA sAMAccountName, with or without the trailing $ (required)")
	realm := fs.String("realm", "", "DNS name of the domain, e.g. corp.contoso.com (required)")
	server := fs.String("server", "", "domain controller host name; default: the PDC emulator")
	outFile := fs.String("out", "", "also write the result line to this file")
	asService := fs.Bool("as-service", false, "run under the Windows service control manager (Windows only)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *sam == "" || *realm == "" {
		fmt.Fprintln(errOut, "doctor gmsa-self: --gmsa and --realm are required")
		return 2
	}

	check := func() (string, int) {
		line, code := gmsaSelf(context.Background(), open, *server, *sam, *realm)
		if *outFile != "" {
			if err := os.WriteFile(*outFile, []byte(line+"\n"), 0o644); err != nil {
				fmt.Fprintf(errOut, "doctor gmsa-self: write %s: %v\n", *outFile, err)
				return line, 1
			}
		}
		return line, code
	}

	if *asService {
		line, code, err := runAsService(check)
		if err != nil {
			fmt.Fprintf(errOut, "doctor gmsa-self: %v\n", err)
			return 1
		}
		fmt.Fprintln(out, line)
		return code
	}
	line, code := check()
	fmt.Fprintln(out, line)
	return code
}

// gmsaSelf reads the managed password of the gMSA as the current identity and
// derives its keys. It returns the one-line result and exit code. The line
// never carries key material or blob bytes.
func gmsaSelf(ctx context.Context, open openFunc, server, sam, realm string) (string, int) {
	fail := func(err error) (string, int) { return fmt.Sprintf("self-read: FAILED: %v", err), 1 }
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	if server == "" {
		s, err := ad.PickDC(ctx, realm, "pdc", nil)
		if err != nil {
			return fail(fmt.Errorf("pick DC: %w", err))
		}
		server = s
	}
	dir, err := open(ctx, server, realm)
	if err != nil {
		return fail(fmt.Errorf("connect: %w", err))
	}
	defer dir.Close()

	blob, err := dir.ReadManagedPassword(ctx, strings.TrimSuffix(sam, "$")+"$") // sAMAccountName carries the $
	if err != nil {
		if errors.Is(err, ad.ErrAccessDenied) {
			return fail(fmt.Errorf("read msDS-ManagedPassword: %w (is this identity in PrincipalsAllowedToRetrieveManagedPassword?)", err))
		}
		return fail(fmt.Errorf("read msDS-ManagedPassword: %w", err))
	}
	defer clear(blob)
	pw, err := gmsa.ParseManagedPassword(blob)
	if err != nil {
		return fail(fmt.Errorf("parse blob: %w", err))
	}
	defer clear(pw)
	keys, err := gmsa.DeriveKeys(pw, sam, realm)
	if err != nil {
		return fail(fmt.Errorf("derive keys: %w", err))
	}
	n := len(keys.AES256)
	keys.Zero()
	return fmt.Sprintf("self-read: ok, AES256 %d bytes", n), 0
}
