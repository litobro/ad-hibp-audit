package cli

import (
	"fmt"
	"io"

	"github.com/litobro/ad-hibp-audit/internal/service"
)

// Secrets runs `adhibp secrets set smtp`.
func Secrets(args []string, out, errOut io.Writer) int {
	return runSecrets(args, defaultEnv(out, errOut))
}

func runSecrets(args []string, e *env) int {
	if len(args) < 2 || args[0] != "set" || args[1] != service.SecretSMTP {
		return e.finish("secrets", usagef("usage: adhibp secrets set smtp -m <reason>"))
	}
	var c common
	fs := e.newFlags("secrets set smtp")
	c.add(fs, true)
	if _, err := parse(fs, args[2:]); err != nil {
		return 2
	}
	reason, err := needReason(c.reason)
	if err != nil {
		return e.finish("secrets", err)
	}
	pw, err := e.readSecret("SMTP password: ")
	if err != nil {
		return e.finish("secrets", fmt.Errorf("read password: %w", err))
	}
	if pw == "" {
		return e.finish("secrets", usagef("the password is empty"))
	}
	// The password goes over the admin-only pipe and is stored by the sync
	// service with DPAPI under its own identity. The service emits event 1900
	// with the pipe client's identity, so the CLI does not emit a second one.
	_, err = e.ask(service.Request{Op: service.OpSecretSet, Name: service.SecretSMTP, Secret: pw, Reason: reason})
	pw = ""
	if err != nil {
		return e.finish("secrets", fmt.Errorf("the sync service did not accept the secret (is it running, and is this an elevated administrator prompt?): %w", err))
	}
	fmt.Fprintln(e.out, "SMTP password stored by the sync service")
	return 0
}
