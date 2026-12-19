package cli

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/plan"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

// Rollback runs `adhibp rollback`.
func Rollback(args []string, out, errOut io.Writer) int {
	return runRollback(args, defaultEnv(out, errOut))
}

// writeInPlace replaces the contents of the existing file at path, so its
// ACL is kept. It never creates a file.
func writeInPlace(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// confirm reads one line from in; only y or yes (any case) proceeds.
func confirm(in io.Reader) bool {
	line, _ := bufio.NewReader(in).ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true
	}
	return false
}

func runRollback(args []string, e *env) int {
	var c common
	var discard, yes bool
	fs := e.newFlags("rollback")
	c.add(fs, true)
	fs.BoolVar(&discard, "discard-edits", false, "replace edits to adhibp.yaml that were not applied")
	fs.BoolVar(&yes, "yes", false, "do not ask for confirmation")
	pos, err := parse(fs, args)
	if err != nil {
		return 2
	}
	if len(pos) != 1 {
		return e.finish("rollback", usagef("usage: adhibp rollback N -m <reason> [--discard-edits] [--yes]"))
	}
	id, err := parseVersionID(pos[0])
	if err != nil {
		return e.finish("rollback", err)
	}
	reason, err := needReason(c.reason)
	if err != nil {
		return e.finish("rollback", err)
	}
	ctx := context.Background()
	reg, err := e.historyRegistry(&c)
	if err != nil {
		return e.finish("rollback", err)
	}
	latest, err := reg.LatestVersion()
	if errors.Is(err, state.ErrNoVersion) || errors.Is(err, plan.ErrHistoryUnavailable) {
		return e.finish("rollback", errors.New("no config history yet (run adhibp apply)"))
	}
	if err != nil {
		return e.finish("rollback", hintRegistry(err))
	}
	v, err := reg.VersionByID(id)
	if errors.Is(err, state.ErrNoVersion) {
		return e.finish("rollback", fmt.Errorf("no config version %d", id))
	}
	if err != nil {
		return e.finish("rollback", hintRegistry(err))
	}
	if _, err := config.Parse(v.Config); err != nil {
		return e.finish("rollback", fmt.Errorf("version %d does not validate with this build: %w", id, err))
	}
	path := c.configPath()
	saved, err := os.ReadFile(path)
	if err != nil {
		return e.finish("rollback", err)
	}
	if !discard && sha256Hex(saved) != latest.SHA256 {
		return e.finish("rollback", errors.New("adhibp.yaml has edits not yet applied (adhibp diff shows them); use --discard-edits to replace them"))
	}
	if err := writeInPlace(path, v.Config); err != nil {
		// A failed write may have truncated the file.
		if rerr := writeInPlace(path, saved); rerr != nil {
			fmt.Fprintf(e.errOut, "could not restore adhibp.yaml: %v\n", rerr)
		}
		return e.finish("rollback", err)
	}
	restore := func(cause error) int {
		if err := writeInPlace(path, saved); err != nil {
			fmt.Fprintf(e.errOut, "adhibp.yaml could not be restored: %v\n", err)
			fmt.Fprintf(e.errOut, "hint: it holds version %d; the previous bytes are not on disk\n", id)
			return e.finish("rollback", cause)
		}
		fmt.Fprintln(e.errOut, "adhibp.yaml restored; nothing applied")
		if cause == nil {
			return 1
		}
		return e.finish("rollback", cause)
	}

	cfg, raw, hash, err := c.loadConfig()
	if err != nil {
		return restore(err)
	}
	adm, err := e.connect(ctx, cfg)
	if err != nil {
		return restore(err)
	}
	defer adm.Close()
	host, err := e.newHost(c.root)
	if err != nil {
		return restore(err)
	}
	// Staged entries still pending stay pending (design 8.2).
	staged, err := stagedEntries(cfg, c.paths())
	if err != nil {
		return restore(err)
	}
	opts := plan.Options{Staged: staged, Now: e.now()}
	p, err := plan.BuildWith(ctx, cfg, hash, adm, reg, host, opts)
	if err != nil {
		return restore(hintRegistry(err))
	}
	if err := p.Render(e.out); err != nil {
		return restore(err)
	}
	if !yes {
		fmt.Fprint(e.out, "apply these changes? [y/N] ")
		if !confirm(e.in) {
			return restore(nil)
		}
	}
	if err := plan.ApplyWith(ctx, p, cfg, hash, adm, reg, host, opts); err != nil {
		if !errors.As(err, new(*plan.ExecError)) {
			return restore(hintRegistry(err))
		}
		// Changes may already have been made: the objects may match
		// version N, so the file is left as it is.
		fmt.Fprintf(e.errOut, "adhibp.yaml holds version %d; some changes may have been made; run adhibp plan to see what remains\n", id)
		e.adminAction("rollback", reason, "outcome", "partial", "from_version", strconv.FormatInt(id, 10))
		return e.finish("rollback", hintRegistry(err))
	}
	fmt.Fprintf(e.out, "applied %d changes\n", len(p.Changes))
	newID, recErr := e.recordApplied(ctx, reg, applied{kind: "rollback", reason: reason, raw: raw, sha: hash, p: p})
	ver := ""
	if newID > 0 {
		ver = strconv.FormatInt(newID, 10)
	}
	desErr := e.desiredAfterApply(ctx, adm, reg, host, cfg, hash, newID, recErr, opts)
	e.adminAction("rollback", reason, "config_version", ver, "from_version", strconv.FormatInt(id, 10), "config_sha256", hash)
	if recErr == nil && desErr != nil {
		return 1 // reported by desiredAfterApply
	}
	return e.finish("rollback", recErr)
}
