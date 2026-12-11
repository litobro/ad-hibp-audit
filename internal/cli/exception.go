package cli

import (
	"context"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

var dateRE = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

// parseExpiry reads --expires: a date (YYYY-MM-DD, valid through the end of
// that day, UTC) or a duration such as 90d. Anything more than 365 days out is
// refused.
func parseExpiry(s string, now time.Time) (time.Time, error) {
	s = strings.TrimSpace(s)
	limit := now.Add(state.MaxExceptionDuration)
	var exp time.Time
	if dateRE.MatchString(s) {
		d, err := time.Parse("2006-01-02", s)
		if err != nil {
			return time.Time{}, fmt.Errorf("--expires %q: %v", s, err)
		}
		exp = d.Add(24*time.Hour - time.Second)
		if exp.After(limit) && d.Sub(now.Truncate(24*time.Hour)) <= state.MaxExceptionDuration {
			exp = limit // the last permitted day: clamp to the limit
		}
	} else {
		d, err := config.ParseDuration(s)
		if err != nil {
			return time.Time{}, fmt.Errorf("--expires %q: want a date (YYYY-MM-DD) or a duration such as 90d", s)
		}
		exp = now.Add(d)
	}
	if !exp.After(now) {
		return time.Time{}, fmt.Errorf("--expires %q is not in the future", s)
	}
	if exp.After(limit) {
		return time.Time{}, fmt.Errorf("--expires %q is more than 365 days away: an exception lasts 365 days at most", s)
	}
	return exp, nil
}

// Exception runs `adhibp exception add|extend|list|remove`.
func Exception(args []string, out, errOut io.Writer) int {
	return runException(args, defaultEnv(out, errOut))
}

func runException(args []string, e *env) int {
	if len(args) == 0 {
		return e.finish("exception", usagef("usage: adhibp exception add <user> --owner <who> --reason <why> --expires <date|90d> | extend <user> --expires <date|90d> -m <reason> | list | remove <user> -m <reason>"))
	}
	sub := args[0]
	var c common
	var owner, why, expires string
	fs := e.newFlags("exception " + sub)
	c.add(fs, sub == "remove" || sub == "extend")
	if sub == "add" {
		fs.StringVar(&owner, "owner", "", "who owns the risk (required)")
		fs.StringVar(&why, "reason", "", "why the account is exempt; recorded in the admin-action event (required)")
	}
	if sub == "add" || sub == "extend" {
		fs.StringVar(&expires, "expires", "", "end date (YYYY-MM-DD) or duration (90d); 365 days at most (required)")
	}
	pos, err := parse(fs, args[1:])
	if err != nil {
		return 2
	}
	ctx := context.Background()
	switch sub {
	case "add":
		if len(pos) != 1 {
			return e.finish("exception", usagef("usage: adhibp exception add <user> --owner <who> --reason <why> --expires <date|90d>"))
		}
		var missing []string
		for n, v := range map[string]string{"--owner": owner, "--reason": why, "--expires": expires} {
			if strings.TrimSpace(v) == "" {
				missing = append(missing, n)
			}
		}
		if len(missing) > 0 {
			return e.finish("exception", usagef("%s required", strings.Join(sortStrings(missing), ", ")))
		}
		if _, err := needReason(why); err != nil {
			return e.finish("exception", err)
		}
		now := e.now()
		exp, err := parseExpiry(expires, now)
		if err != nil {
			return e.finish("exception", err)
		}
		g, err := e.userGUID(ctx, &c, pos[0])
		if err != nil {
			return e.finish("exception", err)
		}
		db, err := c.openLedger(false)
		if err != nil {
			return e.finish("exception", err)
		}
		defer db.Close()
		if err := db.AddException(state.Exception{GUID: g, Owner: strings.TrimSpace(owner), Reason: strings.TrimSpace(why), Created: now, Expires: exp}); err != nil {
			return e.finish("exception", err)
		}
		e.adminAction("exception_add", strings.TrimSpace(why), "user", pos[0])
		fmt.Fprintf(e.out, "exception for %s until %s (owner %s)\n", pos[0], exp.Format(time.RFC3339), owner)
	case "extend":
		const use = "usage: adhibp exception extend <user> --expires <date|90d> -m <reason>"
		if len(pos) != 1 {
			return e.finish("exception", usagef("%s", use))
		}
		if strings.TrimSpace(expires) == "" {
			return e.finish("exception", usagef("--expires required\n%s", use))
		}
		reason, err := needReason(c.reason)
		if err != nil {
			return e.finish("exception", err)
		}
		now := e.now()
		exp, err := parseExpiry(expires, now)
		if err != nil {
			return e.finish("exception", err)
		}
		g, err := e.userGUID(ctx, &c, pos[0])
		if err != nil {
			return e.finish("exception", err)
		}
		db, err := c.openLedger(false)
		if err != nil {
			return e.finish("exception", err)
		}
		defer db.Close()
		xs, err := db.Exceptions(now)
		if err != nil {
			return e.finish("exception", err)
		}
		var cur *state.Exception
		for i := range xs {
			if xs[i].GUID == g {
				cur = &xs[i]
			}
		}
		if cur == nil {
			return e.finish("exception", fmt.Errorf("no exception for %s", pos[0]))
		}
		// The owner and the reason stay; the span restarts now, so the
		// 365-day limit counts from the extension.
		if err := db.AddException(state.Exception{GUID: g, Owner: cur.Owner, Reason: cur.Reason, Created: now, Expires: exp}); err != nil {
			return e.finish("exception", err)
		}
		e.adminAction("exception_extend", reason, "user", pos[0], "expires", exp.UTC().Format(time.RFC3339))
		fmt.Fprintf(e.out, "exception for %s extended until %s (owner %s)\n", pos[0], exp.Format(time.RFC3339), cur.Owner)
	case "list":
		db, err := c.openLedger(true)
		if err != nil {
			return e.finish("exception", err)
		}
		defer db.Close()
		xs, err := db.Exceptions(e.now())
		if err != nil {
			return e.finish("exception", err)
		}
		names := e.guidNames(ctx, &c)
		for _, x := range xs {
			who := x.GUID.String()
			if n := names(x.GUID); n != "" {
				who = n
			}
			fmt.Fprintf(e.out, "%s\towner %s\texpires %s\t%s\n", who, x.Owner, x.Expires.Format(time.RFC3339), x.Reason)
		}
		if len(xs) == 0 {
			fmt.Fprintln(e.out, "no exceptions")
		}
	case "remove":
		if len(pos) != 1 {
			return e.finish("exception", usagef("usage: adhibp exception remove <user> -m <reason>"))
		}
		reason, err := needReason(c.reason)
		if err != nil {
			return e.finish("exception", err)
		}
		g, err := e.userGUID(ctx, &c, pos[0])
		if err != nil {
			return e.finish("exception", err)
		}
		db, err := c.openLedger(false)
		if err != nil {
			return e.finish("exception", err)
		}
		defer db.Close()
		if err := db.RemoveException(g); err != nil {
			return e.finish("exception", err)
		}
		e.adminAction("exception_remove", reason, "user", pos[0])
		fmt.Fprintf(e.out, "exception for %s removed\n", pos[0])
	default:
		return e.finish("exception", usagef("unknown subcommand %q (add, extend, list or remove)", sub))
	}
	return 0
}

func sortStrings(s []string) []string {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
	return s
}

// userGUID finds a user's objectGUID through the directory.
func (e *env) userGUID(ctx context.Context, c *common, sam string) (ad.GUID, error) {
	cfg, _, _, err := c.loadConfig()
	if err != nil {
		return ad.GUID{}, err
	}
	adm, err := e.connect(ctx, cfg)
	if err != nil {
		return ad.GUID{}, err
	}
	defer adm.Close()
	u, err := findUser(ctx, adm, sam)
	if err != nil {
		return ad.GUID{}, err
	}
	return u.GUID, nil
}

// guidNames returns a best-effort GUID-to-DN lookup; it returns "" for
// anything it cannot resolve (no config, no directory).
func (e *env) guidNames(ctx context.Context, c *common) func(ad.GUID) string {
	none := func(ad.GUID) string { return "" }
	cfg, _, _, err := c.loadConfig()
	if err != nil {
		return none
	}
	adm, err := e.connect(ctx, cfg)
	if err != nil {
		return none
	}
	return func(g ad.GUID) string {
		dn, err := adm.ResolveGUID(ctx, g)
		if err != nil {
			return ""
		}
		return dn
	}
}
