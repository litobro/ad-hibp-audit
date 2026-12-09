package outputs

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/wneessen/go-mail"

	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/events"
)

const defaultAlertSeverity = 7

// DigestData is the content of the daily digest email.
type DigestData struct {
	// Counts is the number of events per event ID since the last digest.
	Counts map[int]int
	// Accounts lists account names per event ID (1100, 1102, 1103). Ignored
	// unless outputs.email.names is true and account_names is plain.
	Accounts map[int][]string
	// StoreAge is the age of the current hash store.
	StoreAge time.Duration
	// NightlyAge is the time since the last completed nightly audit; zero
	// means none is recorded.
	NightlyAge time.Duration
	// NextRuns maps a job name to its next scheduled run.
	NextRuns map[string]time.Time
	// Drift are the drift lines (open findings, desired.json problems),
	// printed as given after the other sections; empty prints nothing.
	Drift []string
}

// digestAccountIDs are the events whose account lists appear in the digest.
var digestAccountIDs = []int{events.EvFlagged, events.EvPrivilegedFlag, events.EvReportNoExpire}

type emailSink struct {
	cfg     config.Email
	mode    string
	names   bool
	alerts  int
	secrets SecretSource
	host    string
	port    int
	roots   *x509.CertPool // system roots plus outputs.email.ca_file; nil: system roots
	timeout time.Duration
	ctx     context.Context
}

func newEmailSink(c config.Email, mode string, secrets SecretSource, o options) (*emailSink, error) {
	host, ps, err := net.SplitHostPort(c.SMTP)
	if err != nil {
		return nil, fmt.Errorf("outputs.email.smtp %q: want host:port", c.SMTP)
	}
	port, err := strconv.Atoi(ps)
	if err != nil {
		return nil, fmt.Errorf("outputs.email.smtp %q: bad port", c.SMTP)
	}
	switch c.TLS {
	case "", "starttls", "tls", "none":
	default:
		return nil, fmt.Errorf("outputs.email.tls: unsupported %q", c.TLS)
	}
	switch c.Auth {
	case "", "none":
	case "plain", "login":
		if secrets == nil {
			return nil, fmt.Errorf("outputs.email.auth %s needs a SecretSource", c.Auth)
		}
	default:
		return nil, fmt.Errorf("outputs.email.auth: unsupported %q", c.Auth)
	}
	var roots *x509.CertPool
	if c.CAFile != "" {
		pem, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, fmt.Errorf("outputs.email.ca_file: %w", err)
		}
		roots, err = x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("outputs.email.ca_file %s: no PEM certificates found", c.CAFile)
		}
	}
	a := int(c.Alerts)
	if a == 0 {
		a = defaultAlertSeverity
	}
	return &emailSink{cfg: c, mode: mode, names: c.Names, alerts: a, secrets: secrets,
		host: host, port: port, roots: roots, timeout: 30 * time.Second, ctx: o.ctx}, nil
}

func (s *emailSink) client() (*mail.Client, error) {
	opts := []mail.Option{mail.WithPort(s.port), mail.WithTimeout(s.timeout)}
	switch s.cfg.TLS {
	case "tls":
		opts = append(opts, mail.WithSSL())
	case "none":
		opts = append(opts, mail.WithTLSPolicy(mail.NoTLS))
	default:
		opts = append(opts, mail.WithTLSPolicy(mail.TLSMandatory))
	}
	if s.roots != nil {
		opts = append(opts, mail.WithTLSConfig(&tls.Config{ServerName: s.host, MinVersion: tls.VersionTLS12, RootCAs: s.roots}))
	}
	switch s.cfg.Auth {
	case "plain", "login":
		pw, err := s.secrets.SMTPPassword()
		if err != nil {
			return nil, fmt.Errorf("smtp password: %w", err)
		}
		t := mail.SMTPAuthPlain
		if s.cfg.Auth == "login" {
			t = mail.SMTPAuthLogin
		}
		// outputs.email.username, defaulting to the From address.
		opts = append(opts, mail.WithSMTPAuth(t), mail.WithUsername(s.cfg.SMTPUsername()), mail.WithPassword(pw))
	}
	return mail.NewClient(s.host, opts...)
}

func (s *emailSink) deliver(subject, body string) error {
	m := mail.NewMsg()
	if err := m.From(s.cfg.From); err != nil {
		return err
	}
	if err := m.To(s.cfg.AdminTo...); err != nil {
		return err
	}
	m.Subject(subject)
	m.SetBodyString(mail.TypeTextPlain, body)
	c, err := s.client()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(s.ctx, s.timeout)
	defer cancel()
	// go-mail does not always abort a blocked read when ctx is cancelled, so
	// wait on the result and abandon the send (it ends at its own timeout).
	res := make(chan error, 1)
	go func() { res <- c.DialAndSendWithContext(ctx, m) }()
	select {
	case err := <-res:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Write sends an immediate alert for severity at or above the threshold.
func (s *emailSink) Write(e events.Event) {
	if e.Severity < s.alerts {
		return
	}
	if !s.names {
		e = events.ApplyNames(e, "none", nil)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "adhibp event %d: %s\nSeverity: %d\nTime: %s\n", e.ID, e.Name, e.Severity, e.Time.UTC().Format(time.RFC3339))
	if e.Account != "" {
		fmt.Fprintf(&b, "Account: %s\n", e.Account)
	}
	keys := make([]string, 0, len(e.Fields))
	for k := range e.Fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&b, "%s: %s\n", k, e.Fields[k])
	}
	_ = s.deliver(fmt.Sprintf("[adhibp] %s (%d)", e.Name, e.ID), b.String())
}

func (s *emailSink) Close() error { return nil }

func (s *emailSink) digest(now time.Time, d DigestData) error {
	return s.deliver("[adhibp] Daily digest "+now.UTC().Format("2006-01-02"), s.digestBody(now, d))
}

func (s *emailSink) digestBody(now time.Time, d DigestData) string {
	var b strings.Builder
	fmt.Fprintf(&b, "adhibp daily digest for %s\n\nEvent counts\n", now.UTC().Format("2006-01-02"))
	ids := make([]int, 0, len(d.Counts))
	for id := range d.Counts {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	if len(ids) == 0 {
		b.WriteString("  (none)\n")
	}
	for _, id := range ids {
		name := ""
		if ev, err := events.New(id, nil); err == nil {
			name = " " + ev.Name
		}
		fmt.Fprintf(&b, "  %d%s: %d\n", id, name, d.Counts[id])
	}
	if s.names && s.mode == "plain" {
		for _, id := range digestAccountIDs {
			accts := d.Accounts[id]
			if len(accts) == 0 {
				continue
			}
			ev, _ := events.New(id, nil)
			fmt.Fprintf(&b, "\n%d %s\n", id, ev.Name)
			sorted := append([]string(nil), accts...)
			sort.Strings(sorted)
			for _, a := range sorted {
				fmt.Fprintf(&b, "  %s\n", a)
			}
		}
	}
	fmt.Fprintf(&b, "\nHash store age: %s\n", d.StoreAge.Round(time.Hour))
	if d.NightlyAge > 0 {
		fmt.Fprintf(&b, "Last nightly audit: %dh ago\n", int(d.NightlyAge.Round(time.Hour)/time.Hour))
	} else {
		b.WriteString("Last nightly audit: none recorded\n")
	}
	if len(d.NextRuns) > 0 {
		b.WriteString("\nUpcoming runs\n")
		jobs := make([]string, 0, len(d.NextRuns))
		for j := range d.NextRuns {
			jobs = append(jobs, j)
		}
		sort.Strings(jobs)
		for _, j := range jobs {
			fmt.Fprintf(&b, "  %s: %s\n", j, d.NextRuns[j].UTC().Format(time.RFC3339))
		}
	}
	if len(d.Drift) > 0 {
		b.WriteString("\n")
		for _, l := range d.Drift {
			b.WriteString(l + "\n")
		}
	}
	return b.String()
}
