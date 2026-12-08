# adhibp v2 core Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `adhibp`, a Go binary that runs as two Windows services. It keeps shadow groups and PSOs in sync, audits in-scope NT hashes nightly against the full HIBP NTLM set, and enforces with a `grace_days` expiry. It also ships the setup and migration CLI that lets a v1 install be retired.

**Architecture:** One binary with subcommands. Pure packages under `internal/` (config, schedule, hashstore, decision engine) are tested with fakes. AD access sits behind two interfaces: `ad.Directory` (LDAP) and `drsr.Replicator` (MS-DRSR via go-msrpc). Linux CI tests everything except Windows-only adapters, which carry `//go:build windows` and are checked in production against disabled test accounts.

**Tech Stack:** Go (module `go 1.25`); `github.com/oiweiwei/go-msrpc` v1.6.x; `github.com/go-ldap/ldap/v3` (with its Windows SSPI client); `modernc.org/sqlite`; `gopkg.in/yaml.v3`; `golang.org/x/sys/windows` (`svc`, `svc/mgr`, `svc/eventlog`); `github.com/wneessen/go-mail`; `github.com/charmbracelet/bubbletea` (the `init` wizard only).

**Spec:** `docs/superpowers/specs/2026-12-04-adhibp-v2-core-design.md`. Read it before starting any task. Section numbers below (§) refer to it.

## Global Constraints

- The module path is `github.com/litobro/ad-hibp-audit`. The binary is `adhibp`, built from `cmd/adhibp`. The services are `adhibp-sync` and `adhibp-audit`.
- Target: Windows Server 2016 or later, domain-joined. The code must also build and unit-test on Linux; Windows-only files use `//go:build windows`.
- Licence GPLv3. Nothing organization-specific in code, docs, tests, fixtures or defaults. Examples use `corp.contoso.com`.
- NT hashes never reach disk, logs, events, reports or email. They are held in one reused `[16]byte` buffer, zeroed after each lookup.
- gMSA names are 15 characters or fewer. Defaults: `gmsa-hibp-sync` and `gmsa-hibp-aud`.
- gMSA AES key: string-to-key over the UTF-16LE→UTF-8 password, salt `UPPER(realm)+"host"+lower(sam without $)+"."+lower(realm)`, s2kparams `"00001000"`.
- go-msrpc Kerberos config always sets `DisablePAFXFAST: true` and `DCEStyle: true`.
- Paths: config `C:\ProgramData\adhibp\adhibp.yaml`; state `state\state.db` and `state\audit.db`; store `hashes\<version>\{ntlm.bin,index.bin,manifest.json}` with a `hashes\current` pointer file.
- Store format: sorted 16-byte entries; index of 2^20 uint32 offsets (entry index where each 20-bit prefix starts); entries with count 0 are dropped.
- Thresholds:
  - store must hold at least 90% of the previous store's count;
  - `max_removed_per_run` default 50, or 5% of the group if larger;
  - `max_new_per_run` default 200;
  - exceptions last at most 365 days;
  - free space needed for a store update = estimate × 1.10;
  - downloader concurrency default 32.
- Events go to the Application log, source `adhibp`. IDs and severities are exactly as in §8, plus 1103–1107 from §6.4.
- HIBP User-Agent is `adhibp/<version>`.
- Every state-changing CLI action emits 1900 with the caller and reason.
- This phase does no code signing and no release automation.

## Review Focus

1. **A truncated, empty or stale hash store** (download killed or disk full). Expected: the audit refuses it (1300), adds nothing and clears nothing; existing flags stay. Pinned in Task 6 (`TestUpdateKeepsCurrentOnFailure`) and Task 14 (`TestRunRefusesShrunkStore`).
2. **LDAP returns partial results** (a paging cookie lost mid-search, a size limit, a referral) during sync. Expected: no removals for that rule. Pinned in Task 11 (`TestSyncAbortsOnPagingError`).
3. **Schedules around DST changes**, and runs that overrun `audit.window`. Expected: one run per day, never a double replication, overrun marked partial. Pinned in Task 4 (`TestNextRunDSTSpringForward`, `TestNextRunDSTFallBack`) and Task 14 (`TestRunOverrunWindowIsPartial`).
4. **Accounts in several categories at once:** a privileged account with an SPN, a new account with `pwdLastSet=0`, a flagged account that becomes disabled. Expected: §6.4 precedence (report-only wins; never write -1 over 0; disabled closes). Pinned in Task 13 table rows.
5. **The admin edits the config between `plan` and `apply`,** or AD drifts in between. Expected: `apply` refuses and shows the difference. Pinned in Task 16 (`TestApplyRefusesStalePlan`).

---

### Task 0: Module bootstrap and v1 tag

**Files:**
- Create: `go.mod`, `cmd/adhibp/main.go`, `internal/version/version.go`, `.gitignore`
- Test: `cmd/adhibp/main_test.go`

**Interfaces:**
- Produces: `version.Version string`, set by `-ldflags`, default `"dev"`. `main.run(args []string, stdout, stderr io.Writer) int` dispatches subcommands; unknown command → exit 2 with usage.

- [ ] **Step 1:** Tag v1 on the current `main` tip: `git tag -a v1 $(git rev-parse main) -m "v1 PowerShell scripts"`. Push only when the author says so.
- [ ] **Step 2:** Write the failing tests `TestRunUnknownCommand` (exit code 2, stderr contains `usage: adhibp`) and `TestRunVersion` (`adhibp version` prints `version.Version`).
- [ ] **Step 3:** Run `go test ./cmd/...`. Expected: FAIL (no module).
- [ ] **Step 4:** Implement `go mod init github.com/litobro/ad-hibp-audit`, then `run` with a map of subcommand → `func(args []string, out, errOut io.Writer) int`. Use stdlib `flag` per subcommand; no CLI framework.
- [ ] **Step 5:** Run `go test ./... && GOOS=windows go build ./...`. Expected: PASS and the build succeeds.
- [ ] **Step 6:** Commit with message `feat: module bootstrap and adhibp entrypoint`.

### Task 1: gMSA blob parsing and key derivation

**Files:**
- Create: `internal/gmsa/gmsa.go`
- Test: `internal/gmsa/gmsa_test.go`

**Interfaces:**
- Produces:
  - `gmsa.ParseManagedPassword(blob []byte) ([]byte, error)`: current password, UTF-16LE, no NUL.
  - `gmsa.DeriveKeys(pw []byte, sam, realm string) (Keys, error)`, where `type Keys struct{ NT [16]byte; AES256 [32]byte; AES128 [16]byte }`.
  - `(*Keys).Zero()`.

- [ ] **Step 1:** Port the tests from the replication spike's `gmsa_test.go` (kept outside this repo). `TestParseAndNT`: a synthetic blob around `"Password1"`; the NT hash must equal `64f12cddaa88057e06a81b54e73b949b`. Add `TestParseRejects` (table: length < 16, version != 1, offsets out of range, odd length → error) and `TestSaltFormat`: `salt("gmsa-test$","corp.contoso.com") == "CORP.CONTOSO.COMhostgmsa-test.corp.contoso.com"`. Add `TestKeysZero`: after `Zero()` all bytes are 0.
- [ ] **Step 2:** Run `go test ./internal/gmsa/`. Expected: FAIL.
- [ ] **Step 3:** Implement by porting the replication spike's `gmsa.go` (kept outside this repo). Expose the unexported `salt(sam, realm string) string`. Use gokrb5.fork `crypto.GetEtype(18|17).StringToKey(secret, salt, "00001000")`.
- [ ] **Step 4:** Run the tests. Expected: PASS.
- [ ] **Step 5:** Commit with message `feat(gmsa): managed password blob parsing and key derivation`.

### Task 2: LDAP directory interface, fake, and Windows SSPI adapter

**Files:**
- Create: `internal/ad/directory.go` (interface and types), `internal/ad/fake.go` (in-memory fake for tests), `internal/ad/ldap.go` (go-ldap implementation), `internal/ad/bind_windows.go` (SSPI bind), `internal/ad/bind_other.go` (GSSAPI ccache bind for Linux dev)
- Test: `internal/ad/fake_test.go`, `internal/ad/ldap_integration_test.go` (`//go:build integration`)

**Interfaces:**
- Produces:

```go
type GUID [16]byte
type User struct {
    GUID GUID; SAM, DN string; Enabled, PwdNeverExpires bool
    PwdLastSet int64 /* FILETIME, 0 = must change */
    AdminCount bool; HasSPN bool
}
type Directory interface {
    ResolveGUID(ctx context.Context, g GUID) (dn string, err error)      // ErrNotFound if gone
    GUIDOf(ctx context.Context, dn string) (GUID, error)
    SearchUsers(ctx context.Context, baseDN, filter string, enabledOnly bool) ([]User, error) // paged; any paging error → error, never partial
    InChainUsers(ctx context.Context, groupDN string) ([]User, error)    // 1.2.840.113556.1.4.1941
    DirectMembers(ctx context.Context, groupDN string) ([]GUID, error)
    AddMembers(ctx context.Context, groupDN string, users []GUID) error   // batches of 500
    RemoveMembers(ctx context.Context, groupDN string, users []GUID) error
    SetPwdLastSetNow(ctx context.Context, user GUID) error                // writes -1
    ReadUser(ctx context.Context, user GUID) (User, error)
    ReadManagedPassword(ctx context.Context, gmsaSAM string) ([]byte, error)
    PDC(ctx context.Context) (string, error)
    Close() error
}
var ErrNotFound, ErrAccessDenied error
```

- `ad.Open(ctx context.Context, server, realm string) (Directory, error)`: Kerberos bind as the current identity (SSPI on Windows, ccache elsewhere).
- `ad.PickDC(ctx context.Context, realm, prefer string, fallbacks []string) (string, error)`: PDC emulator first when `prefer: pdc`, then the fallbacks in order, returning the first that answers an LDAP rootDSE read (§6.7).
- `ad.NewFake() *Fake`: implements `Directory`. Lets tests set users, groups, OUs and injected errors (`FailSearchAfter(n)`, `DenyPwdLastSet(g)`).

- [ ] **Step 1:** Write `fake_test.go`. `TestFakeSearchPagingErrorReturnsNoUsers`: with `FailSearchAfter(1)`, `SearchUsers` returns `(nil, err)`. `TestFakeInChain`: nested group membership is resolved transitively. `TestFakeDenyPwdLastSet`: `SetPwdLastSetNow` returns `ErrAccessDenied`.
- [ ] **Step 2:** Run `go test ./internal/ad/`. Expected: FAIL.
- [ ] **Step 3:** Implement the types, the fake and the go-ldap adapter. `SearchUsers` uses `SearchWithPaging(500)`, and any error or referral returns `nil, err`. `PwdNeverExpires` is userAccountControl bit `0x10000`; disabled is bit `0x2`. `HasSPN` = `servicePrincipalName` is present. The Windows bind uses go-ldap's SSPI GSSAPI client with no credentials (current logon).
- [ ] **Step 4:** Run the tests. Expected: PASS. Also `GOOS=windows go vet ./internal/ad/`.
- [ ] **Step 5:** Commit with message `feat(ad): directory interface, fake, LDAP adapter`.

### Task 3: gMSA self-read probe (STOP gate)

**Files:**
- Create: `internal/cli/doctor.go`, `docs/testing/production-checks.md`
- Test: `internal/cli/doctor_test.go`

**Interfaces:**
- Consumes: `gmsa.ParseManagedPassword`, `gmsa.DeriveKeys`, and `ad.Directory.ReadManagedPassword`.
- Produces: the `adhibp doctor gmsa-self --gmsa <sam> --realm <realm>` subcommand. Output is `self-read: ok, AES256 32 bytes` or `self-read: FAILED: <err>`, exit 0 or 1. It prints no key material.

- [ ] **Step 1:** Write `TestDoctorGMSASelfOK` and `TestDoctorGMSASelfDenied`, using `ad.Fake` with a synthetic blob, or with `ErrAccessDenied` set. Assert the output strings and exit codes. Assert the output contains no hex longer than 8 characters.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement the subcommand. Write `production-checks.md` check 1, in generic wording:
  - create test gMSA `gmsa-hibp-tst` with `PrincipalsAllowedToRetrieveManagedPassword` = {host computer, `gmsa-hibp-tst$`};
  - install a throwaway service running `adhibp doctor gmsa-self` as that gMSA (`sc.exe create … obj= DOMAIN\gmsa-hibp-tst$`);
  - read its output from the Application log.
- [ ] **Step 4:** Run the tests. Expected: PASS. Cross-build with `GOOS=windows`.
- [ ] **Step 5:** Commit with message `feat(doctor): gmsa self-read probe and production check 1`.
- [ ] **Step 6 (gate, author):** Hand the binary and check 1 to the author. **If self-read fails, stop the plan and report back.** The spec's fallback (§4.2 B) changes Tasks 15 and 17.

### Task 4: Config schema, defaults and validation

**Files:**
- Create: `internal/config/config.go`, `internal/config/validate.go`, `internal/config/testdata/example.yaml` (exactly §7.2)
- Test: `internal/config/config_test.go`

**Interfaces:**
- Produces:
  - `config.Load(path string) (*Config, error)`, which applies defaults and then validates. The `Config` fields mirror §7.2.
  - `(*Config).Domain() *Domain`: the single domain.
  - `(*Domain).ResolvedPolicies() (baseline, rotate PSO)`: rotate copies every baseline field, then applies its own `precedence`, `max_age = grace_days` and `min_age = 0`.
  - `config.Hash(path) (string, error)`: SHA-256 of the file bytes, used by Task 16.

- [ ] **Step 1:** Write tests.
  - `TestLoadExample`: parses, mode `report-only`, `grace_days` 14.
  - `TestRotateInheritsBaseline`: rotate `min_length` 15, `history` 24, `max_age` 14d, `min_age` 0.
  - `TestRejectTwoDomains`.
  - `TestRejectMissingTimezone`.
  - `TestRejectLongGMSA`: a 16-character name is rejected.
  - `TestRejectWindowWithoutAudit`.
  - `TestDefaults`: `max_removed_per_run` 50, `max_new_per_run` 200, `concurrency` 32, `hashes.mode` `full`.
  - `TestRejectUnknownKey`: strict decoding.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement with `yaml.v3` `KnownFields(true)`. Durations accept `15m`, `14d` and `7d` (`d` = 24h). Validation returns all errors joined with `errors.Join`.
- [ ] **Step 4:** Run. Expected: PASS.
- [ ] **Step 5:** Commit with message `feat(config): schema, defaults, validation`.

### Task 5: Schedule, DST and window

**Files:**
- Create: `internal/schedule/schedule.go`
- Test: `internal/schedule/schedule_test.go`

**Interfaces:**
- Produces:
  - `schedule.Daily(hhmm string, loc *time.Location) Spec`, `schedule.Hourly() Spec`.
  - `(Spec).Next(after time.Time) time.Time`.
  - `schedule.Window{Start, End string; Loc *time.Location}` with `(Window).Contains(t time.Time) bool`. It may cross midnight.
  - `(Window).Remaining(t) time.Duration`.

- [ ] **Step 1:** Write tests, using `America/Vancouver`.
  - `TestNextRunDSTSpringForward`: a 02:30 schedule on 2027-03-14 runs at 03:00 local.
  - `TestNextRunDSTFallBack`: a 01:30 schedule on 2027-11-07 runs once (the first occurrence), and the next run is the following day.
  - `TestWindowCrossMidnight`: `22:00-02:00` contains 01:00 and excludes 03:00.
  - `TestHourlyAlignsToTopOfHour`.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement with `time.Date` in `loc`. For a time that doesn't exist, step forward minute by minute to the first valid wall time. For a time that repeats, take the earlier instant.
- [ ] **Step 4:** Run. Expected: PASS.
- [ ] **Step 5:** Commit with message `feat(schedule): daily/hourly specs with DST rules and windows`.

### Task 6: Hash store writer, reader and validation

**Files:**
- Create: `internal/hashstore/writer.go`, `internal/hashstore/reader.go`, `internal/hashstore/manifest.go`, `internal/hashstore/update.go`
- Test: `internal/hashstore/hashstore_test.go`, `internal/hashstore/update_test.go`

**Interfaces:**
- Produces:
  - `hashstore.NewWriter(dir string) (*Writer, error)`.
  - `(*Writer).AddRange(prefix uint32, body io.Reader) error`: parses `SUFFIX:COUNT` lines and drops count 0. It is safe for concurrent calls and buffers out-of-order prefixes.
  - `(*Writer).Finish(src string) (Manifest, error)`: errors unless all 1,048,576 prefixes were added.
  - `hashstore.Open(root string) (*Store, error)`: follows `current`.
  - `(*Store).Contains(h *[16]byte) bool`, `(*Store).Manifest() Manifest`.
  - `hashstore.Validate(cur Manifest, prev *Manifest) error`: count ≥ 90% of prev, files' SHA-256 match, entries sorted (sampled check, plus a full check in tests).
  - `hashstore.Update(ctx context.Context, root string, fetch func(ctx context.Context, w *Writer) error, free func(path string) (uint64, error)) (Manifest, error)`: builds `hashes/<UTC timestamp>/`, flips `current` atomically (write `current.tmp`, then rename), keeps the previous version, deletes older ones. It errors with `ErrNoSpace` when free space < (prev ntlm.bin size, or 30 GiB if there is none) × 1.10.
  - `type Manifest struct{ Version string; Count uint64; SHA256 map[string]string; Source string; Started, Finished time.Time }`.

- [ ] **Step 1:** Write tests.
  - `TestWriterOutOfOrder`: add prefixes in random order, using a test-only constructor `newWriterN(dir, bits=4)` so 16 prefixes stand in for 2^20. Read back; entries are sorted and `Contains` is true for every added hash and false for a neighbour.
  - `TestWriterDropsZeroCount`.
  - `TestFinishMissingPrefix`: error.
  - `TestValidateShrunk`: 89% of prev → error, 90% → ok.
  - `TestValidateCorruptFile`: a flipped byte → SHA-256 error.
  - `TestUpdateKeepsCurrentOnFailure`: fetch fails halfway; `current` still points at the old version and the partial dir is removed.
  - `TestUpdateNoSpace`: returns `ErrNoSpace` and `current` is unchanged.
  - `TestUpdateKeepsOnePrevious`.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement. Buffer each range's sorted entries in memory keyed by prefix, and stream them to `ntlm.bin` in prefix order as soon as the next expected prefix is present. Write `index.bin` as little-endian uint32 entry offsets. The reader mmaps both files (`golang.org/x/exp/mmap` or `os.ReadFile` under 64 MiB in tests) and binary-searches between `index[p]` and `index[p+1]`.
- [ ] **Step 4:** Run. Expected: PASS.
- [ ] **Step 5:** Commit with message `feat(hashstore): sorted NTLM store with index, manifest, safe update`.

### Task 7: HIBP range downloader

**Files:**
- Create: `internal/hibp/fetch.go`
- Test: `internal/hibp/fetch_test.go`

**Interfaces:**
- Consumes: `hashstore.Writer`.
- Produces: `hibp.Fetch(ctx context.Context, w *hashstore.Writer, o Options) error`, where `type Options struct{ BaseURL string; Concurrency int; UserAgent string; Prefixes int /* tests: 16 */; MaxRetries int }`. It honours `Retry-After` on 429/503, backs off exponentially from 1s up to 60s, and sends `?mode=ntlm` and the `User-Agent` header.

- [ ] **Step 1:** Write tests against an `httptest.Server`.
  - `TestFetchAllPrefixes`: 16 prefixes, random delays; the writer receives all of them.
  - `TestFetchRetryAfter`: the first call returns 429 with `Retry-After: 1`, then 200.
  - `TestFetchSendsHeaders`: the UA is `adhibp/test` and the query has `mode=ntlm`.
  - `TestFetchCancel`: context cancel → error, and `Finish` is never called by `Fetch`.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement a worker pool over a prefix channel. Format the prefix as 5 uppercase hex digits.
- [ ] **Step 4:** Run. Expected: PASS.
- [ ] **Step 5:** Commit with message `feat(hibp): concurrent NTLM range downloader`.

### Task 8: State databases

**Files:**
- Create: `internal/state/state.go` (`state.db`), `internal/state/audit.go` (`audit.db`), `internal/state/schema.sql.go`
- Test: `internal/state/state_test.go`

**Interfaces:**
- Produces:
  - `state.OpenState(path) (*StateDB, error)`.
  - `(*StateDB).Register(kind, name string, g ad.GUID, adopted bool) error`.
  - `(*StateDB).Registry() ([]Object, error)`.
  - `(*StateDB).RecordSyncRun(SyncRun) error`.
  - `state.OpenAudit(path string, readOnly bool) (*AuditDB, error)`.
  - `AuditDB` methods:
    - `Flag(f Flag) error`;
    - `Flags() ([]Flag, error)`;
    - `FlagOf(g ad.GUID) (*Flag, error)`;
    - `UpdateFlag(f Flag) error`;
    - `CloseFlag(g ad.GUID, reason string) error`;
    - `Enqueue(g ad.GUID, pwdLastSet int64) error`;
    - `Dequeue(n int) ([]Queued, error)`, oldest `pwdLastSet` first;
    - `Exceptions(now time.Time) ([]Exception, error)`, valid only;
    - `AddException(e Exception) error` (rejects `Expires-Created` > 365 days);
    - `RemoveException(g ad.GUID) error`;
    - `Mode() (Mode, int /*clean runs*/, error)`;
    - `SetMode(m Mode, by, reason string) error`;
    - `RecordRun(clean bool) (cleanRuns int, err error)`: a non-clean run resets the counter.
  - `type Flag struct{ GUID ad.GUID; SAM string; FlaggedAt time.Time; OrigPwdLastSet int64; ExpiresAt time.Time; Offences int; Status string /* flagged|enforce_failed|closed */ }`.
  - `type Mode string` with values `report-only`, `auto` and `enforced`.
- Read-only open uses `?mode=ro`, so writes fail.

- [ ] **Step 1:** Write tests.
  - `TestAuditReadOnlyRejectsWrite`.
  - `TestDequeueOldestFirst`.
  - `TestExceptionMax365`.
  - `TestExpiredExceptionNotReturned`.
  - `TestRecordRunResetsOnUnclean`: clean, clean, unclean → 0.
  - `TestRegistryRoundTrip`.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement with `modernc.org/sqlite`, WAL, and a migrations table (version 1). File ACLs are set by `apply` in Task 16, not here.
- [ ] **Step 4:** Run. Expected: PASS.
- [ ] **Step 5:** Commit with message `feat(state): state.db and audit.db`.

### Task 9: Events and formatters

**Files:**
- Create: `internal/events/events.go`, `internal/events/cef.go`, `internal/events/json.go`, `internal/events/rfc5424.go`
- Test: `internal/events/events_test.go`

**Interfaces:**
- Produces:
  - `type Event struct{ ID int; Time time.Time; Severity int; Name string; Fields map[string]string; Account string }`.
  - ID constants `EvJobStart=1000 … EvEnforceMode=1910`.
  - `events.New(id int, fields map[string]string) Event`: name and severity come from the §8 table, plus 1103–1105 at 5, 1106 at 6 and 1107 at 7.
  - `events.CEF(e Event, version string) string`, `events.JSON(e Event) []byte`.
  - `events.Frame5424(e Event, host, app string, payload []byte) []byte`: octet-counting prefix `"<len> "`.
  - `events.Names` setting: `plain|hashed|none` with a key → `ApplyNames(e Event, mode string, key []byte) Event`. `hashed` is HMAC-SHA256 truncated to 16 hex characters.

- [ ] **Step 1:** Write golden tests.
  - `TestCEFEscaping`: a header with `|` → `\|`; extension values escape `=` and `\`.
  - `TestCEF1100`: matches the line in the spec's example shape: `CEF:0|ad-hibp-audit|adhibp|<v>|1100|Account flagged|5|...`, with `cs3Label=pwdLastSetOriginal`.
  - `TestFrame5424OctetCount`.
  - `TestSeverityTable`: every ID in §8 has the right severity.
  - `TestNamesHashedStable`.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run. Expected: PASS.
- [ ] **Step 5:** Commit with message `feat(events): event model, CEF/JSON/RFC5424 formatters`.

### Task 10: Outputs (syslog, JSONL, email, Event Log)

**Files:**
- Create: `internal/outputs/bus.go`, `internal/outputs/syslog.go`, `internal/outputs/jsonl.go`, `internal/outputs/email.go`, `internal/outputs/eventlog_windows.go`, `internal/outputs/eventlog_other.go`
- Test: `internal/outputs/outputs_test.go`

**Interfaces:**
- Consumes: `events.*`, `config.Outputs`.
- Produces:
  - `outputs.NewBus(cfg config.Outputs, spoolDir string, secrets SecretSource) (*Bus, error)`.
  - `(*Bus).Emit(e events.Event)`: never blocks the caller for more than 1 s; TCP/TLS syslog failures spool to disk and retry.
  - `(*Bus).Digest(now time.Time, d DigestData) error`.
  - `(*Bus).Close() error`.
  - `type SecretSource interface{ SMTPPassword() (string, error) }`.
  - Immediate email for severity ≥ 7.

- [ ] **Step 1:** Write tests.
  - `TestSyslogTCPDelivers`: a local listener receives an octet-framed CEF line.
  - `TestSyslogSpoolsWhenDown`: the listener starts later; the spooled event is delivered.
  - `TestEmailAlertOnSeverity7`: a fake SMTP server captures one message for a 1200 event and none for 1600.
  - `TestDigestNamesFalse`: the digest body contains counts but no account names.
  - `TestJSONLDailyRotation`.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement. SMTP uses `go-mail` with `starttls|tls|none` and auth `none|plain|login`. The Event Log sink uses `svc/eventlog`, source `adhibp`, and maps severity ≥7 to Error, 5–6 to Warning, and the rest to Info.
- [ ] **Step 4:** Run. Expected: PASS. Then run `GOOS=windows go build ./...`.
- [ ] **Step 5:** Commit with message `feat(outputs): syslog, jsonl, email, eventlog`.

### Task 11: Shadow sync engine

**Files:**
- Create: `internal/syncer/syncer.go`
- Test: `internal/syncer/syncer_test.go`

**Interfaces:**
- Consumes: `ad.Directory`, `config.Domain`, `state.StateDB`, `state.AuditDB` (read-only), `outputs.Bus`.
- Produces:
  - `syncer.Run(ctx context.Context, d ad.Directory, dom *config.Domain, reg Registry, ledger FlagReader, bus Emitter, dryRun bool) (Result, error)`;
  - `type Result struct{ PerGroup map[string]GroupResult; Gaps []ad.User; RecheckNeeded bool }`;
  - `type GroupResult struct{ Added, Removed int; Aborted string }`.
- The interfaces `Registry` (GUID lookup), `FlagReader` (`Flags()`) and `Emitter` (`Emit`) are declared in this package, so they can be faked.

- [ ] **Step 1:** Write tests with `ad.Fake`.
  - `TestSyncAddsAndRemoves`.
  - `TestSyncDryRunWritesNothing`: event 1600 with `dry_run=true`.
  - `TestSyncAbortsOnPagingError`: no removals, event 1601.
  - `TestSyncRemovalLimit`: 60 removals with a limit of 50 and a group of 400 → abort; 60 with a group of 2000 (5% = 100) → proceeds.
  - `TestSyncAbortsWhenExcludeOUVanished`: the whole sync aborts.
  - `TestSyncCoverageGaps`: excludes `krbtgt` and built-in accounts.
  - `TestSyncRecheckWhenFlaggedPwdChanged`.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement following §6.1 steps 1–6.
- [ ] **Step 4:** Run. Expected: PASS.
- [ ] **Step 5:** Commit with message `feat(syncer): shadow group sync with safety rails`.

### Task 12: DRSR replicator

**Files:**
- Create: `internal/drsr/replicator.go`, `internal/drsr/fake.go`
- Test: `internal/drsr/fake_test.go`, `internal/drsr/replicator_integration_test.go` (`//go:build integration`)

**Interfaces:**
- Consumes: `gmsa.Keys`.
- Produces:
  - `drsr.Open(ctx context.Context, server, realm, principal string, aes256 [32]byte) (Replicator, error)`;
  - `type Replicator interface{ NTHash(ctx context.Context, g ad.GUID, out *[16]byte) (hasPwd bool, err error); Close() error }`;
  - `drsr.NewFake(map[ad.GUID][16]byte) Replicator`.

- [ ] **Step 1:** Write `TestFakeNTHashWritesIntoBuffer`, `TestFakeNoPassword`, and the integration test `TestReplicateTestAccount`. The integration test reads `ADHIBP_IT_*` env vars, replicates a disabled test account, compares the result with `NT(ADHIBP_IT_KNOWN_PASSWORD)` and prints nothing else.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement by porting the replication spike's `main.go` (kept outside this repo):
  - Kerberos credential `NewFromEncryptionKeyBytes(principal, 18, key)`;
  - krb5 config built in memory, with the realm, the `kdc = server` and AES-only enctypes;
  - `DisablePAFXFAST: true` and `DCEStyle: true`;
  - one `DRSBind` per `Open`;
  - `GetNCChanges` V8 `EXOP_REPL_OBJ` by GUID (no `CrackNames` needed);
  - `DecryptHash` into `out`;
  - zero intermediates.
- [ ] **Step 4:** Run the unit tests. Expected: PASS. Run the integration test later, in production check 2 (Task 19).
- [ ] **Step 5:** Commit with message `feat(drsr): per-object NT hash replication via go-msrpc`.

### Task 13: Audit decision engine (pure)

**Files:**
- Create: `internal/audit/decide.go`
- Test: `internal/audit/decide_test.go`

**Interfaces:**
- Produces:
  - `audit.Decide(in Input) Decision`;
  - `type Input struct{ User ad.User; Privileged, Breached, Excepted, InRotateGroup, RunComplete bool; Flag *state.Flag }`;
  - `type Decision struct{ Action Action; Event int; Reason string }`;
  - `Action` is one of `None`, `Flag`, `FlagNoGrace`, `ReportOnly`, `Repeat`, `Clear`, `Adopt` and `Close`.

- [ ] **Step 1:** Write the table test `TestDecideTable`. It has one case per row of §6.4 and one per "further rule":
  - normal + breached → `Flag` / 1100;
  - privileged + breached → `FlagNoGrace` / 1102;
  - privileged + SPN + breached → `ReportOnly` / 1104 with severity kept;
  - password never expires + breached → `ReportOnly` / 1103;
  - SPN + breached → `ReportOnly` / 1104;
  - excepted + breached → `ReportOnly` / 1105;
  - flagged, pwd not changed, breached → `None`;
  - flagged, pwd changed, breached → `Repeat` / 1106;
  - flagged, pwd changed, clean, complete → `Clear` / 1101;
  - flagged, pwd changed, clean, partial → `None`;
  - in group, no flag, breached → `Adopt` / 1100;
  - in group, no flag, clean, complete → `Clear`;
  - flagged and now disabled → `Close` / 1101 `disabled`;
  - normal with `pwdLastSet=0` + breached → `Flag`, and `Decision.Reason` contains `no-reset`.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement as an ordered rule list. Precedence: close, then report-only, then flagged-state rules, then new flag.
- [ ] **Step 4:** Run. Expected: PASS.
- [ ] **Step 5:** Commit with message `feat(audit): decision table`.

### Task 14: Audit runner (scope, replication, enforcement modes)

**Files:**
- Create: `internal/audit/run.go`, `internal/audit/enforce.go`, `internal/audit/report.go`
- Test: `internal/audit/run_test.go`

**Interfaces:**
- Consumes:
  - `ad.Directory`, `drsr.Replicator`, `hashstore.Store` and `hashstore.Validate`;
  - `state.AuditDB` (read-write) and `audit.Decide`;
  - `outputs.Bus`;
  - `schedule.Window` and `config.Domain`.
- Produces:
  - `audit.Run(ctx context.Context, deps Deps, kind RunKind) (Summary, error)`;
  - `RunKind` is `Nightly` or `Recheck`;
  - `type Summary struct{ Scanned, Breached, Flagged, Cleared, Queued, Errors int; Partial, Clean, BreakerTripped bool }`;
  - `type Deps struct{ Dir ad.Directory; Repl drsr.Replicator; Store *hashstore.Store; PrevManifest *hashstore.Manifest; Ledger *state.AuditDB; Bus Emitter; Dom *config.Domain; Window schedule.Window; Now func() time.Time; RotateGroupDN string; ReportDir string }`.

- [ ] **Step 1:** Write tests with all fakes.
  - `TestRunRefusesShrunkStore`: event 1300; zero flags or clears; existing flags intact.
  - `TestRunReportOnlyNoWrites`: the fake directory shows no writes; the 1100 events carry `mode=report-only`.
  - `TestRunEnforcedFlagWritesResetThenGroup`: order is `SetPwdLastSetNow` then `AddMembers`; the ledger has `OrigPwdLastSet` and `ExpiresAt = now+14d`.
  - `TestRunResetDeniedSkipsGroup`: 1107, status `enforce_failed`, no `AddMembers`.
  - `TestRunPwdLastSetZeroNoReset`.
  - `TestRunPartialNeverClears`: one replication error; a flagged account with a clean hash stays flagged.
  - `TestRunBreaker`: 201 new → 1200, no new flags; clears still applied.
  - `TestRunBacklogWaves`: the first enforced run with 250 breached and `per_day: 100` flags the 100 oldest and queues 150.
  - `TestRunAutoSwitch`: 7 clean runs → mode `enforced`, 1910.
  - `TestRunOverrunWindowIsPartial`.
  - `TestRecheckOnlyChangedFlags`.
  - `TestReportHasNoHashes`: the report file contains no 32-hex substring.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement following §6.3 steps 1–6.
  - Scope is `InChainUsers` over each `audit.scope` group, unioned with every open ledger account.
  - Privileged = `AdminCount` or membership of the §6.4 groups, resolved via `InChainUsers` once per run.
  - Lookups use one `[16]byte` buffer, zeroed after each account.
  - The report goes to `ReportDir/<run_id>.jsonl`.
- [ ] **Step 4:** Run. Expected: PASS.
- [ ] **Step 5:** Commit with message `feat(audit): runner with fail-closed enforcement modes`.

### Task 15: Windows services, scheduler loop, status pipe, secrets

**Files:**
- Create: `internal/service/loop.go` (platform-neutral scheduler loop), `internal/service/sync_windows.go`, `internal/service/audit_windows.go`, `internal/service/pipe_windows.go`, `internal/service/secrets_windows.go`, `internal/service/status.go` (wire types)
- Test: `internal/service/loop_test.go`, `internal/service/status_test.go`

**Interfaces:**
- Consumes: Tasks 4–14.
- Produces:
  - `service.Loop(ctx context.Context, clock Clock, jobs []Job)`, where `type Job struct{ Name string; Spec schedule.Spec; Window *schedule.Window; Run func(context.Context) error }`. Catch-up happens only inside the window; otherwise it emits 1302. It sends a heartbeat (1700) hourly. The sync service's jobs are `sync` (hourly), `hashes` (daily), `start-audit` (daily, audit time) and `digest` (daily, per `outputs.email.digest`). Each run picks its DC once via `ad.PickDC`.
  - `adhibp service sync|audit`: the SCM entrypoints. The audit entrypoint ignores its start args (§5.2), decides `Nightly` vs `Recheck` from the window and the ledger, and stops after one run.
  - Pipe `\\.\pipe\adhibp`. The protocol is JSON lines `{op: status|user|secret-set, ...}`. The SDDL allows Administrators plus a configured help-desk group to read, and only Administrators to `secret-set`.
  - Secrets: DPAPI `CryptProtectData` under the sync gMSA's own profile, stored in `state\smtp.secret`.

- [ ] **Step 1:** Write tests.
  - `TestLoopRunsDueJobs` (fake clock).
  - `TestLoopCatchUpOnlyInWindow`: a start at 06:00 with window 01:00–05:00 → no run, 1302.
  - `TestLoopHeartbeatHourly`.
  - `TestStatusRoundTrip`: encode and decode the status wire types.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement. The Windows files use `golang.org/x/sys/windows/svc`. The audit service, before replicating, calls `ReadManagedPassword(self)` → `gmsa.DeriveKeys` → `drsr.Open`, and zeroes the keys after `Open`.
- [ ] **Step 4:** Run `go test ./internal/service/` and `GOOS=windows go build ./...`. Expected: PASS and the build succeeds.
- [ ] **Step 5:** Commit with message `feat(service): scheduler loop, Windows services, status pipe, DPAPI secrets`.

### Task 16: Plan, apply, emit-ps1, uninstall plan

**Files:**
- Create: `internal/plan/model.go` (desired state from config), `internal/plan/diff.go`, `internal/plan/apply.go`, `internal/plan/ps1.go`, `internal/plan/host_windows.go` (services, folders, ACLs, user rights, GPO right check), `internal/plan/host_other.go`
- Test: `internal/plan/plan_test.go`, `internal/plan/testdata/*.golden`

**Interfaces:**
- Consumes: `config`, `ad.Directory`, `state.StateDB`.
- Produces:
  - `plan.Build(ctx context.Context, cfg *config.Config, cfgHash string, d ad.Directory, reg Registry, host Host) (*Plan, error)`;
  - `type Plan struct{ CfgHash, ADFingerprint string; Changes []Change; Warnings []string }`;
  - `type Change struct{ Kind, Target, Detail string; NeedsDA bool }`;
  - `(*Plan).WriteFile(path) error`, `plan.ReadFile(path) (*Plan, error)`;
  - `plan.Apply(ctx, p *Plan, cfgHash string, d ad.Directory, reg Registry, host Host) error`: refuses with `ErrStalePlan` if `cfgHash` or a freshly computed `ADFingerprint` differs;
  - `plan.EmitPS1(p *Plan, w io.Writer) error`: idempotent;
  - `plan.Uninstall(reg Registry) []Change`: reverse order.
- Changes cover §5.1 and §5.2:
  - the KDS root key check, which warns if it is under 10h old;
  - the 2 gMSAs with retrievers (audit: host + self);
  - shadow and rotate groups;
  - PSOs (rotate copies baseline, `max_age = grace_days`, `min_age 0`, precedence unique);
  - replication ACEs on the domain head;
  - `member` ACEs;
  - the inherited `pwdLastSet` ACE on scope members' parent OUs;
  - services with SDDL (sync gets start and query on audit);
  - "Log on as a service", with a warning if a GPO defines it;
  - `ProgramData` folders and ACLs (`audit.db`: audit gMSA and Administrators write, sync read);
  - the Event Log source.
- Warnings: scope members the `pwdLastSet` ACE can't reach; the host running other services.

- [ ] **Step 1:** Write tests with `ad.Fake` and a fake `Host`.
  - `TestPlanFromScratchGolden`: matches `testdata/scratch.golden`.
  - `TestPlanAdoptsExisting`: existing groups and PSOs registered as adopted → only diffs listed, for example `PSO-Rotate msDS-MaximumPasswordAge 15d → 14d`.
  - `TestPlanRejectsPrecedenceTie`.
  - `TestPlanWarnsUnreachablePwdLastSet`.
  - `TestApplyRefusesStalePlan`: config bytes changed → `ErrStalePlan`; AD change → `ErrStalePlan`.
  - `TestEmitPS1Idempotent`: the script guards each creation with an existence check (string assertions on `Get-ADGroup` guards).
  - `TestUninstallReverseOrder`.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement. `ADFingerprint` = SHA-256 over the sorted `whenChanged` of every registry object plus the domain head's nTSecurityDescriptor hash. The PSO `max_age` is written as negative 100ns ticks.
- [ ] **Step 4:** Run. Expected: PASS.
- [ ] **Step 5:** Commit with message `feat(plan): desired-state plan, apply with stale guard, ps1 export`.

### Task 17: import-v1

**Files:**
- Create: `internal/importv1/importv1.go`
- Test: `internal/importv1/importv1_test.go`, `internal/importv1/testdata/tasks.xml` (generic contoso v1 tasks: one shadow task with three `ShadowUsers.ps1` actions, the unshadow task and the audit task)

**Interfaces:**
- Consumes: `config` types and `ad.Directory` (GUID resolution).
- Produces:
  - `importv1.FromTaskXML(r io.Reader) (*V1, error)`;
  - `importv1.ToConfig(ctx, v *V1, d ad.Directory, host string) (*config.Config, []Adopt, []string /*tasks to disable*/, error)`;
  - `type Adopt struct{ Kind, Name string; GUID ad.GUID }`.
- The PSO is resolved from the audit task's `-group` via `msDS-PSOApplied`. The baseline PSO is resolved from the shadow group the same way.

- [ ] **Step 1:** Write tests.
  - `TestParseShadowActions`: 3 include OUs; the filter `enabled -eq $true` maps to `enabled_only: true`.
  - `TestParseAuditArgs`: the group, the targetUserGroup → `audit.scope`, the server → `dc.fallbacks`.
  - `TestToConfigAdoptsByGUID`.
  - `TestToConfigReportOnly`: mode is `report-only`.
  - `TestTasksToDisableListed`.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement. Parse `-Argument` strings with a small PowerShell-argument tokenizer that handles single and double quotes.
- [ ] **Step 4:** Run. Expected: PASS.
- [ ] **Step 5:** Commit with message `feat(importv1): migrate v1 scheduled tasks to config with adoption`.

### Task 18: CLI commands

**Files:**
- Create: `internal/cli/*.go`, one file per command (`init.go`, `plan.go`, `apply.go`, `importv1.go`, `status.go`, `enforce.go`, `exception.go`, `unflag.go`, `run.go`, `secrets.go`, `test.go`, `uninstall.go`); `internal/cli/wizard/` (Bubble Tea)
- Modify: `cmd/adhibp/main.go` (register commands)
- Test: `internal/cli/cli_test.go`

**Interfaces:**
- Consumes: everything above.
- Produces: the commands in §7.1. Every state-changing command emits 1900 with `caller` (current Windows identity, or `$USER` off-Windows) and `-m` as the reason. `exception add` requires `--owner`, `--reason` and `--expires`. `run audit` outside the window requires `--outside-window -m`.

- [ ] **Step 1:** Write tests.
  - `TestExceptionRequiresFields`.
  - `TestExceptionRejectsOver365`.
  - `TestRunAuditOutsideWindowRequiresReason`.
  - `TestEnforceOnEmits1910And1900`.
  - `TestUnflagEmits1101`.
  - `TestInitUnattendedWritesReportOnly`: flags only, no TUI; the written config loads via `config.Load` and has mode `report-only`, `hashes.mode` `full` and `grace_days` 14.
  - `TestInitWarnsKDSYoung`.
  - `TestInitWarnsEntraConnect`: fake directory with an `MSOL_*` or `Sync_*` account.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement. The wizard is a thin Bubble Tea front end over the same option struct the flags fill, so both paths share tests.
- [ ] **Step 4:** Run `go test ./... && GOOS=windows go build -o adhibp.exe ./cmd/adhibp`. Expected: PASS and the build succeeds.
- [ ] **Step 5:** Commit with message `feat(cli): core commands and init wizard`.

### Task 19: Production checks, README, legacy note

**Files:**
- Modify: `docs/testing/production-checks.md` (checks 2–6), `README.md` (rewrite for v2, generic), `powershell/README.md` (create: "v1, see tag v1")
- Test: none beyond the checks themselves. Each check records its date, the result and any alert IDs in the vault, not the repo.

- [ ] **Step 1:** Write the checks, in generic wording. Every check announces itself to the SOC before any replication, uses disabled test accounts only, and runs with enforcement `report-only` unless stated.
  - **Check 2:** `go test -tags integration ./internal/drsr/` as the test gMSA on the host. It matches `NT(known)`.
  - **Check 3:** `init` → `plan` → `apply` with test names (`gmsa-hibp-tst*`, `PSO-Test-*`, a test OU). Review the plan, then `uninstall --plan` and remove.
  - **Check 4:** `import-v1` against the live v1 tasks, then `plan`. Only expected differences are shown.
  - **Check 5:** grace period. Put one **enabled** dedicated test user in the test scope with a breached password. Use enforcement `enforced` scoped to the test OU only. Confirm the Windows prompt appears and that `msDS-UserPasswordExpiryTimeComputed` = flag time + `grace_days`.
  - **Check 6:** a full report-only audit beside v1's DSInternals run on the same night. The flagged sets match exactly.
  - **Cutover:** 7 nights side by side, then disable the v1 tasks listed by `import-v1`, then `enforce on`.
- [ ] **Step 2:** Rewrite the README. Cover:
  - what it does;
  - the tier-0 host warning;
  - rights created (from §5.1);
  - the honest memory limitations (§9);
  - DSInternals as an optional cross-check;
  - quick start (`init` / `plan` / `apply`);
  - the Windows "prompt user to change password before expiration" GPO recommendation (≥ `grace_days`);
  - Entra hybrid caveat.
- [ ] **Step 3:** Run `go test ./... && go vet ./... && GOOS=windows go build ./...`. Expected: all pass.
- [ ] **Step 4:** Commit with message `docs: v2 README, production checks, v1 legacy note`.
