# adhibp v2 core: design

Status: draft for approval · 2026-12-04 · project 1 of 4

## 1. Intent

`adhibp` replaces the v1 PowerShell scripts in this repository with one Go binary that runs as Windows services. It keeps Active Directory accounts under a baseline password policy (a PSO applied through shadow groups). Every night it checks their NT hashes against the full Have I Been Pwned (HIBP) NTLM set. Accounts with breached passwords get a fixed grace period, then their password expires, using the normal Windows expiry prompt.

Why it exists:

- v1 works, but every AD object, right and scheduled task is built by hand.
- Scope is one task action per OU, so a wrong OU path silently leaves whole populations out.
- Sync only ever adds members.
- Failures are silent. A stale hash file went unnoticed for over two years.
- Putting an account in the short-expiry group expires an old password immediately, with no warning.

Success has two parts:

1. The author's organization retires its v1 scheduled tasks and runs `adhibp`.
2. The author can safely recommend it to other organizations. A competent AD admin who isn't the author can install it, understand what it will do before it does it, and trust it not to do damage when something goes wrong.

This document covers **project 1 (core)**, which is enough for both. The later projects are listed in section 12.

## 2. Goals, non-goals, anti-goals

**Goals**

- Setup in one sitting: `init` writes a config, `plan` shows every change, `apply` makes them. There are no hand-built AD objects.
- Scope is declared once, as OU subtrees with exclusions. The tool reports enabled users that no rule covers.
- Sync both adds and removes members, with limits that stop it from doing mass damage.
- Nightly audit of the in-scope accounts against the full HIBP NTLM set, downloaded locally.
- Breached accounts get exactly `grace_days` before expiry. Users see the standard Windows prompt, and the tool sends them no email.
- Fail closed: a partial or suspicious run never removes enforcement, and never mass-enforces.
- Every run produces Windows Event Log, syslog (CEF or JSON) and admin email output, plus a `status` view.
- A migration path from v1 that adopts the existing groups and PSOs.
- Nothing organization-specific in code, docs, defaults or examples.

**Non-goals (core)**

- Blocking passwords at change time; that is a password filter's job.
- Staged or dated policy changes, config history and rollback, drift handling (project 2).
- Hardening recommendations beyond the few checks listed here (project 3).
- User email, smaller hash-store modes, generic import lists, XOAUTH2 SMTP (project 4).
- More than one domain. The config is shaped for it, but only one entry is accepted.
- A web UI. Linux support.

**Anti-goals.** Any of these makes the tool a failure even if it otherwise works:

- It mass-expires passwords because of bad input: an empty or truncated hash store, a partial LDAP result, or a parsing bug.
- It silently stops enforcing, and nobody finds out.
- NT hashes are written to disk, logs, events or email.
- Code that doesn't need hash access can obtain the keys that allow replication.
- Daily operation requires Domain Admin.
- It surprises the admin: any AD change that `plan` didn't show.

## 3. Constraints and verified facts

- **Language and form.** Go, one static binary, Windows Server 2016 or later, domain-joined host. GPLv3. The Go module lives at the repo root. The v1 scripts stay in `powershell/` until core ships; tag `v1` before the first v2 commit lands on `main`.
- **Expiry is computed.** AD sets expiry as `pwdLastSet` + the effective PSO max age. This was verified on a live domain on 2026-12-04: adding an account to a 15-day PSO group expired every password older than 15 days immediately.
- **`pwdLastSet` can only be written as `0` (must change) or `-1` (now).** A past value can't be restored. A lone `-1` on a password that is not expired is ignored, so restarting the password clock takes `0` and then `-1`, and domain controllers refuse both writes unless the caller also holds *Reset Password* on the user.
- **Hashes can be replicated in pure Go.** A spike on 2026-12-04 proved it, with a throwaway in `~/projects/adhibp-spike`, outside this repo. The steps were:
  - read the gMSA's `msDS-ManagedPassword` blob (MS-ADTS 2.2.19);
  - derive its AES256 key: string-to-key over the UTF-16→UTF-8 password, salt `UPPER(realm) + "host" + lower(sam without $) + "." + lower(realm)`, 4096 iterations;
  - Kerberos via `github.com/oiweiwei/go-msrpc` with **`DisablePAFXFAST: true`** (without it, the gokrb5 fork rejects Windows KDC AS-REPs);
  - `DRSBind` → `CrackNames` → `GetNCChanges` with `EXOP_REPL_OBJ` for one object → `drsuapi.DecryptHash`.

  An HIBP match on the result proved the decryption was correct.
- **The HIBP range API** (`/range/{5hex}?mode=ntlm`) needs no key and has no documented rate limit or ETag support, so plan for a full pull. That is 1,048,576 ranges. The full set is roughly 1.75 billion hashes (~28 GB at 16 bytes each); that number is unconfirmed.
- **A new KDS root key** takes about 10 hours to become usable.
- **PSO semantics.** PSO tie-break is precedence, then lowest objectGUID. A PSO linked directly to a user beats every group PSO. PSOs don't merge.
- **gMSA names** are 15 characters or fewer.

## 4. Approaches considered

### 4.1 How the tool runs

| | Approach | Verdict |
|---|---|---|
| A | Scheduled tasks, as v1 | Rejected: per-OU actions, no catch-up, no live status, no heartbeat. |
| B | One Windows service | Rejected: one identity for everything. |
| **C** | **Two services from one binary, each under its own gMSA** | **Chosen.** |

### 4.2 How the audit service gets replication credentials

| | Approach | Verdict |
|---|---|---|
| **A** | **Each service runs as its own gMSA. The audit gMSA is the only principal (besides the host computer, which Windows needs to log the service on) allowed to read its managed password. The service reads its own blob over LDAP with Windows sign-in, and derives its Kerberos key in memory.** | **Chosen.** The sync service can't get the audit keys, so no code outside the audit service can obtain replication keys. |
| B | One SYSTEM service reads every gMSA blob | Fallback only, if a gMSA can't read its own password. |
| C | Virtual service accounts | Rejected: they authenticate on the network as the computer account, so they offer no separation from B. |

The first build task verifies that a gMSA listed in its own `PrincipalsAllowedToRetrieveManagedPassword`, alongside the host computer, can read the blob while running as itself. If it can't, stop and report back before switching to B.

### 4.3 Hash replication

| | Approach | Verdict |
|---|---|---|
| **A** | **Go MS-DRSR (go-msrpc)** | **Chosen.** Spike passed. |
| B | Shell out to DSInternals `Get-ADReplAccount` | Fallback only (decision 9), if Go fails at scale. |

### 4.4 Grace period

| | Approach | Verdict |
|---|---|---|
| A | Add to the short-expiry group immediately | Rejected: expires old passwords with no warning. |
| B | Tool-owned countdown, then add to group at the deadline | Rejected: the user gets no Windows warning, and the design would depend on email. |
| **C** | **On flag: record the original `pwdLastSet`, restart the password clock (write `pwdLastSet = 0`, then `-1`), add to the short-expiry group whose max age = `grace_days`, min age 0** | **Chosen.** The Windows prompt warns users, and expiry lands exactly `grace_days` later. If the `-1` fails the password is left expired; section 6.4 says how that is handled. |

## 5. Architecture

```
                    ┌──────────────── tier-0 host ────────────────┐
 HIBP range API ──▶ │ adhibp-sync  (gMSA: sync)                    │
                    │   scheduler · hourly sync · nightly hash     │ ──LDAP──▶ PDC emulator
                    │   download · outputs · status pipe           │          (+ fallbacks)
                    │   starts ▼ (SERVICE_START only)              │
                    │ adhibp-audit (gMSA: audit, demand-start)     │ ──DRSR──▶
                    │   reads own gMSA blob → keys in memory       │ ──LDAP──▶
                    │   replicate in-scope users → compare → enforce│
                    │ C:\ProgramData\adhibp\  config · state · store│
                    └──────────────────────────────────────────────┘
                                   │ Event Log · syslog/CEF · SMTP
```

### 5.1 Identities and rights (all created by `apply`)

| Identity | Rights |
|---|---|
| **sync gMSA** (default `gmsa-hibp-sync`) | Allowed retrievers: the host computer. Write `member` on the shadow groups. Start and query-status on the `adhibp-audit` service. Default read elsewhere. |
| **audit gMSA** (default `gmsa-hibp-aud`) | Allowed retrievers: the host computer and itself. *Replicating Directory Changes* and *Replicating Directory Changes All* on the domain head. Write `member` on the short-expiry group. Write the `pwdLastSet` property and *Reset Password* on user objects in the audit scope's OUs (inherited ACEs): a flag restarts the password clock by writing `pwdLastSet = 0` then `-1` (a lone `-1` on a password that is not expired is ignored), and domain controllers refuse both writes unless the caller also holds *Reset Password* on the user. The audit never sets a password. The two failure cases (the `0` fails; the `-1` fails) are in section 6.4. |
| **Service install** | Both services get "Log on as a service". `apply` grants it locally, and `plan` warns if a GPO defines that right, because a GPO overwrites local grants. |

Privileged accounts protected by AdminSDHolder won't carry the inherited `pwdLastSet` right. They get no grace period: the audit forces the expiry with `pwdLastSet = 0` (section 6.4) when it can write `pwdLastSet` on the protected account; otherwise it adds the account to the rotate group only and alerts at severity 9. Granting the audit gMSA that right on the AdminSDHolder object is an optional, deliberate administrator decision; `apply` does not do it.

### 5.2 State on the host: `C:\ProgramData\adhibp\`

Each database has one owning identity, and no service opens the other's database.

| Path | Writer | Reader | Notes |
|---|---|---|---|
| `adhibp.yaml` | Admins (via CLI) | Both services | ACL: Administrators write, both gMSAs read. |
| `admin\apply.db` | `apply` (Administrators) | CLI (`plan`, `apply`, `uninstall --plan`) | The object registry: objectGUIDs of everything `apply` created or adopted. SYSTEM and Administrators only; neither service reads it. Losing it does not lose the ledger: section 7 ("Ledger files when the registry is lost"). |
| `state\sync\state.db` | Sync | Sync | SQLite, pure-Go driver. Sync runs and coverage, and the OUs the sync follows by objectGUID. The audit gMSA has no access. `relay.cursor` and the DPAPI-protected `smtp.secret` live in the same folder. |
| `state\audit\audit.db` | Audit service, and Administrators through the CLI | Audit, CLI | Everything that decides enforcement: flags ledger (objectGUID, sam, flagged_at, original_pwdLastSet, expires_at, offences, status), backlog queue, exceptions, enforcement mode and its clean-run counter, and the store baseline (the last hash store the audit accepted). The sync gMSA has **no** access to the database: it can traverse the folder and read `snapshot.json` only. The sync identity can't flag, unflag, exempt or switch modes. *[designer]* |
| `state\audit\snapshot.json` | Audit service, and the CLI after `enforce` | Sync | What the sync needs from the ledger: mode, open flags, last nightly. Written atomically with an explicit read entry for the sync gMSA. The sync treats it as untrusted input. |
| `state\audit\override.json` | CLI (`run audit --outside-window`) | Audit | One-shot permission to run outside the window; read and deleted by the next audit start. |
| `state\names.key` | `apply` | Both services | Reserved for hashed account names (deferred, see 7.2). 32 random bytes; both gMSAs read, nobody else. |
| `hashes\<version>\` | Sync | Audit | Store plus `manifest.json`. A `current` pointer file. Previous version kept. |
| `reports\` | Audit | Sync, Administrators | JSON lines per run. Account names only. |
| `events\audit\` | Audit | Sync, Administrators | The audit's events as JSON lines; the sync relays alert-severity ones by email. |
| `events\cli\` | CLI | Administrators | CLI admin events as JSON lines. SYSTEM and Administrators only; the CLI checks owner, writers and reparse points before each write. |
| `spool\sync\`, `spool\audit\`, `spool\cli\` | Each its own process | The same | Outbound syslog buffer. `spool\cli` is SYSTEM and Administrators only. |
| `logs\` | (folder) | Both gMSAs traverse | Diagnostic logs. |
| `logs\sync\`, `logs\audit\` | Each its own service | Administrators | `service.log`: the service's diagnostic lines (stderr is discarded under the SCM), UTC timestamps, rotated at 10 MB keeping 3 files. `stop-hang-<UTC>.txt`: goroutine stacks written when a stop overruns its 60 s grace (section 8, event 1310). Never secrets, hashes or passwords. The other service has no access. |

**Trust boundary.** The audit service treats everything the sync identity can write as untrusted input: the config, `state.db` and the hash store. It validates before acting:

- **The store** must parse as sorted entries, its count must be at least 90% of the previous store's count, and its manifest must be consistent. Because the sync identity writes `hashes\previous`, the audit also keeps the last store it accepted (version, count, prefix width) in `audit.db` (`store_baseline`), and the store must hold at least 90% of that count and must not be an older version. A version whose timestamp is later than now plus the 5-minute future skew is refused (1300 `future`) before it is recorded. With no row yet (the first run), only the checks against `hashes\previous` apply. The row is updated only after a store passes every check. If any check fails, the audit aborts with event 1300 and enforces nothing new, but existing flags stay. The full SHA-256 of `ntlm.bin` (32 GB in production, about 3 minutes) and `index.bin` is computed once per store version: after it passes, the audit records in `audit.db` (`store_verified`, next to `store_baseline`) the version, both sums and each file's identity (size, last write time, and the volume serial number and file index on Windows). A later run of the same version whose manifest sums and file identities all match skips the full hash; any difference verifies in full again. Every other check (counts and the shrink and rollback baselines, prefix width, version directory, sizes, a monotonic index, sampled bucket order, future versions, age) runs every time. Each lookup also checks, with no I/O beyond its own bucket, that the bucket lies within the file, that each entry it reads carries the probe's prefix and lies between the entries already seen below and above it; a failure is an error for that account (`store_lookup_failed`, partial run), never "not breached". Nothing the sync side writes can mark a store verified. Known limit, accepted: the sync identity can modify files in `hashes\` (it publishes them), so it could rewrite entries of a verified version in place and restore the size and last write time, keeping the recorded identity; the next run would then skip the full hash. This gives it nothing it lacks already, since it can publish a new version with its own sums; it only avoids a new version name. Making published versions immutable to the sync identity, or adding the NTFS USN to the identity, would close it.
- **The config** must pass schema validation.
- **The scope** never comes from `state.db`: the audit finds its groups by name with its own LDAP search, and in report-only computes the would-be scope from the shadow rules with its own reads (section 6.3).
- **Start arguments** to `adhibp-audit` are ignored. The audit decides what to do from its own ledger and the schedule.

## 6. Behaviour

### 6.1 Sync (hourly, sync service)

1. For each shadow rule, run an LDAP paged subtree search of each `include` OU (by objectGUID, resolved to a DN at run time), with an optional LDAP filter, minus `exclude` OUs, enabled users only.
2. Compute the desired membership. Read the group's current direct members.
3. **Safety rails:**
   - any LDAP error or incomplete paging aborts the rule with no writes;
   - removals above `max_removed_per_run` (default 50) or 5% of the group, whichever is larger, abort the rule with event 1601;
   - any include or exclude OU that no longer resolves aborts the whole sync, because a vanished exclusion would put accounts in scope.
4. Apply adds and removes in batches. Emit 1600 with counts.
5. Emit coverage gaps: enabled users in the domain that no rule covers, excluding built-in and well-known accounts. This is a count, plus names in the report.
6. Read `snapshot.json` (the audit's published view of its ledger) and check whether any flagged account's `pwdLastSet` changed since its flag. If so, start the audit service for an early re-check (section 6.3).

**Sync in report-only mode.** The sync follows the audit ledger's mode, which it reads from `snapshot.json` (section 6.5). In `report-only`, and whenever the snapshot is missing or unreadable, the sync runs dry: it computes and reports adds and removes (event 1600 with `dry_run: true`) but writes nothing, so a side-by-side with v1 never fights over the same adopted groups. In `auto` or `enforced` it writes. *[designer]*

### 6.2 Hash update (nightly, sync service, before the audit)

- Fetch all 1,048,576 ranges with bounded concurrency (default 32), honour `Retry-After`, back off exponentially, and set User-Agent `adhibp/<version>`.
- Ranges finish out of order. Buffer completed ranges and write them in prefix order into `hashes/<new>/ntlm.bin`: sorted 16-byte entries. Also write `index.bin`: a 2^20-entry table of uint32 offsets. Drop entries with count 0.
- Write `manifest.json`: hash count, per-file SHA-256, the source, and start and end time. Fsync, then flip `current`. Keep the previous version and delete older ones.
- Free-space check before starting: the new store's estimate plus 10%. If there isn't room, skip the update and emit 1300 (warning).
- Lookup: take the first 20 bits of the NT hash as the index, then binary-search within that range.

### 6.3 Audit (nightly, audit service; plus early re-checks)

1. Validate the config and the store (section 5.2).
2. **Scope:** transitive members of the `audit.scope` groups, found by an LDAP `member:1.2.840.113556.1.4.1941:` (in-chain) search, users only; plus every open ledger account; plus every direct member of the rotate group. A rotate-group member outside the scope with no ledger row that is not a user (a nested group, a computer) or no longer exists is skipped, never closed or removed. In `report-only` the sync is dry and the scope groups may be empty, so the audit adds the would-be scope: the users the shadow rules for the `audit.scope` groups would put there, computed with the audit's own LDAP reads and nothing the sync writes. A failure there makes the run partial. **A run that cannot read its scope or the rotate group fails closed and is loud.** If any scope group (or, in `report-only`, the would-be scope) cannot be read, the run is partial (it clears and closes nothing), logs the directory error and raises 1300 `scope_unreadable` at severity 7 with `counts=unreadable=N scope_groups=M`. If the rotate group's members cannot be read, no decision is made for anyone and 1300 `rotate_group_unreadable` fires at severity 7. Either way the run is not recorded as a completed nightly, so the nightly watch (1302 `nightly_stale`) still fires and the next run in the window retries it.
3. Read the audit gMSA's own blob and derive its keys. Bind DRSR to the replication DC (section 6.7): `audit.replication_concurrency` independent connections (default 4, 1 to 16), each opened the same way; the key material is zeroed once they are open. go-msrpc is not relied on for concurrent calls on one association. A connection that fails with a transport error (closed, reset, timed out) is closed and replaced through the same path (keys derived again and zeroed), and the call retried once on the new connection; a slot is replaced at most twice per run and then dropped, so a dead connection is never fed more work. A DC's error answer (such as access denied) is not a transport error.
4. For each account, replicate it alone (`EXOP_REPL_OBJ`), up to `audit.replication_concurrency` accounts at once. Each worker decrypts `unicodePwd` into its own reused buffer, looks it up in the store, and zeroes the buffer. Before each account the scan checks the window and the context: once either is done nothing new starts and the run is partial. Results are applied afterwards in account order, so counters, events and decisions do not depend on timing.
   - **Replication lag.** The reply's `pwdLastSet` must equal the write DC's (the LDAP read the decision uses). If it differs, or is missing while the replication DC is not the write DC, the replica may be stale: the account is not decided this run (report `outcome=deferred`, `detail=replication_lag`) and is checked again next run. So a stale hash can never clear a flag, nor start one. A deferred account is not decided in any respect: it is not counted or reported as breached, its backlog queue row stays, and a run with deferred accounts never lowers the stored breached count the report-only breaker compares with. Up to the `secrets_missing` threshold (more than 1% of the replicated accounts or more than 10, whichever is smaller) the run can still be clean: multi-site domains see a few such accounts every night (urgent replication reaches the PDC, intersite replication runs every 180 minutes by default), and they are re-checked the next run. Above it the run is not clean (no `auto` credit), though not partial, and 1300 `detail=replication_lag` fires once at severity 7 with `counts=lagged=N replicated=M`.
   - Accounts with no `unicodePwd` are recorded as "no password" and fail closed: such an account is never cleared or closed as clean (it stays as it is and is reported). If more than 1% of the replicated accounts, or more than 10, whichever is smaller, have no password, the run is partial and not clean, and 1300 `detail=secrets_missing` fires at severity 7. That pattern means a missing *Replicating Directory Changes All* right, not real accounts.
   - Replication errors are counted, and the first few distinct errors are written to the service log with the account's objectGUID. With the same threshold as `secrets_missing` (more than 1% of the attempted replications or more than 10, whichever is smaller), 1300 `detail=replication_failed` fires once at severity 7 with `counts=failed=N attempted=M`: a DC that refuses replication (a missing *Replicating Directory Changes All* right can show as `ERROR_DS_DRA_ACCESS_DENIED` instead of an object without `unicodePwd`) fails every account. Both alerts fire when both thresholds trip. `scanned` counts every account the scan reached, including those whose replication failed (which are also counted in `errors`). A replication cut off by a stop or the run's deadline is not reached: the run is partial, but it is not a failure and never counts towards `replication_failed`.
   - If any account fails, the run is **partial**. A partial run can add new flags, but never clears flags.
5. Apply the decision table (section 6.4) under the enforcement mode (section 6.5).
6. Write the report and emit the events, including event 1001 with counts and duration. Stop the service.

**Early re-check.** When the sync service starts the audit outside the nightly window, the audit reads its own ledger. It re-checks only flagged accounts whose `pwdLastSet` is newer than `flagged_at`, and exits. Re-checks run only inside the configured replication window (section 6.6).

### 6.4 Decision table per account

| Account state | Hash breached | Hash clean |
|---|---|---|
| Not flagged, normal | **Flag:** record the original `pwdLastSet`, restart the password clock (write `pwdLastSet = 0`, then `-1`; the DC turns `-1` into the current time), read the new `pwdLastSet` back as the flag time, add to the rotate group. Event 1100. | Nothing |
| Not flagged, privileged (`adminCount=1` or member of Domain/Enterprise/Schema Admins, Administrators, Account/Server/Backup Operators; the groups are found by well-known SID (domain SID + 512, 519, 518; S-1-5-32-544, 548, 549, 551) and each must exist, otherwise the lookup fails: 1303 and a partial run, never "no members") | **Flag with no grace:** record the original `pwdLastSet`, write `pwdLastSet = 0` so the password expires now (must change at next logon), then add to the rotate group. Ledger `expires_at` = now. Event 1102 (critical). If the write is **denied**, the account is still added to the rotate group: the flag records `group_only` and the true expiry (`pwdLastSet` + `grace_days`, or now if that has passed), and 1102 carries `outcome=group_only`, `detail=expire_denied` at severity 9. Each enforced nightly retries the write while the password is unchanged; a denied retry re-sends 1102 at severity 9 (also as a dry run outside enforced mode, with the same `group_only` fields) but keeps the first `expires_at` and is not counted as a new flag. Any other write error, or a failed group add, follows the `enforce_failed` rule below (reason `expire_failed` or `group_add_failed`, 1107 at severity 9). A retry keeps the first attempt's original. | Nothing |
| Not flagged, *password never expires* | Report only (event 1103, plus a list in the digest). Can't be enforced. | Nothing |
| Not flagged, has an SPN | Report only (event 1104). | Nothing |
| Covered by a valid exception (owner, reason, expiry) | Report only (event 1105). | Nothing |
| Flagged, password not changed since the flag | Stays flagged | (impossible) |
| Flagged, password changed since the flag | **Repeat:** stays in the group, `offences++`, event 1106. The user's own change already started a new grace period. A privileged account gets no grace: it takes the no-grace path again (`pwdLastSet = 0`, event 1102 at severity 9), the flag is rebased on the change and the original `pwdLastSet` is kept. | **Clear:** remove from the group, event 1101 with the original `pwdLastSet`. |
| In the rotate group with **no ledger row** (adopted from v1, or added by hand) | **Adopt as flagged:** ledger row with `flagged_at` = now and original `pwdLastSet` = its current value. No `pwdLastSet` write. Event 1100 with `adopted: true`. | **Clear** (complete runs only) |

Further rules *[designer]*:

- **The `pwdLastSet = 0` write fails** (denied, AdminSDHolder, blocked inheritance, or any other error): nothing changed. Do **not** add the account to the rotate group, because that would expire an old password with no warning. Record it as `enforce_failed`, emit 1107 (`reset_denied` or `reset_failed`, severity 7; 9 for a privileged account) and retry next run. `plan` lists in-scope accounts the inherited `pwdLastSet` ACE doesn't reach, worked out from the scope members' parent OUs.
- **The `0` succeeds but the `-1` fails.** Only an access-denied `-1` counts as a refusal at once; any other error (a busy DC, a timeout, a dropped connection) is retried once. A `-1` that is refused, or fails twice, leaves the password expired (must change at next sign-in), which is stricter than the grace period, so the outcome is fail-safe: 1107 `unexpire_failed` (`outcome=expired_now`) is raised at severity 7 straight away, before the group add, so a failed add cannot hide it; the error counts towards `errors` and the run is not clean. The account is then added to the rotate group and flagged with `expires_at` = the flag time (a failed add records it as `enforce_failed` as usual; the next run finds `pwdLastSet = 0` and only adds it to the group).
- **The unexpire brake.** The first `unexpire_failed` in a run stops every further `0`-then-`-1` write in that run, since each could expire another user's password with no warning (a systematically refused `-1` would otherwise expire every flag of the run, the backlog run included, which the circuit breaker does not cover). Each remaining would-be flag (Flag or `enforce_failed` retry that needs the clock restart) writes nothing to the directory: it is recorded as `enforce_failed`, so the next run retries it outside the breaker and the backlog waves, and emits 1107 `unexpire_brake` with `outcome=deferred` at severity 5. One 1200 `detail=unexpire_failed` (severity 8) gives the number held (`held`). Accounts that need no clock restart (already at `pwdLastSet = 0`, already expired, privileged no-grace flags, adoptions) are enforced as usual.
- **Never restart the clock over `pwdLastSet = 0`** (already must-change): only add the account to the group.
- **Never restart the clock over an already-expired password:** before the `0`-then-`-1` writes (new flag or `enforce_failed` retry) the audit reads `msDS-UserPasswordExpiryTimeComputed`. A value at or before now means the password has already expired (0 and `0x7FFFFFFFFFFFFFFF` mean it never expires); a missing or unreadable value counts as expired. Then the account is only added to the group, as for `pwdLastSet = 0`: `expires_at` = the flag time, event 1100 reason `already_expired`. Restarting the clock would make the expired, breached password valid again.
- **Writes use a fresh LDAP connection.** After the scan and before the first write, the audit opens a new connection to the same DC, because a long scan can outlast the DC's idle timeout. If that fails the run stops before any write. The DRSR connection is unchanged. Accounts found outside the scope (ledger accounts, rotate-group members) are read with LDAP before the first DRSR call, so those reads never wait out the scan either.
- **A flagged account leaves scope** (moved, excluded, or removed from the baseline group): it stays flagged and in the rotate group. The audit replicates every ledger account as well as the scope, until a clean hash clears it. Disabled or deleted accounts are closed in the ledger (event 1101, reason `disabled` or `deleted`) and removed from the group.
- **Several report-only rows match** (for example a privileged account with an SPN): report-only wins, and the privileged severity is kept.
- **A run overruns `audit.window`:** stop and mark the run partial.

### 6.5 Enforcement mode and the first run

- **The audit ledger's mode is the only authority.** `domains[].enforcement.mode` in the config is only a seed: `apply` writes it into a newly created `audit.db`, and never again. After that only `adhibp enforce on|off|auto` (or the `auto` switch) changes the mode; `plan` warns when the config and the ledger disagree. The audit reads the mode from the ledger; the sync learns it from `snapshot.json`, which the audit and `enforce` publish. *[designer]*
- Modes:
  - `report-only` (the default after `init`): the audit decides and reports, and writes only removals: on a complete run it still clears and closes open ledger flags (removing the account from the rotate group, event 1101 with `outcome=applied`). Flags, resets and group adds are dry runs, rotate-group members with no ledger row are left alone (v1 may still be running side by side), and the sync runs dry;
  - `auto`: switches to enforced after `report_only_runs` consecutive clean runs, then emits 1910. A **clean run** is complete (not partial), used a store that passed validation, had no replication or LDAP errors, and wouldn't have tripped the circuit breaker. It does not need zero breached accounts. Any run that isn't clean resets the counter. *[designer]*
  - `enforced`: set by `adhibp enforce on`, which emits 1910 with the admin's identity.
  - `auto` is set by `adhibp enforce auto`; `enforce off` returns to `report-only`. Each emits 1910 and 1900. In `auto` and `enforced` the sync writes group membership; in `auto` the audit writes only removals until the switch, as in `report-only`. `enforce off` therefore releases flagged users as they change to a clean password. If `enforce` cannot refresh `snapshot.json` it exits 1: after `off` it first removes the snapshot (a missing snapshot means a dry sync), and exits 1 only if that fails too, telling you to stop the sync service; after `on` or `auto` the sync stays dry until the next audit run. Fix the cause and run the same command again.
- **The first enforced run** (backlog): `enforcement.backlog` is either `all`, or `waves` with `per_day: N`. Waves flag the oldest-password accounts first. The rest stay in a ledger queue and are reported.
- **The backlog is one-shot.** It is used up by the first enforced nightly that performs backlog selection, partial or not. After `enforce off` then `on`, or after a thin backlog run, every accumulated flag counts as new, so the breaker holds them all until `max_new_per_run` is raised.
- **Circuit breaker** after the backlog: if new flags in one run exceed `max_new_per_run` (default 200), nothing new is enforced and event 1200 (critical) fires. Clears still apply on a complete run.

### 6.6 Scheduling and time

- All schedules are in one IANA zone (`schedule.timezone`, required).
- A time that doesn't exist because of a DST change runs at the next valid minute. A time that repeats runs once. This applies to the window start as well as the audit time: a night whose window start or audit time falls in the skipped hour still gets its nightly run.
- `audit.window` (for example `01:00–05:00`) bounds every replication, including catch-up and early re-checks, so EDR exclusions can be scoped to it. A missed nightly run catches up only if the service starts inside the window. Otherwise it waits for the next night and emits 1302. A start outside the window when no nightly has ever been recorded is not a missed run and emits nothing; the nightly watch (1302 `nightly_unknown`) covers a nightly that never happens.

### 6.7 DC selection

- **LDAP** (every read and write, and the reads writes depend on: scope, `pwdLastSet`, group membership, the sync's writes): `dc.prefer`, default the PDC emulator discovered at start, then the ordered `dc.fallbacks`. The operator pins writes there on purpose, so replication lag cannot confuse them. Sync and audit use the same LDAP DC within a run.
- **Replication** (the audit's DRSR only): `dc.replicate`, default `nearest`. `nearest` asks the DC locator (`DsGetDcName` with `DS_DIRECTORY_SERVICE_REQUIRED | DS_WRITABLE_REQUIRED | DS_TRY_NEXTCLOSEST_SITE`) for a writable DC in the host's own site, and uses it only if the reply carries `DS_WRITABLE_FLAG` (never an RODC, which holds only some passwords); `pdc` is the PDC emulator; anything else is a DC host name. If it cannot be resolved, or its first DRSR connection fails, the audit replicates from the LDAP DC and logs why. From a test host the PDC took about 300 ms per connect against 2 ms for a DC in the same site: one call per account makes that the difference between about 2 and 35–50 minutes for 7–10k accounts.
- A non-PDC replica can be slightly stale; section 6.3 step 4 makes sure a stale hash never decides an account (`replication_lag`). A password changed moments ago is caught on the next run.
- `adhibp status` and `adhibp doctor replication-dc` print the DC replication would use.

## 7. Admin experience (core)

### 7.1 Commands

| Command | What it does |
|---|---|
| `init` | Terminal wizard, or the same answers as flags when stdin is not a terminal (there is no `--unattended` flag). It checks prerequisites:<ul><li>functional level;</li><li>KDS root key presence and age (warns about the 10-hour wait);</li><li>domain join;</li><li>Entra Connect presence (warns that on-prem expiry may not reach cloud sign-in).</li></ul>It shows the OU tree with enabled-user counts and live coverage, offers presets (NIST SP 800-63B-4: 15+ characters, no expiry, no composition rules; `grace_days` 14), and writes the config in `report-only` mode. |
| `plan [-out file] [--force-adopt] [--reset-ledger]` | Lists every change: AD objects, ACEs, services, rights, folders. Changes nothing. Objects needing Domain Admin are marked. Warns when the config's enforcement mode differs from the ledger's. Warns, with a count, how many passwords would expire at once: with `baseline.max_age` > 0, the in-scope users the shadow rules would add to the baseline group whose `pwdLastSet` is older than it ("N passwords will expire at once when the sync first writes the baseline group"); and, when a PSO is new or its max age is being lowered (an adopted v1 rotate PSO dropping to `grace_days`), the group's current members older than the new max age. `pwdLastSet` 0 and never-expiring passwords are not counted. Read-only directory reads (the sync's own planner); warnings only, no cap, no refusal, and `apply` does not compare the counts. |
| `apply [file] [--emit-ps1 out.ps1] [--force-adopt] [--reset-ledger]` | Applies a plan (it re-plans if no file is given). It refuses to run if AD or the config changed since the plan file was made. Objects are recorded by objectGUID in the registry, `admin\apply.db`. Nothing is tagged in AD. `--force-adopt` (on `plan` and `apply`) adopts managed paths whose owner is not SYSTEM or Administrators. A new `audit.db` is seeded with the config's enforcement mode. A plan made with `--force-adopt` or `--reset-ledger` must be applied with the same flag. |
| `import-v1` | Reads v1 scheduled tasks (`ShadowUsers.ps1` actions, `Audit-Passwords.ps1` arguments, task principals). It writes an equivalent config that **adopts** the existing groups, PSOs and gMSAs by objectGUID rather than creating new ones. `plan` then shows only the differences, for example the rotate PSO max age changing to `grace_days`. It also lists the tasks to disable once v2 runs. |
| `status [user]` | Live state from the sync service's named pipe (ACL: Administrators plus the help-desk group named by `status_group`): next runs, last result per job, store age and count, coverage gaps, flagged and queued counts. With a user: flagged or not, deadline, offences, and whether a later password passed. |
| `enforce on\|off\|auto -m <reason>` | Switches the ledger's enforcement mode (section 6.5), emits 1910 and 1900, and republishes `snapshot.json` so the sync follows at its next run. |
| `exception add\|list\|remove` (writes `audit.db`) | Exceptions need `--owner`, `--reason` and `--expires`, with at most 365 days. Expired exceptions lapse automatically and emit an event. |
| `unflag <user> -m <reason>` | Removes the account from the rotate group and records it in the ledger and event 1101. |
| `run sync\|hashes\|audit` | Runs a job now. Audit runs respect the window unless `--outside-window -m <reason>` is given, which emits 1900. `--allow-unreadable-current` lets a hash update proceed when the current store cannot be read (the 90% shrink check then has no baseline). |
| `hashes update -m <reason>` | The same job as `run hashes`. |
| `sync reregister-ou <DN> -m <reason>` | Accepts a recreated include or exclude OU (same DN, new objectGUID); until then the sync stops on it as vanished. |
| `doctor gmsa-self` / `doctor ldaps` / `doctor replication-dc` | Checks that a gMSA can read its own managed password (section 4.2), that LDAPS to a DC works with a trusted certificate, and which DC the audit would replicate from (section 6.7; exit 1 when `dc.replicate` falls back). |
| `secrets set smtp` | Prompts for the password and sends it over the admin-only pipe. The sync service stores it with DPAPI under its own identity. |
| `test email\|syslog` | Sends a sample to each output. |
| `uninstall --plan` | Lists everything the tool created (from the registry), in removal order. |

**Ledger files when the registry is lost.** When `admin\apply.db` is missing, distrusted or has no record of `audit.db`, `state.db`, `relay.cursor` or `smtp.secret` but they exist, `plan` does not move them aside. A file that passes the direct trust checks `apply.db` itself gets (trusted owner, or for `relay.cursor` and `smtp.secret` the sync gMSA that writes them; no explicit ACL entries, only what its folder's protected DACL passes down; no writer but the folder's gMSA; no reparse point; database side files owned by SYSTEM or Administrators; a clean start and stop of the owning service checkpoints and removes a `-wal`/`-shm` a crash left, and a `-wal` is never deleted by hand, since it may hold committed rows) is re-adopted into `apply.db` and kept, with its contents and mode. A file that fails them makes `plan` and `apply` refuse, saying the ledger would be discarded, unless `--reset-ledger` is given (`apply --reset-ledger -m <reason>` emits 1900 `reset_ledger`); the files are then moved aside (renamed, not deleted). A plan that moves `audit.db` aside opens with a prominent warning: this discards flags, exceptions, offences and the enforcement mode.

Every CLI action that changes state emits 1900 with the caller's identity and a reason, where one is given. CLI events go to the Event Log, the configured syslog targets and `events\cli` (section 8).

### 7.2 Config shape (core keys)

```yaml
version: 2
domains:
  - name: corp.contoso.com
    dc: { prefer: pdc, fallbacks: [dc02.corp.contoso.com],
          replicate: nearest }            # DRSR only; LDAP stays on prefer (6.7)
    identities:
      sync:  { gmsa: gmsa-hibp-sync, host: PWAUDIT01$ }
      audit: { gmsa: gmsa-hibp-aud,  host: PWAUDIT01$ }
    policies:
      baseline: { group: PSO-Baseline, precedence: 20, min_length: 15, complexity: false,
                  history: 24, max_age: 0, min_age: 0,
                  lockout: { threshold: 10, duration: 15m, window: 15m } }
      rotate:   { group: PSO-Rotate, precedence: 10, inherit: baseline,
                  max_age: grace_days, min_age: 0 }   # copies every baseline setting
    shadow:
      - group: PSO-Baseline
        include: [ { ou: "OU=Staff,DC=corp,DC=contoso,DC=com" } ]
        exclude: [ { ou: "OU=Service Accounts,DC=corp,DC=contoso,DC=com" } ]
        enabled_only: true
        max_removed_per_run: 50
    audit:
      scope: [PSO-Baseline]
      grace_days: 14
      window: "01:00-05:00"               # required, as is schedule.audit
      replication_concurrency: 4          # DRSR connections at once, 1..16
    enforcement: { mode: report-only,     # seed for a new audit.db only (6.5)
                   report_only_runs: 7, backlog: { mode: waves, per_day: 100 },
                   max_new_per_run: 200 }
schedule: { timezone: America/Vancouver, sync: hourly, hashes: "00:15", audit: "01:30" }
hashes: { mode: full, max_age: 7d }
outputs:
  eventlog: true
  syslog:  [ { target: tls://siem.corp.contoso.com:6514, format: cef } ]
  email:   { smtp: smtp.corp.contoso.com:587, tls: starttls, auth: none,
             from: adhibp@corp.contoso.com, admin_to: [itsec@corp.contoso.com],
             digest: daily, alerts: severity>=7, names: true }
  account_names: plain
```

Include and exclude OUs are followed by objectGUID in `state.db` once resolved, so a rename or move doesn't break the sync, and `plan` shows the new name. Groups are found by their configured sAMAccountName on every run. **A renamed group stops the audit** with 1300 `group_not_found` (severity 7) until the config names it again.

`outputs.account_names` accepts only `plain` in core. `hashed` and `none` are deferred to a later project; `state\names.key` is reserved for them.

`hashes.max_age` is required and must be greater than 0 (`init` and `import-v1` write `7d`; a config without it fails validation naming the key and the default). `audit.window` and `schedule.audit` are required; `init` and `import-v1` write `01:00-05:00` and `01:30`.

## 8. Events (core)

Event Log uses the **Application** log, source `adhibp`. A dedicated channel needs a registered manifest, which is deferred to project 2. The same records go to syslog (RFC 5424 over UDP, TCP or TLS with octet-counting) as CEF or JSON, and to a JSON lines file. This includes CLI events: the CLI sends to the Event Log (primary), the configured syslog targets (undelivered frames wait in `spool\cli`) and its own `events\cli` folder, best effort with a bounded close that never blocks the admin action. It never writes into `outputs.jsonl.dir` or a service's events folder.

| ID | Event | Sev (CEF) | Key fields |
|---|---|---|---|
| 1000 / 1001 | Job start / end | 1 | job, run_id, counts, duration, partial |
| 1100 | Account flagged | 5 | user, objectGUID, pwdLastSet_original, expires_at, store_version, run_id |
| 1101 | Cleared or unflagged | 1 | user, pwdLastSet_original, reason |
| 1102 | Privileged account flagged | 9 | as 1100 |
| 1103 / 1104 / 1105 | Breached but report-only (password never expires / SPN / exception) | 5 | user, reason |
| 1106 | Repeat offence | 6 | user, offences |
| 1107 | Enforcement write failed (`enforce_failed`); reason `reset_denied`, `reset_failed`, `readback_failed`, `group_add_failed`, `expire_failed`, `unexpire_failed` (password left expired, severity 7) or `unexpire_brake` (held by the unexpire brake, `outcome=deferred`, severity 5) | 7 | user, reason, outcome |
| 1200 | Circuit breaker tripped; `detail=unexpire_failed` when the unexpire brake tripped (section 6.4) | 8 | new_flags, limit; detail, held |
| 1300 / 1301 / 1302 | Store invalid or stale / download failed / run missed its window | 6 | detail |
| 1300 (alert) | Audit could not run or ran blind: `setup_<stage>`, `group_not_found`, `traceback_unsafe`, `secrets_missing`, `replication_failed`, `replication_lag`, `scope_unreadable`, `rotate_group_unreadable` | 7 | detail, job, counts |
| 1302 (alert) | Last nightly audit older than 24 h plus the window length (`nightly_stale`, `nightly_unknown`); at most once a day per condition | 7 | detail, duration |
| 1303 | Privileged-group lookup failed, enforcement suppressed | 7 | job, errors |
| 1304 | Status pipe unavailable | 6 | detail |
| 1305 | Audit alert relay behind; remaining alerts follow | 7 | |
| 1310 | Service stop timed out: the service did not finish within 60 s of a stop or shutdown request; it dumped its goroutine stacks to `logs\<service>\stop-hang-<UTC>.txt` (never elsewhere; `outcome=dump_failed` if that folder is unavailable), wrote this event synchronously to the Event Log and its `service.log` (bypassing the output queue), offered it to syslog and email for at most 5 s, then reported Stopped and exited non-zero | 8 | job, detail=stop_timeout, dump, outcome |
| 1600 / 1601 | Sync summary / sync aborted by a safety limit | 1 / 7 | added, removed, gaps, limit |
| 1700 | Heartbeat (hourly) | 0 | versions, next runs |
| 1900 | Admin action (CLI) | 3 | caller, action, reason |
| 1910 | Enforcement mode changed | 5 | from, to, caller |

Email: a daily digest (counts, report-only lists, coverage gaps, store age, age of the last nightly audit) and immediate alerts at severity 7 and above. The relay takes the name from the event table and the severity as the higher of the table's and the one the audit recorded in its JSON line (at most 9), so run-time raises such as 1102 `group_only`, 1107 for a privileged account and 1300 `secrets_missing` and `replication_failed` are emailed. Only the audit identity can write that folder. SMTP auth in core is none, PLAIN or LOGIN, with STARTTLS, implicit TLS or plain on an internal relay.

## 9. Security notes

- **NT hashes exist only in process memory.** Each replication worker uses one reused buffer, zeroed after each lookup.
- **Crash dumps.** The Go runtime does not hand a panic or fatal error to Windows Error Reporting unless `GOTRACEBACK` is `crash` or `wer`; otherwise it prints a traceback and exits. The audit service refuses to run under either setting (1300 `traceback_unsafe`) and calls `SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX)` at start. Limits: a fault outside the Go runtime's control, a debugger or a dump taken by another administrator-level process (Task Manager, ProcDump, EDR) can still capture memory, and Go's GC can copy data, so hashes may briefly exist in more than the one buffer. The README states this.
- **Reports and email** carry account names only. Reports are restricted by ACL.
- **The host is tier 0.** The README says so, and `init` warns if the host runs other services or has extra local admins. A full check comes in project 3.
- **Signed releases.** Release binaries are code-signed by the author by hand. Reproducible builds, an SBOM and pinned or vendored dependencies are kept so this stays possible. Release automation is out of scope for this phase.

## 10. Testing

- **Unit tests:**
  - blob parsing and key derivation, using known vectors;
  - store writer and reader: ordering, index, out-of-order range assembly, truncated files;
  - the decision table;
  - enforcement modes and the circuit breaker;
  - DST schedule edges;
  - sync safety rails;
  - config validation;
  - plan diffs.
- **Integration tests in production, in place of a lab.** There is no lab domain. Integration checks run in the author's production domain, on the audit host, against **disabled test accounts** and a **dedicated test gMSA**, with enforcement in `report-only`. Nothing touches real users' group membership or `pwdLastSet` until cutover. Each check that replicates is announced to the SOC first, because it raises a DCSync alert. *[author]* The checks are:
  - `init` → `plan` → `apply` from scratch;
  - `import-v1` against a v1 install;
  - a full audit compared with DSInternals `Test-PasswordQuality` over the same accounts and store, which must match exactly;
  - grace period: the Windows prompt appears, and expiry equals flag time + `grace_days`;
  - the gMSA self-read check (section 4.2).
- **Before the author's production cutover:** run v1 and v2 side by side in report-only mode for at least 7 nights, and compare the flagged sets.

## 11. Left to the builder

- Package layout under `cmd/adhibp` and `internal/`, and CLI flag spelling beyond the commands above.
- Libraries for the TUI (Bubble Tea is suggested), SQLite (pure Go), YAML and schema, syslog and SMTP. Prefer few dependencies.
- Concurrency defaults, batch sizes, retry timings.
- Whether replication uses per-object `EXOP_REPL_OBJ` or a filtered full naming-context pull, based on measured speed at 50,000 accounts. Either must keep the same fail-closed semantics.
- Exact CEF extension field names (use standard keys where they fit), and the text of the digest.
- How `--emit-ps1` renders each change, as long as it is complete and idempotent.

## 12. Later projects (not in this design)

2. Day-2 changes: typed edits and `init --modify`, config history, diff and rollback, drift alert/revert/adopt, staged and dated changes with a **third gMSA** used only for PSO changes, `pause`, `upgrade`, and a dedicated Event Log channel.
3. Hardening checks: `recommend` / `--fix`, including the Windows expiry-prompt GPO check against `grace_days`.
4. Extras: `import-list` for known-compromised account lists, optional user email, filter, top-N and online hash modes, and XOAUTH2 SMTP. Later still: setting an Entra user risk level for flagged accounts.

5. Per-class handling instead of enforcement: some OUs or account classes, such as service accounts, must not get forced rotation. A breached account in such a class gets a **notification** instead: an email to a configured address for manual review, or a ticket raised automatically by emailing the service desk (one per account, with owner/description, OU, password age and last logon, never the password or hash). Configurable per shadow rule or OU, for example `handling: enforce | notify | ticket` with a recipient, re-notified on a schedule until the password changes, and tracked in the ledger as an open item rather than a flag. Typical first users are OUs that hold service or device accounts.

## 13. Decisions this design depends on

All 19 decisions recorded on 2026-12-04, plus the grace-period method (4.4) and the identity model (4.2, option A). Calls made by the designer rather than the author are marked here:

- *[designer]* SQLite for state, with the audit ledger in its own file.
- *[designer]* The store validation threshold: 90% of the previous count.
- *[designer]* `max_removed_per_run` default 50, or 5% if larger.
- *[designer]* The Application log for core.
- *[designer]* XOAUTH2 SMTP deferred to project 4.
- *[designer]* The privileged definition in 6.4.
- *[designer]* Early re-checks triggered by the sync service, with the audit reading its own ledger.
- *[designer]* Answers to the reviewer's questions in 5.2, 6.1, 6.4 and 6.5: who owns `audit.db`, dry-run sync in report-only mode, adopting v1 members, failed `-1` writes, flagged accounts that leave scope, and what counts as a clean run.
