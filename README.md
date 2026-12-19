# adhibp: Active Directory password auditing with Have I Been Pwned

`adhibp` finds Active Directory users whose password appears in the Have I
Been Pwned (HIBP) breach corpus, and gives them a fixed grace period to change
it. It is one Go binary that runs as two Windows services. It replaces the v1
PowerShell scripts, which are kept in [`powershell/`](powershell/README.md).

Licence: GPLv3.

## What it does

1. **Keeps users under a baseline password policy.** Every hour it adds the
   enabled users in your chosen OUs to a baseline group (the group a
   fine-grained password policy, or PSO, is applied to) and removes the ones
   that left. Safety limits stop it from making large unexpected changes.
2. **Downloads the full HIBP NTLM hash list** every night into a local,
   sorted, indexed store, and refuses a store that is much smaller than the
   last one.
3. **Audits the baseline group every night.** It replicates each in-scope
   user's NT hash from a domain controller, one account at a time, compares it
   with the store, and discards it.
4. **Gives breached users a grace period, not an instant lockout.** A flagged
   user's `pwdLastSet` is set to "now" and the user is added to a second
   ("rotate") group whose PSO has a maximum password age of `grace_days`. The
   normal Windows prompt warns the user, and the password expires exactly
   `grace_days` later. When the user changes it to a clean password, the
   account is cleared and removed from the rotate group.
5. **Tells you.** Events go to the dedicated `adhibp-Operational` and
   `adhibp-Admin` Windows event logs (and, by default, still to the Application
   log), optionally to syslog (CEF or JSON) and to a daily email digest, with immediate email for
   severe events.

It starts in **report-only** mode: it computes and reports everything and
changes nothing, the hourly sync included, until you run `adhibp enforce on`
(or `enforce auto`).

**Where the mode lives.** The audit ledger (`audit.db`) holds the enforcement
mode, and it is the only authority. `enforcement.mode` in the config is only a
seed: `apply` writes it into a newly created `audit.db` and never again, and
`plan` warns when the two disagree. Change the mode with
`adhibp enforce on|off|auto -m "<reason>"`. The sync follows the ledger: in
`report-only` (or when it cannot read the audit's snapshot) it runs dry and
writes no group membership; in `auto` and `enforced` it writes.

Why not expire passwords on a schedule? NIST SP 800-63B says verifiers
*should not* require periodic changes but *shall* force a change when there is
evidence of compromise. A password found in a breach list is that evidence.

## Warning: the host is tier 0

The audit service holds *Replicating Directory Changes* and *Replicating
Directory Changes All* on the domain. That is the same right an attacker uses
for DCSync, and it can replicate any password hash in the domain. Anyone who
controls the host, or controls the audit service's gMSA, can do the same.

- Treat the host as a domain controller. Dedicate it to this tool, keep the
  local Administrators group to the people who must administer it, and apply
  your tier-0 controls (host firewall, EDR, no browsing, restricted logon).
- `adhibp init` warns when the host runs other services or has extra local
  administrators. `adhibp plan` warns about related problems. Neither is a
  complete check.
- Tell your SOC before the first run. The audit will raise DCSync alerts, and
  you should scope detections and EDR exclusions to the audit window
  (`audit.window`) and the audit gMSA.
- Restrict who can retrieve each gMSA's password: the host's computer account,
  and for the audit gMSA the gMSA itself. `apply` sets this.

## Rights and objects `apply` creates

| Identity | Rights |
|---|---|
| **Sync gMSA** (default `gmsa-hibp-sync`) | Password retrievable by the host's computer account. Write `member` on the shadow (baseline) groups. Start and query status of the `adhibp-audit` service. Default read access elsewhere. |
| **Audit gMSA** (default `gmsa-hibp-aud`) | Password retrievable by the host's computer account and by itself. *Replicating Directory Changes* and *Replicating Directory Changes All* on the domain head. Write `member` on the rotate group. Write the `pwdLastSet` property and *Reset Password* on user objects in the audit scope's OUs (inherited ACEs): a flag restarts the password clock by writing `pwdLastSet = 0` then `-1` (a lone `-1` on a password that is not expired is ignored), and domain controllers refuse both writes unless the caller also holds *Reset Password* on the user. The audit never sets a password. A `-1` that fails for any reason other than access denied is retried once. If the `-1` is refused, or fails twice, the password is left expired (must change at next sign-in), the account is still flagged, 1107 `unexpire_failed` is raised at severity 7 (before the group add, so a failed add cannot hide it) and the unexpire brake trips for the rest of the run (see below). |
| **Sync gMSA, additionally** | For the hourly drift check: Read (`GenericRead`) on each managed PSO, and List Contents plus Read Control (`0x20004`, this object only) on the Password Settings Container (`CN=Password Settings Container,CN=System,<domain>`), so the PSOs are visible to it where hardened domains remove the default list access and it can read the container's DACL. These are the only rights release 2 adds; no write right is added. `plan` grants them (the container grant is [DA]) before it revokes anything. |
| **PSO gMSA** (only with `policies.staging`, default `gmsa-hibp-pso`) | Password retrievable by the host's computer account. Read and write-property on exactly the eight stageable attributes of each managed PSO (min length, history, complexity, max age, min age, lockout threshold, duration and observation window): 9 ACEs per PSO (one read, eight write-property). List Contents plus Read Control on the Password Settings Container (one ACE, the same as the sync gMSA's, so it can see the PSOs). Nothing on groups, users, `precedence`, `msDS-PSOAppliesTo` or any other PSO attribute. See "Staged PSO changes". |
| **Services** | `adhibp-sync` and `adhibp-audit`, and with `policies.staging` `adhibp-pso` (demand start, started by `adhibp-sync`). Each gets "Log on as a service" granted locally. `plan` warns if a GPO defines that right, because the GPO overwrites local grants. |

`apply` also creates the baseline and rotate groups and PSOs, the state
folders and the admin-only registry. It records every object it created or
adopted by objectGUID, and tags nothing in AD. Accounts protected by
AdminSDHolder do not carry the inherited `pwdLastSet` right. Privileged
accounts get no grace period: the audit forces their expiry by writing
`pwdLastSet = 0` when it can write `pwdLastSet` on the protected account.
Otherwise it adds the account to the rotate group only, so the password
expires at `pwdLastSet` + `grace_days`, and alerts at severity 9 (see
"Other rules"). Granting the audit gMSA *Write pwdLastSet* on the
AdminSDHolder object makes the expiry immediate; that is an optional,
deliberate administrator decision, and `apply` does not do it.

gMSA names must be 15 characters or fewer.

## Requirements

- A domain-joined Windows Server 2016 or later host. The code also builds and
  tests on Linux, but the services, pipe and `apply` need Windows.
- LDAPS (TCP 636) on the domain controllers with a certificate the host trusts.
  AD only returns a gMSA password over an encrypted channel.
- A KDS root key in the domain, at least 10 hours old.
- A Domain Admin (or equivalent delegated) account to run `apply`.
- Outbound HTTPS to the HIBP range API for the hash download.

Run [check 1](docs/testing/production-checks.md) (the gMSA self-read) before
anything else, and the rest of the production checks before you enforce.

## Quick start

All commands run in an elevated prompt on the host. Every command that
changes state needs `-m "<reason>"`; the reason is recorded in the audit event.

```
adhibp init -m "initial setup" --domain corp.contoso.com --timezone America/Vancouver ^
  --host 'PWAUDIT01$' --include-ou "OU=Staff,DC=corp,DC=contoso,DC=com" ^
  --exclude-ou "OU=Service Accounts,DC=corp,DC=contoso,DC=com"
adhibp plan -out first.plan
adhibp apply first.plan -m "initial setup"
```

1. **`init`** checks prerequisites (domain join, LDAPS, functional level, KDS
   root key, Entra Connect, other services and local admins on the host), shows
   the enabled-user count per include OU and the users no rule covers, and
   writes the config in `report-only` mode. Run it with no arguments in a
   terminal, or with `--wizard`, for the question-by-question form. Giving the
   flags is the unattended form. `--no-checks` skips the directory checks.
2. **`plan`** lists every change: AD objects, ACEs, services, rights and
   folders. It changes nothing. Read it. Objects that need Domain Admin are
   marked.
3. **`apply`** carries out the plan. If the directory, host or config changed
   since you saved the plan, it refuses (see "Operating notes").
4. Start the services (`adhibp-sync` runs the hourly and nightly jobs; it starts
   `adhibp-audit` itself). Watch `adhibp status` and the Application log.
5. After the report-only period, `adhibp enforce on -m "<reason>"` (or
   `enforce auto` to switch after `report_only_runs` clean runs). Editing
   `enforcement.mode` in the config does not change the mode of an installed
   system.

A sample config produced by `init` is in
[`docs/adhibp.example.yaml`](docs/adhibp.example.yaml). Group names in the
config are sAMAccountNames, not DNs. OUs are stored by objectGUID once
resolved, so renaming or moving one does not break anything.

### Script-based installs

`adhibp apply --emit-ps1 out.ps1` writes the plan as an idempotent PowerShell
script and changes nothing. If you install that way, you must still run
`adhibp apply` once before the services start, because the script cannot
create the admin-only registry or the databases.

### Coming from v1

`adhibp import-v1 --host 'PWAUDIT01$' -m "<reason>" task1.xml task2.xml ...`
reads v1 scheduled tasks exported with `Export-ScheduledTask`, writes an
equivalent config that **adopts** the existing groups, PSOs and gMSAs, and lists
the v1 tasks to disable once v2 runs. It adopts nothing by itself: it prints
what `apply` will adopt, and `plan` and `apply` do the adopting. Use `--out` to
write somewhere other than the default config path. `plan` then shows only the
differences, such as the rotate PSO's maximum age becoming `grace_days`. See
the cutover steps in [production checks](docs/testing/production-checks.md).

## Commands

Common flags: `--root` (state directory, default `C:\ProgramData\adhibp`),
`--config` (default `<root>\adhibp.yaml`) and, on commands that change state,
`-m <reason>` (required).

| Command | What it does |
|---|---|
| `init` | Writes the config and checks prerequisites. `init --modify -m <reason>` instead edits the existing config with validated answers (DC choice, shadow OUs, baseline policy numbers, PSO precedences, grace days, audit window ...; group, gMSA and domain names are not offered). It never applies: run `plan` and `apply` next. Flags: `--domain`, `--timezone`, `--include-ou` and `--exclude-ou` (repeatable), `--host`, `--baseline-group`, `--rotate-group`, `--sync-gmsa`, `--audit-gmsa`, `--grace-days`, `--window`, `--audit-time`, `--smtp`, `--mail-from`, `--mail-to`, `--syslog`, `--preset` (only `nist`), `--server`, `--no-checks`, `--force`, `--wizard`. |
| `plan [-out file] [--include-staged]` | Shows what `apply` would change. Pending staged changes are not part of it (they show as `staged` lines); `--include-staged` plans them as changes now (see "Staged PSO changes"). `--force-adopt` plans to adopt managed paths whose owner is not SYSTEM or Administrators. `--reset-ledger`: see "Ledger files and `--reset-ledger`" below. It also warns how many passwords would expire at once (see "Mass-expiry warnings" below). |
| `apply [planfile] [--emit-ps1 out.ps1] [--include-staged]` | Applies a saved plan, or re-plans if none is given. `--include-staged` applies the pending staged changes now, as the config says, and cancels those entries (1900 `stage_cancel`); a plan made with it must be applied with it, and it cannot be combined with `--emit-ps1`. `--force-adopt` and `--reset-ledger` as for `plan`; a plan made with either must be applied with the same flag. |
| `import-v1 --host <PC$> task.xml ...` | See "Coming from v1". Also `--out` and `--force`. |
| `status [user]` | Live state from the sync service's status pipe: mode, flagged count, coverage gaps, store version, count and age, last nightly audit, each job's next and last run. With a user: flagged or not, deadline, offences, whether the password changed since, and whether the password is expired (`pwdLastSet = 0`, must change at next sign-in). |
| `enforce on\|off\|auto` | Sets the ledger's mode to `enforced`, `report-only` or `auto` (events 1910 and 1900). The sync follows at its next run: dry in `report-only`, writing in `auto` and `enforced`. In every mode the audit still releases flagged users who now have a clean password (removes them from the rotate group and closes the flag) on complete runs. If `enforce` cannot refresh `snapshot.json` it exits 1: after `off` it first removes the snapshot (a missing snapshot means a dry sync), and exits 1 only if that fails too, telling you to stop the sync service; after `on` or `auto` the sync stays dry until the next audit run. Fix the cause and run the same command again. |
| `exception add <user> --owner --reason --expires <date\|90d>` | Exempts an account from enforcement (it is still reported). At most 365 days. `exception extend <user> --expires <date\|90d> -m <reason>` renews one (same owner and reason), `exception list` and `exception remove <user> -m <reason>` too. Expired exceptions lapse by themselves. |
| `pause <duration> -m <reason>` | Stops the nightly pipeline from writing to AD, and `adhibp-pso` from applying staged changes, for at most 7 days (`90m`, `36h`, `2d`). See "Pausing". Exit 0 on success, 2 on a usage error (bad or too long duration, a missing reason, a reason with control characters such as a newline). |
| `resume -m <reason>` | Ends the pause now. Refuses with "not paused" when there is none or it has already ended. |
| `ui` | The full-screen dashboard. See "Dashboard". Needs an interactive console. |
| `unflag <user>` | Removes the account from the rotate group and records it in the ledger. If the password is expired (`pwdLastSet = 0`, for example after `unexpire_failed`), it says so: unflag does not undo that, and the user must change the password at next sign-in. |
| `run sync\|hashes\|audit` | Runs a job now. `hashes update` is the same as `run hashes`. |
| `secrets set smtp` | Prompts for the SMTP password and sends it over the admin-only pipe to the sync service, which keeps it under DPAPI. |
| `test email\|syslog` | Sends a sample to each configured output. |
| `sync reregister-ou <DN>` | Confirms a deleted and recreated include or exclude OU (new objectGUID, same DN) is the intended one. |
| `doctor gmsa-self ...`, `doctor ldaps ...`, `doctor replication-dc` | Diagnostics. `gmsa-self` is check 1. `replication-dc` prints the DC the audit would replicate from and the LDAP DC, and exits 1 when `dc.replicate` falls back. `status` prints the same line. |
| `uninstall --plan` | Lists everything `apply` created, newest first. It removes nothing; remove those objects by hand. |
| `history [--all] [-n N]` | Lists config versions (id, time, caller, kind `apply` or `rollback`, build, reason). A `*` after the kind marks the baseline recorded for an install made before history existed. `--all` also merges admin actions, enforcement mode changes and exceptions. `-n` limits the rows (default 20, 0 = all). |
| `diff [N [M]]` | Shows the config key changes between versions N and M, between N and the config file on disk, or (no arguments) between the latest version and the file on disk. |
| `show N` | Prints the config as it was in version N. |
| `rollback N -m <reason> [--discard-edits] [--yes]` | Returns the config to version N: shows the plan, asks to confirm, then applies it and records a new version of kind `rollback`. `--discard-edits` replaces edits to `adhibp.yaml` that were not applied; without it, such edits stop the rollback. |
| `drift` | Compares live state with the last applied version and lists the differences (see "Drift detection"). Exit 0 none, 1 differences, 2 usage error, 3 only check errors (rows it could not read or derive), 4 it could not run (no applied version, no directory). |
| `drift revert -m <reason> [--yes]` | Plans the last applied version against live state, shows the plan and the current differences, asks to confirm and applies, fixing only what drifted. Records a new version of kind `drift_revert`. |
| `drift adopt <object> <attribute>... \| all -m <reason> [--yes] [--discard-edits]` | Writes the live values of the named drifted PSO settings into the config and applies that as a new version of kind `drift_adopt`. |
| `stage --at <time> [--allow-weaken] -m <reason>` | Needs `policies.staging: true`. Stages the PSO setting changes in the config for `adhibp-pso` to apply at `<time>` instead of applying them now: only the eight stageable settings (min length, history, complexity, max and min age, lockout threshold, duration and window). `<time>` is RFC 3339 (`2027-01-12T06:00:00-07:00`) or `YYYY-MM-DD HH:MM` in the host's time zone; it must be in the future and at most 180 days ahead, and a local time a daylight saving change skips is refused. The due time is stored and printed in UTC; the change applies at the first hourly sync tick at or after it, and the command notes this when the time is not on the hour. A rotate PSO that inherits the change is staged too. Refused (exit 2): a config that differs from the latest applied version in any key but those eight settings (a schedule, output or audit edit ...: "apply the other edits first (adhibp apply), then stage"); any other pending change in the plan (a group, OU, `precedence`, `applies_to` ...: apply it normally first, then stage); a weakening change without `--allow-weaken` (the weakening settings are marked `weakens` and event 1802 is raised); and a config value that differs from the value an already pending entry sets ("cancel it first"). Exit 0 staged, 1 an error. See "Staged PSO changes". |
| `stage list` | Lists the pending staged changes: id, due time (local and UTC), each PSO setting old → new, whether it weakens, caller and reason. |
| `stage cancel <id> -m <reason>` | Removes a pending staged change (event 1900 `stage_cancel`) and rewrites `desired.json` without it. The edit to `adhibp.yaml` stays: the settings it holds are then planned as ordinary changes. An unknown id exits 1, and so does an entry already due while `adhibp-pso` is running (it may be applying it: retry once it has stopped). |
| `version` | Prints the version, commit and build date. |
| `upgrade <new.exe> -m <reason> [--yes] [--now] [--allow-dev] [--allow-downgrade]` | Replaces the installed `adhibp.exe` with a new build. Checks the new build's version and shows both versions and the new file's SHA-256, waits for a running audit (`--now` stops it and the run is marked partial), stops the services, snapshots the state to `admin\upgrade-<old version>\`, keeps the old exe as `adhibp.exe.prev`, starts `adhibp-sync` and waits up to 60 s for it to report the new version. If anything fails after the services stop, the old exe and snapshot are put back and the old version is started (event 1931). An unstamped `dev` build is refused without `--allow-dev`; an older build without `--allow-downgrade`. An installed build whose version does not parse is treated as `unknown` (with a warning) and also needs `--allow-downgrade`, since the new build may be older. Run it with the new build (`.\adhibp-new.exe upgrade .\adhibp-new.exe -m ...`): it finds the install from the service, and a build up to v2.3.0 cannot read the reply of a newer service whose status has new fields, so run by the installed build it waits 60 s and rolls back (1931 `no_answer`). |
| `upgrade --rollback -m <reason> [--restore-snapshot] [--yes] [--now]` | Swaps `adhibp.exe.prev` back in (the build it replaces becomes the new `.prev`), once no database (`apply.db`, `state.db`, `audit.db`) is at a higher schema than its copy in the snapshot taken before the upgrade from that build (`admin\upgrade-<previous version>\`) and the previous build's `plan` accepts the current state. If either fails because of a newer database schema or config keys, the command refuses and names the reason; `--restore-snapshot` then also puts back the snapshot taken before the upgrade, after listing the config versions and ledger changes that are lost. The state it replaces is kept in `admin\rollback-<installed version>\`. A `plan` failure for any other reason (the directory unreachable, say) is shown with its first line: fix it and retry. Rolling back to a build from before config history always needs `--restore-snapshot`: its `apply.db` has no history tables, the new build adds them, and the old build refuses a schema newer than its own. It also recovers an install whose exe is missing while `.prev` exists. |
| `service sync\|audit` | The service entry points. `apply` configures the services to run these; you do not run them by hand. |

Notes on specific commands:

- **Ledger files and `--reset-ledger`.** `audit.db`, `state.db`,
  `relay.cursor` and `smtp.secret` are kept when `admin\apply.db` is lost,
  distrusted or has no record of them, provided each passes the same direct
  checks `apply.db` gets: owned by SYSTEM or Administrators (`relay.cursor`
  and `smtp.secret` may also be owned by the sync gMSA, which writes them),
  no ACL entries of its own (only what its folder passes down), no writer
  other than the folder's gMSA, and not a reparse point; database side files
  (`-wal`, `-shm`, `-journal`) must be owned by SYSTEM or Administrators.
  `plan` then re-adopts them into `apply.db` and the ledger keeps its flags,
  exceptions and mode. A file that fails the checks makes `plan` and `apply`
  refuse, naming each file and what it holds. Fix it by hand (if a `-wal` or
  `-shm` is the problem, start and then cleanly stop the service that owns the
  database: a clean close checkpoints the `-wal` into the database and removes
  both. A crashed service leaves them behind, and the `-wal` may hold
  committed ledger rows, so never delete a `-wal` by hand) or run `plan
  --reset-ledger` and `apply --reset-ledger -m "<reason>"`, which move those
  files aside (renamed `*.preexisting-<time>`, not deleted), create new ones,
  and emit 1900 with action `reset_ledger`. A plan that moves `audit.db` aside
  starts with a `!!!` banner: this discards flags, exceptions, offences and
  the enforcement mode, and the new `audit.db` takes the config's mode.
- **Mass-expiry warnings.** AD expires a password at once when a policy with
  a shorter maximum age starts to apply to it. With `baseline.max_age` greater
  than 0, `plan` counts the in-scope users the shadow rules would add to the
  baseline group whose `pwdLastSet` is older than that ("N passwords will
  expire at once when the sync first writes the baseline group"); the sync
  adds them all in its first run after `enforce auto` or `enforce on`. When
  the rotate PSO (or the baseline PSO) is new or its maximum age is being
  lowered, as when an adopted v1 rotate PSO drops to `grace_days`, it counts
  the group's current members whose password is older than the new maximum
  age. Users who already must change (`pwdLastSet` 0) and passwords that never
  expire are not counted. These are warnings only; nothing is capped or
  refused, and `apply` does not compare them with the plan file.

- `run sync` and `run hashes` go through the sync service over its pipe; the
  CLI starts the service if it is not running. `run audit` starts the audit
  service directly, and respects `audit.window`. `run audit --outside-window
  -m "<reason>"` writes a one-shot override that the audit service honours
  once and that expires within an hour.
- `run` and `secrets` need an elevated administrator. The status pipe is open
  to Administrators plus the optional help-desk group named by `status_group`
  in the domain config (a sAMAccountName). If the pipe is down, `status` falls
  back to the last audit snapshot.
- `status user` from that snapshot shows only **open** flags. An account that
  was cleared reads "not flagged".
- `test email` from the CLI works only with `auth: none`. With `plain` or
  `login` the SMTP password is DPAPI-scoped to the sync service, which the CLI
  cannot read.
- The `-m` reason is sent as free text to your SIEM in the 1900 event. Do not
  put user names in it.

## Configuration

The config lives at `C:\ProgramData\adhibp\adhibp.yaml`. See the
[sample](docs/adhibp.example.yaml) for every key `init` writes. The ones you
are likely to change:

| Key | Meaning |
|---|---|
| `domains[].shadow[].include` / `exclude` | OUs (by DN) whose enabled users are kept in the baseline group, minus the excluded OUs. |
| `domains[].shadow[].max_removed_per_run` | Sync safety limit (default 50, or 5% of the group if larger). |
| `domains[].audit.scope` | Groups (sAMAccountNames) whose transitive members are audited. |
| `domains[].audit.grace_days` | Days a flagged user has to change the password. |
| `domains[].audit.window` | Required. When replication is allowed, `HH:MM-HH:MM` in `schedule.timezone`. |
| `domains[].audit.replication_concurrency` | How many accounts the audit replicates at once, each on its own DRSR connection (default 4, 1 to 16). |
| `domains[].dc.prefer` / `fallbacks` | The DC for every LDAP read and write (default the PDC emulator), then the fallbacks in order. |
| `domains[].dc.replicate` | The DC the audit replicates hashes from: `nearest` (default; a writable DC in this host's AD site, found by the DC locator; never an RODC), `pdc`, or a DC host name. Falls back to `dc.prefer` (logged) when it cannot be used. LDAP never uses it. |
| `domains[].enforcement.mode` | Seed for a new `audit.db` only: `report-only`, `auto` (switches to enforced after `report_only_runs` clean runs) or `enforced`. After `apply`, use `adhibp enforce`. |
| `domains[].enforcement.backlog` | First enforced run: `all`, or `waves` with `per_day`. One-shot: see "Backlog" below. |
| `domains[].enforcement.max_new_per_run` | Circuit breaker (default 200). |
| `domains[].status_group` | Optional help-desk group allowed to read the status pipe. |
| `schedule` | `timezone` (required, IANA), `sync` (`hourly`), `hashes` and `audit` (required, inside `audit.window`) times. |
| `hashes` | `mode: full`, `max_age` (required, greater than 0; `init` and `import-v1` write `7d`), `concurrency` (default 32). A config without `hashes.max_age` fails validation. The store keeps the current and previous versions (about 31 GB each) and a refresh needs 1.1 × the current size free before it starts, so leave room for about 3 stores (roughly 100 GB) on the volume that holds `hashes`. |
| `outputs` | `eventlog` (`true`, or a mapping with `enabled` and `legacy_application_log`, see "Event Log channels"), `syslog` targets (format `cef` or `json`), `email`, `jsonl.dir`, `account_names`. |

`outputs.account_names` accepts only `plain` in this version. The event layer
can hash or drop names, but the config does not select those modes yet.

### Choosing a policy

`init --preset nist` (the only preset) sets a baseline PSO that follows NIST SP
800-63B: 15 or more characters, no composition rules, no expiry, 24 passwords
of history, lockout after 10 attempts. The rotate PSO copies every baseline
setting except the maximum age, which becomes `grace_days`.

## Grace period, Windows prompt and Entra

**Set the Windows policy "Interactive logon: Prompt user to change password
before expiration" to at least `grace_days`** (default 14) on the workstations
your users sign in to. Windows' own default is 5 days, so with a 14-day grace
period a user would only get a prompt for the last 5. The grace period is the
Windows expiry mechanism; this policy decides how early the user sees it.

**Entra ID hybrid caveat.** If you use Entra Connect, on-premises password
expiry may not reach cloud sign-in. A user who mostly uses cloud applications
may never see the Windows prompt, and cloud sign-in may not enforce the
on-premises expiry. `init` warns when it finds an Entra Connect account. Decide
how breached users will be told and made to change their password in the cloud
(for example with a Conditional Access or Identity Protection policy) before
you rely on the grace period for them.

Other rules worth knowing:

- Privileged accounts (`adminCount=1` or a member of Domain, Enterprise or
  Schema Admins, Administrators, or the Account, Server or Backup Operators
  groups; the groups are found by well-known SID, domain SID + 512, 519, 518
  and S-1-5-32-544, 548, 549, 551, so a moved or renamed group is still found,
  and a group that does not exist raises 1303 and makes the run partial) are flagged with **no grace**: the audit writes `pwdLastSet = 0`, so
  the password has expired and must be changed at the next logon, then adds
  the account to the rotate group. Event 1102 at severity 9, with `expires_at`
  = the run time. If that write is **denied** (AdminSDHolder, see above), the
  expiry is not forced: the account is still added to the rotate group, its
  flag expires at `pwdLastSet` + `grace_days` (or now, if that has passed),
  and event 1102 at severity 9 carries `outcome=group_only` and
  `detail=expire_denied` with that true `expires_at`. Each enforced nightly
  tries the write again while the password is unchanged, so granting the right
  later takes effect without other action. A denied retry sends 1102 at
  severity 9 again (`outcome=group_only`; outside `enforced` as a dry run with
  the same fields), but keeps the first denial's `expires_at` and does not
  count as a new flag. Any other write error, or a failed
  group add, is recorded as an enforcement failure (event 1107 at severity 9,
  reason `expire_failed` or `group_add_failed`) and retried the next run. A
  later password change clears the flag as for any account.
- An account whose password **has already expired** (from
  `msDS-UserPasswordExpiryTimeComputed`, or when that value cannot be read) is
  only added to the rotate group: the `-1` write would make the expired,
  breached password valid again. Its flag expires at the flag time and event
  1100 has reason `already_expired`. The same goes for `pwdLastSet = 0`
  (reason `no_reset`).
- Accounts whose password never expires, accounts with an SPN, and accounts
  with a valid exception are reported (events 1103 to 1105) but not enforced.
- If the `pwdLastSet = 0` write fails (denied, AdminSDHolder, blocked
  inheritance), nothing changed and the account is **not** added to the
  rotate group, so an old password never expires without warning. It is
  recorded as an enforcement failure (event 1107 `reset_denied` or
  `reset_failed`) and retried the next run.
- If the `0` succeeds but the `-1` is refused, or fails twice, the
  password is left expired: the account is flagged with an immediate expiry
  and 1107 `unexpire_failed` is raised at severity 7. **The unexpire brake**
  then trips: for the rest of that run no further `0`-then-`-1` write is
  made, since each could expire another user's password with no warning.
  The remaining would-be flags write nothing: they are recorded as
  enforcement failures and retried the next run, and their decision event
  (1100, or 1107 for a retry) is sent as not applied (`mode=report-only`)
  with `outcome=deferred` and `detail=unexpire_brake`, as for flags the
  circuit breaker holds; accounts already at `pwdLastSet = 0` or already expired are still
  added to the rotate group. One 1200 `detail=unexpire_failed` (severity 8)
  gives the number held (`held`), and the run is not clean.
- A user who changes the password to another breached one stays in the rotate
  group and the offence count goes up (event 1106). A privileged account gets
  no grace this time either: its password is expired again at once as above
  (event 1102 at severity 9 with the offence count), and the original
  `pwdLastSet` is kept.
- A flagged account that leaves scope stays flagged until a clean hash clears
  it. Disabled or deleted accounts are closed.
- A **partial** run (any account failed to replicate, or the window ran out)
  can add flags but never clears them. Outside `enforced` it closes nothing
  either: disabled and deleted accounts keep their flags until a complete run.
- **Removals run in every mode.** In `report-only` and `auto`, a complete run
  still releases flagged users: an open flag whose user now has a clean
  password (or is disabled, deleted or excepted) is closed and the user is
  removed from the rotate group; event 1101 has `outcome=applied`. Nothing
  else is written outside `enforced`: new flags, resets and group adds stay
  dry runs, and rotate-group members with no ledger row (for example v1's,
  side by side) are left alone. So `enforce off` releases users as they change
  their passwords instead of keeping them in the rotate group.
- **Fresh connection for writes.** The audit opens a new LDAP connection to
  the same DC after the scan and before its first write, because a long scan
  can outlast the DC's idle timeout (15 minutes by default). Accounts found
  outside the scope (flagged accounts that left it, rotate-group members) are
  read before the scan starts, for the same reason.
- **No password, no clear.** An account whose replication returns no
  password hash is never cleared or closed as clean: a flagged or adopted
  account stays as it is and is reported. If more than 1% of the replicated
  accounts, or more than 10 (whichever is smaller), come back with no
  password, the run is partial and not clean and event 1300
  `detail=secrets_missing` fires at severity 7. That almost always means the
  audit gMSA lost *Replicating Directory Changes All*.
- **Replication failures are an alert.** A DC can refuse replication outright
  (for example `ERROR_DS_DRA_ACCESS_DENIED` when *Replicating Directory
  Changes All* is missing) rather than return objects with no password. With
  the same threshold as `secrets_missing`, event 1300
  `detail=replication_failed` fires at severity 7 with `counts=failed=N
  attempted=M`; the run is partial and not clean. The first few distinct DRSR
  errors are written to `logs\audit\service.log` with the account's
  objectGUID. In the counts, `scanned` is every account the scan reached,
  including those whose replication failed (also counted in `errors`) but
  not those cut off by a stop.
- **Replication lag never decides an account.** The audit replicates from
  `dc.replicate` (the nearest DC by default) but reads and writes LDAP on
  `dc.prefer`. If the replicated `pwdLastSet` differs from the one LDAP read
  (or is missing while the two DCs differ), the hash may be stale: the account
  is left as it is this run (report `outcome=deferred`,
  `detail=replication_lag`) and checked again next run. A password changed
  moments before the run is caught the next night. A deferred account is not
  counted or reported as breached, keeps its place in the backlog queue, and
  does not lower the stored breached count the circuit breaker compares
  with. A few deferred accounts (a password changed at another site within
  the replication interval) leave the run clean; if more than 1% of the
  replicated accounts, or more than 10, were deferred, the run is not clean
  (no `auto` credit) and 1300 `detail=replication_lag` fires at severity 7.
- **A stop is not a replication failure.** Replications cut off by a service
  stop are counted as not reached (the run is partial), not as failures, and
  never raise `replication_failed`.
- **Rotate-group members outside the scope** are audited too, so an adopted
  member is adopted or cleared. A nested group or computer in the rotate group
  is left alone.
- **Report-only covers the would-be scope.** The sync is dry in report-only,
  so on a fresh install the scope groups are empty; the audit then also checks
  the users the shadow rules would put there, with its own LDAP reads.

**Backlog.** The backlog is one-shot: the first enforced nightly that selects
flags uses it up. After `enforce off` and then `on` again, or after a thin
backlog run, every flag that accumulated meanwhile counts as new, and the
circuit breaker (`max_new_per_run`) holds them all (event 1200) until you
raise `max_new_per_run` for a run.

## Drift detection

Drift is a difference between live state and the **last applied config
version**, for objects the registry says adhibp created or adopted. Drift
never changes what the sync or audit does. Membership of the shadow and
rotate groups is not drift: the sync and audit own it.

**What is compared.**

| Row | Compared |
|---|---|
| Each managed PSO | every setting the config sets, precedence, `reversible`, `msDS-PSOAppliesTo` (a PSO applied to anything else drifts), name, existence |
| Each managed group | name, group type (must be global security, the only kind a PSO applies to; `plan` warns otherwise), owner (must be tier 0), the guard rules below |
| Each granted ACE | present; and no extra ACE for the sync or audit gMSA on the same objects (domain head, registry objects, include OUs) |
| Each gMSA | who may retrieve the password, enabled, SPNs |
| Host | service account, start type, binary path, service security descriptor, folder and file ACLs, "log on as a service" rights, the event source |

**Watched hourly, or only by `adhibp drift`.** The sync's hourly job covers
the AD rows above and the host items the sync identity can read: service
account, start type and command, and the folders and files it can read.
Local logon rights, the event source, service security descriptors and
administrator-only paths (such as `admin\`) are checked only by `adhibp
drift` (and `plan`), run as an administrator; `drift` marks them "(not
watched hourly)". If the sync cannot read an AD row on your domain it raises
1402 `not_readable` for it (no right is added): treat that row as admin-only.

**Group guard rules.** A managed group drifts when its DACL holds an
**explicit** ACE (inherited and inherit-only ACEs are ignored) that grants a
non-tier-0 trustee, other than the sync and audit gMSAs: write, `WriteDACL`,
`WriteOwner`, `GenericAll` or `GenericWrite`; or `WriteProperty` or `Self` of
any property (a typed property counts as a membership write; no property is
on the harmless list). An explicit ACE the tool cannot decode fails closed
and is a finding ("unparsed ACE"). Tier 0 is this domain's Domain Admins,
Schema Admins, Enterprise Admins and Group Policy Creator Owners, SYSTEM and
the built-in Administrators, Account, Server, Print and Backup Operators. A
single-domain forest is the supported case: in a child domain, the forest
root's Schema Admins and Enterprise Admins would be flagged.

**`adhibp drift`** (as an administrator) prints the `desired.json` status,
then one line per difference: `<kind> <object> <attribute>: expected <x>,
found <y>`, followed by `[adoptable]` (a PSO setting `drift adopt` can take)
and/or `(not watched hourly)`; then `N differences (version V)`; then
`could not check: <row>: <detail>` for each row it could not read. Values are
shown in full whatever `account_names` says. A managed object deleted since
apply is an `exists` difference and a renamed group a `name` difference (both
found by the objectGUID in `apply.db`); a problem that would stop `plan` (a
ledger reset needed, a precedence tie) is a `could not check: plan: ...` line,
not an abort; when it leaves nothing to compare at all, `drift` prints
`not compared: <reason>` instead of a count and exits 4. Exit 0 none, 1
differences, 2 usage error, 3 only check errors, 4 the check could not run
(no applied version yet, history unavailable, no connection to a DC,
nothing compared).

`drift revert` refuses (exit 1, nothing applied) when its plan holds a change
that no current difference on the same object calls for (for example a
service description edited by hand, which drift does not compare): it lists
those changes; review them with `plan` and make them with `apply`. The
check matches by kind and object, not by attribute: any change on an object
that has a difference passes, even one unrelated to that difference, and the
changes that restore a deleted PSO, group or gMSA (its grants, link, path
ACLs, logon right) pass with its `exists` difference. Read the rendered plan
before confirming.

**`adhibp drift revert -m <reason> [--yes]`** plans the last applied version
against live state, prints the plan (including removal of extra gMSA ACEs and
deny ACEs naming a gMSA, and guard fixes) and the current differences, and
applies after confirmation. It records a new version of kind `drift_revert`
with the same config and rewrites `desired.json`. It then **re-checks**:
whatever still differs is printed as `not reverted: ...` and the exit code is
1 if anything is left or if you decline the confirmation, else 0. Revert cannot fix a renamed PSO or group
(`rename ... back by hand`), an unparsed ACE (`remove ... by hand`), extra
entries in a PSO's applies-to list (`remove the extra applies-to entries ...
by hand`), or inherited ACEs (removed at their source). It never reads or
writes `adhibp.yaml`.

**`adhibp drift adopt <object> <attribute>... | all -m <reason> [--yes]
[--discard-edits]`** accepts live PSO settings into the config. Items are the
object and attribute exactly as `drift` prints them (for example
`<pso-name> min_length`); name several one after another, or give `all` to
take every adoptable difference (the rest are listed as `not adopted`). It
starts from the latest applied version (not the file), writes the live values
in the config's own format, validates the result and applies it as a new
version of kind `drift_adopt`. The rotate PSO takes its settings from the
baseline PSO and `audit.grace_days`, so only its precedence is adoptable;
adopt the baseline setting or revert instead. Adopting a baseline setting the
rotate PSO inherits changes the rotate PSO too: the plan then shows an
`also changes <object> (inherits <setting> from baseline)` line for each
change outside the adopted objects. What the config cannot express (an extra
ACE, a changed owner, a rename) cannot be adopted; use `revert`. Unapplied
edits to `adhibp.yaml` stop the command unless you pass `--discard-edits`.
It exits 1 when `all` leaves items not adopted, when you decline, and when
the apply succeeds but `desired.json` cannot be written. `adhibp.yaml` is
written only after you confirm (a declined adopt leaves it and any `.bak`
untouched); the previous file is then kept as `adhibp.yaml.bak` and restored
if the apply fails before anything changes.

**Revoking ACEs `plan` no longer wants.** `plan` lists `revoke ace` changes
for ACEs that grant a right to the sync or audit gMSA and that the config does
not call for. It reads the domain head (the revoke is marked `[DA]`), every
registry object, every include OU in the config and every OU the registry ever
recorded an ACE on, so a removed include OU is still cleaned up. Only
explicit ACEs naming a gMSA are removed; other trustees' ACEs are never
touched. Inherited ACEs are removed at their source (the plan says where).
Registry rows for objects that are gone are cleared. An explicit deny ACE
naming a gMSA is warned about in `plan` and removed only by `drift revert`;
the guard warnings `plan` prints for managed groups are likewise corrected
only by `drift revert`. `plan` orders the new PSO read grant before any
revoke. The gMSAs themselves are not revoke targets.

**`apply --emit-ps1`.** The script revokes before it grants (the
`ObjectSecurity` merge would otherwise fold the exact ACE into a broader
existing one and the revoke would then remove both); `apply` itself grants
first. If the script stops between a revoke and its grant, the right is
missing until you run it again.

There is no database schema change: `upgrade --rollback` to a v2.1.x build
replaces the exe only. That build ignores the two new state files.

**Upgrading from v2.1.x.** The first `adhibp plan` after the upgrade applies
the release 2 rules to objects that already exist, so it may contain changes
v2.1.x never proposed. Review each one before `adhibp apply`:

- `grant ace` on each of the two managed PSOs: the sync gMSA's read grant,
  and `grant ace Password Settings Container [DA]`: its List Contents and
  Read Control grant there. The hourly drift check needs both.
- `grant ace` of the audit gMSA's pwdLastSet write and Reset Password on an
  include OU nested in another include OU: v2.1.x took the inherited copy
  from the parent as enough; release 2 wants the explicit grant on each.
- `revoke ace` for an ACE naming the sync or audit gMSA that the config does
  not call for, for example a historical Unexpire-Password grant on the
  domain head (`[DA]`). Confirm nothing else relies on it.
- `clear spn` on a gMSA that has a `servicePrincipalName` (adhibp's gMSAs
  need none).
- `enable gmsa` on a gMSA whose account is disabled.

Until the first `apply` on an upgraded host there is no `state\desired.json`,
so the hourly drift job raises one 1402 `desired_missing` per day and checks
nothing.

**Upgrading between release 2 builds: run `adhibp apply` once.** A build
may change the `desired.json` format (format 2 names the groups a PSO
applies to by objectGUID, so a moved group is not drift). The hourly job
refuses a file of another format and raises 1402 `desired_unreadable` once
a day, checking nothing, until the next `apply` rewrites it. `apply`
rewrites `desired.json` every time it succeeds, even when the config is
unchanged and no version is recorded, so `adhibp apply -m "upgrade"` after
the upgrade is enough.

**Password Settings Container visibility.** The sync identity reads each
managed PSO by its objectGUID; `apply` grants it List Contents and Read
Control on the Password Settings Container so it can see them and read the
container's DACL. When a PSO read finds nothing, the hourly check reads that
DACL: if the grant is still there, the PSO was deleted (1400 `exists`); if
the grant is gone (or the DACL cannot be read), the container's grant is
reported missing (1400 `ace`) and the PSO rows are 1402 `not_readable`
(`pso <name> exists`), not a 1400 `exists`.

## Pausing

`adhibp pause <duration> -m "<reason>"` suspends everything that changes AD
or the ledger, for a change window or an incident, without touching the
config. The duration is a Go duration (`90m`, `36h`) or whole days (`2d`) and
at most 7 days; the reason must not contain control characters. `adhibp
resume -m "<reason>"` ends it early.

What stops while the pause is active:

- The **sync** runs dry, as in report-only: it computes the group changes and
  writes none. Its summary (1600) carries `paused=true`.
- The **audit** still runs, replicates and decides, but writes nothing to AD
  or the flag ledger (it still records the hash store baseline): every
  decision that would write is reported with `outcome=paused`, like a dry
  run. A paused nightly run still records `last_nightly`, but it does not
  change the clean-run count, the backlog or the `auto` to `enforced`
  promotion, and it does not use up the backlog run. Its start and end
  events (1000, 1001) carry `paused=true`. An audit run outside the window
  (`run audit --outside-window`) is a nightly too.

What a pause defers arrives at the first nightly after it ends: every
breached account the paused runs left alone is flagged then, at once, and a
large batch can trip `max_new_per_run` (the circuit breaker). A pause that
ends after the night's nightly has run (paused) is enforced at the next
night's nightly, not at once; `adhibp run audit --outside-window` brings it
forward. The sync starts no re-check while paused.

A sync job already in progress finishes as it started. An audit run in
progress reads the pause again just before its write phase, so a pause taken
while it scans stops its writes (its 1001 carries `paused=true`); one that has
already started writing finishes. Resuming never unpauses a run that started
paused. `pause` says so.

`adhibp-pso` honours the pause too: it writes nothing while paused (see "Staged PSO changes"). `pause` and `resume` write `state\pso\pause.json`, the file `adhibp-pso` reads (it cannot read `audit.db`), when `state\pso` exists (`policies.staging`); a failed write is a warning, and an unreadable `pause.json` holds staged changes (`adhibp-pso` fails closed).

What continues: the hash refresh, the reports, the status pipe, drift checks,
the heartbeat and the email digest. `adhibp status` leads with `PAUSED until ... (since ...) by <caller>: <reason>`.
The dashboard header shows a bare `PAUSED`, and its Dashboard tab a line
`PAUSED until ... by <caller>: <reason>` (no `since`).

The pause is stored in `audit.db` (the CLI writes it; the sync gMSA cannot
pause or resume) and reaches the sync through `snapshot.json`, so it survives
service and host restarts. If `pause` cannot refresh `snapshot.json`, it
removes the file (a missing snapshot makes the sync run dry) and exits 0 with a
warning; if it cannot remove it either, it exits 1 and tells you to stop
`adhibp-sync` (`sc stop adhibp-sync`), and you run `pause` again.

Events: 1920 when it starts (`until`, `since`, `reason`, `caller`, `via`);
1921 when it ends, with `detail=manual` (`resume`) or `detail=expired`; 1922
(severity 7) at the first sync tick after each whole 24 hours of a pause. A
pause that runs out stops affecting the sync at its end time, but nothing
records that until the **next audit run**, which clears it and raises 1921
`detail=expired`. `resume` after the end time answers "not paused: the pause
ended at ...".

## Staged PSO changes

A change to a password policy normally applies the moment you run `apply`.
With staging you instead record the change now and let a small service apply
it at a time you choose, for example 06:00 on a Monday after a change notice
went out. Staging covers only the eight PSO settings a policy change usually
touches: minimum length, history, complexity, maximum and minimum age, and
the lockout threshold, duration and observation window. It is off by default.

**Turning it on.** Add to the domain config, then `plan` and `apply`:

```yaml
policies:
  staging: true
identities:
  pso:
    gmsa: gmsa-hibp-pso
    host: HOST01$
```

The PSO gMSA must differ from the sync and audit gMSAs and obeys the same
15-character limit. `plan` shows the gMSA, its "Log on as a service" right,
the `adhibp-pso` service (demand start), the folders and files below and the
ACEs; `apply` creates them and `plan` then says "No changes". The PSO gMSA
gets, on each managed PSO, read plus write-property on exactly the eight
attributes (9 ACEs per PSO), and List Contents plus Read Control on the
Password Settings Container (one ACE, the same grant the sync gMSA has, so it
can see the PSOs on hardened domains). The container ACE is [DA]. It can write
no other attribute of a PSO (`precedence`, `msDS-PSOAppliesTo` and the rest
are out of its reach), nothing on groups or users, and it reads nothing the
sync gMSA can write.

**Staging a change.** Edit the PSO settings in `adhibp.yaml` as usual, then
stage instead of applying:

```powershell
adhibp plan                      # shows the edit as "update pso ..."
adhibp stage --at "2027-01-12 06:00" --allow-weaken -m "change 4711: relax history"
adhibp stage list
adhibp plan                      # "staged" lines, and "No changes"
```

`stage` shows each setting it stages (`old → new`, `weakens` when the change
lowers the policy) and prints the due time in UTC and local. `--at` is RFC
3339 (`2027-01-12T06:00:00-07:00`) or `YYYY-MM-DD HH:MM` in the host's time
zone; it must be in the future and at most 180 days ahead, and a local time
that daylight saving skips is refused. `adhibp-pso` is started by the sync's
hourly tick, so a time that is not on the hour applies at the first tick at or
after it, and `stage` says so. When the baseline change is inherited by the
rotate PSO, the rotate PSO is staged in the same entry.

`stage` refuses, with exit 2 and nothing written:

- a config that differs from the latest applied version in a key other than
  the eight stageable settings (`adhibp diff` shows them): apply the other
  edits first (`adhibp apply`), then stage. The version the import records
  holds the whole file, so an unapplied edit would otherwise be recorded as
  applied;
- a plan that holds anything besides PSO setting changes (a group, an OU, a
  `precedence` or `applies_to` change ...): apply that normally first, then
  stage;
- a change that weakens the policy (lower minimum length or history, complexity
  turned off, a longer maximum age or none, a shorter minimum age, shorter observation window, a higher lockout threshold
  or none, a shorter lockout duration) without `--allow-weaken`; with the flag it
  raises event 1802 at severity 7;
- a config value that differs from what an already pending entry sets for that
  PSO: cancel that entry first (`stage cancel <id> -m <reason>`).

**While a change is pending.** It is not desired yet. `stage` (and `stage
cancel`) rewrite `desired.json` for the latest version with the pending
entries, so no `apply` is needed between staging and the due time. `plan` shows `staged`
lines (`staged  pso baseline  history 24 → 15 for 2027-01-12 06:00 MST (id)`)
and plans no change for those settings, so `apply` leaves them alone; the
config says the new value, the PSO still holds the old one, and drift accepts
the old value before the due time and either value after it (the hourly drift
job raises no 1400). `plan` warns about a YAML edit to a staged setting that
no longer matches the entry (cancel and re-stage to change it) and about an
entry made for a PSO that has since been deleted and recreated (a different
objectGUID: the entry is ignored and `adhibp-pso` will refuse it). To apply a
pending change now, `plan --include-staged` and `apply --include-staged -m
<reason>` apply it as the config says and cancel the entry (1900
`stage_cancel`); this cannot be combined with `--emit-ps1`.

**What `adhibp-pso` does.** The sync's hourly `start-pso` job starts it every
hour while a due time in `due.json` is at most 25 hours old, and once a day
while only older ones remain (it then records them `late`). The job exists only
when `policies.staging` was on when `adhibp-sync` started; an `apply` that turns
staging on or off restarts the sync, and `adhibp status` then lists
`start-pso`. When `due.json` cannot be read or `adhibp-pso` cannot be queried or
started, the sync raises 1803 (severity 7, at most once a day per cause:
`detail` = `due_unreadable`, `query_failed` or `start_failed`). Once it has
started `adhibp-pso`, the job waits for it to stop (10 minutes at most) and
relays its events at once. It runs as the PSO gMSA, handles
each due entry without a final result in due order, and exits. For each entry
it reads every PSO of the entry by objectGUID and writes only when each holds
exactly the values the entry expects; it then writes the eight attributes and
reads each PSO back. It writes nothing unless it can open `results.jsonl` for
append first, so a write is never left without its result. Outcomes, recorded in `results.jsonl` and as an event:

| Outcome | Event | Meaning |
|---|---|---|
| `applied` | 1800, one per PSO (severity 5; 7 for a weakening change) | Written and read back. `before` and `after` carry the values. Also when every PSO already holds every new value (an earlier run wrote them but could not record the result): nothing is written, the result's detail is `already applied` and 1800 carries `detail=already_applied`. |
| `drifted` | 1801 `detail=drifted` | A PSO no longer holds the expected values (hand edit, recreated PSO, or an unreadable PSO: the read error is in the result's detail). Nothing is written. |
| `paused` | 1801 `detail=paused` | `pause` is active, or `pause.json` is unreadable (fail closed). Nothing is written; once, not every start. After `resume` the entry applies at the next start, provided it is still within 24 hours of its due time. |
| `write_failed` | 1801 `detail=write_failed` | A write or the read-back failed. The first failure stops the entry: no later PSO is written, and nothing is rolled back. |
| `late` | 1801 `detail=late` | The entry is more than 24 hours past its due time (service down, or a long pause). Not applied, so a weakening never lands unexpectedly. Raised at the first start after that: within the next day, since `start-pso` keeps starting `adhibp-pso` once a day for old due times. If `adhibp-pso` cannot be started at all, 1803 is raised instead, and `plan`, `apply` and `stage list` warn "staged change <id> was due <time> and has no result: check adhibp-pso, then cancel or re-stage". |

`drifted`, `write_failed` and `late` are final: there are no retries, and the
next import (below) removes the entry. Re-stage if the change is still
wanted. `adhibp-pso` writes its events to the Event Log and to
`events\pso\`; it has no email or syslog output of its own. The sync relays
from `events\pso\` to its email and syslog outputs (only 1800, 1801 and 1310,
whatever else that folder holds, since the PSO gMSA writes it): right after
each `start-pso` run and in the hourly relay. Syslog gets every one; email
applies `outputs.email.alerts` (1801 is severity 7, so it is emailed). `adhibp-pso` does not read
`snapshot.json` or any file the sync gMSA can write.

**Importing the result.** `adhibp-pso` cannot write `apply.db` or
`staged.json`, so the CLI imports `results.jsonl` the next time it runs `plan`,
`apply`, `history` or any `stage` command (it connects to AD only when
something is final):

- `applied`: the live PSOs are read back first. If they hold the values, a
  config version of kind `staged_pso` is recorded: the `adhibp.yaml` as it was
  staged when the file is unchanged since, else the latest version's config
  with the change's new values written in, as `drift adopt` writes them (for
  example after a `rollback` or `drift adopt --discard-edits` while the change
  was pending). When `adhibp.yaml` is that latest version with no edits of its
  own it is updated the same way (the previous file in `adhibp.yaml.bak`), so
  `plan` does not propose reverting the change. Only when the values cannot be
  written without changing another setting is the latest version's config
  recorded as is, with a warning: drift reports the staged value until you
  run `apply`. If they do not, an admin action `staged_unverified` is recorded
  and no config version; check the PSO and run `plan`.
- `drifted`, `write_failed` or `late`: an admin action `staged_<outcome>`
  (visible in `history --all`; no 1900, since `adhibp-pso` raised 1801).
- Every imported entry leaves `staged.json` and `due.json`, and
  `desired.json` is rewritten without it.
- An entry more than 24 hours past due with no final result is not imported;
  the warning "staged change <id> was due <time> and has no result: check
  adhibp-pso, then cancel or re-stage" is printed each time.

`results.jsonl` is written by the PSO gMSA and the CLI treats it as untrusted.
An unknown outcome, a final result dated before the entry was due, or one dated
in the future is ignored with a warning on every run until it is resolved
(cancel the entry); treat that warning as an alarm, since it means something
wrote that file other than `adhibp-pso`.

**Pausing.** `pause` and `resume` write `state\pso\pause.json`, which
`adhibp-pso` reads. While paused it applies nothing (outcome `paused`).

**Turning staging off.** Set `policies.staging: false` (and remove
`identities.pso`), then `plan` and `apply`. `plan` revokes the PSO gMSA's ACEs,
but only those of a gMSA that `adhibp` created and whose objectGUID still
matches the one it recorded, and warns that the `adhibp-pso` service, its "Log
on as a service" right, the gMSA and the folders `state\pso`, `events\pso` and
`logs\pso` remain: stop and delete the service (`sc.exe stop adhibp-pso`,
`sc.exe delete adhibp-pso`) and remove the rest by hand (`uninstall --plan`
lists them). `plan` also warns when `staged.json` still holds entries: they
will not be applied; re-enable staging and `stage cancel` them, or delete the
file.

**Files.** All are created by `apply` with valid empty contents, because the
PSO gMSA cannot create files; `results.jsonl` is never overwritten.

| Path | Contents and access |
|---|---|
| `state\pso\` | SYSTEM and Administrators full control; the PSO gMSA lists it; the sync gMSA traverses it (it reads `due.json` alone). |
| `state\pso\staged.json` | The pending entries. Administrators write; the PSO gMSA reads. |
| `state\pso\due.json` | The due times only. Administrators write; the sync gMSA reads. |
| `state\pso\pause.json` | The pause end time. Administrators write; the PSO gMSA reads. |
| `state\pso\results.jsonl` | One line per outcome. The PSO gMSA reads and appends (never writes in place); SYSTEM and Administrators read. |
| `events\pso\` | `adhibp-pso`'s events as JSON lines. The PSO gMSA writes; the sync gMSA and Administrators read. |
| `logs\pso\` | The service's diagnostic log. The PSO gMSA writes; Administrators read. |
| `state\sync\relay-pso.cursor` | How far the sync has relayed `events\pso` (email and syslog; syslog spool in `spool\sync\pso`). Written by the sync gMSA. |

The PSO gMSA also reads `adhibp.yaml` and traverses the root, `state`,
`events` and `logs`. It has no access to `snapshot.json`, `state\sync` or
`state\audit`.

## Dashboard

`adhibp ui` opens a full-screen terminal dashboard. It works over RDP in a
standard console window of at least 80 by 24, refreshes every 5 seconds, and
needs an interactive terminal (it refuses redirected input). Run it from the
install host; it reads the sync service's status pipe, so a `status_group`
member can open it too. Anyone else, an administrator in a prompt that is not
elevated included, is refused by the pipe: the dashboard says so.

| Key | Tab |
|---|---|
| `d` | Dashboard: mode, pause, counts, jobs, flagged accounts, drift, recent events |
| `f` | Flagged accounts: `/` searches, Enter opens an account, Esc goes back |
| `h` | History: the rows of `history --all` (elevated administrators only; others see a note) |
| `v` | Drift: open findings (the expected and found values for administrators only; others see `(admin only)`) |
| `e` | Events: from the JSON lines folders (`events\audit`, `events\cli`, `outputs.jsonl.dir`); `i` filters by ID, `+` and `-` raise or lower the minimum severity |

`Tab` and `Shift+Tab` cycle the tabs, arrows, PgUp, PgDn, Home and End move,
`?` shows the key help, `q` or Ctrl+C quits; while an action runs they wait
for it to finish. A stopped status pipe shows `STALE` and the last answer.

**Actions** exist only for an **elevated member of Administrators**. Anyone
else sees the same screens with no actions. Each action opens a form, shows
the exact `adhibp` command line, asks you to confirm with `y`, and then runs the
same function as the command, with the same reason requirement, admin check and
1900 event; the 1900 (and 1920 or 1921) carries `via=ui` instead of `via=cli`.

| Key | Action |
|---|---|
| `u` | `unflag` the selected account |
| `x`, `X`, `R` | `exception add`, `extend`, `remove` |
| `p`, `P` | `pause`, `resume` |
| `o` | `enforce on`, `off` or `auto` |
| `s`, `a`, `H` | `run sync`, `run audit` (with the `--outside-window` option), `run hashes` |

Everything else stays CLI-only: `apply`, `rollback`, `drift revert` and
`adopt`, `upgrade`, `secrets` and `uninstall`. The dashboard refuses to
run any command outside its list, and no action can prompt: a command that would
ask a question fails instead.

## Events

Events go to the `adhibp-Operational` and `adhibp-Admin` Windows event logs
and, by default, to the Application log, source `adhibp` (see "Event Log
channels"). The same records go to syslog (RFC 5424 over UDP, TCP or TLS) as CEF or JSON, and to a JSON
lines file if `outputs.jsonl.dir` is set.

**CLI events reach the SIEM too.** Admin actions (1900, 1910, 1101 from
`unflag` ...) go to the Event Log, the configured syslog targets and the CLI's
own `events\cli` folder as JSON lines. Delivery is best effort and bounded (a
few seconds): it never blocks the action, and syslog frames not yet sent wait
in `spool\cli` for the next command. The CLI never writes into
`outputs.jsonl.dir` or a service's events folder; before each write it checks
that `events\cli` has a trusted owner, no other writers and no reparse point,
and skips JSON lines (with a note on stderr) if not.

**Failures are loud.** Every audit setup failure (ledger, DC, LDAP, groups,
replication) raises 1300 at severity 7, which the sync relays by email (the relay keeps the severity the audit
recorded when it is higher than the table's, so the 1102-1105 and 1107
raises at 9 and the 1300 raises at 7 are emailed too; a run that replicated
blind raises 1300 `secrets_missing` or `replication_failed`, and a run that
could not read a scope group or the rotate group raises 1300
`scope_unreadable` or `rotate_group_unreadable`, clears nothing and is not
recorded as a completed nightly): the
`detail` is `setup_<stage>`, or `group_not_found` when a scope or rotate group
was renamed (the audit stops until the config names it again), or
`traceback_unsafe` when `GOTRACEBACK` is `crash` or `wer`. The sync service
raises 1302 at severity 7 (`nightly_stale`, or `nightly_unknown` when none is
recorded) when the last nightly audit is older than 24 hours plus the window
length, at most once a day per condition. The hash store is watched too: a
refresh refused for lack of space or an unreadable store raises 1300
`no_space` or `current_unreadable` at severity 7 the night it happens, and the
hourly watch raises 1300 `store_aging` (job `hashes`) once the store is within
2 days of `hashes.max_age` and `store_stale` once it is past it, when every
audit refuses the store and checks no account. A single failed download (1301)
stays at 6; `store_aging` catches one that keeps failing.

| ID | Event | Severity |
|---|---|---|
| 1000 / 1001 | Job start / end (job, run id, counts, duration, partial) | 1 |
| 1100 | Account flagged | 5 |
| 1101 | Cleared or unflagged | 1 |
| 1102 | Privileged account flagged | 9 |
| 1103 / 1104 / 1105 | Breached but report-only: password never expires / has an SPN / exception | 5 |
| 1106 | Repeat offence | 6 |
| 1107 | Enforcement write failed (retried next run) | 7 |
| 1200 | Circuit breaker tripped | 8 |
| 1300 / 1301 / 1302 | Store invalid or stale / download failed / run missed its window | 6 (7 for the alerts above) |
| 1303 | Privileged lookup failed, enforcement suppressed | 7 |
| 1304 | Status pipe unavailable | 6 |
| 1305 | Audit alert relay behind | 7 |
| 1310 | Service stop timed out (`job` = the service, `dump` = the stack dump file name) | 8 |
| 1400 / 1401 / 1402 | Drift detected / drift cleared / drift check failed | 7 / 1 / 6 |
| 1600 / 1601 | Sync summary / sync aborted by a safety limit | 1 / 7 |
| 1700 | Heartbeat (hourly) | 0 |
| 1800 | Staged PSO change applied by `adhibp-pso`, one per PSO (`id`, `pso`, `weaken`, `before`, `after`; `detail=already_applied` when an earlier run wrote the values) | 5 (7 for a weakening change) |
| 1801 | Staged PSO change not applied (`id`, `detail` = `drifted`, `paused`, `write_failed` or `late`; `pso` and `settings` where known) | 7 |
| 1802 | Weakening PSO change staged (`id`, `settings`, `due`, `caller`) | 7 |
| 1803 | Staged PSO change service not started by the sync (`detail` = `due_unreadable`, `query_failed` or `start_failed`; at most once a day per cause) | 7 |
| 1900 | Admin action from the CLI or pipe | 3 |
| 1910 | Enforcement mode changed (from, to, caller) | 5 |
| 1920 | Paused (`until`, `since`, `reason`, `caller`, `via`) | 5 |
| 1921 | Resumed (`detail` = `manual` or `expired`) | 3 |
| 1922 | Still paused: first sync tick after each 24 h of a pause | 7 |
| 1930 | Upgraded (`upgrade` succeeded) | 3 |
| 1931 | Upgrade rolled back (automatic after a failed upgrade, or `upgrade --rollback`) | 7 |

**1900 fields.** `caller` (the identity that ran the command), `action` (a
fixed code such as `apply`, `enforce_on`, `run_audit`, `reset_ledger`, `pause`, `resume`, `exception_extend`, `stage`, `stage_cancel`), `via` (`cli`, or `ui` for an action started from the dashboard), `reason` (your `-m`
text), and where relevant `user` (the target account), `outcome` (`partial` or
`failed`) and `detail` (a short code, such as `outside_window`). The `user`
field follows `outputs.account_names`, so it is hashed or dropped when those
modes become selectable.

Fields added for change
control: every 1900 carries `version` (the build that ran the command);
`apply` and `rollback` carry `config_version` (the id of the version they
recorded) and `config_sha256` (SHA-256 of that config), and `rollback` also
`from_version` (the version rolled back to). `upgrade` and `upgrade_rollback`
carry `from`, `to` and `sha256`. These fields name no account, so they stay
in the hashed and none name modes.

**1930 and 1931 fields.** 1930: `from` (build before), `to` (build installed
after), `sha256` (hash of the new exe) and `reason`. 1931: `from`, `to`,
`sha256`, `reason` and `detail`. For 1931, `from` is the build before the
event, `to` is the build installed after it, and `sha256` is the hash of the
build installed after it (absent when the installed path holds no exe). For
an automatic rollback `from` is the new build that failed and `to` the build
now installed, normally the old one. `detail` holds short codes only, comma
separated: `copy_failed`, `hash_mismatch`, `snapshot_failed`, `stop_failed`,
`swap_failed`, `start_failed`, `no_answer` (the service did not report a
version in time), `wrong_version`, `failed` (other); then, if the rollback
itself had trouble, `restore_failed`, `old_<code>` (the old build then failed
too), `undo_<code>` and `undo_failed`, `exe_missing`; and `manual` for
`upgrade --rollback`, with `snapshot_restored` added to its 1900. Error text
and paths go to the console only, never to an event.

**1400, 1401 and 1402 fields.** 1400 carries `object`, `attribute`, `kind`
(`pso`, `group`, `ace`, `gmsa`, `service`, `path`, `logon-right`,
`eventsource`), `version` (the applied config version compared against) and,
for code and number values only (PSO settings, `enabled`, `group_type`,
`start_type`, `exists`, `reparse point`), `change` (`expected → found`).
`expected` and `found` are present only when `outputs.account_names` is
`plain`, because they can hold DNs, SIDs and account names; runs of 32 or
more hex characters (an unparsed ACE) are shown as `<hex>` and values are cut
at 200 bytes. 1401 carries `object`, `attribute` and `kind`. 1400 is raised
once per difference, not every hour; when an open difference's expected or
found value changes (another SID added to a list, a setting changed again),
1400 is raised again with the new values. 1402 carries `detail` and, for the
per-row codes, `rows` (the rows concerned):

| `detail` | Meaning |
|---|---|
| `desired_missing` | `state\desired.json` does not exist (run `apply`). |
| `desired_unreadable` | `desired.json` could not be read or parsed. |
| `desired_stale` | `adhibp.yaml` on disk differs from the version `desired.json` was written for: unapplied edits, or a change applied without writing `desired.json`. Run `adhibp apply`. The check still runs against `desired.json`. |
| `directory_unavailable` | No DC could be reached, or the connection cannot read managed objects. Open findings stay open; nothing is cleared. |
| `not_readable` | The sync identity may not read these rows (access denied). |
| `state_unreadable` | `state\sync\drift.json` was unreadable; the check starts from an empty state. |
| `check_failed` | A row failed for another reason, or `drift.json` could not be written. |

Each 1402 is limited to once per 24 hours per row (per `rows` entry for
`not_readable` and `check_failed`, per code otherwise): a row not alerted in
the last 24 hours alerts at once and lists only the rows due; repeats of the
same rows wait out the day. Rows with a check error keep their previous
findings. A missing `desired.json` or no directory never clears an open
finding.

The digest repeats open drift while it lasts: a line `drift: N open`, then one
line per finding (`<kind> <object> <attribute>: <expected> → <found> (since
<date>)`). Where `account_names` is not `plain`, findings that are not code or
number values show `(values hidden)` instead. A line also says when
`desired.json` was missing or unreadable at the last check.

The email digest (counts, report-only lists, coverage gaps, store age, age of
the last nightly audit) goes out
daily, and alerts go out immediately at the configured severity or above.

## Event Log channels

Events are written to two dedicated classic event logs, shown in Event Viewer
under Applications and Services Logs:

| Log | Source | Gets |
|---|---|---|
| `adhibp-Operational` | `adhibp-op` | every event |
| `adhibp-Admin` | `adhibp-admin` | events of severity 7 or more |

Select by the log name in `Get-WinEvent -LogName adhibp-Operational` or
`wevtutil qe adhibp-Admin`. Names with a slash, such as `adhibp/Operational`,
are not used. The legacy `adhibp` source in the Application log keeps
receiving every event while `outputs.eventlog.legacy_application_log` is
`true`, which is the default (the old `eventlog: true` form still works and means
the same):

```yaml
outputs:
  eventlog:
    enabled: true
    legacy_application_log: true
```

**Migrating a SIEM.** Point collection at `adhibp-Operational` (and
`adhibp-Admin` for alerts), check that the events arrive, then set
`legacy_application_log: false` (`init --modify`, `plan`, `apply`). `plan`
warns while it is `true`. If a channel is not registered when a service starts
and legacy is `false`, the service forces it on and writes one line saying why
to its diagnostic log (`logs\sync\service.log` or `logs\audit\service.log`;
a command prints it on stderr), so no event is lost.

`plan` and `apply` create the channels (`eventlog create adhibp-Operational`
and `adhibp-Admin`), not `upgrade`; the registry keys are written under
`HKLM\SYSTEM\CurrentControlSet\Services\EventLog\<log>` (20 MiB size limit). Between
an upgrade and the next `apply`, events go to the Application log only, and
the stop-timeout event 1310 goes to the Application log until `adhibp-Admin`
exists. Each process checks which channels exist when it starts: an `apply`
that registers them restarts a running `adhibp-sync`, which writes to them from
then on (if an `apply` registers them and then fails, the next `apply` has no
Event Log change and does not restart it: restart `adhibp-sync` by hand); the audit service (it starts for each run) and each command use them
from their next start. Drift checks the channels only after the next `apply`
(it records them in `desired.json`).

`uninstall --plan` lists both logs and the legacy source. Removing a log by
hand leaves its `.evtx` file locked by the Event Log service until the next
reboot; it is not deleted.

## Upgrading from v2.3.x

- `upgrade` stops `adhibp-pso` (when it exists) with the other services and
  does not start it again: the sync starts it when a staged change is due.
- Staging is opt-in. Until you set `policies.staging: true` and
  `identities.pso`, nothing changes. Then `plan` and `apply` as in "Staged PSO
  changes".
- No database schema changes: the databases keep their schemas (`audit.db` stays at 7) and `apply.db` gains
  only rows (config versions of kind `staged_pso`, admin actions
  `staged_<outcome>`).
- **Rollback to v2.3.1 is exe-only** (`upgrade --rollback`, no
  `--restore-snapshot`), provided staging is gone first: remove
  `policies.staging` and `identities.pso` from the YAML (v2.3.1 rejects them as
  unknown keys), then `plan` and `apply`, which revokes the PSO gMSA's ACEs. Then
  stop and delete the `adhibp-pso` service by hand as the plan's warning says.
  Cancel or let finish any staged change first: v2.3.1 does not know
  `staged.json`.

## Upgrading from v2.2.x

- Run `adhibp apply -m "upgrade"` after `upgrade`: it creates the Event Log
  channels and rewrites `desired.json`.
- `audit.db` gains schema 7 (the `pause` and `pause_history` tables). v2.2.x
  refuses a newer schema, so `upgrade --rollback` to a v2.2.x build needs
  `--restore-snapshot`; it lists the config versions and ledger changes that are lost,
  and it refuses while a pause is active (the snapshot's `audit.db` is normally from
  before the pause, so the older build would enforce at its next nightly): resume
  first, and pause again on the older build if it knows pauses. It refuses even
  when the pause predates the upgrade and the snapshot holds it.
- A `snapshot.json` written during an active pause has a `pause` key that v2.2.x
  does not know, so v2.2.x cannot read it and runs the sync dry until a new
  snapshot is written. Resume before a rollback if that matters.
- New: `exception extend <user> --expires <date|90d> -m <reason>` renews an
  exception (same owner and reason, the 365-day limit counts from the
  extension; 1900 `action=exception_extend`). The new date may also be
  earlier than the old one, and the exception's `created` becomes the
  extension time, so `history --all` shows an `exception` row at that time
  next to the `exception_extend` one.

## State on the host

Under `C:\ProgramData\adhibp\`:

| Path | Contents |
|---|---|
| `adhibp.yaml` | The config. Administrators write; both gMSAs read. |
| `state\sync\state.db` | Sync runs, coverage, the OUs the sync follows (sync only). |
| `state\audit\audit.db` | Flags ledger, backlog queue, exceptions, enforcement mode, the pause and its history, the last accepted store (audit gMSA and Administrators; the sync gMSA has no access). |
| `state\audit\snapshot.json` | Mode, open flags and last nightly, published by the audit (and by `enforce`) for the sync, which reads nothing else in that folder. |
| `state\audit\override.json` | One-shot permission for `run audit --outside-window`. |
| `state\names.key` | Reserved for hashed account names (not selectable yet). |
| `state\pso\` | With `policies.staging`: `staged.json` (pending changes), `due.json` (their due times), `pause.json` (the pause end `adhibp-pso` honours) and `results.jsonl` (what `adhibp-pso` did, untrusted by the CLI). ACLs and access are listed under "Staged PSO changes". |
| `events\pso\`, `logs\pso\` | With `policies.staging`: `adhibp-pso`'s events (relayed by the sync, cursor `state\sync\relay-pso.cursor`) and its diagnostic log. |
| `state\desired.json` | The values drift compares against, by objectGUID, for the last applied version (version id and config hash included). Written atomically by `apply`, `drift revert` and `drift adopt`. Administrators write, the sync gMSA reads. It is trusted for nothing but the hourly comparison; `adhibp drift` derives its own from `apply.db`. |
| `state\sync\drift.json` | The open drift findings and the 1402 alert times (sync only). |
| `admin\apply.db` | What `apply` created or adopted, for `plan` and `uninstall --plan`. Administrators and SYSTEM only. If it is lost, `plan` re-adopts the ledger files that pass the trust checks (see `--reset-ledger`). |
| `admin\apply.db` (tables `config_versions`, `admin_actions`) | Also holds the config history: every config version `apply` or `rollback` recorded (with the exact YAML) and a record of each admin action. `history`, `diff`, `show` and `rollback` read them. Only recording a config version (`apply`, `rollback`, `plan`'s baseline) adds these tables to an older `apply.db`; reading history and noting admin actions never change its schema, so admin actions before the first such record are in event 1900 only. |
| `admin\upgrade-<version>\` | Copy of `apply.db`, `state.db`, `audit.db` (with any `-wal`/`-shm`) and `adhibp.yaml` taken by `upgrade` while the services were stopped, named for the build it replaced. Administrators only. |
| `admin\rollback-<version>\` | The state in place before `upgrade --rollback --restore-snapshot` replaced it, named for the build that was installed. |
| `adhibp.exe.prev` | In the install folder: the build `upgrade` replaced (or `upgrade --rollback` swapped out). |
| `adhibp.exe.new` | In the install folder, transient: the verified copy `upgrade` stages before the swap. A stale one is replaced by the next upgrade. |
| `hashes\<version>\` | `ntlm.bin`, `index.bin`, `manifest.json`; `hashes\current` points at the live one and the previous version is kept. |
| `reports\` | One JSON lines file per audit run. Account names only. |
| `events\audit\` | The audit's events as JSON lines; the sync relays alerts from it by email. |
| `events\cli\` | CLI admin events as JSON lines. SYSTEM and Administrators only. |
| `spool\sync\`, `spool\audit\`, `spool\cli\` | Outbound syslog buffer, one per process; `spool\cli` is SYSTEM and Administrators only. |
| `logs\sync\`, `logs\audit\` | Each service's diagnostic log, `service.log` (UTC timestamps, rotated at 10 MB, 3 files in all: `service.log`, `.1`, `.2`), and any `stop-hang-<UTC>.txt` stack dump. The owning service writes; Administrators read; the other service has no access. Never holds secrets, hashes or passwords. |

Nothing the sync identity can write is trusted by the audit service. Before it
acts, the audit validates the config and the store (sorted entries, a count at
least 90% of the previous store, a consistent manifest). The audit also keeps
its own record of the last store it accepted in `audit.db` and checks each
store against that too (at least 90% of its count, not an older version), so
rewriting `hashes\previous` cannot lower the baseline. A store whose version
name lies in the future (more than 5 minutes ahead of the clock) is refused
(1300 `future`) before it can become that record. If the store fails,
it aborts with event 1300 and enforces nothing new; existing flags stay.

The full SHA-256 of the store files (about 3 minutes for the 32 GB
`ntlm.bin`) runs once per store version. The audit records the verified
version, its sums and the files' identities (size, last write time, volume
serial and file index) in `audit.db`; later runs of the same version with
unchanged files skip the full hash, and any change verifies in full again.
The other checks run every time, and each lookup checks that the bucket it
searches is within the file and sorted around the probe (a corrupt bucket is
an error for that account, never "not breached").

## Security notes and limits

- **NT hashes exist only in process memory.** They are held in one reused
  16-byte buffer per replication worker, which is zeroed after each lookup. They are never written to
  disk, logs, events, reports or email, and the event and report code drops
  anything that looks like a hash (32 or more hex characters), except in the
  objectGUID and the account name, which come from the directory.
- **Go does not guarantee that.** The Go runtime can copy values (stack
  growth, garbage collection) and the operating system can page memory to disk,
  so a copy may exist for a while after the buffer is zeroed. `adhibp` does not
  lock memory. Treat the memory of the audit service as sensitive for as long
  as it runs.
- **Crash dumps and hibernation.** The Go runtime hands a crash to Windows
  Error Reporting only when `GOTRACEBACK` is `crash` or `wer`; otherwise it
  prints a traceback and exits. The audit service refuses to run under those
  settings (1300 `traceback_unsafe`) and turns off the fault dialogs with
  `SetErrorMode` at start. That is the whole guarantee. Anyone who can take a
  memory dump of the running audit process (an administrator, ProcDump, an
  EDR), or read the pagefile or a hibernation file, may still recover hashes or
  key material. Restrict crash dumps and WER local dumps on the host, keep the
  pagefile on an encrypted volume, and do not hibernate.
- **Key material.** The audit gMSA's key is derived in memory from its own
  managed password, and the key slice is cleared once the replication session
  has opened. A new session is opened for each run.
- **The sync identity is less trusted than the audit identity.** It cannot
  flag, unflag, exempt or change the enforcement mode. It can, however, hold
  the audit's output files (reports, events, snapshot) open and so block those
  outputs. It cannot affect the audit ledger.
- **Reports and email carry account names only,** never hashes. Reports are
  restricted by ACL.
- **The HIBP list is public data.** The store is not secret, but a modified
  store could make the audit flag wrongly or miss accounts, which is why the
  audit validates it.
- **Releases are not signed yet,** and this phase has no release automation.
  Build from source and keep your own binaries under tier-0 controls.

## Operating notes

- `apply` can refuse with a stale-plan error if anything changed between
  `plan` and `apply`. If the services are already running, the sync service can
  change a group between the two. Re-run `plan`, then `apply`.
- Schedules are in one IANA time zone. A time skipped by a DST change runs at
  the next valid minute (this includes the start of `audit.window`: when it falls
  in the skipped hour, that night's audit still runs once the clock is past the
  gap); a repeated time runs once. A missed nightly run
  catches up only if the service starts inside `audit.window`; otherwise it
  waits for the next night and emits 1302. A service start outside the window
  with no nightly ever recorded emits nothing (nothing was missed); the
  hourly nightly watch raises 1302 `nightly_unknown` if none follows.
- LDAP reads and writes (sync and audit) use the same DC within a run: the
  PDC emulator by default, with ordered fallbacks from `dc.fallbacks`. The
  audit's replication alone uses `dc.replicate` (default `nearest`), because
  one DRSR call per account to a distant PDC is slow (about 300 ms per call
  instead of 2 ms on a site-local DC). It replicates up to
  `audit.replication_concurrency` accounts at once. A replication connection
  that breaks mid-run is replaced (at most twice per connection) rather than
  failing every account it would have served.
- **Diagnostic logs.** Under the service manager stderr is discarded, so each
  service also writes its log lines to `logs\<service>\service.log` (for
  example why a sync aborted with `ldap_error`, with the rule index and the
  LDAP error). Look there first when a job fails.
- **Bounded stop.** A service asked to stop (or shut down) has 60 seconds to
  finish. If it has not, it writes every goroutine's stack to
  `logs\<service>\stop-hang-<UTC>.txt` (nowhere else: if that folder is
  missing, 1310 says `outcome=dump_failed`), writes 1310 at severity 8 with
  that file name straight to the Event Log and to `service.log` (not through
  the output queue, which may be what hangs), offers it to syslog and email
  for at most 5 seconds, reports Stopped and exits with a non-zero code, so a stuck stop
  never leaves the service in StopPending. Send the dump with a bug report.
  The audit service's dump lists functions and lines only (no argument
  values, which could hold key material).
- Early re-checks: when the sync service sees that a flagged user's password
  changed, it starts the audit to re-check just those accounts, inside the
  window.

## Cross-checking with DSInternals (optional)

The v1 scripts used the [DSInternals](https://github.com/MichaelGrafnetter/DSInternals)
PowerShell module and the HIBP downloader. `adhibp` does not need either.
You can still use DSInternals as an independent check: run its HIBP comparison
on the same data on the same night and compare the flagged accounts with the
`adhibp` report. That is check 6 in the
[production checks](docs/testing/production-checks.md), and it is a good way to
build trust before you enforce.

## Building

```
go test ./... -count=1
go vet ./...
make windows
```

`make windows` stamps the version (from `git describe`, matching only
`vX.Y.Z` tags), commit and build date into `adhibp.exe`. Tag the release
commit first, for example `git tag v2.1.0`, then run `make windows`; a commit
after the tag builds as `v2.1.0-3-g<commit>`. With no such tag the build is
stamped `dev`, and `upgrade` refuses it without `--allow-dev`.

The module is `github.com/litobro/ad-hibp-audit`. The binary is `adhibp`.

## Tests and production checks

Unit tests run anywhere. The checks in
[`docs/testing/production-checks.md`](docs/testing/production-checks.md) need a
real domain and are run by hand before you rely on a build.

## v1

The original PowerShell scripts are in [`powershell/`](powershell/README.md).
They are superseded by this tool. See the `v1` tag.
