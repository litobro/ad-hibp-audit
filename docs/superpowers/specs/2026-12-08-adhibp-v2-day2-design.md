# adhibp v2, project 2: day-2 changes

Status: draft for approval. Builds on the core design (`2026-12-04-adhibp-v2-core-design.md`, "core" below); section numbers like "core 5.2" point there.

## 1. Intent

Core gets `adhibp` installed and enforcing. Project 2 is about **running** it: changing a live install safely, knowing who changed what and why, noticing when someone changes the managed objects by hand, and operating it day to day without reading raw event logs.

Today, after the first production install:

- The config is a YAML file edited by hand. `plan` and `apply` carry out the difference, but nothing records which config was applied, by whom or why. A settings-only change (for example `dc.replicate`) leaves no record in the tool at all.
- Hand edits to the managed PSOs, groups, ACEs or host objects show only when someone next runs `plan`.
- Upgrading is a manual stop, copy and start, with no rollback.
- Watching the tool means `status`, the Application log and the email digest. There is no way to pause it for a maintenance window except `enforce off`.
- A policy change that must take effect on a set date (for example raising the minimum length on a date agreed with the business) needs someone to run `apply` at that moment.

## 2. Goals, non-goals, anti-goals

**Goals**

1. Every applied config is a numbered version with who, when, why and which build. Versions can be listed, compared and rolled back to.
2. Guided edits of the existing config (`init --modify`).
3. Builds identify themselves, and `upgrade` swaps the binary safely with automatic rollback.
4. Hand changes to managed objects are detected within the hour and alerted, with one command to revert or adopt them.
5. `plan` removes ACEs it granted and no longer wants.
6. `pause` stops all AD writes for a bounded time.
7. Events go to a dedicated Event Log channel.
8. A terminal dashboard (`adhibp ui`) shows status, flagged accounts, history, drift and events, and offers the day-to-day admin actions.
9. PSO setting changes can be staged for a date and applied then by a separate identity that can change only the managed PSOs.

**Non-goals**

- Per-class handling (notify or ticket instead of enforcement): project 5.
- Hardening checks (`recommend`): project 3.
- A web UI, or editing the config from the TUI.
- Staging anything other than PSO settings (group, shadow rule, scope or host changes are not stageable).
- Signing and release automation.

**Anti-goals** (failure even if it works)

- A service identity that can write ACLs, the domain head's security descriptor, group scopes or PSO `AppliesTo`/precedence.
- Automatic revert of drift by a service.
- A history that can be edited by the services.
- An upgrade that can leave the host with no working binary.
- A TUI action that bypasses the reason, the admin check or the 1900 event that the CLI action produces.

## 3. Constraints

- Everything in core section 3 and the core security notes (core 9) still holds: one Go binary, no cgo, no PowerShell or RSAT at run time, the host is tier 0, nothing tagged in AD, objects tracked by objectGUID.
- `admin\apply.db` stays readable and writable by SYSTEM and Administrators only. Services never read it.
- The repo is public: specs, code, tests and commits stay generic (`corp.contoso.com`).
- Existing installs upgrade in place: no reinstall, no change to the existing gMSAs' rights except the additions in 6.2 and 7.4, each applied by a normal `plan`/`apply`.

## 4. Approaches

### 4.1 Source of truth for the config

| | |
|---|---|
| **A. The YAML file stays the source of truth (chosen).** It can be edited by hand; `init --modify` edits the same file; every `apply` records the config it applied. | Fits plan/apply. An edit that is never applied is not history, which is correct because nothing changed. |
| B. Changes only through CLI commands that write the YAML; hand edits count as drift. | Per-edit audit trail, but rigid, and forbids the quick hand edit plus plan that operators use. |

### 4.2 Drift handling

| | |
|---|---|
| **A. Detect and alert; revert and adopt are admin commands (chosen).** | Needs only read rights for the services. |
| B. The service reverts automatically. | Needs write on PSOs and ACLs (including the domain head) for a service identity: a domain-policy escalation path. Rejected (anti-goal). |
| C. No watcher; drift shows only when someone runs `plan`. | No new rights, but hand edits go unnoticed for weeks. |

### 4.3 TUI scope

Read-only (help desk safe, simpler) versus **with admin actions (chosen)**. Actions are limited to runtime operations; config changes stay in the CLI (section 9).

### 4.4 Weakening a staged PSO change

Strengthen-only versus **allowed with an explicit flag (chosen)**: `--allow-weaken` at staging, shown setting by setting in the staging plan, and alerted at severity 7 when staged and again when applied. Consequence, accepted: the PSO identity's AD rights let it weaken the managed PSOs; the flag is a guard in the tool, not in AD (section 10.5).

### 4.5 Delivery

| | |
|---|---|
| **A. One design, four releases in order (chosen):** R1 change control, R2 drift, R3 operator surface, R4 staged PSO changes. | Early value, each production change small, R2+ install through R1's `upgrade`. Order follows the dependencies. |
| B. One release. | One large production change (new gMSA, service, channel and rights at once), nothing usable until the end. |
| C. Operator surface first. | The TUI would ship without the history and drift views it is meant to show. |

Each release gets its own plan, review, PR and install, and must leave a working tool on its own.

## 5. Release 1: change control

### 5.1 Config history

`apply.db` gains a `config_versions` table: `id` (increasing integer), `applied_at` (UTC), `caller` (DOMAIN\user), `reason` (the `-m` text, required), `kind` (`apply`, `rollback`, `drift_adopt`, `drift_revert`, `staged_pso`), `exe_version`, `config` (the exact YAML bytes applied), `config_sha256`, and `plan_summary` (the change lines of the applied plan, text).

- `apply` now requires `-m <reason>` (core already uses `-m` for most admin actions).
- Every successful `apply` writes a version, **including an apply whose plan has no AD or host changes but whose config differs from the last version** (a settings-only change). An apply with no changes and an identical config writes nothing and says so.
- `plan` says whether the config on disk differs from the last version even when there are no object changes ("No changes to objects; config differs from version 7 in: dc.replicate").
- The YAML holds no secrets (the SMTP password lives in `smtp.secret`), so storing it whole is safe. The table lives in `apply.db` and inherits its ACL.
- On first run after the upgrade, `plan`/`apply` records the current config as version 1 with `kind=apply` and reason `baseline (recorded at upgrade)`, flagged as a baseline so `history` shows it was not applied by this build.
- If `apply.db` is lost, history is lost with it; core's registry-loss rules are unchanged. The JSON-lines CLI events keep a record of each apply (version number and config hash) as a second trail.

### 5.2 Services pick up applied changes

`apply` knows which config keys the sync service reads at start. When an applied version changes any of them, `apply` restarts `adhibp-sync` at the end and says so (as built: only if it is running). The audit service is demand-start and reads the config at every start, so it is never restarted: a running audit finishes with the config it started with, and the next run uses the new one (`apply` says which applies when). *[designer]* No service gains a stop right on another.

### 5.3 Commands

| Command | What it does |
|---|---|
| `history [--all] [-n N]` | Lists config versions: id, time, caller, kind, reason, build. `--all` merges in, by time, the admin actions already recorded elsewhere: enforcement mode changes (`mode_history`), exceptions, unflags, `run --outside-window`, pauses (R3) and staged PSO results (R4). |
| `diff [N] [M]` | Key-by-key difference between two versions. With one argument, version N against the file on disk; with none, the last version against the file on disk. Output is per key path (`domains[0].dc.replicate: a → b`), not a text diff. |
| `show N` | Prints version N's YAML. |
| `rollback N -m <reason>` | Writes version N's YAML to `adhibp.yaml` (keeping its ACL), then runs `plan` and asks for confirmation before applying, like `apply` without a plan file. The result is a new version with `kind=rollback`. Refuses if version N fails validation with the current build (it names the failing keys) or if the file on disk has unapplied edits (use `--discard-edits`). |
| `init --modify` | Opens the existing `init` wizard with every current value filled in, validates each answer as it is entered (OU and group exist, durations parse, precedence free), writes the YAML (backup kept as `adhibp.yaml.bak`), and ends by offering `plan`. It never applies. |
| `version` | Prints `adhibp <semver> (<commit>, <build date>)`. |
| `upgrade <new.exe> -m <reason>` | See 5.5. |

### 5.4 Version stamping

Builds set `version.Version`, `version.Commit` and `version.Date` with `-ldflags -X`. An unstamped build reports `dev` and `upgrade` refuses to install it unless `--allow-dev`. `status`, the heartbeat event (1700), each config version and each 1900 event carry the version. A `Makefile` (or `build.ps1`) target produces the stamped Windows binary; the README build line uses it.

### 5.5 `upgrade`

`adhibp upgrade <new.exe> -m <reason>` (elevated Administrators):

1. Runs `<new.exe> version` and refuses if it fails, reports `dev` (unless `--allow-dev`), or is older than the installed build (unless `--allow-downgrade`). It prints old and new versions and the SHA-256, and asks for confirmation (`--yes` skips it).
2. Waits for a running audit to finish (or `--now` to stop it, which makes that run partial).
3. Stops every adhibp service, copies the current exe to `C:\Program Files\adhibp\adhibp.exe.prev` (one backup, replaced each upgrade), and copies the new one in, keeping the folder ACL. *(As built: the new exe is first staged as `adhibp.exe.new` in the install folder and its hash verified, before any service stops. The swap is then two renames, installed to `.prev` and `.new` to installed, each retried. Stop waits until the service process has exited.)*
4. Starts `adhibp-sync` and waits up to 60 s for the status pipe to answer with the new version.
5. On any failure in 3–4 it restores `.prev`, starts the service again, confirms the old version answers, and exits non-zero with 1931.
6. Emits 1930 (old version, new version, SHA-256, reason) and records an admin-action row. It then runs the new build's `plan` read-only and prints a one-line summary ("plan: 3 changes pending, run adhibp plan") when the new build wants changes (for example R4's new gMSA).

`upgrade --rollback -m <reason>` swaps `.prev` back the same way. *(As built: it also recovers an install whose exe is missing while `.prev` exists.)*

**State the new build migrates.** A new build may migrate `apply.db`, `state.db` and `audit.db` when it first opens them, and core makes an older build refuse a newer schema (and unknown config keys). So *[designer]*:

- In step 3, while every service is stopped, `upgrade` copies the three databases (with any `-wal`/`-shm`) and `adhibp.yaml` to `C:\ProgramData\adhibp\admin\upgrade-<from-version>\` (Administrators only). The automatic rollback in step 5 restores them along with the old exe, since nothing has acted on the new state yet.
- `upgrade --rollback` later is different: restoring the snapshot would discard flags, clears and history made since. It first runs `<.prev> plan` read-only against the current state. If the old build accepts the current databases and config, it swaps the exe only. If it refuses (newer schema or new keys), `upgrade --rollback` refuses and names the reason; `--restore-snapshot` then restores the snapshot as well, after a warning listing what is lost (ledger rows and config versions after the snapshot time). *(As built: the current state is first kept in `admin\rollback-<installed version>\`. Before the plan, it compares the schema (MAX of `migrations.version`, read without migrating) of each live database with its copy in `admin\upgrade-<prev version>\`; any live one higher refuses the exe-only rollback, since a build from before history cannot detect a newer schema itself. Read-only opens of this build onward refuse a newer schema, and `plan` checks `state.db` and `audit.db` too. A plan failure for any other reason says to fix the cause, not to restore. Reading history and writing admin-action rows never migrate `apply.db`; only recording a config version does, so a rollback's own records leave a restored older `apply.db` as the older build can open it.)*
- Migrations stay additive (new tables and columns only) in all four releases. Config keys added by R3 and R4 are optional with defaults, and nothing writes them into the YAML unless an admin sets them, so an old build keeps accepting a config that does not use them.

## 6. Release 2: drift

### 6.1 What drift is

A difference between the live state and the **last applied version**, for objects the registry says adhibp created or adopted:

| Object | Compared |
|---|---|
| Each managed PSO | every setting the config sets, precedence, `msDS-PSOAppliesTo`, name |
| Each managed group | name, scope and type, owner, DACL entries that grant write on `member` or write-DACL/owner |
| Each granted ACE | present, unchanged; and **no extra ACE for the adhibp identities** on the same objects |
| Each gMSA | `msDS-GroupMSAMembership` (who may retrieve the password), enabled, SPNs |
| Host | service accounts, start types, binary path, service SDDL; folder and file ACLs from core 5.2; logon rights; event source/channel |

Membership of the shadow and rotate groups is **not** drift: the sync and audit own it. (A flagged user removed from the rotate group by hand is already put back by the audit.) Objects outside the registry are not watched.

### 6.2 Detection

- `apply` writes `state\desired.json`: the compared values above, by objectGUID, for the last applied version, plus its version id and config hash. ACL: Administrators write, sync gMSA read. Written atomically.
- The sync service runs a `drift` job hourly (after `sync`) comparing live values with `desired.json` using its own reads. It needs one new right, granted by `plan`/`apply`: **read** (`GenericRead`) on each managed PSO object, because PSOs are not readable by non-admins by default. No write right is added.
- *[designer]* The hourly job covers the **AD rows** of 6.1 and the host items the sync identity can already read (service configuration through the SCM rights it holds, and folders it has access to). Items only an administrator can read (local logon rights, the `admin\` folder and other Administrators-only paths, service security descriptors if the SCM refuses the query) are checked by `drift` and by `plan`, which run as an administrator; `drift` output lists them as "not watched hourly". No other read right is added. The R2 production check confirms on a real domain that the sync identity can read group DACLs and owners and `msDS-GroupMSAMembership`; any it cannot read moves to the admin-only list rather than gaining a right.
- A new difference raises **1400 Drift detected** (severity 7) once per difference, listing object, attribute, expected and found; it is repeated in the daily digest while it persists, not hourly. A difference that disappears raises 1401 (severity 1). A failed check raises 1402 (severity 6). A missing or unreadable `desired.json` raises 1402 once a day.
- `desired.json` is sync-readable, not trusted for anything but this comparison. Drift findings never change what the audit does.

### 6.3 Commands

| Command | What it does |
|---|---|
| `drift` | Runs the comparison now (as the admin, from the registry and the last version in `apply.db`, so it does not trust `desired.json`) and lists the differences. Exit 0 none, 1 differences. |
| `drift revert -m <reason>` | Plans the last applied version against live state (only the drifted items) and applies after confirmation. Recorded as `kind=drift_revert`. |
| `drift adopt [item…] -m <reason>` | Writes the live values of the chosen drifted items into the YAML and applies that as a new version (`kind=drift_adopt`). Items that the config cannot express (an extra ACE, a changed owner) cannot be adopted; the command says so and offers `revert` for them. |

*(As built, 6.1-6.3.)* The PSO is named from its registry row, not its live name. Extra `msDS-PSOAppliesTo` entries are detected but `drift revert` does not remove them (no unlink operation): it reports "remove the extra applies-to entries by hand". A rename, an unparsed ACE and an inherited ACE are likewise reported, not reverted; after an apply, revert compares again and exits 1 if anything is left. The hourly job keeps its open findings in `state\sync\drift.json`, and 1402 is limited to once per 24 hours per row (and per code without rows). In events, `expected` and `found` appear only with `account_names: plain`; code and number values are always carried as `change`, and digest lines hide other values where names are hidden. The sync gMSA gets two read rights, not one: `GenericRead` on each managed PSO, and List Contents plus Read Control (0x20004, this object only) on the Password Settings Container, because object visibility needs List Contents on the parent and hardened domains remove the default list access, and the hourly check reads the container's DACL; both are wanted ACEs (desired state, drift and revoke track them), the container grant marked [DA]. A PSO the sync identity cannot find is missing (`exists`) only while the container's DACL still holds that grant; otherwise the grant is reported missing and the PSO rows are `not_readable` (row `pso <name> exists`). The group guard counts only this domain's Domain Admins, Schema Admins, Enterprise Admins and Group Policy Creator Owners as tier 0 (single-domain forest); it fails closed on explicit ACEs it cannot decode and on any explicit `WriteProperty` or `Self` ACE by another trustee. `drift adopt` takes PSO settings only; the rotate PSO's settings other than precedence come from the baseline. `drift` builds its desired state from the registry objectGUIDs even when objects are missing or renamed (an `exists` or `name` finding); plan-level problems are `could not check` rows. Its exit codes are 0 none, 1 differences, 2 usage, 3 check errors only, 4 could not run. `drift revert` refuses when its plan holds a change no current finding on the same object calls for, and its guard fixes cover only the shadow, baseline and rotate groups (audit-scope-only groups are not desired state). `desired.json` (format 2) holds the groups a PSO applies to by objectGUID (with a display name); the live `msDS-PSOAppliesTo` links are read with the extended-DN control and compared by objectGUID, so a moved group is not drift. Every successful apply rewrites `desired.json`, even when no version is recorded; a format-1 file is refused (1402 `desired_unreadable`) until then.

### 6.4 Removing ACEs plan no longer wants

`plan` now lists, as `revoke ace` changes, ACEs that grant rights to an adhibp gMSA and that the current config does not call for. *[designer]* It reads the DACLs of the domain head, every registry object, every include OU in the current config, and every OU the registry has ever recorded an ACE on (so a removed include OU is still checked). Because the gMSAs were created or adopted by adhibp, every ACE naming them on those objects is treated as adhibp's, recorded or not, which also catches ACEs granted before the registry existed. Removing one on the domain head is marked [DA] as usual. Typical cases: an include OU removed, or a right replaced (for example after an include OU is removed, or a right replaced, as Unexpire Password was by Reset Password in core). It matches by trustee SID, rights, object type and inheritance, and never removes ACEs for other trustees. Revocations go through `apply` and are recorded. This uses the same comparison as drift's "extra ACE".

*(As built, 6.4.)* The gMSAs are not revoke targets (only ACEs naming them on other objects). Inherited ACEs are removed at their source, not on the inheriting object; an explicit deny ACE naming a gMSA is warned about in `plan` and removed by `drift revert`. A broader existing ACE is replaced by an exact grant (grant first in `apply`, revoke first in the PS1 script).

## 7. Release 3: operator surface

### 7.1 `pause`

`adhibp pause <duration> -m <reason>` (at most 7 days) and `adhibp resume -m <reason>`.

- While paused: the sync computes and reports but writes no membership (like a dry run, 1600 `paused=true`); the audit replicates, checks and reports but makes no enforcement writes (decisions are recorded as `paused`, the same way report-only rows are, and applied at the first run after resume); staged PSO changes due during the pause wait (R4, 1801 `paused`). Hash downloads and drift checks continue.
- The pause lives in `audit.db` (written by the CLI, like the enforcement mode) and is published in `snapshot.json` for the sync, so the sync identity cannot pause or resume.
- Events: 1920 paused (until, reason, caller), 1921 resumed (manual or expired), 1922 still paused 24 h later (severity 7, then daily).
- `status` and the TUI show the pause and its end prominently.

### 7.2 Dedicated Event Log channel

- `apply` installs a provider manifest (`adhibp` provider, channel `adhibp/Operational`, plus `adhibp/Admin` for severity ≥7) and its message resource, and removes the legacy source on `uninstall`.
- Events are written to the new channel with the same IDs and the JSON body as today.
- `outputs.eventlog` gains `legacy_application_log: true|false`. In the first release that has the channel it defaults to **true** (write both), so SIEM collection rules that read the Application log keep working while they are updated; `plan` warns while it is true. The next release changes the default to false.
- No cgo. How the manifest and message resource are built and embedded is left to the builder (11).

### 7.3 `adhibp ui`

A full-screen terminal dashboard (Bubble Tea, like the `init` wizard), using the status pipe for live state and, for an elevated Administrator, the same internal functions as the CLI commands for actions.

Tabs: **Dashboard** (mode, pause, build, store age and count, last and next run per job, counts, drift summary), **Flagged** (searchable list; Enter opens the `status <user>` view), **History** (`history --all`), **Drift** (current differences, with the `drift revert`/`adopt` command to run), **Events** (recent events from the services' JSON-lines files and the CLI's, filterable by ID and severity). It refreshes every few seconds and works over RDP in a standard console window (80×24 minimum).

```
 adhibp · enforced · build 1.4.0 (e41cdaa) · store 2.07B (31m)      [?] help
 ┌ Jobs ─────────────────────────┐ ┌ Flagged (249) ───────── / search ┐
 │ sync    12:21 ok   next 13:00 │ │ alice   flagged 12-08  exp 12-22 │
 │ audit   12:22 ok   next 01:30 │ │ bob     privileged     expired   │
 │ hashes  11:53 ok   next 00:15 │ │ ...                              │
 └───────────────────────────────┘ └──────────────────────────────────┘
 ┌ Drift: none ─┐ ┌ Recent events ──────────────────────────────────┐
 │ checked 12:00│ │ 12:22 1001 audit end  scanned 6655  errors 0     │
 └──────────────┘ └──────────────────────────────────────────────────┘
  [D]ashboard [F]lagged [H]istory [V]drift [E]vents   [q] quit
```

### 7.4 TUI actions

- Available only when the TUI runs elevated as a member of Administrators (the same check the CLI commands make). A `status_group` member gets the same screens with no actions.
- Actions: `unflag`; `exception add|extend|remove`; `pause`/`resume`; `enforce on|off|auto`; `run sync|hashes|audit` (with `--outside-window` for audit).
- Each action opens a confirmation showing exactly what it will do, requires a reason, and calls the same function as the CLI command, so the 1900 event, ledger rows and side effects are identical. The 1900 event carries `via=ui`.
- Not in the TUI: `apply`, `rollback`, `drift revert|adopt`, `upgrade`, `secrets`, `uninstall`, `stage`. The TUI shows what is pending and the exact command to run.

## 8. Release 4: staged PSO changes

### 8.1 Identity and rights

- A third gMSA (default `gmsa-hibp-pso`), password retrievable by the host only, created by `apply` when the config enables staging (`policies.staging: true`).
- Rights: write on the **settings attributes only** of the two managed PSO objects: `msDS-MinimumPasswordLength`, `msDS-PasswordHistoryLength`, `msDS-PasswordComplexityEnabled`, `msDS-MaximumPasswordAge`, `msDS-MinimumPasswordAge`, `msDS-LockoutThreshold`, `msDS-LockoutDuration`, `msDS-LockoutObservationWindow`; read on the same objects. **Not** `msDS-PasswordSettingsPrecedence`, `msDS-PSOAppliesTo`, `msDS-PasswordReversibleEncryptionEnabled`, the DACL or owner, and nothing on any other object.
- A third service, `adhibp-pso`, runs as that gMSA, demand-start, started only by the sync service (SERVICE_START right only, as for the audit). It ignores start arguments.

### 8.2 Staging

`adhibp stage --at <time> [--allow-weaken] -m <reason>`:

- Plans the current YAML. Only PSO settings changes (the attributes in 8.1) can be staged; anything else in the diff is refused with a message to apply it normally first, or to stage it separately later.
- Shows the staged diff setting by setting, marking each change that weakens the policy; without `--allow-weaken` the command refuses. With it, staging raises **1802** (severity 7). *[designer]* Weakening, per attribute:

  | Attribute | Weaker when |
  |---|---|
  | minimum length, history length | lower |
  | complexity | turned off |
  | maximum age | longer, or changed to 0 (never expires) from a non-zero value |
  | minimum age | lower (it guards the history against rapid cycling) |
  | lockout threshold | changed to 0 (no lockout) from non-zero, or raised to a higher non-zero value |
  | lockout duration | shorter non-zero value, or changed from 0 (locked until an admin unlocks) to non-zero |
  | lockout observation window | shorter |

  Every other direction is a strengthening or neutral change and needs no flag.
- Writes the staged change to `state\pso\staged.json` (Administrators write, PSO gMSA read): id, due time, PSO objectGUIDs, **expected current values** and new values, weaken flag, caller, reason, config hash. Writes the due times only to `state\pso\due.json` (Administrators write, sync read), which the sync uses to know when to start `adhibp-pso`.
- Records an admin-action row and 1900. `adhibp stage list` and `adhibp stage cancel <id> -m <reason>` manage pending changes. Several staged changes may be pending; they apply in due order.
- **How versions treat staged values** *[designer]*. Each config version stores the YAML as written plus the ids of the staged entries pending at that time. The *effective* config (what `plan`, `apply` and `desired.json` use) is that YAML with every pending staged setting replaced by its expected current value. So an unrelated `apply` before the due date neither applies nor records the staged settings as live, and `diff` shows them as "staged for <time>". `rollback` to a version restores its YAML; its staged entries that are still pending stay pending, and ones already applied or cancelled are treated as normal values and appear in the rollback plan. When a staged change is applied, the new `staged_pso` version is the **latest** version's YAML with those settings now effective, never the YAML as it was at staging, so later applies are not undone.
- Until a staged change is due, `plan` treats those PSO settings as **not yet desired**: it shows "staged for <time>" instead of a change, and the drift check compares them with the expected current values. `plan --include-staged` applies them now instead (and cancels the staged entry).

### 8.3 Applying

At or after the due time (checked at each sync tick), the sync starts `adhibp-pso`. The PSO service:

1. Reads `staged.json`; for each due entry, re-reads the PSO and compares with the expected current values. If any differs (drift since staging), it does not apply that entry and raises **1801** (severity 7, `detail=drifted`) naming the differences.
2. If the tool is paused, it does nothing and raises 1801 `detail=paused` once. The PSO service learns of a pause from `state\pso\pause.json`, which `pause` and `resume` write alongside `audit.db` (Administrators write, PSO gMSA read); it never reads `snapshot.json`, which the sync side can influence.
3. Otherwise writes the new values, reads them back, and raises **1800** (severity 5, or 7 when the entry was weakening) with before and after values.
4. Records the outcome in `state\pso\results.jsonl` (PSO gMSA write; Administrators read) and removes nothing from `staged.json` (it cannot write it). The next CLI run (`history`, `plan`, `apply`, `stage list`) imports new results: it records a config version with `kind=staged_pso` and the staged config, and removes applied or failed entries from `staged.json`.
5. Exits. A failed write raises 1801 `detail=write_failed`; there is no retry until an admin re-stages or applies.

A missed due time (service down) applies at the next sync tick after start; a change more than 24 h late is not applied automatically and raises 1801 `detail=late`, so a weakening change never lands at an unexpected time.

## 9. Admin-action record

All new state-changing commands emit 1900 with caller, action, reason and `via` (`cli` or `ui`), as core requires. New actions: `apply` (now with version id), `rollback`, `drift_revert`, `drift_adopt`, `upgrade`, `upgrade_rollback`, `pause`, `resume`, `stage`, `stage_cancel`, `revoke_ace` (inside apply).

## 10. Events (additions)

| ID | Event | Sev | Key fields |
|---|---|---|---|
| 1400 | Drift detected | 7 | object, attribute, expected, found, version |
| 1401 | Drift cleared | 1 | object, attribute |
| 1402 | Drift check failed | 6 | detail |
| 1800 | Staged PSO change applied | 5 (7 if weakening) | id, pso, before, after, weaken |
| 1801 | Staged PSO change not applied | 7 | id, detail (`drifted`, `paused`, `write_failed`, `late`) |
| 1802 | Weakening PSO change staged | 7 | id, settings, due, caller |
| 1920 / 1921 / 1922 | Paused / resumed / still paused after 24 h | 5 / 3 / 7 | until, reason, caller |
| 1930 / 1931 | Upgraded / upgrade rolled back | 3 / 7 | from, to, sha256, reason, detail |

### 10.5 Security notes (additions)

- **The PSO identity can weaken the managed PSOs.** Its AD rights are the settings attributes; `--allow-weaken` is a guard in the tool, not in AD. Mitigations: the gMSA is retrievable by the host only, its service runs only when a change is due, it reads its instructions from an Administrators-only file, it cannot change which groups a PSO applies to or its precedence, and every write is alerted. Staging stays off unless `policies.staging: true`.
- **Drift detection adds read on the PSOs** for the sync gMSA. PSO settings are not secret, but they are hidden from non-admins by default; the sync identity now sees the two managed PSOs only.
- **History holds full configs.** They contain OU, group and host names but no secrets; `apply.db`'s ACL is unchanged.
- **`upgrade` trusts the file it is given.** Signing is out of scope; `upgrade` shows the SHA-256 so it can be compared with the release.

## 11. Left to the builder

- Table and file layouts beyond the fields named; migrations for `apply.db` and `audit.db` (existing migration mechanism).
- How the Event Log manifest and message resource are built and embedded without cgo (for example a resource compiled into the exe and registered with `wevtutil im`), and how `apply`/`uninstall` register it.
- The exact key-to-service map for restarts (5.2), as long as it is one table in code with a test that every config key is classified.
- TUI layout details, colours and key bindings beyond the tabs and actions listed; refresh interval.
- The order of checks inside `upgrade`, keeping the guarantees in 5.5.
- Whether `drift` and the drift job share one comparer (they should).

## 12. Testing

- Unit tests with the fake directory for: version recording (settings-only apply, identical apply, baseline at upgrade), `diff` output, `rollback` (valid, invalid under current build, unapplied edits), restart classification, every drift row in 6.1 (detected, cleared, not-membership), `revoke ace` (wanted, unwanted, other trustee untouched), pause in sync and audit (writes suppressed, decisions recorded and applied after resume), staging (refusals, weaken marking, `--allow-weaken`), the PSO service (applies, drifted, paused, late, write failed, readback), and `upgrade` with a fake service manager (success, start failure → rollback, dev and downgrade refusals).
- TUI: model tests for each tab and for each action calling the same function as the CLI with the same arguments, and an admin/non-admin test that actions are hidden.
- A production check list per release in the style of core's (`docs/production-checks.md`): R1 upgrade and rollback on the host; R2 a deliberate hand edit of a test PSO and an extra ACE, detected, reverted and adopted; R3 pause over a sync and an audit, channel visible in Event Viewer, both logs written; R4 a staged strengthening and a staged weakening change on test PSOs, a drifted staged change refused.
