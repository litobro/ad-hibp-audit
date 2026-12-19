# Production checks

Manual checks to run against a real domain before relying on a build. The
examples use `corp.contoso.com`; substitute your own names.

## Check 1: gMSA self-read

Proves that a Windows service running as a gMSA can read its own
`msDS-ManagedPassword` over LDAPS and derive keys from it. Everything later in
the tool depends on this. If it fails, stop and report back; the design has a
fallback that changes the later work.

Requirements:

- A domain-joined Windows Server 2016 or later host, and a Domain Admin (or
  delegated) account for the setup steps.
- LDAPS (TCP 636) reachable on the domain controller, with a certificate the
  host trusts. AD only returns `msDS-ManagedPassword` over an encrypted
  channel, and `adhibp` binds with Kerberos over LDAPS.
- The KDS root key exists in the domain (`Get-KdsRootKey`).

This check involves no replication, so no DCSync alert is expected.

### Steps

Run these in an elevated PowerShell on the host. `HOST01` is the host's
computer account.

1. Create the test gMSA. Allow the host computer account and the gMSA itself
   to retrieve the password:

   ```powershell
   New-ADServiceAccount -Name gmsa-hibp-tst -DNSHostName gmsa-hibp-tst.corp.contoso.com `
     -PrincipalsAllowedToRetrieveManagedPassword 'HOST01$'
   Set-ADServiceAccount -Identity gmsa-hibp-tst `
     -PrincipalsAllowedToRetrieveManagedPassword 'HOST01$','gmsa-hibp-tst$'
   ```

2. Install the gMSA on the host and confirm it:

   ```powershell
   Install-ADServiceAccount -Identity gmsa-hibp-tst
   Test-ADServiceAccount -Identity gmsa-hibp-tst   # expect True
   ```

3. Grant the gMSA "Log on as a service" (Local Security Policy > Local
   Policies > User Rights Assignment, or the equivalent GPO) on the host.

4. Copy `adhibp.exe` to `C:\adhibp\` (a path without spaces, so the service command line needs no inner quotes) and create the output
   folder (readable by the gMSA, writable by it):

   ```powershell
   New-Item -ItemType Directory C:\ProgramData\adhibp-doctor
   icacls C:\ProgramData\adhibp-doctor /grant 'CORP\gmsa-hibp-tst$:(OI)(CI)M'
   ```

5. Create the throwaway service. The password is blank because Windows
   retrieves the gMSA password itself. Note the space after `obj=` and
   `binPath=`:

   ```powershell
   sc.exe create adhibp-doctor binPath= "C:\adhibp\adhibp.exe doctor gmsa-self --as-service --gmsa gmsa-hibp-tst --realm corp.contoso.com --out C:\ProgramData\adhibp-doctor\result.txt" obj= 'CORP\gmsa-hibp-tst$' type= own
   ```

6. Start it and read the result:

   ```powershell
   sc.exe start adhibp-doctor
   Start-Sleep 5
   Get-Content C:\ProgramData\adhibp-doctor\result.txt
   ```

   The service stops by itself after one run. `--server <dc>` can be added to
   the binPath to name a specific DC; by default the PDC emulator is used.

### Pass and fail

- Pass: the file contains exactly `self-read: ok, AES256 32 bytes`.
- Fail: the file contains `self-read: FAILED: <error>`. Typical causes:
  - `access denied`: the identity is not in
    `PrincipalsAllowedToRetrieveManagedPassword`, or LDAPS is not in use.
  - connect or TLS errors: LDAPS 636 is blocked or the DC certificate is not
    trusted.
  - `sc.exe start` fails with 1069: "Log on as a service" is missing, or the
    gMSA is not installed on the host.

  If the self-read fails with access denied after the above are fixed, stop
  and report back: do not continue to later work.

The output never contains key material.

### Cleanup

```powershell
sc.exe stop adhibp-doctor
sc.exe delete adhibp-doctor
Uninstall-ADServiceAccount -Identity gmsa-hibp-tst
Remove-ADServiceAccount -Identity gmsa-hibp-tst -Confirm:$false
Remove-Item -Recurse C:\ProgramData\adhibp-doctor
```

Also remove the "Log on as a service" grant for the gMSA.

## Before checks 2 to 6

**Run order: 1, 3, 2, 5, 4, 6, then the cutover. Check 7 (change control) runs on a test install at any point after check 3.** Check 3 installs the test
setup that checks 2 and 5 use; the teardown at the end of check 5 removes it;
check 4 then reviews the v1 import against a clean host.

Checks 2 to 6 replicate password hashes and change directory objects, so they
need more care than check 1. For every one of them:

- Tell your SOC or SIEM owners before the first replication. Replicating
  hashes is what a DCSync attack looks like, and the audit identity will raise
  the same alerts. Give them the host name, the audit gMSA name, the time window
  and the check number.
- In checks 2 to 5, use dedicated test accounts only, locked down and disabled
  again afterwards. Checks 2 and 5 need enabled test users (the audit skips
  disabled accounts); see each check for the lock-down.
- In checks 2 to 5, run with enforcement `report-only` unless the check says
  otherwise. Check 6 and the cutover run against the real scope (the adopted
  v1 objects and real users); they stay report-only until cutover step 4.
- Use test names that cannot be mistaken for production: `gmsa-hibp-tst*` for
  gMSAs, `PSO-Test-*` for groups and PSOs, and a test OU such as
  `OU=HIBP-Test,DC=corp,DC=contoso,DC=com`.
- Record the date, the result and any alert IDs in your change record. The
  repository does not keep results.
- If a check fails, stop. Do not carry on to the next one.

## Check 2: replication through the audit service, report-only

Proves that the installed audit service can replicate accounts, decrypt
`unicodePwd` and match it against the store, and that it re-authenticates on
every run. It uses the real service and the real CLI. Nothing is derived or run
by hand as the gMSA.

Requirements:

- Check 1 passed, and check 3's `init`, `plan` and `apply` are done, so the
  services exist. Run this check after check 3, even though it is numbered
  first. Check 3's smoke tests need not be finished.
- The audit scope is limited to the test OU, and enforcement is `report-only`
  (the default after `init`). Confirm with `adhibp status`.
- A current hash store (`adhibp run hashes -m "production check 2"` and wait for
  it to finish).
- Two **enabled**, dedicated test users in the test OU. The audit skips
  disabled accounts, so disabled users would prove nothing. Lock both down for
  the duration:
  - logon hours set to none (the KDC also refuses Kerberos outside logon hours);
  - no group memberships other than the test baseline group you add by hand
  (next point);
  - "Account is sensitive and cannot be delegated" set.
- Both test users are members of the audit scope group (for example
  `PSO-Test-Baseline`), added **by hand**. In report-only mode the sync is a
  dry run: it reports the adds it would make and writes nothing, so it never
  puts them in the group. (The audit also checks the users the shadow rules
  would put there, so test users in the test OU are audited either way.)
- Test user A has a known-breached password of at least 15 characters that the
  baseline PSO accepts. If the PSO rejects every breached password you try,
  temporarily relax the **test** PSO, not a production one. Test user B has a
  long random password.
- The SOC has been told (see above).

### Steps

1. Run the first audit:

   ```
   adhibp run audit --outside-window -m "production check 2"
   ```

   Wait for `adhibp-audit` to stop (`adhibp status`, or the 1001 event).
2. Look at the result:
   - the report in `<root>\reports\` has a line for each test user, with
     `"breached":true` for A and `"breached":false` for B;
   - the Application log has a 1100 event for A with `mode=report-only`, and
     none for B;
   - `adhibp status <user A>` still reads "not flagged": report-only mode
     writes no ledger entry, so there is no open flag in the snapshot.
3. Check the directory. User A is **not** in the rotate group and its
   `pwdLastSet` is unchanged: report-only mode changes nothing.
4. Run a second audit the same way, without restarting any service:

   ```
   adhibp run audit --outside-window -m "production check 2, second run"
   ```

   It must also succeed. This shows that each run re-authenticates.
5. Check the report lines for every in-scope account. None may show an
   unexpected `no_password`. If a test user does, its `unicodePwd` was not
   replicated; stop.

6. Confirm the audit gMSA holds *Replicating Directory Changes All* on the
   domain head. Without it a DC replicates accounts **without** their
   password hashes, which the audit sees as "no password":

   ```powershell
   $sid = (Get-ADServiceAccount gmsa-hibp-tsta).SID
   (Get-Acl "AD:\DC=corp,DC=contoso,DC=com").Access |
     Where-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]) -eq $sid -and
                    $_.ObjectType -eq '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' }
   ```

   One Allow entry must come back (`1131f6ad-…` is
   *DS-Replication-Get-Changes-All*; `1131f6aa-…`, *Get-Changes*, must be
   there too). The scope OUs must also grant the audit gMSA *Reset Password* (`00299570-…`) inherited to user objects, next to the `pwdLastSet` write; without it every flag fails with 1107 `reset_denied`.
7. Prove the replication-right alert, against these test accounts only and
   still in report-only (or in a lab). With your change approval and a Domain
   Admin, remove that one Allow entry for the test audit gMSA, wait for AD
   replication, and run `adhibp run audit --outside-window -m "check 2,
   secrets_missing"`. Expect event 1300 at severity 7 with either
   `detail=secrets_missing` (the DC returned the objects without a password:
   `no_password` on both test users) or `detail=replication_failed` (the DC
   refused replication: `error=replication_failed` on both test users, and
   the DRSR error, such as `ERROR_DS_DRA_ACCESS_DENIED`, with each objectGUID
   in `logs\audit\service.log`), the alert email if email is configured (the
   sync relays it at that raised severity), and the run marked partial and
   not clean in the report summary. Then put the right back with `adhibp plan` and `adhibp apply
   -m "check 2, restore replication right"` (plan lists the missing ACE) and
   run step 1 again: no `no_password`, no replication error, no 1300.

### Pass and fail

- Pass: user A has a `breached:true` report line and a 1100 event with
  `mode=report-only`, with no group change; user B is not reported as
  breached; each `run audit --outside-window` produced one 1900 event with
  `detail=outside_window`, and both runs ended with 1001 and no replication
  error; no `no_password` for in-scope accounts; the replication right is
  present, and removing it raised 1300 `secrets_missing` or
  `replication_failed` at severity 7.
- Fail: A not reported as breached (the hash did not match, or the password is
  not in the store), a replication or authentication error, a `no_password` on
  a test user, a group change, or a second run that fails. Stop and report
  back: later checks depend on this.

### Cleanup

Remove both test users from the scope group. Disable both test users, or
reset A to a random password and then disable it. Restore any PSO setting you relaxed. Remove the logon-hours restriction only if
you will reuse the accounts.


## Check 3: init, plan and apply with test names

Proves that `init`, `plan` and `apply` create exactly what the plan says, that
the host files get the right owners and ACLs, and that the CLI and the services
trust each other.

Requirements:

- Check 1 passed.
- A Domain Admin (or delegated) account for `apply`, and an elevated prompt on
  the host.
- A test OU with a few disabled test users, and `PSO-Test-*` group names.

### Steps

1. Write the config with test names. The flags replace the wizard, so this is
   the unattended form:

   ```
   adhibp init -m "check 3" --domain corp.contoso.com --timezone America/Vancouver ^
     --host 'HOST01$' --include-ou "OU=HIBP-Test,DC=corp,DC=contoso,DC=com" ^
     --baseline-group PSO-Test-Baseline --rotate-group PSO-Test-Rotate ^
     --sync-gmsa gmsa-hibp-tsts --audit-gmsa gmsa-hibp-tsta
   ```

2. `adhibp plan -out check3.plan`. Read the whole plan. Expect the AD objects,
   ACEs, services, rights and folders in section 5.1 of the design, and
   nothing outside the test names and the test OU. Anything that needs Domain
   Admin is marked.
3. `adhibp apply check3.plan -m "check 3"`. Then run `adhibp plan` again. It
   must list no changes.
4. Leave everything in place. Checks 2 and 5 need the services and test
   objects. Do the teardown (`adhibp uninstall --plan`, then remove what it
   lists, by hand, and delete the config and the state folder) at the end of
   check 5, not now. Run `adhibp uninstall --plan` here only to read it.

### Windows smoke tests on the real host

Run these after step 3, with the services installed, from an elevated prompt as
a local administrator:

1. `adhibp status`, `adhibp secrets set smtp -m "check 3"` and
   `adhibp run sync -m "check 3"` all succeed. Use your real SMTP password if
   you have one. If you give a dummy, replace it with the real one (or with
   a fresh `secrets set smtp`) before the services send mail, and delete
   `state\sync\smtp.secret` at teardown. This proves that the pipe
   client's check of the server's SID can open the process token of the gMSA
   service process, and that the server's `identify` step works with the
   client's SecurityIdentification-level open.
2. From an unelevated prompt as the same administrator, `adhibp run sync -m
   "check 3"` and `adhibp secrets set smtp -m "check 3"` are refused.
3. `InitDatabase` creates `state\sync\state.db` and `state\audit\audit.db`
   owned by BUILTIN\Administrators, and `admin\apply.db` likewise. Check the
   owner with `Get-Acl`. The `admin\` folder has a protected DACL: SYSTEM and
   Administrators only.
4. First get a current hash store: `adhibp run hashes -m "check 3"`, then
   wait for it to finish (`adhibp status` shows the store version and age). It
   downloads all 1,048,576 ranges, so plan for hours rather than minutes,
   depending on your link and the API. The store holds 16 bytes per hash, which
   for roughly a billion NTLM hashes is on the order of 16 to 20 GB, and the
   job needs 10% more free disk than its estimate (it checks, and skips with
   event 1300 if short). Then
   `adhibp run audit --outside-window -m "check 3"` produces one 1900 event
   with `detail=outside_window` and a completed audit run (events 1000 and
   1001). Run it in report-only mode.
5. Script-based installs: run `adhibp apply --emit-ps1 out.ps1` and read the
   script. It changes nothing until run. Even then, `adhibp apply` has to run
   once before the services start, because the script cannot create the
   admin-only registry and databases.

### Pass and fail

- Pass: every step above gives the stated result, and the second `plan` is
  empty.
- Fail: any object outside the test names, a plan that is not empty after
  `apply`, a wrong owner or DACL, or an unelevated administrator who is not
  refused. Stop and report back.

## Check 4: import-v1 and plan, review only

Proves that the v2 config can adopt the v1 objects, and that `plan` shows only
the differences you expect. This check changes nothing in AD or on the host.
Applying the imported config is a production change; it is done at cutover.

Run this after check 5's teardown, so that `plan` compares against a clean
host. If the test services and `admin\apply.db` are still there, the plan
shows them and is not the plan you will apply.

Requirements:

- Checks 2, 3 and 5 passed and the test installation is torn down (check 5,
  step 8). `adhibp plan` finds no services, no `admin\apply.db` and no
  registered objects.
- The v1 scheduled tasks exported to XML, one file per task, from the v1 host:

  ```powershell
  Get-ScheduledTask -TaskName 'ShadowUsers*','AuditPasswords*' | ForEach-Object {
    Export-ScheduledTask -InputObject $_ | Set-Content ".\$($_.TaskName).xml"
  }
  ```

### Steps

1. `adhibp import-v1 --host 'HOST01$' --out v2-import.yaml -m "check 4" task1.xml task2.xml ...`
2. Read the output. It lists the objects that `apply` will adopt, notes,
   warnings and the v1 tasks to disable once v2 runs. `import-v1` adopts
   nothing by itself and registers nothing; it only writes the config.
2a. Check the output has `hashes.max_age: 7d` (`import-v1` writes it; the
   audit refuses a store when it is unset and config validation fails
   without it).
3. `adhibp plan --config v2-import.yaml`. Review the differences. On a clean
   host the plan lists the new items (the two services, the gMSA and
   service-account rights, the state folders and registry) and the adoption of
   the existing v1 groups, PSOs and gMSAs. The only change to an adopted
   object should be the rotate PSO's maximum age changing to `grace_days`. Anything else needs an explanation before you go
   on. Do **not** run `apply`.

### Pass and fail

- Pass: the adopt list matches the groups, PSOs and gMSAs v1 uses, and the
  plan shows only expected differences.
- Fail: an adopted object you did not expect, or a difference you cannot
  explain. Stop and report back.

## Check 5: grace period on an enabled test user

Proves the whole flag path end to end: pwdLastSet reset, Windows prompt and
the expiry date. This is the only check that uses an **enabled** account and
the only one that runs with enforcement `enforced`.

Requirements:

- Checks 2 and 3 passed.
- One enabled, dedicated test user in the test OU, with a password you know is
  in HIBP (a well-known breached password). The user must not be privileged,
  must not have an SPN and must not have *password never expires*, and its
  password must not have expired yet: an already-expired password gets a
  rotate-group add only, with no `-1` write.
- The include list in the config is the test OU and nothing else. Check
  `adhibp plan` and the sync coverage in `adhibp status` before you switch
  enforcement on in step 2 (`adhibp enforce on`; editing `enforcement.mode` in
  the config has no effect on an installed system).
- The "prompt user to change password before expiration" Windows policy set
  to at least `grace_days` on the test workstation (see the README).

### Steps

1. Run a hash update (`adhibp run hashes -m "check 5"`) if the store is not
   current.
2. `adhibp enforce on -m "check 5"`. The sync follows the audit ledger's
   mode, so this also takes it out of dry-run. Then
   `adhibp run sync -m "check 5"` and confirm the user is in the baseline
   group. Only then `adhibp run audit --outside-window -m "check 5"`.
   Enforcement is mode-wide, so do this only while the config's include list
   and the baseline group hold nothing but test users.
3. Confirm the account is flagged: `adhibp status <test user>` reports it
   flagged with a deadline, and event 1100 is in the Application log.
4. Check the directory:
   - the user is in the rotate group;
   - `pwdLastSet` is not 0 (the tool wrote 0 then -1, and Windows turned it into the
     current time);
   - `msDS-UserPasswordExpiryTimeComputed` equals the flag time plus
     `grace_days`. Convert it with `[datetime]::FromFileTime(...)`.
5. Sign in to a domain-joined workstation as the test user. The Windows prompt
   must tell the user that the password will expire. Change the password to
   one not in HIBP.
6. Run `adhibp run audit --outside-window -m "check 5"` again. The account is
   cleared, event 1101 is logged and the user leaves the rotate group.
7. `adhibp enforce off -m "check 5 done"`. The sync is dry again from its next
   run.
8. Teardown for checks 2 to 5. Confirm the test user left the rotate group,
   then disable or delete it. Run `adhibp uninstall --plan`, remove what it
   lists by hand (in the order shown), and delete the config and state folder,
   the other test users, the test OU and any dummy SMTP secret.

### Pass and fail

- Pass: steps 3 to 6 give the stated result, and the expiry time is within a
  minute of flag time plus `grace_days`.
- Fail: no prompt, a wrong expiry time, or the account expires immediately.
  Stop and report back; this means the grace mechanism is not working on your
  domain.

## Check 6: a full audit beside v1

Proves that the v2 audit flags exactly the same accounts as v1's
DSInternals run on the same data.

Requirements:

- Checks 2 to 5 passed (check 4 after the teardown), and the imported
  config has been applied (Cutover step 1, which needs your change approval)
  against the real scope with enforcement **`report-only`**. The audit scope
  is the adopted v1 group, which v1 keeps populated. Check 6 is the first
  night of the side-by-side run in Cutover step 2.
- A current hash store: the check 5 teardown removed the state folder and the
  store with it, so run `adhibp run hashes -m "check 6"` after the apply in
  Cutover step 1 and wait for it to finish (the audit refuses to run without a
  valid store).
- v1 still runs on its schedule. Neither tool may touch the other's groups:
  while v2 is in report-only mode, its sync is a dry run and writes nothing,
  and its audit only releases accounts flagged in its own ledger (none on a
  new `audit.db`); rotate-group members with no ledger row are left alone.
- The same HIBP hash file for both runs, or hash files from the same night.

### Steps

1. On the night of the run, let v1 run as normal. Let v2 run its nightly
   audit, or start it with `adhibp run audit -m "check 6"` inside the window.
2. Compare the sets. v2's list is in the JSON lines report under
   `<root>\reports\`; v1's is its own output. Compare by sAMAccountName:

   ```powershell
   $v2 = Get-Content .\reports\<run>.jsonl | ConvertFrom-Json |
         Where-Object { $_.type -eq 'account' -and $_.breached }
   $v1 = Import-Csv .\v1-breached.csv
   Compare-Object ($v1.SamAccountName | Sort-Object) ($v2.user | Sort-Object)
   ```

   Each report line has `type`, `user`, `breached` and the action taken; the
   last line is the run summary. Adapt the v1 property name to the file you
   have.
3. Look at the reasons for any difference (the account changed its password
   between the two runs, was disabled, left the scope). Fix the cause and run
   the comparison again the next night.

### Pass and fail

- Pass: the two flagged sets match exactly.
- Fail: any account in one set and not the other that a timing difference does
  not explain. Stop and report back.

## Check 7: change control (history, rollback, upgrade)

Proves the release 1 commands against a **test install** (the host from
checks 3 and 5, not production): config history, rollback to an earlier
version and the exe upgrade with its rollbacks. Run it after check 3 and
before the teardown in check 5, or on any test host with a working install.
Use a throwaway reason text; do not put user names in it. You need two
builds: the one installed (`OLD.exe`) and a newer stamped one (`NEW.exe`).
Build `NEW.exe` by tagging the release commit with its version first
(`git tag vX.Y.Z`), then `make windows`: the stamp comes from the newest
`vX.Y.Z` tag, and without one the build is `dev`, which `upgrade` refuses.
Copy `NEW.exe` somewhere outside the install folder.

### Steps

1. `adhibp version` on `NEW.exe` prints a semantic version (the tag, or
   `vX.Y.Z-N-g<commit>` for a commit after it), the commit and the build
   date. A build made without `make windows`, or with no `vX.Y.Z` tag,
   prints `dev`.
2. `adhibp upgrade NEW.exe -m "check 7"`. It prints both versions and the
   SHA-256 and asks to confirm. Then: the services stop, the folder
   `admin\upgrade-<old version>\` appears with the databases and
   `adhibp.yaml`, `adhibp.exe.prev` sits beside the installed exe, `adhibp
   status` answers with the new version, the Application log has event 1930
   (and a 1900 with `action=upgrade`), and the command prints either nothing
   or a one-line plan summary. `adhibp plan` shows no changes and records the
   baseline: `adhibp history` lists version 1 as `apply*` (the `*` marks a
   baseline recorded for an install made before history existed).
3. Change a setting that only the sync reads, for example
   `adhibp init --modify -m "check 7"` and change `schedule.hashes` (the
   time of the nightly hash refresh), then `adhibp
   plan` and `adhibp apply -m "check 7 settings"`. `adhibp history` shows
   version 2 with the new build, `apply` says it restarted `adhibp-sync` (it
   restarts it only if it was running), and `adhibp diff 1 2` shows exactly one
   changed key.
4. `adhibp rollback 1 -m "check 7 back"`. It shows the plan, asks to confirm,
   and applies. `adhibp.yaml` is back to version 1's content (`adhibp diff 1`
   shows nothing) and `history` shows version 3 with kind `rollback`.
5. `adhibp upgrade --rollback -m "check 7 rollback"`. The previous build
   answers on the status pipe (`adhibp status`, or `version` of the installed
   exe), 1931 with `detail=manual` is in the log, and `adhibp.exe.prev` now
   holds the newer build. Upgrade again with `NEW.exe` to leave the host on
   it. If `OLD.exe` predates config history, this step is refused instead:
   step 2's `plan` added the history tables to `apply.db`, so it is at a
   higher schema than in `admin\upgrade-<old version>\`. The message says
   so; run it again with `--restore-snapshot` (it lists what is lost) and
   check the same things.
6. The automatic rollback inside `upgrade` (the new build fails to start,
   does not answer, or reports the wrong version) is covered by unit tests
   and is **not** forced on the host. If an upgrade fails on its own during
   this check, read the console output: it says which build is installed, and
   1931 carries `detail` codes (README, "Events").
7. First upgrade from an unstamped build: if the installed build predates
   history (it never recorded versions), repeat step 2 from it. After the
   upgrade, `adhibp plan` records the config in force as version 1, and
   `history` shows it as `apply*`. If `plan` had changes pending it prints
   "no history yet; the next apply records version 1" and the baseline is
   written by the first plan or apply that finds no changes.

### Pass and fail

- Pass: every step above shows what it says; no step needed a manual file
  edit in the install folder.
- Fail: a service left stopped, an install folder without `adhibp.exe`,
  history missing a version, or `status` reporting a build other than the one
  the last command installed. Stop and report back. `adhibp upgrade
  --rollback` also recovers an install whose exe is missing while
  `adhibp.exe.prev` exists.

### Cleanup

`adhibp.exe.prev` and the `admin\upgrade-*` and `admin\rollback-*` folders
may stay. They hold copies of the databases, so remove them from a test host
you retire.

## Check 8: drift

Proves release 2 (drift detection) on **test objects only**, on the test
host with a test config: the drift job watches a PSO only as the config's
baseline or rotate PSO, so the test PSO is one of those in the test config.
Use a test group and a test OU created for this check and removed after it.
Do not change real policy objects. Run it after check 7, on the upgraded test
host. Use throwaway reason text without user names.

### Steps

1. `adhibp upgrade` to the release 2 build. Until the first apply there is no
   `state\desired.json`, so a 1402 `desired_missing` (once a day) is expected
   now. `adhibp plan` may show: the sync gMSA's read grant (`grant ace`) on
   each managed PSO, `revoke ace` lines for stale gMSA ACEs (for example a
   historical Unexpire-Password ACE on the domain head), `clear spn` and
   `enable gmsa`. Review each before `adhibp apply -m "check 8"`.
   `state\desired.json` then exists and holds the expected ACLs and values.
2. At the next hourly drift job (after `sync`): no 1400 and no 1402. If a
   1402 `not_readable` appears, note the row from `rows`: it is a row the sync
   identity cannot read on this domain, so it moves to the admin-only list in
   the README. No right is added. This is also where you confirm on the real
   domain whether the sync gMSA can read a group's DACL and owner and
   `msDS-GroupMSAMembership`: a `not_readable` for those rows says it cannot.
   A 1402 `not_readable` for a `pso <name> exists` row means the sync
   identity cannot see the PSO or read the Password Settings Container's
   DACL, or its List Contents and Read Control grant there is gone (README, "Password Settings Container visibility"); a 1400
   `exists` for a PSO that is there should not happen: stop and report back
   in either case.
3. Edit the test PSO's `msDS-MinimumPasswordLength` by hand, and add an explicit
   "write member" ACE for a non-privileged test group on the test group.
   Within the hour: two 1400s, and the digest lists both. `adhibp drift`
   shows both, with the PSO row marked `[adoptable]`.
4. `adhibp drift revert -m "check 8"`: both differences are gone and it exits
   0. At the next hourly job: two 1401s.
5. Edit the PSO again. `adhibp drift adopt "<pso> min_length" -m "check 8"`:
   `adhibp.yaml` holds the new value, `history` shows a version of kind
   `drift_adopt`, and there is no 1400 at the next hourly job.
6. Add an extra ACE for the audit gMSA on a test OU. `adhibp plan` shows a
   `revoke ace` change; `adhibp apply` removes it.
7. Run `adhibp apply --emit-ps1 out.ps1 -m "check 8"` (it writes the script
   instead of applying) **once on Windows** against a test OU that holds a broader ACE for the audit gMSA
   than the one the config wants. Run the script and check the result: the
   exact ACE is present, the broader one is gone, and no other trustee's ACE
   changed.
8. On test objects, confirm that these admin operations work against the real
   domain: reading the domain SID (`ad.Admin` `DomainSID`), `SetOwner` (revert
   of a changed group owner), `SetEnabled` (revert of a disabled test gMSA or
   re-enable) and `ClearSPNs` (revert of an SPN added to a test gMSA). Each
   is made by changing the test object by hand and running `drift revert`.
9. Teardown: remove the test PSO, group, OU and the extra ACEs. `adhibp plan`
   says "No changes".

### Pass and fail

- Pass: every step shows what it says; the drift events match the rows
  changed; nothing outside the test objects was touched.
- Fail: a 1400 without a change, a difference `drift revert` reports as
  `not reverted` that the README says it fixes, an ACE left after the PS1
  run, or a right the sync identity gained beyond the PSO read. Stop and
  report back.

## Check 9: pause, dashboard and Event Log channels

Proves release 3 on **test objects only**, on the test host with a test
config: `pause` and `resume`, the dashboard (`adhibp ui`) and the two Event
Log channels. Use a test account that is in the audit scope and has a
password you know is on the HIBP list (a breached test password set for this
check), and the test config's own rotate group. Run it after check 8, on the
upgraded test host, with the host in `enforced` mode (or `auto` already promoted to
`enforced`; check with `adhibp status`) so the sync and audit write. On a
host that is not enforcing, steps 7 and 8 end in the dry-run outcome instead:
the decision event carries `outcome=dry_run`, no 1100 flag is written and the
account is not added to the rotate group. Check that outcome there, and treat
step 6 as passed only if the outcome is `paused`, not `dry_run`. Use throwaway reason text without user names. Note the
time of each step: the event lists below are read from the logs by time.

### Steps

1. `adhibp upgrade` to the release 3 build. Before the first apply, check
   that the Event Log channels are not there yet and nothing is lost: new
   events still appear in the **Application** log, source `adhibp`
   (`adhibp run sync`, then `Get-WinEvent -LogName Application -MaxEvents 20`
   shows a 1000 and 1001 from `adhibp`), and `Get-WinEvent -ListLog
   adhibp-Operational` fails. If the test config has `legacy_application_log:
   false`, `logs\sync\service.log` has one line from the sync's start saying
   the channels are not registered and it writes every event to the
   Application log instead. `adhibp plan` lists `eventlog create
   adhibp-Operational` and `eventlog create adhibp-Admin`, and the warning
   that `outputs.eventlog.legacy_application_log` is true. Review the rest of
   the plan (see check 8), then `adhibp apply -m "check 9"`.
2. After the apply, both logs exist in Event Viewer under Applications and
   Services Logs (`adhibp-Operational`, `adhibp-Admin`), and in the registry
   `HKLM\SYSTEM\CurrentControlSet\Services\EventLog\adhibp-Operational`
   has `File` (`%SystemRoot%\System32\winevt\Logs\adhibp-Operational.evtx`),
   `MaxSize` (20971520) and `Sources` (`adhibp-op`, `adhibp-Operational`),
   and its `adhibp-op` subkey has `EventMessageFile` (the .NET
   `EventLogMessages.dll`) and `TypesSupported` 7; the same for `adhibp-Admin`
   with source `adhibp-admin`. `adhibp plan` says "No changes". The apply
   printed `restarted adhibp-sync (... it writes to the new Event Log
   channels)`; if adhibp-sync was stopped it said so instead: start it now
   (`sc start adhibp-sync`).
3. `adhibp run sync`. A 1000, 1001 and 1600 appear in `adhibp-Operational`
   **and** in the Application log (source `adhibp`), with the same text.
   `adhibp-Admin` holds only events of severity 7 or more (for example a
   1300 or 1302 if the host raised one): no 1000, 1001 or 1600 is in it.
4. `adhibp pause 2h -m "check 9"`. It prints `paused until ...` and that a
   sync job already in progress finishes as it started and an audit run in
   progress writes nothing unless it has already started writing; 1920 is in
   `adhibp-Operational` (severity 5, with `until`, `reason`, `caller` and
   `via=cli`) and a 1900 with `action=pause`. `adhibp status` leads with a
   `PAUSED until ... (since ...) by ...: check 9` line. `adhibp pause 8d -m x`, `adhibp
   pause 2h` (no reason) and `adhibp pause 1h -m` with a newline in the
   reason each exit 2 and change nothing.
5. `adhibp run sync`. The 1600 has `paused=true` and `dry_run=true`: no group
   change is written, even if the test config has a user the sync would add.
6. Breach a test account: set the test account's password to the breached
   test password, then `adhibp run audit --outside-window -m "check 9"`. The
   account is **not** flagged: it is not in the rotate group, `adhibp status
   <test account>` says "not flagged", the audit's decision event carries
   `outcome=paused`, and no 1100 appears. Restart the sync
   service (`sc stop adhibp-sync`, then `sc start adhibp-sync`): `status` still
   shows the pause.
7. `adhibp resume -m "check 9 done"`. 1921 with `detail=manual` and a 1900
   with `action=resume`. `adhibp resume -m x` again exits 1 with "not paused".
   `adhibp run audit --outside-window -m "check 9"`: now the test account is
   flagged (1100, `status` shows the deadline) and it is in the rotate
   group.
8. Expiry: `adhibp unflag <test account> -m "check 9"`, then `adhibp pause 1h
   -m "check 9 expiry"` and leave it for an hour. `adhibp status` shows no
   `PAUSED` line after it ends. The next audit run (`adhibp run audit
   --outside-window -m "check 9"`) raises 1921 with `detail=expired` and flags
   the test account. `adhibp resume -m x` now exits 1 with "not paused: the
   pause ended at ...". Optional, on a day when it is convenient: a pause
   left running for 24 hours raises 1922 (severity 7) at the next sync tick,
   in `adhibp-Operational` and `adhibp-Admin`.
9. Dashboard as an **elevated administrator**: `adhibp ui` in an elevated
   prompt. The tabs `d f h v e` switch, `?` shows the key help, the Flagged
   tab lists the test account, `h` shows the history (including your
   `pause` and `resume`), and the help lists the actions. Press `p`, fill in
   `1h` and `check 9 ui`, check the shown command line, press Enter to review
   and `y` to run: the header shows a bare `PAUSED` and the Dashboard tab shows `PAUSED until ... by ...: check 9 ui` (no `since`), the log has 1920 with `via=ui`
   and a 1900 `action=pause` with `via=ui`. Press `P`, give a reason and
   confirm: 1921 `detail=manual` and a 1900 `action=resume` with `via=ui`. An
   action with an empty reason does not run. `adhibp apply`, `rollback` and
   `upgrade` are not offered.
10. Dashboard as a **`status_group` member** who is not an administrator
    (`runas`): `adhibp ui` shows the same screens, `?` says the view is
    read-only, the keys `u x X R p P o s a H` do nothing, and the History tab says it
    needs an elevated administrator. An administrator whose prompt is not
    elevated and who is not in `status_group` cannot read the status pipe:
    every pane says access is denied, the dashboard says to run elevated or
    join `status_group`, and the flagged count shows `?`.
11. 80 by 24 over RDP: connect to the test host over RDP, open a plain
    console window sized 80 by 24 (`mode con cols=80 lines=24`) and run
    `adhibp ui`. Every tab fits, no line wraps, the footer is on the last row,
    and the action forms and their confirmation fit on the screen.
12. Remove the test objects (unflag the test account, restore its password,
    remove the test exception if any). `adhibp plan` says "No changes".

### Pass and fail

- Pass: every step shows what it says; the same events are in
  `adhibp-Operational` and (while legacy is true) the Application log; the
  pause stopped every write and survived the service restart; nothing outside
  the test objects was touched.
- Fail: events missing from `adhibp-Operational` or the Application log, a
  write (a flag, a group change) while paused, a pause that does not survive
  the restart or does not end, an action in the dashboard without a 1900 or
  with `via=cli`, actions offered to a non-administrator, or a screen that
  breaks at 80 by 24. Stop and report back.

### Cleanup

The test account, group and exception only. The two event logs and their
`.evtx` files stay with the install. `uninstall --plan` lists them, and the
`.evtx` files are released only at the next reboot.

## Check 10: staged PSO changes

Proves release 4 (staged PSO changes) on the **production host**, with the
real PSOs and no test PSOs: the PSO gMSA's rights, the refusal of a drifted
change and one real change applied by `adhibp-pso` on a set date. It is the
only check that changes the real policy, so take the usual change approval
first, and run it after the cutover. The example change (history 24 to 15,
complexity off) is a weakening one; substitute the real change and its due
time (here 06:00 local on 2027-01-12, after the notice period). Use reason text
without user names.

### Steps

1. `adhibp upgrade` to the release 4 build. `adhibp-pso` does not exist yet and
   nothing else changes: `adhibp plan` says "No changes".
2. In `adhibp.yaml` set `policies.staging: true` and `identities.pso` (for
   example `gmsa: gmsa-hibp-pso`, `host: HOST01$`). Do not change any PSO
   setting yet.
3. `adhibp plan`. Expect: the gMSA `gmsa-hibp-pso`, its "Log on
   as a service" right, the service `adhibp-pso` (demand start), the folders
   `state\pso`, `events\pso` and `logs\pso` with `staged.json`, `due.json`,
   `pause.json` and `results.jsonl`, 9 ACEs per managed PSO (read plus eight
   write-property) and one List Contents plus Read Control ACE on the Password
   Settings Container; only that container ACE carries the Domain Admin mark
   `[DA]`. `adhibp apply -m "check 10"`: it restarts `adhibp-sync` ("restarted
   adhibp-sync (it reads: domains[0].policies.staging ...)"). `adhibp plan`
   again says "No changes". Confirm `start-pso` appears in `adhibp status`
   (without it nothing would ever start `adhibp-pso`; restart `adhibp-sync`
   and stop if it is still missing).
4. Verify the rights with `dsacls` (or `Get-Acl`) on each managed PSO and on
   `CN=Password Settings Container,CN=System,<domain>`: the PSO gMSA has Read
   and write-property on exactly the eight attributes
   `msDS-MinimumPasswordLength`, `msDS-PasswordHistoryLength`,
   `msDS-PasswordComplexityEnabled`, `msDS-MaximumPasswordAge`,
   `msDS-MinimumPasswordAge`, `msDS-LockoutThreshold`, `msDS-LockoutDuration`
   and `msDS-LockoutObservationWindow`, and nothing else (no `precedence`, no
   `msDS-PSOAppliesTo`, no generic write); on the container only List Contents
   and Read Control. Check the file ACLs of `state\pso\*` (`icacls`) against
   README "Staged PSO changes": `results.jsonl` gives the PSO gMSA read and
   append only.
5. **Drifted refusal.** Before this step and step 6, tell the SOC and the
   email recipients that two 1802 "Weakening PSO change staged" alerts (and,
   here, a 1801 and a 1400) are expected from this check. Edit the PSO
   settings in `adhibp.yaml` to the real change, and nothing else (`stage`
   refuses any other unapplied edit). `adhibp stage --at <now plus 1 hour, on the hour> --allow-weaken -m
   "check 10"` (a time such as `"2026-12-18 14:00"`): it prints each setting
   with `weakens`, exits 0 and raises 1802. Then edit one staged attribute on
   the PSO by hand (history 24 to 23, with ADUC or `Set-ADFineGrainedPasswordPolicy`)
   and wait for the tick at the due time: 1801 with `detail=drifted` in
   `adhibp-Admin`, relayed by email and to syslog within minutes of the tick, the PSOs unchanged but for your edit (nothing written), and
   `adhibp-pso` log in `logs\pso\service.log` naming the setting. This is also the
   proof that `adhibp-pso` can read PSOs by objectGUID as the PSO gMSA: if its
   read fails, the result is `drifted` with a read error in the detail instead
   of `expected X, found Y`, and the cause is a missing ACE (check the
   Password Settings Container ACE and the per-PSO read ACE in step 4). The
   hourly drift job raises a 1400 for your hand edit (history 23): that one is
   expected. Restore the attribute by hand; the next drift tick raises 1401. `adhibp stage list` imports the result (a warning-free
   run) and shows no staged changes; `adhibp history --all` has a
   `staged_drifted` row.
6. **The real change.** `adhibp stage --at "2027-01-12 06:00" --allow-weaken -m
   "<reason>"`: exit 0, 1802 raised at severity 7, and a 1900 `action=stage`.
   `adhibp stage list` shows the entry (due in local time and UTC, `weakens`).
   `adhibp plan` shows the `staged` lines and "No changes" (pending changes
   are not desired yet); `adhibp apply` would leave them. The hourly drift job
   raises no 1400 while the entry is pending (read the log at the next tick
   and the day after).
7. **Morning of 2027-01-12.** Run no `adhibp` command between staging (step 6)
   and 07:15: this proves the unattended path, where nothing but the services
   runs. At the 06:00 local sync tick (the first tick at or after the due
   time): two 1800 events, one per PSO (baseline and rotate), severity 7
   because the change weakens, in `adhibp-Operational` and `adhibp-Admin`, with
   `before` and `after`, and by email and syslog within minutes. The PSOs read
   history 15 and complexity off (`Get-ADFineGrainedPasswordPolicy`, which is
   not an `adhibp` command). The 06:00 and 07:00 drift ticks raise no 1400
   (read `logs\sync\service.log` and the SIEM; this is the check that
   `desired.json`, as `stage` wrote it, accepts the new values). Only then run
   `adhibp stage list`: it imports the result and shows no staged changes;
   `adhibp history` shows a new version of kind `staged_pso`, `adhibp plan`
   says "No changes", and the 08:00 drift tick raises no 1400 either.

### Pass and fail

- Pass: every step shows what it says; the PSO gMSA holds exactly the rights
  of step 4; nothing was written by the drifted run; the real change applied
  once, at the due tick, with two 1800 events, and was imported as a
  `staged_pso` version with no drift and no plan change after it.
  The only 1400 of the check is the one for the hand edit of step 5.
- Fail: `start-pso` missing from `adhibp status` after step 3, a 1803, a
  right beyond step 4, a write while a PSO had drifted, a change applied
  before its due time or after more than 24 hours (a `late` 1801), a 1400
  (other than step 5's) while the change was pending or after it applied, an import that does not
  record a version, or a warning about `results.jsonl` (unknown or mistimed
  results: something other than `adhibp-pso` wrote it). Stop and report back.

### Cleanup

Staging stays on if you will stage again. To turn it off: set
`policies.staging: false`, remove `identities.pso`, `adhibp plan` and `adhibp
apply -m "check 10 cleanup"` (this revokes the PSO gMSA's ACEs and warns about
the leftovers), then stop and delete `adhibp-pso` and remove its logon right,
gMSA and folders by hand as the warning says.

## Cutover

Do this only after checks 1 to 5 pass. Check 6 is the first night of step 2.

1. Apply the imported config. This is the first production change:
   `adhibp apply --config v2-import.yaml -m "cutover"`, after you have read
   `adhibp plan --config v2-import.yaml` again. It installs the services and
   grants the rights in README section "Rights and objects `apply` creates",
   and it changes the adopted v1 rotate PSO's maximum age to `grace_days`.
   Applying changes the adopted rotate PSO's maximum age while v1 is still
   running, so for the 7 side-by-side nights it also affects v1's rotate-group
   users. **Lowering that maximum age expires at once every current member
   whose `pwdLastSet` is older than `grace_days`**: they must change their
   password at next logon from the moment apply runs. `plan` counts them ("N
   passwords of current members of <rotate group> will expire at once ...");
   read that number before you apply, and warn the help desk or clear stale
   v1 members first. If `baseline.max_age` is greater than 0, `plan` also
   counts the passwords that will expire when the sync first writes the
   baseline group in step 4. While v2 is in report-only mode, neither tool
   touches the other's groups. The v1 tasks are disabled in step 3, in the same change. Take the
   usual change approval first. Then run `adhibp run hashes -m "cutover"`:
   the check 5 teardown removed the hash store, and the first night's audit
   needs a current one. The new `audit.db` is seeded with the config's
   `enforcement.mode`, so keep it `report-only` in the imported config. The
   plan must show `create path ...\state\audit\audit.db`: `plan` keeps an
   existing `audit.db` that passes its trust checks even with no
   `admin\apply.db`, so an `adopt` line for it means a test ledger from
   checks 2 to 5 is still there. Delete the state folder (check 5, step 8)
   and plan again.
2. Run v1 and v2 side by side for **7 nights**. v2 stays in `report-only`.
   Each night, compare the flagged sets as in check 6 and read the events and
   the daily digest.
3. After 7 clean nights, disable the v1 scheduled tasks that `import-v1` listed
   ("disable these v1 scheduled tasks once v2 runs"). Disable them; do not
   delete them yet.
4. `adhibp enforce on -m "cutover"`. This also takes the sync out of dry-run:
   from its next hourly run it writes baseline group membership (adds and
   removes, within its safety limits). The first enforced audit follows the
   configured backlog (`all`, or `waves` with `per_day`). The backlog is
   one-shot: if you later turn enforcement off and on again, every flag that
   accumulated meanwhile counts as new and the circuit breaker holds them
   until you raise `max_new_per_run`.
5. Watch the first enforced nights: events 1100 and 1200, the daily digest,
   and the rotate group size. If anything looks wrong, `adhibp enforce off -m
   "<why>"` returns to report-only. Open flags stay, but report-only still
   releases flagged users: each complete nightly removes users who changed to
   a clean password from the rotate group and closes their flags (event 1101
   with `outcome=applied`). Nothing new is flagged or reset while it is off.
   The first enforced night is also the first audit that writes after a long
   scan: it opens a fresh LDAP connection after the scan, so a scan longer than
   the DC's 15-minute idle timeout does not matter. If every write still fails
   (event 1107 with `reset_failed` or `group_add_failed` for every account, or
   1101 failures), turn enforcement off and report back.
6. After a few stable weeks, delete the v1 tasks.

Record the dates, results and alert IDs for every step in your change record.

## Appendix: developer integration test (not for production hosts)

`internal/drsr` has an integration test, `TestReplicateTestAccount`, built with
`-tags integration`. It replicates one test account directly and compares the
result with a known password. It needs the test gMSA's key and a known
password in environment variables, so it is **not** part of the production
checks and must not be run on a production host. Use it only in a lab domain
with throwaway accounts. This document gives no way to obtain the key; the
test skips itself if its variables are unset.
