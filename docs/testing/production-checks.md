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

Checks 2 to 6 replicate password hashes and change directory objects, so they
need more care than check 1. For every one of them:

- Tell your SOC or SIEM owners before the first replication. Replicating
  hashes is what a DCSync attack looks like, and the audit identity will raise
  the same alerts. Give them the host name, the audit gMSA name, the time window
  and the check number.
- Use dedicated test accounts only, locked down and disabled again afterwards.
  Checks 2 and 5 need enabled test users (the audit skips disabled accounts);
  see each check for the lock-down.
- Run with enforcement `report-only` unless the check says otherwise.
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
  - no group memberships beyond the baseline group the sync adds;
  - "Account is sensitive and cannot be delegated" set.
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
   - the report in `<root>\reports\` has a line for each test user;
   - `adhibp status <user A>` shows an open flag from the audit snapshot;
   - `adhibp status <user B>` shows "not flagged".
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

### Pass and fail

- Pass: user A is reported as breached with no group change; user B is not
  flagged; each `run audit --outside-window` produced one 1900 event with
  `detail=outside_window`, and both runs ended with 1001 and no replication
  error; no `no_password` for in-scope accounts.
- Fail: A not reported as breached (the hash did not match, or the password is
  not in the store), a replication or authentication error, a `no_password` on
  a test user, a group change, or a second run that fails. Stop and report
  back: later checks depend on this.

### Cleanup

Disable both test users, or reset A to a random password and then disable it.
Restore any PSO setting you relaxed. Remove the logon-hours restriction only if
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
4. Run `adhibp uninstall --plan`. It lists everything `apply` created, in
   removal order. Remove those objects by hand (the command lists them but
   does not remove them), then delete the config and the state folder.

### Windows smoke tests on the real host

Run these after step 3, with the services installed, from an elevated prompt as
a local administrator:

1. `adhibp status`, `adhibp secrets set smtp -m "check 3"` (give any password)
   and `adhibp run sync -m "check 3"` all succeed. This proves that the pipe
   client's check of the server's SID can open the process token of the gMSA
   service process, and that the server's `identify` step works with the
   client's SecurityIdentification-level open.
2. From an unelevated prompt as the same administrator, `adhibp run sync -m
   "check 3"` and `adhibp secrets set smtp -m "check 3"` are refused.
3. `InitDatabase` creates `state\sync\state.db` and `state\audit\audit.db`
   owned by BUILTIN\Administrators, and `admin\apply.db` likewise. Check the
   owner with `Get-Acl`. The `admin\` folder has a protected DACL: SYSTEM and
   Administrators only.
4. `adhibp run audit --outside-window -m "check 3"` produces one 1900 event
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

## Check 4: import-v1 against the live v1 tasks

Proves that the v2 config can adopt the v1 objects, and that `plan` then shows
only the differences you expect. Do this on a copy of the real config path
(`--out`), not over a working config.

Requirements:

- Check 3 passed.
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
3. `adhibp plan --config v2-import.yaml`. The only differences should be the
   ones you expect, for example the rotate PSO's maximum age changing to
   `grace_days`. Anything else needs an explanation before you go on.
4. Run `adhibp apply --config v2-import.yaml -m "check 4"` only when the plan shows what you want.
   Both `plan` and `apply` do the adopting, by objectGUID. Adopted objects are
   not changed except for those listed.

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
  must not have an SPN and must not have *password never expires*.
- `enforcement.mode: enforced` scoped to the test OU only: the include list in
  the config is the test OU and nothing else. Check `adhibp plan` and the sync
  coverage in `adhibp status` before you switch it on.
- The "prompt user to change password before expiration" Windows policy set
  to at least `grace_days` on the test workstation (see the README).

### Steps

1. Run a hash update (`adhibp run hashes -m "check 5"`) and a sync, so the user
   is in the baseline group and the store is current.
2. `adhibp enforce on -m "check 5"`. Then
   `adhibp run audit --outside-window -m "check 5"`.
3. Confirm the account is flagged: `adhibp status <test user>` reports it
   flagged with a deadline, and event 1100 is in the Application log.
4. Check the directory:
   - the user is in the rotate group;
   - `pwdLastSet` is not 0 (the tool wrote -1, and Windows turned it into the
     current time);
   - `msDS-UserPasswordExpiryTimeComputed` equals the flag time plus
     `grace_days`. Convert it with `[datetime]::FromFileTime(...)`.
5. Sign in to a domain-joined workstation as the test user. The Windows prompt
   must tell the user that the password will expire. Change the password to
   one not in HIBP.
6. Run `adhibp run audit --outside-window -m "check 5"` again. The account is
   cleared, event 1101 is logged and the user leaves the rotate group.
7. `adhibp enforce off -m "check 5 done"`.

### Pass and fail

- Pass: steps 3 to 6 give the stated result, and the expiry time is within a
  minute of flag time plus `grace_days`.
- Fail: no prompt, a wrong expiry time, or the account expires immediately.
  Stop and report back; this means the grace mechanism is not working on your
  domain.

### Cleanup

Disable or delete the test user, and confirm it is out of the rotate group.

## Check 6: a full audit beside v1

Proves that the v2 audit flags exactly the same accounts as v1's
DSInternals run on the same data.

Requirements:

- Checks 2 to 5 passed, and v2 is applied against the real scope with
  enforcement **`report-only`**.
- v1 still runs on its schedule. Neither tool may touch the other's groups:
  while v2 is in report-only mode, its sync is a dry run and writes nothing.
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

## Cutover

Do this only after checks 1 to 6 pass.

1. Run v1 and v2 side by side for **7 nights**. v2 stays in `report-only`.
   Each night, compare the flagged sets as in check 6 and read the events and
   the daily digest.
2. After 7 clean nights, disable the v1 scheduled tasks that `import-v1` listed
   ("disable these v1 scheduled tasks once v2 runs"). Disable them; do not
   delete them yet.
3. `adhibp enforce on -m "cutover"`. The first enforced run follows the
   configured backlog (`all`, or `waves` with `per_day`).
4. Watch the first enforced nights: events 1100 and 1200, the daily digest,
   and the rotate group size. If anything looks wrong, `adhibp enforce off -m
   "<why>"` returns to report-only without removing existing flags.
5. After a few stable weeks, delete the v1 tasks.

Record the dates, results and alert IDs for every step in your change record.

## Appendix: developer integration test (not for production hosts)

`internal/drsr` has an integration test, `TestReplicateTestAccount`, built with
`-tags integration`. It replicates one test account directly and compares the
result with a known password. It needs the test gMSA's key and a known
password in environment variables, so it is **not** part of the production
checks and must not be run on a production host. Use it only in a lab domain
with throwaway accounts. This document gives no way to obtain the key; the
test skips itself if its variables are unset.
