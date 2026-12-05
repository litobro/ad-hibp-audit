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
