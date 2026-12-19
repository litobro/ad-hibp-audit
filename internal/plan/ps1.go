package plan

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/outputs"
)

const ps1Header = `# adhibp install script, generated from a plan.
# It makes the same changes as "adhibp apply". Every step checks the current
# state before it changes anything, so it is safe to run again.
# It cannot write the adhibp registry in state.db: run "adhibp plan" and
# "adhibp apply" afterwards so the objects are recorded (adopted) by objectGUID.
#Requires -RunAsAdministrator
#Requires -Modules ActiveDirectory
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
`

const ps1Helpers = `
# Every value taken from the config or the directory is passed base64
# encoded, so no quote, newline or $() in a name can change the script.
function D([string]$B64) { [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($B64)) }

function Get-AdhibpSid([string]$Sam) {
    $o = Get-ADObject -Filter 'sAMAccountName -eq $Sam' -Properties objectSid
    if (-not $o) { throw "no directory object named $Sam" }
    $o.objectSid.Value
}

function Resolve-AdhibpSddl([string]$Template) {
    $s = $Template
    if ($s.Contains('{sync}')) { $s = $s.Replace('{sync}', (Get-AdhibpSid $SyncGmsa)) }
    if ($s.Contains('{audit}')) { $s = $s.Replace('{audit}', (Get-AdhibpSid $AuditGmsa)) }
    $s
}

# Adds exactly this allow ACE unless the DACL already holds it exactly as an
# explicit ACE, as adhibp apply does: an inherited copy (from a parent
# include OU) does not count, since drift wants the explicit grant. A broader ACE does not
# count: this script revokes it just before this grant (see "Revoke before
# grant" below). The ACE is inserted into the DACL after the explicit deny
# entries, not through AddAccessRule.
function Add-AdhibpAce([string]$Path, [string]$Sam, [int]$Mask, [guid]$ObjectType, [bool]$InheritUsers) {
    $sid = New-Object System.Security.Principal.SecurityIdentifier (Get-AdhibpSid $Sam)
    $user = [guid]'bf967aba-0de6-11d0-a285-00aa003049e2'
    $flags = [System.Security.AccessControl.AceFlags]::None
    $oflags = [System.Security.AccessControl.ObjectAceFlags]::None
    if ($ObjectType -ne [guid]::Empty) { $oflags = $oflags -bor [System.Security.AccessControl.ObjectAceFlags]::ObjectAceTypePresent }
    if ($InheritUsers) {
        $flags = [System.Security.AccessControl.AceFlags]::ContainerInherit -bor [System.Security.AccessControl.AceFlags]::InheritOnly
        $oflags = $oflags -bor [System.Security.AccessControl.ObjectAceFlags]::InheritedObjectAceTypePresent
    }
    $acl = Get-Acl -Path "AD:\$Path"
    # A NULL DACL grants everyone everything; adding one entry would change
    # its meaning entirely. Refuse, as apply does.
    $raw = [System.Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
    if ($null -eq $raw.DiscretionaryAcl) { throw "$Path has a NULL DACL; fix it by hand first" }
    $dacl = $raw.DiscretionaryAcl
    $pos = 0
    for ($i = 0; $i -lt $dacl.Count; $i++) {
        $a = $dacl[$i]
        if (-not ($a -is [System.Security.AccessControl.QualifiedAce])) { continue }
        $explicit = -not ($a.AceFlags -band [System.Security.AccessControl.AceFlags]::Inherited)
        if ($explicit -and $a.AceQualifier -eq 'AccessDenied') { $pos = $i + 1 }
        if (-not $explicit) { continue }
        if ($a.AceQualifier -ne 'AccessAllowed' -or $a.SecurityIdentifier -ne $sid -or $a.AccessMask -ne $Mask) { continue }
        if (([int]$a.AceFlags -band -bnot 0x10) -ne [int]$flags) { continue }
        if ($a -is [System.Security.AccessControl.ObjectAce]) {
            if ($a.ObjectAceFlags -ne $oflags) { continue }
            if (($oflags -band 1) -and $a.ObjectAceType -ne $ObjectType) { continue }
            if (($oflags -band 2) -and $a.InheritedObjectAceType -ne $user) { continue }
        } elseif ($oflags -ne 0) { continue }
        return
    }
    if ($oflags -eq 0) {
        $ace = [System.Security.AccessControl.CommonAce]::new($flags, 'AccessAllowed', $Mask, $sid, $false, $null)
    } else {
        $ace = [System.Security.AccessControl.ObjectAce]::new($flags, 'AccessAllowed', $Mask, $sid, $oflags, $ObjectType, $user, $false, $null)
    }
    $dacl.InsertAce($pos, $ace)
    $b = New-Object byte[] $raw.BinaryLength
    $raw.GetBinaryForm($b, 0)
    $acl.SetSecurityDescriptorBinaryForm($b, [System.Security.AccessControl.AccessControlSections]::Access)
    Set-Acl -Path "AD:\$Path" -AclObject $acl
}

# Removes every explicit ACE on $Path that is exactly this one (type, flags,
# mask, object flags and types, trustee). Inherited entries never match.
function Remove-AdhibpAce([string]$Path, [string]$Sid, [int]$Type, [int]$Flags, [long]$Mask, [int]$ObjectFlags, [guid]$ObjectType, [guid]$InheritedObjectType) {
    $acl = Get-Acl -Path "AD:\$Path"
    $raw = [System.Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
    if ($null -eq $raw.DiscretionaryAcl) { throw "$Path has a NULL DACL; fix it by hand first" }
    $dacl = $raw.DiscretionaryAcl
    $removed = 0
    for ($i = $dacl.Count - 1; $i -ge 0; $i--) {
        $a = $dacl[$i]
        if (-not ($a -is [System.Security.AccessControl.KnownAce])) { continue }
        if ([int]$a.AceType -ne $Type -or [int]$a.AceFlags -ne $Flags -or ([long]$a.AccessMask -band 0xFFFFFFFFL) -ne $Mask -or
            $a.SecurityIdentifier.Value -ne $Sid) { continue }
        if ($a -is [System.Security.AccessControl.ObjectAce]) {
            if ([int]$a.ObjectAceFlags -ne $ObjectFlags) { continue }
            if (($ObjectFlags -band 1) -and $a.ObjectAceType -ne $ObjectType) { continue }
            if (($ObjectFlags -band 2) -and $a.InheritedObjectAceType -ne $InheritedObjectType) { continue }
        } elseif ($ObjectFlags -ne 0) { continue }
        $dacl.RemoveAce($i)
        $removed++
    }
    if ($removed -eq 0) { return }
    $b = New-Object byte[] $raw.BinaryLength
    $raw.GetBinaryForm($b, 0)
    $acl.SetSecurityDescriptorBinaryForm($b, [System.Security.AccessControl.AccessControlSections]::Access)
    Set-Acl -Path "AD:\$Path" -AclObject $acl
}

function Set-AdhibpOwner([string]$Path, [string]$Sid) {
    $acl = Get-Acl -Path "AD:\$Path"
    $acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier $Sid))
    Set-Acl -Path "AD:\$Path" -AclObject $acl
}

function Set-AdhibpPso([string]$DN, [string]$Name, [string]$Container, [hashtable]$Attrs, [string]$GroupDN) {
    $dn = $DN
    if (-not (Get-ADObject -Filter 'distinguishedName -eq $dn')) {
        New-ADObject -Name $Name -Type 'msDS-PasswordSettings' -Path $Container -OtherAttributes $Attrs
    } else {
        Set-ADObject -Identity $dn -Replace $Attrs
    }
    if ($GroupDN) {
        $applies = (Get-ADObject -Identity $dn -Properties 'msDS-PSOAppliesTo').'msDS-PSOAppliesTo'
        if (-not ($applies -contains $GroupDN)) { Set-ADObject -Identity $dn -Add @{ 'msDS-PSOAppliesTo' = $GroupDN } }
    }
}

$TrustedOwners = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
$Aside = '.preexisting-' + (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')

function New-AdhibpSecurity([bool]$Directory, [string]$Sddl) {
    if ($Directory) { $acl = New-Object System.Security.AccessControl.DirectorySecurity }
    else { $acl = New-Object System.Security.AccessControl.FileSecurity }
    $acl.SetSecurityDescriptorSddlForm((Resolve-AdhibpSddl $Sddl))
    $acl
}

# Creates a new file holding 32 random bytes, with its ACL set at creation.
function Write-AdhibpRandomFile([string]$Path, [string]$Sddl) {
    $b = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
    $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::CreateNew, [System.Security.AccessControl.FileSystemRights]::Write,
        [System.IO.FileShare]::None, 4096, [System.IO.FileOptions]::None, (New-AdhibpSecurity $false $Sddl))
    try { $fs.Write($b, 0, 32) } finally { $fs.Dispose(); [Array]::Clear($b, 0, 32) }
}

# A missing path is created with its ACL in one step. An existing one must
# not be a reparse point and must be owned by SYSTEM, Administrators or
# TrustedInstaller unless the plan was made with force-adopt.
function Set-AdhibpPath([string]$Path, [string]$Init, [string]$Sddl, [bool]$Regenerate, [bool]$ForceAdopt) {
    if (-not (Test-Path -LiteralPath $Path)) {
        switch ($Init) {
            'dir'      { [void][System.IO.Directory]::CreateDirectory($Path, (New-AdhibpSecurity $true $Sddl)) }
            'random32' { Write-AdhibpRandomFile $Path $Sddl }
        }
        return
    }
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { throw "$Path is a reparse point (symlink or junction); remove it" }
    $owner = $item.GetAccessControl('Owner').GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if (($TrustedOwners -notcontains $owner) -and -not $ForceAdopt) { throw "$Path is owned by $owner; check it, then plan with force-adopt" }
    if ($Regenerate) {
        $tmp = $Path + '.new-' + [guid]::NewGuid().ToString('N')
        Write-AdhibpRandomFile $tmp $Sddl
        Move-Item -LiteralPath $tmp -Destination $Path -Force
        $item = Get-Item -LiteralPath $Path -Force
    }
    $item.SetAccessControl((New-AdhibpSecurity $item.PSIsContainer $Sddl))
}

function Move-AdhibpAside([string]$Path) {
    foreach ($p in @($Path, "$Path-journal", "$Path-wal", "$Path-shm")) {
        if (Test-Path -LiteralPath $p) { Move-Item -LiteralPath $p -Destination ($p + $Aside) }
    }
}

if (-not ('AdhibpLsa' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class AdhibpLsa {
    [StructLayout(LayoutKind.Sequential)] struct LSA_UNICODE_STRING { public ushort Length; public ushort MaximumLength; [MarshalAs(UnmanagedType.LPWStr)] public string Buffer; }
    [StructLayout(LayoutKind.Sequential)] struct LSA_OBJECT_ATTRIBUTES { public int Length; public IntPtr RootDirectory; public IntPtr ObjectName; public int Attributes; public IntPtr SecurityDescriptor; public IntPtr SecurityQualityOfService; }
    [DllImport("advapi32.dll")] static extern uint LsaOpenPolicy(IntPtr systemName, ref LSA_OBJECT_ATTRIBUTES attrs, int access, out IntPtr handle);
    [DllImport("advapi32.dll")] static extern uint LsaAddAccountRights(IntPtr handle, byte[] sid, LSA_UNICODE_STRING[] rights, int count);
    [DllImport("advapi32.dll")] static extern uint LsaClose(IntPtr handle);
    [DllImport("advapi32.dll")] static extern int LsaNtStatusToWinError(uint status);
    public static void Grant(string sid, string right) {
        var attrs = new LSA_OBJECT_ATTRIBUTES(); attrs.Length = Marshal.SizeOf(attrs);
        IntPtr h; uint st = LsaOpenPolicy(IntPtr.Zero, ref attrs, 0x810, out h);
        if (st != 0) throw new System.ComponentModel.Win32Exception(LsaNtStatusToWinError(st));
        try {
            var s = new System.Security.Principal.SecurityIdentifier(sid);
            var b = new byte[s.BinaryLength]; s.GetBinaryForm(b, 0);
            var r = new LSA_UNICODE_STRING[1];
            r[0].Buffer = right; r[0].Length = (ushort)(right.Length * 2); r[0].MaximumLength = (ushort)(right.Length * 2 + 2);
            st = LsaAddAccountRights(h, b, r, 1);
            if (st != 0) throw new System.ComponentModel.Win32Exception(LsaNtStatusToWinError(st));
        } finally { LsaClose(h); }
    }
}
'@
}

function Set-AdhibpService([string]$Name, [string]$DisplayName, [string]$Description, [string]$Command, [string]$Account,
                           [string]$Start, [string]$Sddl, [int[]]$RestartMs, [int]$ResetSec) {
    $mode = if ($Start -eq 'demand') { 'Manual' } else { 'Automatic' }
    $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'"
    if (-not $svc) {
        $r = Invoke-CimMethod -ClassName Win32_Service -MethodName Create -Arguments @{ Name = $Name; DisplayName = $DisplayName;
            PathName = $Command; ServiceType = [byte]16; ErrorControl = [byte]1; StartMode = $mode; DesktopInteract = $false; StartName = $Account }
    } else {
        $r = Invoke-CimMethod -InputObject $svc -MethodName Change -Arguments @{ DisplayName = $DisplayName; PathName = $Command;
            StartMode = $mode; StartName = $Account }
    }
    if ($r.ReturnValue -ne 0) { throw "service ${Name}: Win32_Service returned $($r.ReturnValue)" }
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
    Set-ItemProperty -Path $key -Name Description -Value $Description
    Set-ItemProperty -Path $key -Name DelayedAutostart -Value ([int]($Start -eq 'auto-delayed')) -Type DWord
    $actions = ($RestartMs | ForEach-Object { "restart/$_" }) -join '/'
    & sc.exe failure $Name reset= $ResetSec actions= $actions | Out-Null
    if ($LASTEXITCODE) { throw "sc.exe failure $Name exited $LASTEXITCODE" }
    if ($Sddl) {
        & sc.exe sdset $Name (Resolve-AdhibpSddl $Sddl) | Out-Null
        if ($LASTEXITCODE) { throw "sc.exe sdset $Name exited $LASTEXITCODE" }
    }
}
`

// psoSddlLine resolves {pso}; EmitPS1 adds it to Resolve-AdhibpSddl, after
// auditSddlLine, only for a plan with policies.staging, so a plan without it
// gives the same script as before.
const (
	auditSddlLine = "    if ($s.Contains('{audit}')) { $s = $s.Replace('{audit}', (Get-AdhibpSid $AuditGmsa)) }\n"
	psoSddlLine   = "    if ($s.Contains('{pso}')) { $s = $s.Replace('{pso}', (Get-AdhibpSid $PsoGmsa)) }\n"
)

// ps1StagingHelpers create the staged PSO change files (policies.staging
// only). Their contents hold newlines, so they are passed as base64 bytes.
const ps1StagingHelpers = `
# Creates a new file holding the given bytes, with its ACL set at creation.
function Write-AdhibpTextFile([string]$Path, [string]$B64, [string]$Sddl) {
    $b = [System.Convert]::FromBase64String($B64)
    $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::CreateNew, [System.Security.AccessControl.FileSystemRights]::Write,
        [System.IO.FileShare]::None, 4096, [System.IO.FileOptions]::None, (New-AdhibpSecurity $false $Sddl))
    try { $fs.Write($b, 0, $b.Length) } finally { $fs.Dispose() }
}

# A missing file is created with its contents and ACL in one step; an
# existing one keeps its contents and gets the ACL, as Set-AdhibpPath does.
function Set-AdhibpTextPath([string]$Path, [string]$B64, [string]$Sddl, [bool]$ForceAdopt) {
    if (-not (Test-Path -LiteralPath $Path)) { Write-AdhibpTextFile $Path $B64 $Sddl; return }
    Set-AdhibpPath -Path $Path -Init 'none' -Sddl $Sddl -Regenerate $false -ForceAdopt $ForceAdopt
}
`

// EmitPS1 writes a PowerShell script that makes the plan's changes. Each
// step checks for the object or setting first, so the script is
// idempotent. Values from the config or the directory are embedded as
// base64 and decoded at run time; a value with a control character (CR,
// LF, NUL, ...) is refused outright.
func EmitPS1(p *Plan, w io.Writer) error {
	if p == nil {
		return errors.New("plan: nil plan")
	}
	e := &emitter{}
	if !isHex(p.CfgHash) {
		return errors.New("plan: config hash is not hex")
	}
	e.WriteString(ps1Header)
	fmt.Fprintf(e, "# Config sha256 %s\n", p.CfgHash)
	// The helpers define D, so every (D '...') value comes after them.
	helpers := ps1Helpers
	if p.PSOGMSA != "" {
		if strings.Count(helpers, auditSddlLine) != 1 {
			return errors.New("plan: internal error: Resolve-AdhibpSddl not found")
		}
		helpers = strings.Replace(helpers, auditSddlLine, auditSddlLine+psoSddlLine, 1) + ps1StagingHelpers
	}
	e.WriteString(helpers)
	fmt.Fprintf(e, "\n$SyncGmsa = %s\n$AuditGmsa = %s\n", e.v(p.SyncGMSA), e.v(p.AuditGMSA))
	if p.PSOGMSA != "" {
		fmt.Fprintf(e, "$PsoGmsa = %s\n", e.v(p.PSOGMSA))
	}
	order := ps1Order(p.Changes)
	seen := 0
	for _, i := range order {
		if i >= 0 {
			seen++
		}
	}
	if seen != len(p.Changes) {
		return errors.New("plan: internal error ordering the script")
	}
	for _, i := range order {
		if i < 0 {
			e.WriteString(ps1RevokeFirstNote)
			continue
		}
		c := p.Changes[i]
		da := ""
		if c.NeedsDA {
			da = " [DA]"
		}
		fmt.Fprintf(e, "\n# --- %d. %s %s %s%s\n", i+1, e.comment(c.Action), e.comment(c.Kind), e.comment(c.Target), da)
		if c.Op == nil {
			return fmt.Errorf("plan: change %d has no operation", i+1)
		}
		if err := e.op(c.Op); err != nil {
			return fmt.Errorf("plan: change %d: %w", i+1, err)
		}
		if e.err != nil {
			return fmt.Errorf("plan: change %d: %w", i+1, e.err)
		}
	}
	if e.err != nil {
		return e.err
	}
	e.WriteString("\nWrite-Host 'adhibp: done. Now run adhibp plan and adhibp apply to record the objects.'\n")
	_, err := io.WriteString(w, e.String())
	return err
}

// ps1RevokeFirstNote precedes the first revoke that the script moves ahead
// of its grant.
const ps1RevokeFirstNote = `
# Revoke before grant. Get-Acl and Set-Acl go through .NET ObjectSecurity,
# which merges ACEs of the same shape (trustee, type, object types,
# inheritance) by OR-ing their masks: an exact ACE added beside a broader
# one would be folded into it, and removing the broader one afterwards would
# remove the right. So where a change revokes an ACE and grants the exact
# one for the same trustee and object, this script removes the broader ACE
# first, then adds the exact one. adhibp apply grants first (it writes the
# raw DACL). $ErrorActionPreference is 'Stop': the script stops at the first
# error, so a failed grant right after its revoke is reported at once; run
# the script again, or adhibp plan and apply, to finish.
`

// ps1Order is the order the script runs the changes in: the plan's, except
// that a revoke ace change whose trustee and object also get a grant moves
// to just before that grant (see ps1RevokeFirstNote). -1 marks where the
// note goes (before the first such pair). Every index appears once.
func ps1Order(cs []Change) []int {
	revokesFor := map[int][]int{} // grant index → revokes moved before it
	moved := map[int]bool{}
	for i, g := range cs {
		if g.Op == nil || g.Op.Type != opACE || g.Op.ACE == nil {
			continue
		}
		for j, r := range cs {
			if r.Op != nil && r.Op.Type == opRevokeACE && !moved[j] && strings.EqualFold(r.Op.Account, g.Op.ACE.Trustee) &&
				dnKey(r.Op.DN) == dnKey(g.Op.ACE.TargetDN) {
				revokesFor[i] = append(revokesFor[i], j)
				moved[j] = true
			}
		}
	}
	var out []int
	noted := false
	for i := range cs {
		if moved[i] {
			continue
		}
		if rs := revokesFor[i]; len(rs) > 0 {
			if !noted {
				out = append(out, -1)
				noted = true
			}
			out = append(out, rs...)
		}
		out = append(out, i)
	}
	return out
}

func isHex(s string) bool {
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
			return false
		}
	}
	return s != ""
}

// psq quotes a constant as a PowerShell single-quoted string. PowerShell
// also treats U+2018..U+201B as single quotes, so they are doubled too.
func psq(s string) string {
	var b strings.Builder
	b.WriteByte('\'')
	for _, r := range s {
		switch r {
		case '\'', '\u2018', '\u2019', '\u201A', '\u201B':
			b.WriteRune(r)
		}
		b.WriteRune(r)
	}
	b.WriteByte('\'')
	return b.String()
}

func psBool(b bool) string {
	if b {
		return "$true"
	}
	return "$false"
}

// checkText refuses control characters and line separators.
func checkText(s string) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("value %q is not valid UTF-8", s)
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return fmt.Errorf("value %q contains control character %U", s, r)
		}
	}
	return nil
}

type emitter struct {
	strings.Builder
	err error
}

func (e *emitter) fail(err error) {
	if e.err == nil {
		e.err = err
	}
}

// v renders a config- or directory-derived value as (D 'base64').
func (e *emitter) v(s string) string {
	if err := checkText(s); err != nil {
		e.fail(err)
		return "''"
	}
	return "(D '" + base64.StdEncoding.EncodeToString([]byte(s)) + "')"
}

// comment returns s for a comment line, refusing anything that could end it.
func (e *emitter) comment(s string) string {
	if err := checkText(s); err != nil {
		e.fail(err)
		return ""
	}
	return s
}

func (e *emitter) list(s []string) string {
	q := make([]string, len(s))
	for i, x := range s {
		q[i] = e.v(x)
	}
	return "@(" + strings.Join(q, ", ") + ")"
}

func psPSOAttrs(s ad.PSOSettings) string {
	attrs := ad.PSOAttributes(s)
	names := make([]string, 0, len(attrs))
	for n := range attrs {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	b.WriteString("@{\n")
	for _, n := range names {
		v := attrs[n]
		switch v {
		case "TRUE":
			v = "$true"
		case "FALSE":
			v = "$false"
		default:
			if strings.HasSuffix(n, "Age") || strings.HasSuffix(n, "Window") || strings.HasSuffix(n, "Duration") {
				v = "[long]" + v // Large Integer (interval) syntax
			} else {
				v = "[int]" + v
			}
		}
		fmt.Fprintf(&b, "    %s = %s\n", psq(n), v)
	}
	b.WriteString("}")
	return b.String()
}

func ms(d time.Duration) string { return strconv.FormatInt(d.Milliseconds(), 10) }

func (e *emitter) op(op *Op) error {
	switch op.Type {
	case opKDS:
		e.WriteString("if (-not (Get-KdsRootKey)) {\n    Add-KdsRootKey -EffectiveImmediately | Out-Null\n" +
			"    throw 'Created a KDS root key. Wait 10 hours for it to replicate and become usable, then run this script again.'\n}\n")
	case opGMSACreate:
		var first []string
		for _, r := range op.Retrievers {
			if !strings.EqualFold(r, op.Name+"$") {
				first = append(first, r)
			}
		}
		fmt.Fprintf(e, "$n = %s\n$sam = %s\n", e.v(op.Name), e.v(op.Name+"$"))
		fmt.Fprintf(e, "if (-not (Get-ADServiceAccount -Filter 'sAMAccountName -eq $sam')) {\n"+
			"    New-ADServiceAccount -Name $n -Path %s -DNSHostName %s -KerberosEncryptionType AES128,AES256 -ManagedPasswordIntervalInDays 30 -PrincipalsAllowedToRetrieveManagedPassword %s\n}\n",
			e.v(op.ParentDN), e.v(op.DNSHostName), e.list(first))
		fmt.Fprintf(e, "Set-ADServiceAccount -Identity $n -PrincipalsAllowedToRetrieveManagedPassword %s\n", e.list(op.Retrievers))
	case opGMSARetrievers:
		fmt.Fprintf(e, "Set-ADServiceAccount -Identity %s -PrincipalsAllowedToRetrieveManagedPassword %s\n", e.v(op.Name), e.list(op.Retrievers))
	case opAdopt, opRegister:
		fmt.Fprintf(e, "# Registry only (no change here): adhibp apply records %s %s, objectGUID %s.\n", e.comment(op.Kind), e.comment(op.Name), e.comment(op.GUID))
	case opGroupCreate:
		fmt.Fprintf(e, "$n = %s\nif (-not (Get-ADGroup -Filter 'sAMAccountName -eq $n')) {\n"+
			"    New-ADGroup -Name $n -SamAccountName $n -GroupScope Global -GroupCategory Security -Path %s\n}\n", e.v(op.Name), e.v(op.ParentDN))
	case opPSOCreate:
		fmt.Fprintf(e, "Set-AdhibpPso -DN %s -Name %s -Container %s -GroupDN %s -Attrs %s\n",
			e.v("CN="+escapeRDN(op.Name)+","+op.ParentDN), e.v(op.Name), e.v(op.ParentDN), e.v(op.GroupDN), psPSOAttrs(*op.PSO))
	case opPSOUpdate:
		fmt.Fprintf(e, "Set-AdhibpPso -DN %s -Name %s -Container %s -GroupDN '' -Attrs %s\n",
			e.v(op.DN), e.v(cnOf(op.DN)), e.v(parentDN(op.DN)), psPSOAttrs(*op.PSO))
	case opPSOLink:
		fmt.Fprintf(e, "$dn = %s\n$g = %s\nif (-not ((Get-ADObject -Identity $dn -Properties 'msDS-PSOAppliesTo').'msDS-PSOAppliesTo' -contains $g)) {\n"+
			"    Set-ADObject -Identity $dn -Add @{ 'msDS-PSOAppliesTo' = $g }\n}\n", e.v(op.DN), e.v(op.GroupDN))
	case opACE:
		a := op.ACE
		if a.Mask > 0x7fffffff {
			return fmt.Errorf("no PowerShell rendering for access mask %#x", a.Mask)
		}
		fmt.Fprintf(e, "Add-AdhibpAce -Path %s -Sam %s -Mask %d -ObjectType %s -InheritUsers %s\n",
			e.v(a.TargetDN), e.v(a.Trustee), a.Mask, psq(a.ObjectType.String()), psBool(a.InheritUsers))
	case opRevokeACE, opRemoveACE:
		a := op.Entry
		if a == nil || a.Raw != nil {
			return errors.New("no PowerShell rendering for an ACE this build cannot decode; use adhibp apply")
		}
		fmt.Fprintf(e, "Remove-AdhibpAce -Path %s -Sid %s -Type %d -Flags %d -Mask %d -ObjectFlags %d -ObjectType %s -InheritedObjectType %s\n",
			e.v(op.DN), e.v(a.SID), a.Type, a.Flags, a.Mask, a.ObjectFlags, psq(a.ObjectType.String()), psq(a.InheritedObjectType.String()))
		if op.Type == opRevokeACE && op.Name != "" {
			fmt.Fprintf(e, "# adhibp apply also forgets the registry row %s.\n", e.comment(op.Name))
		}
	case opForgetACE:
		fmt.Fprintf(e, "# Registry only (no change here): adhibp apply forgets %s, whose object no longer exists.\n", e.comment(op.Name))
	case opSetOwner:
		fmt.Fprintf(e, "Set-AdhibpOwner -Path %s -Sid %s\n", e.v(op.DN), e.v(op.SID))
	case opGMSAEnable:
		fmt.Fprintf(e, "Enable-ADAccount -Identity %s\n", e.v(op.DN))
	case opClearSPN:
		fmt.Fprintf(e, "Set-ADObject -Identity %s -Clear servicePrincipalName\n", e.v(op.DN))
	case opEventSource:
		fmt.Fprintf(e, "if (-not [System.Diagnostics.EventLog]::SourceExists(%s)) {\n    New-EventLog -LogName Application -Source %s\n}\n", psq(op.Name), psq(op.Name))
	case opEventChannel:
		// apply writes MaxSize (20 MiB) whether or not the log existed.
		log, src := psq(op.Name), psq(outputs.SourceOf(op.Name))
		fmt.Fprintf(e, "if (-not ([System.Diagnostics.EventLog]::Exists(%s) -and [System.Diagnostics.EventLog]::SourceExists(%s))) {\n    New-EventLog -LogName %s -Source %s\n}\nLimit-EventLog -LogName %s -MaximumSize 20MB\n", log, src, log, src, log)
	case opPath:
		if op.Path.Init == InitText {
			fmt.Fprintf(e, "Set-AdhibpTextPath -Path %s -B64 %s -Sddl %s -ForceAdopt %s\n",
				e.v(op.Path.Path), psq(base64.StdEncoding.EncodeToString([]byte(op.Path.Content))), e.v(op.Path.SDDL), psBool(op.ForceAdopt))
			break
		}
		fmt.Fprintf(e, "Set-AdhibpPath -Path %s -Init %s -Sddl %s -Regenerate %s -ForceAdopt %s\n",
			e.v(op.Path.Path), psq(string(op.Path.Init)), e.v(op.Path.SDDL), psBool(op.Regenerate), psBool(op.ForceAdopt))
	case opInitDB:
		fmt.Fprintf(e, "# %s is created by adhibp apply, which records it in apply.db; a database\n"+
			"# it did not record is kept only if it passes the trust checks. Run adhibp apply before starting the services.\n", e.comment(op.Name))
	case opAdoptFile:
		fmt.Fprintf(e, "# Registry only (no change here): adhibp apply records %s, which passed its trust checks, as kept.\n", e.comment(op.Name))
	case opMoveAside:
		fmt.Fprintf(e, "Move-AdhibpAside -Path %s\n", e.v(op.Name))
	case opLogonRight:
		fmt.Fprintf(e, "[AdhibpLsa]::Grant((Get-AdhibpSid %s), 'SeServiceLogonRight')\n", e.v(op.Account))
	case opService:
		s := op.Service
		r := make([]string, len(s.Recovery))
		for i, d := range s.Recovery {
			r[i] = ms(d)
		}
		fmt.Fprintf(e, "Set-AdhibpService -Name %s -DisplayName %s -Description %s -Command %s -Account %s -Start %s -Sddl %s -RestartMs @(%s) -ResetSec %d\n",
			psq(s.Name), e.v(s.DisplayName), e.v(s.Description), e.v(s.Command), e.v(s.Account), psq(string(s.StartType)), e.v(s.SDDL),
			strings.Join(r, ", "), int64(s.ResetPeriod/time.Second))
	default:
		return fmt.Errorf("unknown operation %q", op.Type)
	}
	return nil
}
