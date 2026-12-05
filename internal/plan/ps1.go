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

	"github.com/litobro/ad-hibp-audit/internal/ad"
)

// psq quotes s as a PowerShell single-quoted string.
func psq(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func psBool(b bool) string {
	if b {
		return "$true"
	}
	return "$false"
}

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

function Add-AdhibpAce([string]$Path, [string]$Sam, [string]$Rights, [guid]$ObjectType, [bool]$InheritUsers) {
    $sid = New-Object System.Security.Principal.SecurityIdentifier (Get-AdhibpSid $Sam)
    $r = [System.DirectoryServices.ActiveDirectoryRights]$Rights
    if ($InheritUsers) {
        $rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($sid, $r, 'Allow', $ObjectType, 'Descendents', [guid]'bf967aba-0de6-11d0-a285-00aa003049e2')
    } else {
        $rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($sid, $r, 'Allow', $ObjectType, 'None')
    }
    $acl = Get-Acl -Path "AD:\$Path"
    foreach ($e in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        if ($e.IdentityReference -eq $sid -and $e.AccessControlType -eq 'Allow' -and $e.ObjectType -eq $rule.ObjectType -and
            $e.InheritedObjectType -eq $rule.InheritedObjectType -and $e.InheritanceType -eq $rule.InheritanceType -and
            ($e.ActiveDirectoryRights -band $r) -eq $r) { return }
    }
    $acl.AddAccessRule($rule)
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

function Set-AdhibpPath([string]$Path, [string]$Init, [string]$Sddl) {
    if (-not (Test-Path -LiteralPath $Path)) {
        switch ($Init) {
            'none'     { return }
            'dir'      { New-Item -ItemType Directory -Path $Path | Out-Null }
            'random32' { $b = New-Object byte[] 32; [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); [System.IO.File]::WriteAllBytes($Path, $b) }
            'empty-db' { [System.IO.File]::WriteAllBytes($Path, [Convert]::FromBase64String($EmptyDb)) }
            default    { [System.IO.File]::WriteAllBytes($Path, [byte[]]@()) }
        }
    }
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.PSIsContainer) { $acl = New-Object System.Security.AccessControl.DirectorySecurity }
    else { $acl = New-Object System.Security.AccessControl.FileSecurity }
    $acl.SetSecurityDescriptorSddlForm((Resolve-AdhibpSddl $Sddl))
    $item.SetAccessControl($acl)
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

// EmitPS1 writes a PowerShell script that makes the plan's changes. Each
// step checks for the object or setting first, so the script is idempotent.
func EmitPS1(p *Plan, w io.Writer) error {
	if p == nil {
		return errors.New("plan: nil plan")
	}
	var b strings.Builder
	b.WriteString(ps1Header)
	fmt.Fprintf(&b, "# Config sha256 %s\n\n$SyncGmsa = %s\n$AuditGmsa = %s\n$EmptyDb = %s\n",
		p.CfgHash, psq(p.SyncGMSA), psq(p.AuditGMSA), psq(base64.StdEncoding.EncodeToString(emptyWALDatabase())))
	b.WriteString(ps1Helpers)
	for i, c := range p.Changes {
		da := ""
		if c.NeedsDA {
			da = " [DA]"
		}
		fmt.Fprintf(&b, "\n# --- %d. %s %s %s%s\n", i+1, c.Action, c.Kind, c.Target, da)
		if c.Op == nil {
			return fmt.Errorf("plan: change %d has no operation", i+1)
		}
		if err := emitOp(&b, c.Op); err != nil {
			return fmt.Errorf("plan: change %d: %w", i+1, err)
		}
	}
	b.WriteString("\nWrite-Host 'adhibp: done. Now run adhibp plan and adhibp apply to record the objects.'\n")
	_, err := io.WriteString(w, b.String())
	return err
}

func psList(s []string) string {
	q := make([]string, len(s))
	for i, x := range s {
		q[i] = psq(x)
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

func emitOp(b *strings.Builder, op *Op) error {
	switch op.Type {
	case opKDS:
		b.WriteString("if (-not (Get-KdsRootKey)) {\n    Add-KdsRootKey -EffectiveImmediately | Out-Null\n" +
			"    throw 'Created a KDS root key. Wait 10 hours for it to replicate and become usable, then run this script again.'\n}\n")
	case opGMSACreate:
		var first []string
		for _, r := range op.Retrievers {
			if !strings.EqualFold(r, op.Name+"$") {
				first = append(first, r)
			}
		}
		fmt.Fprintf(b, "$n = %s\n$sam = %s\n", psq(op.Name), psq(op.Name+"$"))
		fmt.Fprintf(b, "if (-not (Get-ADServiceAccount -Filter 'sAMAccountName -eq $sam')) {\n"+
			"    New-ADServiceAccount -Name $n -Path %s -DNSHostName %s -KerberosEncryptionType AES128,AES256 -ManagedPasswordIntervalInDays 30 -PrincipalsAllowedToRetrieveManagedPassword %s\n}\n",
			psq(op.ParentDN), psq(op.DNSHostName), psList(first))
		fmt.Fprintf(b, "Set-ADServiceAccount -Identity $n -PrincipalsAllowedToRetrieveManagedPassword %s\n", psList(op.Retrievers))
	case opGMSARetrievers:
		fmt.Fprintf(b, "Set-ADServiceAccount -Identity %s -PrincipalsAllowedToRetrieveManagedPassword %s\n", psq(op.Name), psList(op.Retrievers))
	case opAdopt, opRegister:
		fmt.Fprintf(b, "# Registry only (no change here): adhibp apply records %s %s, objectGUID %s.\n", op.Kind, op.Name, op.GUID)
	case opGroupCreate:
		fmt.Fprintf(b, "$n = %s\nif (-not (Get-ADGroup -Filter 'sAMAccountName -eq $n')) {\n"+
			"    New-ADGroup -Name $n -SamAccountName $n -GroupScope Global -GroupCategory Security -Path %s\n}\n", psq(op.Name), psq(op.ParentDN))
	case opPSOCreate:
		fmt.Fprintf(b, "Set-AdhibpPso -DN %s -Name %s -Container %s -GroupDN %s -Attrs %s\n",
			psq("CN="+escapeRDN(op.Name)+","+op.ParentDN), psq(op.Name), psq(op.ParentDN), psq(op.GroupDN), psPSOAttrs(*op.PSO))
	case opPSOUpdate:
		fmt.Fprintf(b, "Set-AdhibpPso -DN %s -Name %s -Container %s -GroupDN '' -Attrs %s\n",
			psq(op.DN), psq(cnOf(op.DN)), psq(parentDN(op.DN)), psPSOAttrs(*op.PSO))
	case opPSOLink:
		fmt.Fprintf(b, "$dn = %s\n$g = %s\nif (-not ((Get-ADObject -Identity $dn -Properties 'msDS-PSOAppliesTo').'msDS-PSOAppliesTo' -contains $g)) {\n"+
			"    Set-ADObject -Identity $dn -Add @{ 'msDS-PSOAppliesTo' = $g }\n}\n", psq(op.DN), psq(op.GroupDN))
	case opACE:
		a := op.ACE
		rights := "WriteProperty"
		if a.Mask == ad.RightDSControlAccess {
			rights = "ExtendedRight"
		} else if a.Mask != ad.RightDSWriteProperty {
			return fmt.Errorf("no PowerShell rendering for access mask %#x", a.Mask)
		}
		fmt.Fprintf(b, "Add-AdhibpAce -Path %s -Sam %s -Rights %s -ObjectType %s -InheritUsers %s\n",
			psq(a.TargetDN), psq(a.Trustee), psq(rights), psq(a.ObjectType.String()), psBool(a.InheritUsers))
	case opEventSource:
		fmt.Fprintf(b, "if (-not [System.Diagnostics.EventLog]::SourceExists(%s)) {\n    New-EventLog -LogName Application -Source %s\n}\n", psq(op.Name), psq(op.Name))
	case opPath:
		fmt.Fprintf(b, "Set-AdhibpPath -Path %s -Init %s -Sddl %s\n", psq(op.Path.Path), psq(string(op.Path.Init)), psq(op.Path.SDDL))
	case opLogonRight:
		fmt.Fprintf(b, "[AdhibpLsa]::Grant((Get-AdhibpSid %s), 'SeServiceLogonRight')\n", psq(op.Account))
	case opService:
		s := op.Service
		r := make([]string, len(s.Recovery))
		for i, d := range s.Recovery {
			r[i] = ms(d)
		}
		fmt.Fprintf(b, "Set-AdhibpService -Name %s -DisplayName %s -Description %s -Command %s -Account %s -Start %s -Sddl %s -RestartMs @(%s) -ResetSec %d\n",
			psq(s.Name), psq(s.DisplayName), psq(s.Description), psq(s.Command), psq(s.Account), psq(string(s.StartType)), psq(s.SDDL),
			strings.Join(r, ", "), int64(s.ResetPeriod/time.Second))
	default:
		return fmt.Errorf("unknown operation %q", op.Type)
	}
	return nil
}
