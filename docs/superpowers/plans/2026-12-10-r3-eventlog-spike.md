# R3 Event Log channel spike: result and ruling

Date: 2026-12-10. Host: a Windows Server domain member running adhibp v2.2.0
(the legacy `adhibp` source is registered in the Application log).

## What was tried

A throwaway script registered classic custom event logs through the registry
(`HKLM\SYSTEM\CurrentControlSet\Services\EventLog\<log>`) with an explicit
`File`, `MaxSize`, `Sources`, and one source per log with
`EventMessageFile = %SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\EventLogMessages.dll`
and `TypesSupported = 7`. A small Go program using
`golang.org/x/sys/windows/svc/eventlog` (`Open(source)` + `Info(1920, json)`)
wrote one event to each log.

### Variant A: `adhibpspike/Operational`, `adhibpspike/Admin` — FAILS

- The registry treats `/` as part of the key name in PowerShell but the
  Event Log service sees a nested key `adhibpspike` with subkeys
  `Operational` and `Admin`. It creates an empty log named `adhibpspike`.
- `Get-WinEvent -LogName 'adhibpspike/Operational'` and `wevtutil qe` report
  that the channel does not exist.
- The written events **fall back silently to the Application log**, with
  "description cannot be found" text. Writing does not return an error.
- Conclusion: slash-separated names are a manifest-channel feature only;
  classic logs cannot use them.

### Variant B: `adhibpspike-Operational`, `adhibpspike-Admin` — WORKS

- `Get-WinEvent -LogName adhibpspike-Operational -MaxEvents 1` returns the
  event: Id 1920, ProviderName = the source, Message = the JSON body
  rendered through the .NET message file (no "description cannot be found").
- `wevtutil qe adhibpspike-Operational /c:1` works.
- Nothing reaches the Application log for these sources.
- `Get-WinEvent -ListLog` lists both as `Administrative` logs with
  `LogFilePath %SystemRoot%\System32\Winevt\Logs\<log>.evtx`.

### Cleanup observation

After `wevtutil cl` and deleting the registry keys, the `.evtx` files stay
locked by the Event Log service until it restarts (next reboot). They are
empty and harmless. Uninstall cannot delete them without restarting the
Event Log service and must not try.

## Ruling

| Item | Value |
|---|---|
| Operational log | `adhibp-Operational` |
| Admin log | `adhibp-Admin` |
| Operational source | `adhibp-op` |
| Admin source | `adhibp-admin` |
| Message file | `%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\EventLogMessages.dll` (same as the legacy source) |
| Registry | `...\EventLog\<log>`: `File` (ExpandString) `%SystemRoot%\System32\winevt\Logs\<log>.evtx`, `MaxSize` (DWord), `Sources` (MultiString: source, log); `...\EventLog\<log>\<source>`: `EventMessageFile` (ExpandString), `TypesSupported` (DWord 7) |
| Existence check | the `...\EventLog\<log>\<source>` key exists **and** its parent log key has a `File` value. A write to an unregistered source lands in Application silently, so the check must be on the registry, not on a write result. |
| Uninstall | delete both log keys (with their source subkeys) and the legacy source; leave the `.evtx` files and print one line saying they are released at the next reboot |

Deviation from spec 7.2 ("provider `adhibp`" with `adhibp/Operational` and
`adhibp/Admin`): slash names need a compiled manifest (`mc.exe`), which this
build cannot produce. A classic source name is unique machine-wide, and
`adhibp` stays in Application while `legacy_application_log` is true, so the
new sources are `adhibp-op` and `adhibp-admin`. SIEM queries select by log
name (`adhibp-Operational`, `adhibp-Admin`).
