package plan

// Folder and file ACLs under the state directory (design section 5.2).
//
// Access masks used below:
//
//	FA        0x1f01ff  full control
//	0x1301bf            modify (read, write, execute, delete; no WRITE_DAC/WRITE_OWNER)
//	0x1200a9            read and traverse
//	FR        0x120089  read
//
// Each SQLite database lives in its writer's own folder, in rollback journal
// mode: state\sync holds state.db, relay.cursor and smtp.secret (sync
// modifies, audit reads); state\audit holds audit.db (audit modifies, sync
// reads). Neither identity can create, replace or delete anything in the
// other's folder, so neither can plant a journal or a database there, and
// a read-only reader needs no -shm or -wal file.
//
// Administrators keep full control of both folders, although the design
// table says "read": apply writes the registry into state.db and the CLI
// writes exceptions and mode changes into audit.db (design 5.2, audit.db
// writers). Administrators are trusted on this tier-0 host.
//
// The writer gets modify, not full control, so it cannot rewrite the
// folder's ACL or take ownership of it.
const (
	rootSDDL      = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;{sync})(A;;0x1200a9;;;{audit})(A;OIIO;FR;;;{sync})(A;OIIO;FR;;;{audit})"
	configSDDL    = "O:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{sync})(A;;FR;;;{audit})"
	traverseSDDL  = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;{sync})(A;;0x1200a9;;;{audit})"
	syncDirSDDL   = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;{sync})(A;OICI;0x1200a9;;;{audit})"
	auditDirSDDL  = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;{audit})(A;OICI;0x1200a9;;;{sync})"
	namesKeySDDL  = "O:BAD:PAI(A;;FR;;;{sync})(A;;FR;;;{audit})"
	hashesSDDL    = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;{sync})(A;OICI;0x1200a9;;;{audit})"
	auditOutSDDL  = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;{audit})(A;OICI;0x1200a9;;;{sync})(A;OICI;0x1200a9;;;BA)"
	spoolSyncSDDL = "O:BAD:PAI(A;OICI;0x1301bf;;;{sync})"
	spoolAudSDDL  = "O:BAD:PAI(A;OICI;0x1301bf;;;{audit})"
)

// layout returns the folders and files apply manages, parents first.
func layout(root string) []PathSpec {
	j := func(rel string) string { return root + `\` + rel }
	return []PathSpec{
		{Path: root, Init: InitDir, SDDL: rootSDDL, Note: "gMSAs traverse; new files readable by both"},
		{Path: j("adhibp.yaml"), Init: InitNone, SDDL: configSDDL, Note: "Administrators write, both gMSAs read"},
		{Path: j("state"), Init: InitDir, SDDL: traverseSDDL, Note: "traverse only"},
		{Path: j(`state\sync`), Init: InitDir, SDDL: syncDirSDDL, Note: "state.db, relay.cursor, smtp.secret: sync modifies, audit reads",
			Contents: []string{"state.db", "relay.cursor", "smtp.secret"}},
		{Path: j(`state\audit`), Init: InitDir, SDDL: auditDirSDDL, Note: "audit.db: audit modifies, sync reads", Contents: []string{"audit.db"}},
		{Path: j(`state\names.key`), Init: InitRandom32, SDDL: namesKeySDDL, Note: "32 random bytes; both gMSAs read, nobody else"},
		{Path: j("hashes"), Init: InitDir, SDDL: hashesSDDL, Note: "sync writes, audit reads"},
		{Path: j("reports"), Init: InitDir, SDDL: auditOutSDDL, Note: "audit writes; sync and Administrators read"},
		{Path: j("events"), Init: InitDir, SDDL: traverseSDDL, Note: "traverse"},
		{Path: j(`events\audit`), Init: InitDir, SDDL: auditOutSDDL, Note: "audit writes; sync and Administrators read"},
		{Path: j("spool"), Init: InitDir, SDDL: traverseSDDL, Note: "traverse"},
		{Path: j(`spool\sync`), Init: InitDir, SDDL: spoolSyncSDDL, Note: "sync only"},
		{Path: j(`spool\audit`), Init: InitDir, SDDL: spoolAudSDDL, Note: "audit only"},
	}
}

// syncDir is the folder whose state.db holds the registry.
func syncDir(root string) string { return root + `\state\sync` }

// Audit service DACL: the Windows default minus user-defined control for
// interactive and service logons, plus start and query-status for the sync
// gMSA. No SACL is written.
const auditServiceSDDL = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLORC;;;IU)(A;;CCLCSWLORC;;;SU)(A;;LCRP;;;{sync})"
