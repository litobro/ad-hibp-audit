package plan

import "strings"

// Folder and file ACLs under the state directory (design section 5.2).
//
// Access masks used below:
//
//	FA        0x1f01ff  full control
//	0x1f01bf            full control without FILE_DELETE_CHILD
//	0x1301bf            modify (read, write, execute, delete)
//	0x12019f            read and write data, no delete
//	0x1200ab            read, traverse and create files (no subfolders, no delete-child)
//	0x1200a9            read and traverse
//	FR        0x120089  read
//
// The SQLite files need care. A read-only WAL reader still writes the -shm
// index, and SQLite deletes and recreates -wal/-shm (and uses a -journal)
// when it can. A file that sync could create or replace next to audit.db
// would let sync inject WAL frames or a hot journal into the ledger. So:
//
//   - apply pre-creates every database and its -wal, -shm and -journal with
//     explicit, protected ACLs, and the databases with a WAL-mode header so
//     no rollback journal is ever needed (see emptyWALDatabase);
//   - an explicit deny-DELETE for Everyone on those files, and no
//     FILE_DELETE_CHILD for anyone on state\, keep them in place: SQLite's
//     delete-on-close fails harmlessly and the files keep their ACLs;
//   - the reader of each database gets read on the database and its -wal,
//     and read-write on its -shm only;
//   - sync may create files in state\ (relay.cursor, smtp.secret are written
//     by temp file and rename), which then belong to it alone through the
//     CREATOR OWNER entry; it cannot touch any pre-created file.
const (
	rootSDDL      = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;{sync})(A;;0x1200a9;;;{audit})(A;OIIO;FR;;;{sync})(A;OIIO;FR;;;{audit})"
	configSDDL    = "O:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{sync})(A;;FR;;;{audit})"
	stateDirSDDL  = "O:BAD:PAI(A;;0x1f01bf;;;SY)(A;;0x1f01bf;;;BA)(A;;0x1200ab;;;{sync})(A;;0x1200a9;;;{audit})(A;OIIO;FA;;;CO)"
	dbSDDL        = "O:BAD:PAI(D;;SD;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x12019f;;;{w})(A;;FR;;;{r})"
	dbShmSDDL     = "O:BAD:PAI(D;;SD;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x12019f;;;{w})(A;;0x12019f;;;{r})"
	dbJournalSDDL = "O:BAD:PAI(D;;SD;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{w})(A;;FR;;;{r})"
	namesKeySDDL  = "O:BAD:PAI(A;;FR;;;{sync})(A;;FR;;;{audit})"
	syncOnlyFile  = "O:BAD:PAI(A;;FA;;;{sync})"
	hashesSDDL    = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;{sync})(A;OICI;0x1200a9;;;{audit})"
	auditOutSDDL  = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;{audit})(A;OICI;0x1200a9;;;{sync})(A;OICI;0x1200a9;;;BA)"
	traverseSDDL  = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;{sync})(A;;0x1200a9;;;{audit})"
	spoolSyncSDDL = "O:BAD:PAI(A;OICI;0x1301bf;;;{sync})"
	spoolAudSDDL  = "O:BAD:PAI(A;OICI;0x1301bf;;;{audit})"
)

func dbFiles(base, writer, reader string) []PathSpec {
	sub := strings.NewReplacer("{w}", "{"+writer+"}", "{r}", "{"+reader+"}")
	note := writer + " writes, " + reader + " reads"
	return []PathSpec{
		{Path: base, Init: InitEmptyDB, SDDL: sub.Replace(dbSDDL), Note: note},
		{Path: base + "-wal", Init: InitEmpty, SDDL: sub.Replace(dbSDDL), Note: note + "; never deleted, never replaceable"},
		{Path: base + "-shm", Init: InitEmpty, SDDL: sub.Replace(dbShmSDDL), Note: "a read-only WAL reader writes the index"},
		{Path: base + "-journal", Init: InitEmpty, SDDL: sub.Replace(dbJournalSDDL), Note: "placeholder: no one can create a hot journal"},
	}
}

// layout returns the folders and files apply manages, parents first.
func layout(root string) []PathSpec {
	j := func(rel string) string { return root + `\` + rel }
	out := []PathSpec{
		{Path: root, Init: InitDir, SDDL: rootSDDL, Note: "gMSAs traverse; new files readable by both"},
		{Path: j("adhibp.yaml"), Init: InitNone, SDDL: configSDDL, Note: "Administrators write, both gMSAs read"},
		{Path: j("state"), Init: InitDir, SDDL: stateDirSDDL, Note: "sync may create files (creator-owner only); no one may delete children"},
	}
	out = append(out, dbFiles(j(`state\state.db`), "sync", "audit")...)
	out = append(out, dbFiles(j(`state\audit.db`), "audit", "sync")...)
	out = append(out,
		PathSpec{Path: j(`state\names.key`), Init: InitRandom32, SDDL: namesKeySDDL, Note: "32 random bytes; both gMSAs read, nobody else"},
		PathSpec{Path: j(`state\relay.cursor`), Init: InitNone, SDDL: syncOnlyFile, Note: "sync only (created by sync)"},
		PathSpec{Path: j(`state\smtp.secret`), Init: InitNone, SDDL: syncOnlyFile, Note: "sync only (created by sync)"},
		PathSpec{Path: j("hashes"), Init: InitDir, SDDL: hashesSDDL, Note: "sync writes, audit reads"},
		PathSpec{Path: j("reports"), Init: InitDir, SDDL: auditOutSDDL, Note: "audit writes; sync and Administrators read"},
		PathSpec{Path: j("events"), Init: InitDir, SDDL: traverseSDDL, Note: "traverse"},
		PathSpec{Path: j(`events\audit`), Init: InitDir, SDDL: auditOutSDDL, Note: "audit writes; sync and Administrators read"},
		PathSpec{Path: j("spool"), Init: InitDir, SDDL: traverseSDDL, Note: "traverse"},
		PathSpec{Path: j(`spool\sync`), Init: InitDir, SDDL: spoolSyncSDDL, Note: "sync only"},
		PathSpec{Path: j(`spool\audit`), Init: InitDir, SDDL: spoolAudSDDL, Note: "audit only"},
	)
	return out
}

// Audit service DACL: the Windows default minus user-defined control for
// interactive and service logons, plus start and query-status for the sync
// gMSA. No SACL is written.
const auditServiceSDDL = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLORC;;;IU)(A;;CCLCSWLORC;;;SU)(A;;LCRP;;;{sync})"
