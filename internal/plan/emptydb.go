package plan

import "encoding/binary"

// emptyWALDatabase returns an empty SQLite database (one 4096-byte page,
// no tables) whose header already selects WAL mode (file format 2). apply
// pre-creates state.db and audit.db with it so that neither service ever
// needs a rollback journal: the first open, its migrations and every later
// write go through the -wal file, which apply also pre-creates with a
// fixed ACL. See the folder notes in layout.go for why that matters.
func emptyWALDatabase() []byte {
	const pageSize = 4096
	b := make([]byte, pageSize)
	copy(b, "SQLite format 3\x00")
	binary.BigEndian.PutUint16(b[16:], pageSize)
	b[18], b[19] = 2, 2                   // write and read version: WAL
	b[21], b[22], b[23] = 64, 32, 32      // payload fractions (fixed values)
	binary.BigEndian.PutUint32(b[24:], 1) // file change counter
	binary.BigEndian.PutUint32(b[28:], 1) // size in pages
	binary.BigEndian.PutUint32(b[44:], 4) // schema format
	binary.BigEndian.PutUint32(b[56:], 1) // UTF-8
	binary.BigEndian.PutUint32(b[92:], 1) // version-valid-for = change counter
	binary.BigEndian.PutUint32(b[96:], 3046000)
	// Page 1: an empty leaf table b-tree for sqlite_schema.
	b[100] = 0x0D
	binary.BigEndian.PutUint16(b[105:], pageSize) // cell content area start
	return b
}
