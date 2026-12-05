package main

// Embed the IANA zone database so schedule.timezone resolves on Windows
// hosts that have no Go install or system zoneinfo.
import _ "time/tzdata"
