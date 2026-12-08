// Package drsr replicates a single account's NT hash over MS-DRSR
// (DRSGetNCChanges, EXOP_REPL_OBJ) using go-msrpc with Kerberos, without SSPI.
package drsr

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/oiweiwei/go-msrpc/dcerpc"
	msad "github.com/oiweiwei/go-msrpc/msrpc/ad"
	"github.com/oiweiwei/go-msrpc/msrpc/drsr/drsuapi/v4"
	"github.com/oiweiwei/go-msrpc/msrpc/dtyp"
	"github.com/oiweiwei/go-msrpc/msrpc/epm/epm/v3"
	_ "github.com/oiweiwei/go-msrpc/msrpc/erref/win32"
	"github.com/oiweiwei/go-msrpc/ndr"
	"github.com/oiweiwei/go-msrpc/ssp"
	"github.com/oiweiwei/go-msrpc/ssp/credential"
	"github.com/oiweiwei/go-msrpc/ssp/gssapi"
	"github.com/oiweiwei/go-msrpc/ssp/krb5"
	"github.com/oiweiwei/gokrb5.fork/v9/config"
)

// Replicator fetches an account's NT hash from a domain controller. A
// Replicator from Open serves one call at a time; Pool spreads concurrent
// calls over several.
type Replicator interface {
	// NTHash writes the NT hash of the object into *out. Result.HasPwd is
	// false when the object has no unicodePwd. Any RPC or decrypt failure
	// is an error.
	NTHash(ctx context.Context, g ad.GUID, out *[16]byte) (Result, error)
	Close() error
}

// Result is what one replication returned besides the hash.
type Result struct {
	// HasPwd is true when the object had a unicodePwd (written to out).
	HasPwd bool
	// PwdLastSet is the object's pwdLastSet as the replicating DC holds it,
	// valid when HavePwdLastSet. The audit compares it with the write DC's
	// value to detect replication lag before it clears a flag.
	PwdLastSet     int64
	HavePwdLastSet bool
}

const (
	oidUnicodePwd = "1.2.840.113556.1.4.90"
	oidObjectSid  = "1.2.840.113556.1.4.146"
	oidPwdLastSet = "1.2.840.113556.1.4.96"
)

// pwdLastSetValue converts go-msrpc's Interval value (uint64) to FILETIME.
func pwdLastSetValue(v any) (int64, bool) {
	u, ok := v.(uint64)
	if !ok {
		return 0, false
	}
	return int64(u), true
}

type replicator struct {
	ctx    context.Context // replicator-owned; cancelled in Close
	cancel context.CancelFunc
	key    []byte // replicator-owned copy referenced by the credential; zeroed in Close
	conn   dcerpc.Conn
	cli    drsuapi.DrsuapiClient
	bind   *drsuapi.BindResponse
}

// newKRB5Config builds the Kerberos configuration in memory: AES-only,
// KDC pinned to server, no DNS lookups.
func newKRB5Config(server, realm string) (*config.Config, error) {
	realm = strings.ToUpper(realm)
	s := fmt.Sprintf("[libdefaults]\n default_realm = %s\n dns_lookup_kdc = false\n dns_lookup_realm = false\n"+
		" default_tkt_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96\n"+
		" default_tgs_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96\n"+
		" permitted_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96\n"+
		"[realms]\n %s = {\n  kdc = %s\n }\n", realm, realm, server)
	return config.NewFromString(s)
}

// toDTYPGUID converts an AD wire-order objectGUID (first three fields
// little-endian) into go-msrpc's GUID.
func toDTYPGUID(g ad.GUID) *dtyp.GUID {
	d4 := make([]byte, 8)
	copy(d4, g[8:])
	return &dtyp.GUID{
		Data1: uint32(g[0]) | uint32(g[1])<<8 | uint32(g[2])<<16 | uint32(g[3])<<24,
		Data2: uint16(g[4]) | uint16(g[5])<<8,
		Data3: uint16(g[6]) | uint16(g[7])<<8,
		Data4: d4,
	}
}

// Open authenticates with the gMSA's AES256 key and performs one DRSBind.
//
// The key is copied: the caller may zero its buffer as soon as Open returns.
// The copy is zeroed by Close. The credential and mechanism are scoped to this
// replicator's security context (not go-msrpc's process-global registry), so
// several replicators can coexist without picking up each other's credentials.
// The replicator's lifetime is independent of ctx; ctx only bounds Open itself.
// networkTimeout is how long go-msrpc waits for each packet of a reply
// before it gives up and closes the connection (its default is 10 s). A DC
// under load can pause longer than that on one GetNCChanges; a pause up to
// this long no longer costs the connection, and a longer one is handled by
// Pool, which reopens the connection and retries.
const networkTimeout = 30 * time.Second

func Open(ctx context.Context, server, realm, principal string, aes256 [32]byte) (Replicator, error) {
	kc, err := newKRB5Config(server, realm)
	if err != nil {
		return nil, fmt.Errorf("drsr: krb5 config: %w", err)
	}
	key := make([]byte, 32)
	copy(key, aes256[:])

	base, cancel := context.WithCancel(context.Background())
	fail := func(err error) (Replicator, error) {
		cancel()
		clear(key)
		return nil, err
	}
	sctx := gssapi.NewSecurityContext(base,
		gssapi.WithCredential(credential.NewFromEncryptionKeyBytes(principal, 18, key)),
		ssp.KRB5,
		ssp.WithKRB5(&krb5.Config{KRB5Config: kc, DCEStyle: true, DisablePAFXFAST: true}))

	// Dial and client setup use the replicator-owned context (the connection
	// may retain it); the caller's ctx bounds the DRSBind call.
	octx, ocancel := mergeCancel(sctx, ctx)
	defer ocancel()

	conn, err := dcerpc.Dial(sctx, "ncacn_ip_tcp:"+server,
		epm.EndpointMapper(sctx, net.JoinHostPort(server, "135"), dcerpc.WithInsecure(), dcerpc.WithTimeout(networkTimeout)),
		dcerpc.WithTimeout(networkTimeout))
	if err != nil {
		return fail(fmt.Errorf("drsr: dial %s: %w", server, err))
	}
	cli, err := drsuapi.NewDrsuapiClient(sctx, conn, dcerpc.WithSeal(), dcerpc.WithTargetName("host/"+server))
	if err != nil {
		_ = conn.Close(sctx)
		return fail(fmt.Errorf("drsr: client: %w", err))
	}
	caps := drsuapi.ExtensionsInt{
		Flags:   drsuapi.ExtGetNCChangesRequestV8 | drsuapi.ExtStrongEncryption | drsuapi.ExtGetNCChangesReplyV6,
		ExtCaps: 0xFFFFFFFF,
	}
	cb, err := ndr.Marshal(&caps, ndr.Opaque)
	if err != nil {
		_ = conn.Close(sctx)
		return fail(fmt.Errorf("drsr: marshal extensions: %w", err))
	}
	bind, err := cli.Bind(octx, &drsuapi.BindRequest{Client: &drsuapi.Extensions{Data: cb}})
	if err != nil {
		_ = conn.Close(sctx)
		return fail(fmt.Errorf("drsr: DRSBind: %w", err))
	}
	return &replicator{ctx: sctx, cancel: cancel, key: key, conn: conn, cli: cli, bind: bind}, nil
}

// mergeCancel returns a context carrying base's values (including the security
// context) that is cancelled when either base or call is done, and that
// inherits call's deadline. Whether an in-flight RPC honours the cancellation
// is up to go-msrpc's transport.
func mergeCancel(base, call context.Context) (context.Context, context.CancelFunc) {
	var c context.Context
	var cancel context.CancelFunc
	if d, ok := call.Deadline(); ok {
		c, cancel = context.WithDeadline(base, d)
	} else {
		c, cancel = context.WithCancel(base)
	}
	stop := context.AfterFunc(call, cancel)
	return c, func() { stop(); cancel() }
}

func (r *replicator) NTHash(ctx context.Context, g ad.GUID, out *[16]byte) (Result, error) {
	var res Result
	if err := ctx.Err(); err != nil {
		return res, err
	}
	rctx, rcancel := mergeCancel(r.ctx, ctx)
	defer rcancel()
	nc, err := r.cli.GetNCChanges(rctx, &drsuapi.GetNCChangesRequest{
		Handle: r.bind.DRS, InVersion: 8,
		In: &drsuapi.MessageGetNCChangesRequest{Value: &drsuapi.MessageGetNCChangesRequest_V8{
			V8: &drsuapi.MessageGetNCChangesRequestV8{
				MaxObjectsCount:   1,
				NC:                &drsuapi.DSName{GUID: toDTYPGUID(g)},
				Flags:             drsuapi.InitSync | drsuapi.WritableReplica,
				ExtendedOperation: drsuapi.ExtendedOperationReplicationObject,
			}}},
	})
	if err != nil {
		return res, fmt.Errorf("drsr: GetNCChanges: %w", err)
	}
	reply, ok := nc.Out.GetValue().(*drsuapi.MessageGetNCChangesReplyV6)
	if !ok || reply == nil || reply.Objects == nil || reply.Objects.EntityInfo == nil {
		return res, errors.New("drsr: unexpected GetNCChanges reply")
	}
	pfx := reply.PrefixTableSource.Build()

	var rid uint32
	var enc []byte
	defer func() { clear(enc) }()
	for _, a := range reply.Objects.EntityInfo.AttributeBlock.Attribute {
		if a.AttributeValue == nil || len(a.AttributeValue.Values) == 0 {
			continue
		}
		oid, err := pfx.AttributeToOID(a.AttributeType)
		if err != nil {
			continue // unrelated attribute with an unknown prefix
		}
		switch oid.String() {
		case oidObjectSid, oidUnicodePwd, oidPwdLastSet:
		default:
			continue
		}
		name, val, err := msad.ParseNameAndValue(oid, a.AttributeValue.Values[0].Value, pfx)
		if err != nil {
			return res, fmt.Errorf("drsr: parse attribute %s: %w", oid.String(), err)
		}
		switch name {
		case "objectSid":
			s, ok := val.(*dtyp.SID)
			if !ok || len(s.SubAuthority) == 0 {
				return res, errors.New("drsr: malformed objectSid")
			}
			rid = s.SubAuthority[len(s.SubAuthority)-1]
		case "pwdLastSet":
			if v, ok := pwdLastSetValue(val); ok {
				res.PwdLastSet, res.HavePwdLastSet = v, true
			}
		case "unicodePwd":
			b, ok := val.([]byte)
			if !ok {
				return res, errors.New("drsr: malformed unicodePwd")
			}
			enc = b
		}
	}
	if len(enc) == 0 {
		return res, nil
	}
	if rid == 0 {
		return res, errors.New("drsr: object returned no objectSid")
	}
	nt, err := drsuapi.DecryptHash(r.cli.Conn().Context(), rid, enc)
	if err != nil {
		return res, fmt.Errorf("drsr: decrypt hash: %w", err)
	}
	defer clear(nt)
	if len(nt) != 16 {
		return res, fmt.Errorf("drsr: unexpected hash length %d", len(nt))
	}
	copy(out[:], nt)
	res.HasPwd = true
	return res, nil
}

func (r *replicator) Close() error {
	_, _ = r.cli.Unbind(r.ctx, &drsuapi.UnbindRequest{DRS: r.bind.DRS})
	err := r.conn.Close(r.ctx)
	r.cancel()
	clear(r.key)
	return err
}
