// Package drsr replicates a single account's NT hash over MS-DRSR
// (DRSGetNCChanges, EXOP_REPL_OBJ) using go-msrpc with Kerberos, without SSPI.
package drsr

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"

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

// Replicator fetches an account's NT hash from a domain controller.
type Replicator interface {
	// NTHash writes the NT hash of the object into *out. hasPwd is false when
	// the object has no unicodePwd. Any RPC or decrypt failure is an error.
	NTHash(ctx context.Context, g ad.GUID, out *[16]byte) (hasPwd bool, err error)
	Close() error
}

type replicator struct {
	ctx  context.Context
	conn dcerpc.Conn
	cli  drsuapi.DrsuapiClient
	bind *drsuapi.BindResponse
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
func Open(ctx context.Context, server, realm, principal string, aes256 [32]byte) (Replicator, error) {
	kc, err := newKRB5Config(server, realm)
	if err != nil {
		return nil, fmt.Errorf("drsr: krb5 config: %w", err)
	}
	key := make([]byte, 32)
	copy(key, aes256[:])
	defer clear(key)

	cred := credential.NewFromEncryptionKeyBytes(principal, 18, key)
	gssapi.AddCredential(cred)
	gssapi.AddMechanism(ssp.KRB5)
	sctx := gssapi.NewSecurityContext(ctx,
		ssp.WithKRB5(&krb5.Config{KRB5Config: kc, DCEStyle: true, DisablePAFXFAST: true}))

	conn, err := dcerpc.Dial(sctx, "ncacn_ip_tcp:"+server,
		epm.EndpointMapper(sctx, net.JoinHostPort(server, "135"), dcerpc.WithInsecure()))
	if err != nil {
		return nil, fmt.Errorf("drsr: dial %s: %w", server, err)
	}
	cli, err := drsuapi.NewDrsuapiClient(sctx, conn, dcerpc.WithSeal(), dcerpc.WithTargetName("host/"+server))
	if err != nil {
		_ = conn.Close(sctx)
		return nil, fmt.Errorf("drsr: client: %w", err)
	}
	caps := drsuapi.ExtensionsInt{
		Flags:   drsuapi.ExtGetNCChangesRequestV8 | drsuapi.ExtStrongEncryption | drsuapi.ExtGetNCChangesReplyV6,
		ExtCaps: 0xFFFFFFFF,
	}
	cb, err := ndr.Marshal(&caps, ndr.Opaque)
	if err != nil {
		_ = conn.Close(sctx)
		return nil, fmt.Errorf("drsr: marshal extensions: %w", err)
	}
	bind, err := cli.Bind(sctx, &drsuapi.BindRequest{Client: &drsuapi.Extensions{Data: cb}})
	if err != nil {
		_ = conn.Close(sctx)
		return nil, fmt.Errorf("drsr: DRSBind: %w", err)
	}
	return &replicator{ctx: sctx, conn: conn, cli: cli, bind: bind}, nil
}

func (r *replicator) NTHash(ctx context.Context, g ad.GUID, out *[16]byte) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	nc, err := r.cli.GetNCChanges(r.ctx, &drsuapi.GetNCChangesRequest{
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
		return false, fmt.Errorf("drsr: GetNCChanges: %w", err)
	}
	reply, ok := nc.Out.GetValue().(*drsuapi.MessageGetNCChangesReplyV6)
	if !ok || reply == nil || reply.Objects == nil || reply.Objects.EntityInfo == nil {
		return false, errors.New("drsr: unexpected GetNCChanges reply")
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
			continue
		}
		name, val, err := msad.ParseNameAndValue(oid, a.AttributeValue.Values[0].Value, pfx)
		if err != nil {
			continue
		}
		switch name {
		case "objectSid":
			if s, ok := val.(*dtyp.SID); ok && len(s.SubAuthority) > 0 {
				rid = s.SubAuthority[len(s.SubAuthority)-1]
			}
		case "unicodePwd":
			if b, ok := val.([]byte); ok {
				enc = b
			}
		}
	}
	if len(enc) == 0 {
		return false, nil
	}
	if rid == 0 {
		return false, errors.New("drsr: object returned no objectSid")
	}
	nt, err := drsuapi.DecryptHash(r.cli.Conn().Context(), rid, enc)
	if err != nil {
		return false, fmt.Errorf("drsr: decrypt hash: %w", err)
	}
	defer clear(nt)
	if len(nt) != 16 {
		return false, fmt.Errorf("drsr: unexpected hash length %d", len(nt))
	}
	copy(out[:], nt)
	return true, nil
}

func (r *replicator) Close() error {
	_, _ = r.cli.Unbind(r.ctx, &drsuapi.UnbindRequest{DRS: r.bind.DRS})
	return r.conn.Close(r.ctx)
}
