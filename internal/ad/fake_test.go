package ad

import (
	"context"
	"errors"
	"testing"
)

func g(b byte) GUID { var x GUID; x[0] = b; return x }

func TestFakeSearchPagingErrorReturnsNoUsers(t *testing.T) {
	f := NewFake()
	f.AddUser(User{GUID: g(1), SAM: "a", DN: "CN=a,OU=x,DC=corp,DC=contoso,DC=com", Enabled: true})
	f.AddUser(User{GUID: g(2), SAM: "b", DN: "CN=b,OU=x,DC=corp,DC=contoso,DC=com", Enabled: true})
	f.FailSearchAfter(1)
	users, err := f.SearchUsers(context.Background(), "OU=x,DC=corp,DC=contoso,DC=com", "(objectClass=user)", false)
	if err == nil || users != nil {
		t.Fatalf("want (nil, err), got (%v, %v)", users, err)
	}
}

func TestFakeInChain(t *testing.T) {
	f := NewFake()
	f.AddUser(User{GUID: g(1), SAM: "a", DN: "CN=a,DC=corp,DC=contoso,DC=com", Enabled: true})
	f.AddUser(User{GUID: g(2), SAM: "b", DN: "CN=b,DC=corp,DC=contoso,DC=com", Enabled: true})
	f.AddUser(User{GUID: g(3), SAM: "c", DN: "CN=c,DC=corp,DC=contoso,DC=com", Enabled: true})
	outer := f.AddGroup("CN=outer,DC=corp,DC=contoso,DC=com")
	inner := f.AddGroup("CN=inner,DC=corp,DC=contoso,DC=com")
	f.AddMember("CN=outer,DC=corp,DC=contoso,DC=com", g(1))
	f.AddMember("CN=outer,DC=corp,DC=contoso,DC=com", inner)
	f.AddMember("CN=inner,DC=corp,DC=contoso,DC=com", g(2))
	_ = outer
	users, err := f.InChainUsers(context.Background(), "CN=outer,DC=corp,DC=contoso,DC=com")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, u := range users {
		got[u.SAM] = true
	}
	if len(users) != 2 || !got["a"] || !got["b"] {
		t.Fatalf("want a and b, got %v", got)
	}
	direct, _ := f.DirectMembers(context.Background(), "CN=outer,DC=corp,DC=contoso,DC=com")
	if len(direct) != 2 {
		t.Fatalf("direct members: %d", len(direct))
	}
}

func TestFakeDenyPwdLastSet(t *testing.T) {
	f := NewFake()
	f.AddUser(User{GUID: g(1), SAM: "a", DN: "CN=a,DC=corp,DC=contoso,DC=com", Enabled: true, PwdLastSet: 5})
	f.DenyPwdLastSet(g(1))
	if err := f.SetPwdLastSetNow(context.Background(), g(1)); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("want ErrAccessDenied, got %v", err)
	}
	f.AddUser(User{GUID: g(2), SAM: "b", DN: "CN=b,DC=corp,DC=contoso,DC=com", PwdLastSet: 5})
	if err := f.SetPwdLastSetNow(context.Background(), g(2)); err != nil {
		t.Fatal(err)
	}
	u, _ := f.ReadUser(context.Background(), g(2))
	if u.PwdLastSet == 5 || u.PwdLastSet == 0 {
		t.Fatalf("pwdLastSet not updated: %d", u.PwdLastSet)
	}
}

func TestFakeAddRemoveMembers(t *testing.T) {
	f := NewFake()
	f.AddUser(User{GUID: g(1), SAM: "a", DN: "CN=a,DC=x"})
	f.AddGroup("CN=grp,DC=x")
	ctx := context.Background()
	if err := f.AddMembers(ctx, "CN=grp,DC=x", []GUID{g(1)}); err != nil {
		t.Fatal(err)
	}
	if m, _ := f.DirectMembers(ctx, "CN=grp,DC=x"); len(m) != 1 {
		t.Fatal("add failed")
	}
	if err := f.RemoveMembers(ctx, "CN=grp,DC=x", []GUID{g(1)}); err != nil {
		t.Fatal(err)
	}
	if m, _ := f.DirectMembers(ctx, "CN=grp,DC=x"); len(m) != 0 {
		t.Fatal("remove failed")
	}
	if _, err := f.ResolveGUID(ctx, g(9)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestFakeFindGroup(t *testing.T) {
	f := NewFake()
	f.AddGroup("CN=PSO-Rotate,OU=Groups,DC=corp,DC=contoso,DC=com")
	f.AddGroup("CN=Dup,OU=A,DC=corp,DC=contoso,DC=com")
	f.AddGroup("CN=Dup,OU=B,DC=corp,DC=contoso,DC=com")
	ctx := context.Background()
	if dn, err := f.FindGroup(ctx, "pso-rotate"); err != nil || dn != "CN=PSO-Rotate,OU=Groups,DC=corp,DC=contoso,DC=com" {
		t.Fatalf("%q %v", dn, err)
	}
	if _, err := f.FindGroup(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	if _, err := f.FindGroup(ctx, "Dup"); !errors.Is(err, ErrAmbiguous) {
		t.Fatalf("dup: %v", err)
	}
	var _ GroupFinder = f
	var _ GroupFinder = (*ldapDir)(nil)
}

func TestFakeExpirePasswordNow(t *testing.T) {
	f := NewFake()
	f.AddUser(User{GUID: g(1), SAM: "a", DN: "CN=a,DC=corp,DC=contoso,DC=com", Enabled: true, PwdLastSet: 5})
	if err := f.ExpirePasswordNow(context.Background(), g(1)); err != nil {
		t.Fatal(err)
	}
	if u, _ := f.ReadUser(context.Background(), g(1)); u.PwdLastSet != 0 {
		t.Fatalf("pwdLastSet = %d, want 0", u.PwdLastSet)
	}
	if len(f.Calls) != 1 || f.Calls[0] != "expirepwd" {
		t.Fatalf("calls %v", f.Calls)
	}
	f.DenyPwdLastSet(g(1))
	if err := f.ExpirePasswordNow(context.Background(), g(1)); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("want ErrAccessDenied, got %v", err)
	}
	if err := f.ExpirePasswordNow(context.Background(), g(9)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}
