package ldapserver

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/verdigado/icewarp-ldap-bridge/internal/users"
	"github.com/verdigado/icewarp-ldap-bridge/internal/users/cache"
	"github.com/verdigado/icewarp-ldap-bridge/internal/users/memory"
)

const testBaseDN = "ou=people,dc=icewarp,dc=local"

// startServer runs a Server backed by repo on a free local port and returns its
// address. The server is stopped on test cleanup.
func startServer(t *testing.T, repo users.Repository) string {
	return startServerSchema(t, repo, Schema{BaseUserDN: testBaseDN})
}

// startServerSchema is startServer with an explicit Schema (e.g. EmailAsUID).
func startServerSchema(t *testing.T, repo users.Repository, schema Schema) string {
	t.Helper()
	srv, err := New(repo, schema, nil)
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	addr := freePort(t)
	go func() { _ = srv.Run(addr) }()
	t.Cleanup(func() { _ = srv.Stop() })

	deadline := time.Now().Add(5 * time.Second)
	for !srv.Ready() {
		if time.Now().After(deadline) {
			t.Fatal("server did not become ready")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return addr
}

// freePort reserves an ephemeral port and releases it, returning the address for
// the server to listen on.
func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}

func dial(t *testing.T, addr string) *ldap.Conn {
	t.Helper()
	conn, err := ldap.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// emptyPasswordBind sends a simple bind with an empty password (an
// unauthenticated bind). go-ldap's Conn.Bind refuses to send an empty password,
// so the request is built explicitly with AllowEmptyPassword to reach the server.
func emptyPasswordBind(conn *ldap.Conn, dn string) error {
	_, err := conn.SimpleBind(&ldap.SimpleBindRequest{Username: dn, AllowEmptyPassword: true})
	return err
}

func TestBindAnonymousSucceeds(t *testing.T) {
	repo := memory.New()
	addr := startServer(t, repo)

	if err := emptyPasswordBind(dial(t, addr), ""); err != nil {
		t.Fatalf("anonymous bind failed: %v", err)
	}
}

// TestBindEmptyPasswordRejected: an empty-password (unauthenticated) bind for
// a real account must fail, unlike an anonymous bind with an empty DN.
func TestBindEmptyPasswordRejected(t *testing.T) {
	repo := memory.New()
	repo.Seed(users.User{Username: "admin", Password: "secret"})
	addr := startServer(t, repo)

	if err := emptyPasswordBind(dial(t, addr), "uid=admin,"+testBaseDN); err == nil {
		t.Fatal("empty-password bind succeeded, want rejection")
	}
}

// TestBindEmptyPasswordRejectedEvenWhenAccountHasNoPassword pins the server-side
// guard specifically: even if the backend would accept the empty password (the
// seeded account itself has an empty password), the bind must still be rejected
// before reaching the backend.
func TestBindEmptyPasswordRejectedEvenWhenAccountHasNoPassword(t *testing.T) {
	repo := memory.New()
	repo.Seed(users.User{Username: "admin", Password: ""})
	addr := startServer(t, repo)

	if err := emptyPasswordBind(dial(t, addr), "uid=admin,"+testBaseDN); err == nil {
		t.Fatal("empty-password bind succeeded against empty-password account, want rejection by the server guard")
	}
}

// TestBindValidSucceeds is the positive control: a correct password binds, so a
// rejection in the empty-password tests is the guard, not a broken harness.
func TestBindValidSucceeds(t *testing.T) {
	repo := memory.New()
	repo.Seed(users.User{Username: "admin", Password: "secret"})
	addr := startServer(t, repo)

	if err := dial(t, addr).Bind("uid=admin,"+testBaseDN, "secret"); err != nil {
		t.Fatalf("valid bind failed: %v", err)
	}
}

// TestBindWrongPasswordRejected: a non-empty but wrong password is rejected.
func TestBindWrongPasswordRejected(t *testing.T) {
	repo := memory.New()
	repo.Seed(users.User{Username: "admin", Password: "secret"})
	addr := startServer(t, repo)

	if err := dial(t, addr).Bind("uid=admin,"+testBaseDN, "wrong"); err == nil {
		t.Fatal("bind with wrong password succeeded, want rejection")
	}
}

// TestBindEmailAsUID: with EmailAsUID the bind DN carries the full email, which
// the server maps back to the mailbox local part before authenticating.
func TestBindEmailAsUID(t *testing.T) {
	repo := memory.New()
	repo.Seed(users.User{Username: "johndoe", Email: "johndoe@icewarp.local", Password: "secret"})
	addr := startServerSchema(t, repo, Schema{BaseUserDN: testBaseDN, Domain: "icewarp.local", EmailAsUID: true})

	if err := dial(t, addr).Bind("uid=johndoe@icewarp.local,"+testBaseDN, "secret"); err != nil {
		t.Fatalf("email-as-uid bind failed: %v", err)
	}
}

// TestModifyCNUpdatesFileas proves a cn (display name) modify is mapped to the
// user's Fileas and persisted — so if IceWarp stays unchanged, the bridge did
// not receive a changed cn value.
func TestModifyCNUpdatesFileas(t *testing.T) {
	repo := memory.New()
	repo.Seed(users.User{Username: "johndoe", Email: "johndoe@icewarp.local", Fileas: "John Doe", Password: "secret"})
	addr := startServerSchema(t, repo, Schema{
		BaseUserDN: testBaseDN, WriteBindDN: "uid=johndoe," + testBaseDN,
	})

	conn := dial(t, addr)
	if err := conn.Bind("uid=johndoe,"+testBaseDN, "secret"); err != nil {
		t.Fatalf("bind: %v", err)
	}

	req := ldap.NewModifyRequest("uid=johndoe,"+testBaseDN, nil)
	req.Replace("cn", []string{"Johnny D"})
	if err := conn.Modify(req); err != nil {
		t.Fatalf("modify cn: %v", err)
	}

	u, err := repo.Get(context.Background(), "johndoe")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if u.Fileas != "Johnny D" {
		t.Fatalf("cn change not persisted: Fileas=%q, want %q", u.Fileas, "Johnny D")
	}
}

func TestWriteAuthorization(t *testing.T) {
	tests := []struct {
		name        string
		writeBindDN string
		bindUser    string
		wantAllowed bool
	}{
		{name: "disabled", bindUser: "admin"},
		{name: "enabled non-writer", writeBindDN: "uid=admin," + testBaseDN, bindUser: "alice"},
		{name: "enabled writer", writeBindDN: "uid=admin," + testBaseDN, bindUser: "admin", wantAllowed: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := memory.New()
			repo.Seed(users.User{Username: "admin", Password: "secret"})
			repo.Seed(users.User{Username: "alice", Password: "secret"})
			repo.Seed(users.User{Username: "victim", Fileas: "Original", Password: "secret"})
			addr := startServerSchema(t, repo, Schema{
				BaseUserDN: testBaseDN, WriteBindDN: tt.writeBindDN,
			})
			conn := dial(t, addr)
			if err := conn.Bind("uid="+tt.bindUser+","+testBaseDN, "secret"); err != nil {
				t.Fatal(err)
			}
			add := ldap.NewAddRequest("uid=newuser,"+testBaseDN, nil)
			add.Attribute("cn", []string{"New User"})
			modify := ldap.NewModifyRequest("uid=victim,"+testBaseDN, nil)
			modify.Replace("cn", []string{"Changed"})
			operations := []struct {
				name string
				run  func() error
			}{
				{"add", func() error { return conn.Add(add) }},
				{"modify", func() error { return conn.Modify(modify) }},
				{"delete", func() error { return conn.Del(ldap.NewDelRequest("uid=victim,"+testBaseDN, nil)) }},
			}
			for _, op := range operations {
				err := op.run()
				if tt.wantAllowed && err != nil {
					t.Errorf("%s denied: %v", op.name, err)
				} else if !tt.wantAllowed && !ldap.IsErrorWithCode(err, ldap.LDAPResultInsufficientAccessRights) {
					t.Errorf("%s error = %v, want insufficient access", op.name, err)
				}
			}
			if !tt.wantAllowed {
				victim, err := repo.Get(context.Background(), "victim")
				if err != nil || victim.Fileas != "Original" {
					t.Errorf("denied operations changed victim: %+v, %v", victim, err)
				}
				if _, err := repo.Get(context.Background(), "newuser"); !errors.Is(err, users.ErrNotFound) {
					t.Errorf("denied add created a user: %v", err)
				}
			}
		})
	}
}

func TestWriteConfigurationRequiresValidBindDN(t *testing.T) {
	for _, dn := range []string{" ", "uid=admin,ou=other,dc=icewarp,dc=local", "cn=admin," + testBaseDN} {
		_, err := New(memory.New(), Schema{BaseUserDN: testBaseDN, WriteBindDN: dn}, nil)
		if err == nil {
			t.Errorf("accepted invalid write bind DN %q", dn)
		}
	}
}

func TestRebindClearsAuthorization(t *testing.T) {
	for _, tc := range []struct {
		name   string
		rebind func(*ldap.Conn) error
	}{
		{"failed", func(c *ldap.Conn) error { return c.Bind("uid=admin,"+testBaseDN, "wrong") }},
		{"anonymous", func(c *ldap.Conn) error { return emptyPasswordBind(c, "") }},
		{"empty password", func(c *ldap.Conn) error { return emptyPasswordBind(c, "uid=admin,"+testBaseDN) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := memory.New()
			repo.Seed(users.User{Username: "admin", Password: "secret"})
			addr := startServerSchema(t, repo, Schema{
				BaseUserDN: testBaseDN, WriteBindDN: "uid=admin," + testBaseDN,
			})
			conn := dial(t, addr)
			if err := conn.Bind("uid=admin,"+testBaseDN, "secret"); err != nil {
				t.Fatal(err)
			}
			err := tc.rebind(conn)
			if (tc.name == "anonymous") != (err == nil) {
				t.Fatalf("rebind error: %v", err)
			}
			req := ldap.NewModifyRequest("uid=admin,"+testBaseDN, nil)
			req.Replace("cn", []string{"Changed"})
			if err := conn.Modify(req); !ldap.IsErrorWithCode(err, ldap.LDAPResultInsufficientAccessRights) {
				t.Errorf("modify after rebind: %v", err)
			}
			_, err = conn.Search(&ldap.SearchRequest{BaseDN: testBaseDN, Scope: ldap.ScopeWholeSubtree, Filter: "(uid=admin)"})
			if !ldap.IsErrorWithCode(err, ldap.LDAPResultInsufficientAccessRights) {
				t.Errorf("search after rebind: %v", err)
			}
		})
	}
}

func TestRebindAsAnotherUserRemovesWriteAccess(t *testing.T) {
	repo := memory.New()
	repo.Seed(users.User{Username: "admin", Password: "secret"})
	repo.Seed(users.User{Username: "alice", Password: "secret"})
	addr := startServerSchema(t, repo, Schema{
		BaseUserDN: testBaseDN, WriteBindDN: "uid=admin," + testBaseDN,
	})
	conn := dial(t, addr)
	if err := conn.Bind("uid=admin,"+testBaseDN, "secret"); err != nil {
		t.Fatal(err)
	}
	if err := conn.Bind("uid=alice,"+testBaseDN, "secret"); err != nil {
		t.Fatal(err)
	}
	req := ldap.NewModifyRequest("uid=admin,"+testBaseDN, nil)
	req.Replace("userPassword", []string{"new-password"})
	if err := conn.Modify(req); !ldap.IsErrorWithCode(err, ldap.LDAPResultInsufficientAccessRights) {
		t.Fatalf("password change after rebind: %v", err)
	}
	if err := repo.Authenticate(context.Background(), "admin", "secret"); err != nil {
		t.Fatalf("denied password change altered credentials: %v", err)
	}
}

func TestOverlappingBindsCannotRestoreOldIdentity(t *testing.T) {
	s := &Server{auth: make(map[int]bindState)}
	if !s.beginBind(1, 1) || !s.beginBind(1, 2) {
		t.Fatal("could not start binds")
	}
	if s.completeBind(1, 1, "admin") || s.isAuthed(1) {
		t.Fatal("older bind restored authentication")
	}
	if !s.completeBind(1, 2, "alice") || s.beginBind(1, 1) {
		t.Fatal("out-of-order bind replaced newer authentication")
	}
}

// flakyRepo simulates an IceWarp outage behind an up bridge: bind/read fail with
// a non-NotFound backend error. Embedding the interface leaves group methods nil
// (the tests below don't enable the group subtree).
type flakyRepo struct {
	users.Repository
	authErr   error
	getErr    error
	listUsers []users.User
}

func (f *flakyRepo) Authenticate(_ context.Context, _, password string) error {
	if f.authErr != nil {
		return f.authErr
	}
	if password != "secret" {
		return users.ErrInvalidCredentials
	}
	return nil
}

func (f *flakyRepo) List(_ context.Context, _ users.Query) ([]users.User, error) {
	return f.listUsers, nil
}

func (f *flakyRepo) Get(_ context.Context, _ string) (users.User, error) {
	return users.User{}, f.getErr
}

// TestBindBackendUnavailable: a backend outage must surface as Unavailable, not
// InvalidCredentials — otherwise Keycloak counts a failed login and can
// brute-force-lock the account.
func TestBindBackendUnavailable(t *testing.T) {
	repo := &flakyRepo{authErr: errors.New("dial tcp: connection refused")}
	addr := startServer(t, repo)

	err := dial(t, addr).Bind("uid=johndoe,"+testBaseDN, "anything")
	if err == nil {
		t.Fatal("expected bind to fail when the backend is unavailable")
	}
	if !ldap.IsErrorWithCode(err, ldap.LDAPResultUnavailable) {
		t.Fatalf("got %v, want Unavailable (52), not InvalidCredentials", err)
	}
}

// TestSearchBackendErrorFailsNotEmpty: when enrichment hits a backend outage the
// search must fail, not return an empty result — an empty result reads to
// Keycloak as "user deleted" and gets the account removed/disabled.
func TestSearchBackendErrorFailsNotEmpty(t *testing.T) {
	repo := &flakyRepo{
		listUsers: []users.User{{Username: "johndoe", Email: "johndoe@icewarp.local"}},
		getErr:    errors.New("dial tcp: connection refused"),
	}
	addr := startServer(t, repo)

	conn := dial(t, addr)
	if err := conn.Bind("uid=johndoe,"+testBaseDN, "secret"); err != nil {
		t.Fatalf("bind: %v", err)
	}
	_, err := conn.Search(&ldap.SearchRequest{
		BaseDN: testBaseDN, Scope: ldap.ScopeWholeSubtree, Filter: "(uid=johndoe)",
	})
	if err == nil {
		t.Fatal("expected search to fail on backend outage, got success (Keycloak would treat the user as deleted)")
	}
	if !ldap.IsErrorWithCode(err, ldap.LDAPResultOperationsError) {
		t.Fatalf("got %v, want OperationsError", err)
	}
}

// TestSearchWithoutBindRejected: by default a search on a connection that never
// bound (or only did an anonymous bind) is rejected.
func TestSearchWithoutBindRejected(t *testing.T) {
	repo := memory.New()
	repo.Seed(users.User{Username: "johndoe", Email: "johndoe@icewarp.local"})
	addr := startServer(t, repo)

	_, err := dial(t, addr).Search(&ldap.SearchRequest{
		BaseDN: testBaseDN, Scope: ldap.ScopeWholeSubtree, Filter: "(uid=johndoe)",
	})
	if err == nil {
		t.Fatal("search without bind succeeded, want rejection")
	}
	if !ldap.IsErrorWithCode(err, ldap.LDAPResultInsufficientAccessRights) {
		t.Fatalf("got %v, want InsufficientAccessRights", err)
	}
}

// TestSearchAllowAnonymousReads: with AllowAnonymousReads set, a search
// succeeds without any prior bind.
func TestSearchAllowAnonymousReads(t *testing.T) {
	repo := memory.New()
	repo.Seed(users.User{Username: "johndoe", Email: "johndoe@icewarp.local"})
	addr := startServerSchema(t, repo, Schema{BaseUserDN: testBaseDN, AllowAnonymousReads: true})

	res, err := dial(t, addr).Search(&ldap.SearchRequest{
		BaseDN: testBaseDN, Scope: ldap.ScopeWholeSubtree, Filter: "(uid=johndoe)",
	})
	if err != nil {
		t.Fatalf("search without bind failed: %v", err)
	}
	if len(res.Entries) != 1 {
		t.Fatalf("got %d entries, want 1", len(res.Entries))
	}
}

// TestRootDSENamingContexts: interactive LDAP clients (Apache Directory Studio,
// JXplorer, etc.) read namingContexts off the Root DSE to discover a search
// base and refuse to browse without one.
func TestRootDSENamingContexts(t *testing.T) {
	repo := memory.New()
	addr := startServerSchema(t, repo, groupSchema())

	res, err := dial(t, addr).Search(ldap.NewSearchRequest(
		"", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)", []string{"namingContexts"}, nil,
	))
	if err != nil {
		t.Fatalf("root DSE search: %v", err)
	}
	if len(res.Entries) != 1 {
		t.Fatalf("got %d entries, want 1", len(res.Entries))
	}
	contexts := res.Entries[0].GetAttributeValues("namingContexts")
	if !contains(contexts, testBaseDN) || !contains(contexts, testGroupBaseDN) {
		t.Fatalf("namingContexts = %v, want %v and %v", contexts, testBaseDN, testGroupBaseDN)
	}
}

const testGroupBaseDN = "ou=groups,dc=icewarp,dc=local"
const testOrgDN = "dc=icewarp,dc=local" // shared parent of testBaseDN/testGroupBaseDN

// groupSchema enables both subtrees for the wire group tests.
func groupSchema() Schema {
	return Schema{BaseUserDN: testBaseDN, Domain: "icewarp.local", GroupBaseDN: testGroupBaseDN}
}

// TestSearchContainersFromOrgDN: a one-level search at the containers' shared
// parent DN lists "ou=people"/"ou=groups" as organizationalUnit entries, not
// the users/groups beneath them.
func TestSearchContainersFromOrgDN(t *testing.T) {
	repo := memory.New()
	repo.Seed(users.User{Username: "johndoe", Email: "johndoe@icewarp.local", Password: "secret"})
	repo.SeedGroup("group1")
	addr := startServerSchema(t, repo, groupSchema())

	conn := dial(t, addr)
	if err := conn.Bind("uid=johndoe,"+testBaseDN, "secret"); err != nil {
		t.Fatalf("bind: %v", err)
	}
	res, err := conn.Search(&ldap.SearchRequest{
		BaseDN: testOrgDN, Scope: ldap.ScopeSingleLevel, Filter: "(objectClass=*)",
	})
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if len(res.Entries) != 2 {
		t.Fatalf("got %d entries, want 2 (ou=people, ou=groups): %v", len(res.Entries), res.Entries)
	}
	dns := []string{res.Entries[0].DN, res.Entries[1].DN}
	if !contains(dns, testBaseDN) || !contains(dns, testGroupBaseDN) {
		t.Fatalf("entry DNs = %v, want %v and %v", dns, testBaseDN, testGroupBaseDN)
	}
	for _, e := range res.Entries {
		if oc := e.GetAttributeValues("objectclass"); !contains(oc, "organizationalUnit") {
			t.Errorf("entry %s objectClass = %v, want organizationalUnit", e.DN, oc)
		}
	}
}

// TestSearchContainersFromEmptyBaseDN: an empty base DN is treated the same as
// the containers' shared parent for browsing.
func TestSearchContainersFromEmptyBaseDN(t *testing.T) {
	repo := memory.New()
	repo.Seed(users.User{Username: "johndoe", Email: "johndoe@icewarp.local", Password: "secret"})
	addr := startServerSchema(t, repo, groupSchema())

	conn := dial(t, addr)
	if err := conn.Bind("uid=johndoe,"+testBaseDN, "secret"); err != nil {
		t.Fatalf("bind: %v", err)
	}
	res, err := conn.Search(&ldap.SearchRequest{
		BaseDN: "", Scope: ldap.ScopeSingleLevel, Filter: "(objectClass=*)",
	})
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if len(res.Entries) != 2 {
		t.Fatalf("got %d entries, want 2 (ou=people, ou=groups): %v", len(res.Entries), res.Entries)
	}
}

// TestSearchContainerSelfEntry: a base-scoped lookup of a container's own DN
// returns its synthetic organizationalUnit entry.
func TestSearchContainerSelfEntry(t *testing.T) {
	repo := memory.New()
	repo.Seed(users.User{Username: "johndoe", Email: "johndoe@icewarp.local", Password: "secret"})
	addr := startServerSchema(t, repo, groupSchema())

	conn := dial(t, addr)
	if err := conn.Bind("uid=johndoe,"+testBaseDN, "secret"); err != nil {
		t.Fatalf("bind: %v", err)
	}
	res, err := conn.Search(&ldap.SearchRequest{
		BaseDN: testBaseDN, Scope: ldap.ScopeBaseObject, Filter: "(objectClass=*)",
	})
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if len(res.Entries) != 1 || res.Entries[0].DN != testBaseDN {
		t.Fatalf("got %v, want a single entry for %s", res.Entries, testBaseDN)
	}
}

// TestSearchContainersSubtreeIncludesUsers: a subtree search from the org DN
// returns both the container entries and the real entries beneath them.
func TestSearchContainersSubtreeIncludesUsers(t *testing.T) {
	repo := memory.New()
	repo.Seed(users.User{Username: "johndoe", Email: "johndoe@icewarp.local", Password: "secret"})
	addr := startServerSchema(t, repo, groupSchema())

	conn := dial(t, addr)
	if err := conn.Bind("uid=johndoe,"+testBaseDN, "secret"); err != nil {
		t.Fatalf("bind: %v", err)
	}
	res, err := conn.Search(&ldap.SearchRequest{
		BaseDN: testOrgDN, Scope: ldap.ScopeWholeSubtree, Filter: "(uid=johndoe)",
	})
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if len(res.Entries) != 1 || res.Entries[0].DN != "uid=johndoe,"+testBaseDN {
		t.Fatalf("got %v, want the single user entry", res.Entries)
	}
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

// TestSearchServesGroupEntries: a subtree search under the groups base returns
// group entries with objectClass groupOfNames and member DNs.
func TestSearchServesGroupEntries(t *testing.T) {
	repo := memory.New()
	repo.Seed(users.User{Username: "johndoe", Email: "johndoe@icewarp.local", Password: "secret"})
	repo.Seed(users.User{Username: "jane", Email: "jane@icewarp.local"})
	repo.SeedGroupDescription("group1", "Group One", "johndoe", "jane")
	addr := startServerSchema(t, repo, groupSchema())

	conn := dial(t, addr)
	if err := conn.Bind("uid=johndoe,"+testBaseDN, "secret"); err != nil {
		t.Fatalf("bind: %v", err)
	}
	res, err := conn.Search(&ldap.SearchRequest{
		BaseDN: testGroupBaseDN,
		Scope:  ldap.ScopeWholeSubtree,
		Filter: "(objectClass=groupOfNames)",
	})
	if err != nil {
		t.Fatalf("group search: %v", err)
	}
	if len(res.Entries) != 1 {
		t.Fatalf("got %d group entries, want 1", len(res.Entries))
	}
	e := res.Entries[0]
	if e.DN != "cn=group1,"+testGroupBaseDN {
		t.Errorf("group DN: %q", e.DN)
	}
	if got := e.GetAttributeValue("cn"); got != "Group One" {
		t.Errorf("group cn: got %q, want %q", got, "Group One")
	}
	if got := e.GetAttributeValue("uid"); got != "group1" {
		t.Errorf("group uid: got %q, want %q", got, "group1")
	}
	if got := e.GetAttributeValue("description"); got != "Group One" {
		t.Errorf("group description: got %q, want %q", got, "Group One")
	}
	if got := e.GetAttributeValue("displayname"); got != "Group One" {
		t.Errorf("group displayName: got %q, want %q", got, "Group One")
	}
	members := e.GetAttributeValues("member")
	if len(members) != 2 || members[0] != "uid=johndoe,"+testBaseDN || members[1] != "uid=jane,"+testBaseDN {
		t.Errorf("member DNs: %v", members)
	}
}

func TestSearchGroupsByDisplayName(t *testing.T) {
	repo := memory.New()
	repo.Seed(users.User{Username: "johndoe", Password: "secret", Groups: []string{"group1"}})
	repo.SeedGroupDescription("group1", "Group One", "johndoe")
	repo.SeedGroupDescription("group2", "Group Two", "jane")
	addr := startServerSchema(t, repo, groupSchema())

	conn := dial(t, addr)
	if err := conn.Bind("uid=johndoe,"+testBaseDN, "secret"); err != nil {
		t.Fatalf("bind: %v", err)
	}
	for _, tc := range []struct {
		name   string
		base   string
		scope  int
		filter string
	}{
		{"subtree", testGroupBaseDN, ldap.ScopeWholeSubtree, "(cn=Group One)"},
		{"base object", "cn=group1," + testGroupBaseDN, ldap.ScopeBaseObject, "(cn=Group One)"},
		{"membership", testGroupBaseDN, ldap.ScopeWholeSubtree, "(&(cn=Group One)(member=uid=johndoe," + testBaseDN + "))"},
		{"uid", testGroupBaseDN, ldap.ScopeWholeSubtree, "(uid=group1)"},
		{"uid base object", "cn=group1," + testGroupBaseDN, ldap.ScopeBaseObject, "(uid=group1)"},
		{"displayName subtree", testGroupBaseDN, ldap.ScopeWholeSubtree, "(displayName=Group One)"},
		{"displayName base object", "cn=group1," + testGroupBaseDN, ldap.ScopeBaseObject, "(displayName=Group One)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := conn.Search(&ldap.SearchRequest{
				BaseDN: tc.base, Scope: tc.scope, Filter: tc.filter,
			})
			if err != nil {
				t.Fatalf("group search: %v", err)
			}
			if len(res.Entries) != 1 {
				t.Fatalf("got %d entries, want 1", len(res.Entries))
			}
			e := res.Entries[0]
			if e.DN != "cn=group1,"+testGroupBaseDN || e.GetAttributeValue("cn") != "Group One" {
				t.Errorf("group identity: DN=%q cn=%q", e.DN, e.GetAttributeValue("cn"))
			}
			if got := e.GetAttributeValue("uid"); got != "group1" {
				t.Errorf("group uid: got %q, want %q", got, "group1")
			}
			if got := e.GetAttributeValue("displayname"); got != "Group One" {
				t.Errorf("group displayName: got %q, want %q", got, "Group One")
			}
		})
	}
	res, err := conn.Search(&ldap.SearchRequest{
		BaseDN: testBaseDN, Scope: ldap.ScopeWholeSubtree,
		Filter: "(memberOf=cn=group1," + testGroupBaseDN + ")",
	})
	if err != nil {
		t.Fatalf("membership search: %v", err)
	}
	if len(res.Entries) != 1 {
		t.Fatalf("got %d members, want 1", len(res.Entries))
	}
	if got := res.Entries[0].GetAttributeValue("memberof"); got != "cn=group1,"+testGroupBaseDN {
		t.Errorf("memberOf changed with display name: %q", got)
	}
}

// TestSearchUserHasMemberOf: a user entry carries memberOf with group DNs.
func TestSearchUserHasMemberOf(t *testing.T) {
	repo := memory.New()
	repo.Seed(users.User{Username: "johndoe", Email: "johndoe@icewarp.local", Password: "secret", Groups: []string{"group1"}})
	addr := startServerSchema(t, repo, groupSchema())

	conn := dial(t, addr)
	if err := conn.Bind("uid=johndoe,"+testBaseDN, "secret"); err != nil {
		t.Fatalf("bind: %v", err)
	}
	res, err := conn.Search(&ldap.SearchRequest{
		BaseDN: testBaseDN, Scope: ldap.ScopeWholeSubtree, Filter: "(uid=johndoe)",
	})
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if len(res.Entries) != 1 {
		t.Fatalf("got %d entries, want 1", len(res.Entries))
	}
	// Server emits lower-cased keys; go-ldap matches exactly.
	if mo := res.Entries[0].GetAttributeValues("memberof"); len(mo) != 1 || mo[0] != "cn=group1,"+testGroupBaseDN {
		t.Fatalf("memberOf: got %v, want [cn=group1,%s]", mo, testGroupBaseDN)
	}
}

// TestSearchUserSubtreeSkipsGroups: a search under the users base must not
// return group entries (and must not enumerate them).
func TestSearchUserSubtreeSkipsGroups(t *testing.T) {
	repo := memory.New()
	repo.Seed(users.User{Username: "johndoe", Email: "johndoe@icewarp.local", Password: "secret"})
	repo.SeedGroup("group1", "johndoe")
	addr := startServerSchema(t, repo, groupSchema())

	conn := dial(t, addr)
	if err := conn.Bind("uid=johndoe,"+testBaseDN, "secret"); err != nil {
		t.Fatalf("bind: %v", err)
	}
	res, err := conn.Search(&ldap.SearchRequest{
		BaseDN: testBaseDN, Scope: ldap.ScopeWholeSubtree, Filter: "(objectClass=*)",
	})
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	for _, e := range res.Entries {
		if e.DN == "cn=group1,"+testGroupBaseDN {
			t.Fatal("user-subtree search returned a group entry")
		}
	}
}

// TestSearchUsersByMemberOf: browsing a group's members (Keycloak's
// GET_GROUPS_FROM_USER_MEMBEROF_ATTRIBUTE strategy) searches users by memberOf.
// memberOf is resolved only during enrichment, so the prefilter must not exclude
// users that lack it in the cheap List form — otherwise the group reads as empty.
func TestSearchUsersByMemberOf(t *testing.T) {
	repo := memory.New()
	repo.Seed(users.User{Username: "johndoe", Email: "johndoe@icewarp.local", Password: "secret", Groups: []string{"group1"}})
	repo.Seed(users.User{Username: "jane", Email: "jane@icewarp.local"})
	repo.SeedGroup("group1", "johndoe")
	addr := startServerSchema(t, repo, groupSchema())

	conn := dial(t, addr)
	if err := conn.Bind("uid=johndoe,"+testBaseDN, "secret"); err != nil {
		t.Fatalf("bind: %v", err)
	}
	res, err := conn.Search(&ldap.SearchRequest{
		BaseDN: testBaseDN,
		Scope:  ldap.ScopeWholeSubtree,
		Filter: "(&(memberOf=cn=group1," + testGroupBaseDN + ")(objectClass=inetOrgPerson))",
	})
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if len(res.Entries) != 1 || res.Entries[0].GetAttributeValue("uid") != "johndoe" {
		t.Fatalf("memberOf search returned %d entries, want just johndoe", len(res.Entries))
	}
}

func TestMailingListMemberOf(t *testing.T) {
	for _, cached := range []bool{false, true} {
		for _, enabled := range []bool{false, true} {
			name := "uncached"
			if cached {
				name = "cached"
			}
			if enabled {
				name += "/enabled"
			} else {
				name += "/disabled"
			}
			t.Run(name, func(t *testing.T) {
				backing := memory.New()
				backing.Seed(users.User{Username: "johndoe", Password: "secret", Groups: []string{"group1"}})
				backing.Seed(users.User{Username: "jane", Groups: []string{"ANNOUNCE"}})
				backing.Seed(users.User{Username: "outsider"})
				backing.SeedGroup("group1", "johndoe")
				backing.SeedMailingList("announce", "Announcements", "JOHNDOE", "johndoe", "jane")
				var repo users.Repository = backing
				if cached {
					repo = cache.New(backing, time.Hour, nil)
				}
				schema := groupSchema()
				schema.IncludeMailingLists = enabled
				addr := startServerSchema(t, repo, schema)
				conn := dial(t, addr)
				if err := conn.Bind("uid=johndoe,"+testBaseDN, "secret"); err != nil {
					t.Fatalf("bind: %v", err)
				}
				for _, tc := range []struct {
					base   string
					scope  int
					filter string
				}{
					{testBaseDN, ldap.ScopeWholeSubtree, "(uid=johndoe)"},
					{"uid=johndoe," + testBaseDN, ldap.ScopeBaseObject, "(objectClass=*)"},
				} {
					res, err := conn.Search(&ldap.SearchRequest{
						BaseDN: tc.base, Scope: tc.scope, Filter: tc.filter,
					})
					if err != nil || len(res.Entries) != 1 {
						t.Fatalf("user search: result=%v err=%v", res, err)
					}
					got := res.Entries[0].GetAttributeValues("memberof")
					wantCount := 1
					if enabled {
						wantCount = 2
					}
					if len(got) != wantCount || !contains(got, "cn=group1,"+testGroupBaseDN) {
						t.Fatalf("memberOf: %v, want %d memberships including group1", got, wantCount)
					}
					if enabled && !contains(got, "cn=announce,"+testGroupBaseDN) {
						t.Fatalf("mailing-list membership missing: %v", got)
					}
				}
				if enabled {
					for _, filter := range []string{
						"(memberOf=cn=announce," + testGroupBaseDN + ")",
						"(|(memberOf=cn=announce," + testGroupBaseDN + ")(uid=outsider))",
					} {
						res, err := conn.Search(&ldap.SearchRequest{
							BaseDN: testBaseDN, Scope: ldap.ScopeWholeSubtree, Filter: filter,
						})
						if err != nil {
							t.Fatalf("membership search: %v", err)
						}
						wantCount := 2
						if filter[1] == '|' {
							wantCount = 3
						}
						if len(res.Entries) != wantCount {
							t.Fatalf("filter %s returned %d users, want %d", filter, len(res.Entries), wantCount)
						}
						for _, entry := range res.Entries {
							if entry.GetAttributeValue("uid") == "jane" &&
								len(entry.GetAttributeValues("memberof")) != 1 {
								t.Fatalf("duplicate memberships: %v", entry.GetAttributeValues("memberof"))
							}
						}
					}
				}
				u, err := repo.Get(context.Background(), "johndoe")
				if err != nil || len(u.Groups) != 1 || u.Groups[0] != "group1" {
					t.Fatalf("search mutated repository memberships: user=%+v err=%v", u, err)
				}
			})
		}
	}
}

type mailingListReadRepo struct {
	*memory.Repository
	listErr   error
	memberErr error
	listReads int
}

func (r *mailingListReadRepo) ListGroups(ctx context.Context) ([]users.Group, error) {
	r.listReads++
	if r.listErr != nil {
		return nil, r.listErr
	}
	return r.Repository.ListGroups(ctx)
}

func (r *mailingListReadRepo) GroupMembers(ctx context.Context, name string) ([]string, error) {
	if r.memberErr != nil {
		return nil, r.memberErr
	}
	return r.Repository.GroupMembers(ctx, name)
}

func TestMailingListEnrichmentErrors(t *testing.T) {
	outage := errors.New("IceWarp unavailable")
	for _, tc := range []struct {
		name      string
		listErr   error
		memberErr error
	}{
		{"list", outage, nil},
		{"members", nil, outage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := &mailingListReadRepo{Repository: memory.New(), listErr: tc.listErr, memberErr: tc.memberErr}
			repo.Seed(users.User{Username: "alice"})
			repo.SeedMailingList("announce", "Announcements", "alice")
			schema := groupSchema()
			schema.IncludeMailingLists = true
			srv, err := New(repo, schema, nil)
			if err != nil {
				t.Fatalf("new server: %v", err)
			}
			got, err := srv.enrich(context.Background(), []users.User{{Username: "alice"}})
			if !errors.Is(err, outage) || got != nil {
				t.Fatalf("enrich: users=%v err=%v, want failure without partial results", got, err)
			}
		})
	}
}

func TestMailingListsAreEnumeratedOncePerSearch(t *testing.T) {
	repo := &mailingListReadRepo{Repository: memory.New()}
	repo.Seed(users.User{Username: "alice"})
	repo.Seed(users.User{Username: "bob"})
	repo.SeedMailingList("announce", "Announcements", "alice", "bob")
	schema := groupSchema()
	schema.IncludeMailingLists = true
	srv, err := New(repo, schema, nil)
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	got, err := srv.enrich(context.Background(), []users.User{{Username: "alice"}, {Username: "bob"}})
	if err != nil || len(got) != 2 || repo.listReads != 1 {
		t.Fatalf("enrich: users=%v err=%v list reads=%d, want one enumeration", got, err, repo.listReads)
	}
	for _, u := range got {
		if len(u.Groups) != 1 || u.Groups[0] != "announce" {
			t.Errorf("mailing-list memberships for %s: %v", u.Username, u.Groups)
		}
	}
}

// TestSearchGroupsByMember: showing a user's groups (Keycloak's
// LOAD_GROUPS_BY_MEMBER_ATTRIBUTE strategy) searches groups by member. member is
// resolved only during enrichment, so the prefilter must not exclude groups that
// lack it in the cheap ListGroups form — otherwise the user shows no groups.
func TestSearchGroupsByMember(t *testing.T) {
	repo := memory.New()
	repo.Seed(users.User{Username: "johndoe", Email: "johndoe@icewarp.local", Password: "secret"})
	repo.SeedGroup("group1", "johndoe")
	repo.SeedGroup("group2", "jane")
	addr := startServerSchema(t, repo, groupSchema())

	conn := dial(t, addr)
	if err := conn.Bind("uid=johndoe,"+testBaseDN, "secret"); err != nil {
		t.Fatalf("bind: %v", err)
	}
	res, err := conn.Search(&ldap.SearchRequest{
		BaseDN: testGroupBaseDN,
		Scope:  ldap.ScopeWholeSubtree,
		Filter: "(&(member=uid=johndoe," + testBaseDN + ")(objectClass=groupOfNames))",
	})
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if len(res.Entries) != 1 || res.Entries[0].DN != "cn=group1,"+testGroupBaseDN {
		t.Fatalf("member search returned %d entries, want just group1", len(res.Entries))
	}
}

// TestSearchUsersByMemberOfInOrKeepsAllMatches guards the pushdown: when
// memberOf is not a required conjunct (here under an OR), seeding candidates from
// the group's members would drop the other branch's matches. The pushdown must
// decline and fall back to enumeration so every match still surfaces.
func TestSearchUsersByMemberOfInOrKeepsAllMatches(t *testing.T) {
	repo := memory.New()
	repo.Seed(users.User{Username: "carol", Email: "carol@icewarp.local", Password: "secret", Groups: []string{"group1"}})
	repo.Seed(users.User{Username: "bob", Email: "bob@icewarp.local"}) // not in group1
	repo.SeedGroup("group1", "carol")
	addr := startServerSchema(t, repo, groupSchema())

	conn := dial(t, addr)
	if err := conn.Bind("uid=carol,"+testBaseDN, "secret"); err != nil {
		t.Fatalf("bind: %v", err)
	}
	res, err := conn.Search(&ldap.SearchRequest{
		BaseDN: testBaseDN,
		Scope:  ldap.ScopeWholeSubtree,
		Filter: "(|(memberOf=cn=group1," + testGroupBaseDN + ")(mail=bob@icewarp.local))",
	})
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	got := map[string]bool{}
	for _, e := range res.Entries {
		got[e.GetAttributeValue("uid")] = true
	}
	if !got["carol"] || !got["bob"] || len(got) != 2 {
		t.Fatalf("got uids %v, want carol (via memberOf) and bob (via mail)", got)
	}
}

// countingRepo returns a fixed lightweight list and counts per-user Get calls,
// so a test can assert how many entries the search handler enriches.
type countingRepo struct {
	users.Repository // unused methods (Create/Update/…) panic if called
	list             []users.User
	groupMembers     map[string][]string // group name -> member usernames
	gets             int32
}

func (c *countingRepo) Authenticate(_ context.Context, _, password string) error {
	if password != "secret" {
		return users.ErrInvalidCredentials
	}
	return nil
}

func (c *countingRepo) List(_ context.Context, _ users.Query) ([]users.User, error) {
	return c.list, nil
}

func (c *countingRepo) Get(_ context.Context, username string) (users.User, error) {
	atomic.AddInt32(&c.gets, 1)
	for _, u := range c.list {
		if u.Username == username {
			return u, nil
		}
	}
	return users.User{}, users.ErrNotFound
}

func (c *countingRepo) GroupMembers(_ context.Context, name string) ([]string, error) {
	if m, ok := c.groupMembers[name]; ok {
		return m, nil
	}
	return nil, users.ErrNotFound
}

// TestSearchEnrichesOnlyMatches is the call-volume regression: an entryUUID
// search across many users must enrich (Get) only the single match, not the
// whole directory.
func TestSearchEnrichesOnlyMatches(t *testing.T) {
	repo := &countingRepo{}
	for _, name := range []string{"alice", "bob", "carol", "dave", "erin", "frank"} {
		repo.list = append(repo.list, users.User{Username: name, Email: name + "@icewarp.local"})
	}
	addr := startServer(t, repo)

	conn := dial(t, addr)
	if err := conn.Bind("uid=alice,"+testBaseDN, "secret"); err != nil {
		t.Fatalf("bind: %v", err)
	}

	target := stableUUID("carol")
	res, err := conn.Search(&ldap.SearchRequest{
		BaseDN: testBaseDN,
		Scope:  ldap.ScopeWholeSubtree,
		Filter: "(entryUUID=" + target + ")",
	})
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if len(res.Entries) != 1 || res.Entries[0].GetAttributeValue("uid") != "carol" {
		t.Fatalf("search returned %d entries, want just carol", len(res.Entries))
	}
	if got := atomic.LoadInt32(&repo.gets); got != 1 {
		t.Fatalf("enriched %d users for a single-match search, want 1", got)
	}
}

// TestSearchUsersByMemberOfPushesDown is the call-volume regression for the
// membership pushdown: listing a group's members (a memberOf user search) must
// resolve the group's member list and enrich only those, not every user in the
// directory.
func TestSearchUsersByMemberOfPushesDown(t *testing.T) {
	repo := &countingRepo{groupMembers: map[string][]string{"group1": {"carol"}}}
	for _, name := range []string{"alice", "bob", "carol", "dave", "erin", "frank"} {
		u := users.User{Username: name, Email: name + "@icewarp.local"}
		if name == "carol" {
			u.Groups = []string{"group1"}
		}
		repo.list = append(repo.list, u)
	}
	addr := startServerSchema(t, repo, groupSchema())

	conn := dial(t, addr)
	if err := conn.Bind("uid=carol,"+testBaseDN, "secret"); err != nil {
		t.Fatalf("bind: %v", err)
	}
	res, err := conn.Search(&ldap.SearchRequest{
		BaseDN: testBaseDN,
		Scope:  ldap.ScopeWholeSubtree,
		Filter: "(&(memberOf=cn=group1," + testGroupBaseDN + ")(objectClass=inetOrgPerson))",
	})
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if len(res.Entries) != 1 || res.Entries[0].GetAttributeValue("uid") != "carol" {
		t.Fatalf("search returned %d entries, want just carol", len(res.Entries))
	}
	if got := atomic.LoadInt32(&repo.gets); got != 1 {
		t.Fatalf("enriched %d users for a group-member search, want 1 (pushed down to the group's members)", got)
	}
}
