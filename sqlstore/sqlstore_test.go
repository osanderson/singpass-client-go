package sqlstore

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	singpass "github.com/osanderson/singpass-client-go"
	"github.com/osanderson/singpass-client-go/myinfo"
	"github.com/osanderson/singpass-client-go/singpasstest"

	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/storagetest"
	_ "modernc.org/sqlite" // registers the "sqlite" driver the tests open
)

// newStore opens a fresh SQLite database file (so several connections share
// it, as they would a real database) and creates the tables.
func newStore(t *testing.T, cfg Config) *Store {
	t.Helper()
	dsn := "file:" + filepath.Join(t.TempDir(), "sessions.db") + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	cfg.Dialect = SQLite
	s := New(db, cfg)
	if err := s.CreateTables(context.Background()); err != nil {
		t.Fatalf("CreateTables: %v", err)
	}
	return s
}

// TestSessionsContract runs FAPIgo's own SessionStore contract suite:
// round trip, single-use consume, and one winner among concurrent consumes.
func TestSessionsContract(t *testing.T) {
	storagetest.TestSessionStoreContract(t, func() storage.SessionStore { return newStore(t, Config{}).Sessions() })
}

func TestSessionsDeclareProductionCapabilities(t *testing.T) {
	sa, ok := newStore(t, Config{}).Sessions().(singpass.StoreAssurance)
	if !ok {
		t.Fatal("Sessions() does not implement StoreAssurance")
	}
	if c := sa.Capabilities(); !c.Durable || !c.AtomicConsume {
		t.Errorf("capabilities = %+v, want durable and atomic", c)
	}
}

func TestConsumeStaleIsLoginExpired(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	s := newStore(t, Config{Now: func() time.Time { return now }})
	sessions := s.Sessions()
	for _, st := range []string{"used", "stale"} {
		if err := sessions.Create(ctx, storage.NewSession{State: st, Record: json.RawMessage(`{"v":1}`), ExpiresAt: now.Add(5 * time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := sessions.Consume(ctx, storage.SessionConsumption{State: "used"}); err != nil {
		t.Fatalf("first consume: %v", err)
	}
	now = now.Add(6 * time.Minute)
	for _, st := range []string{"never-issued", "used", "stale"} {
		if _, err := sessions.Consume(ctx, storage.SessionConsumption{State: st}); !errors.Is(err, singpass.ErrLoginExpired) {
			t.Errorf("Consume(%q) = %v, want ErrLoginExpired", st, err)
		}
	}
}

// A database from before the session record still has the old protocol
// sessions table: CreateTables adds the new one beside it, logins use the new
// one, and the old one is left alone, to be dropped.
func TestCreateTablesBesideTheOldSessionsTable(t *testing.T) {
	ctx := context.Background()
	dsn := "file:" + filepath.Join(t.TempDir(), "sessions.db")
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.ExecContext(ctx, `CREATE TABLE singpass_auth_sessions (state VARCHAR(255) NOT NULL PRIMARY KEY,
		nonce VARCHAR(255) NOT NULL, pkce_verifier VARCHAR(255) NOT NULL, expected_issuer VARCHAR(2048) NOT NULL,
		expected_redirect_uri VARCHAR(2048) NOT NULL, expected_response_mode VARCHAR(64) NOT NULL, expires_at BIGINT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	s := New(db, Config{Dialect: SQLite})
	if err := s.CreateTables(ctx); err != nil {
		t.Fatalf("CreateTables: %v", err)
	}
	record := json.RawMessage(`{"v":1,"nonce":"n"}`)
	if err := s.Sessions().Create(ctx, storage.NewSession{State: "st", Record: record, ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
		t.Fatalf("Create: %v", err)
	}
	got, err := s.Sessions().Consume(ctx, storage.SessionConsumption{State: "st"})
	if err != nil || string(got.Record) != string(record) {
		t.Fatalf("Consume = %s, %v", got.Record, err)
	}
	var old int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM singpass_auth_sessions`).Scan(&old); err != nil || old != 0 {
		t.Errorf("old table: %d rows, %v", old, err)
	}
}

func TestLoginSessionsRoundTripIdentity(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	s := newStore(t, Config{Now: func() time.Time { return now }})
	ls := s.LoginSessions()

	want := &singpass.Identity{
		App: "mi", Subject: "a9865837", Scope: "openid name",
		Claims: map[string]any{"acr": "urn:singpass:authentication:loa:2", "amr": []any{"pwd"}},
		Myinfo: myinfo.Parse(map[string]any{"person_info": map[string]any{
			"name": map[string]any{"value": "TAN XIAO HUI", "source": "1"},
		}}),
		IDTokenIssuedAt: now, IDTokenExpiry: now.Add(10 * time.Minute),
	}
	sid, err := ls.Create(ctx, want, time.Hour)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	got, ok, err := ls.Get(ctx, sid)
	if err != nil || !ok {
		t.Fatalf("Get = %v, %v", ok, err)
	}
	if got.Subject != want.Subject || got.AssuranceLevel() != "2" || !got.IDTokenExpiry.Equal(want.IDTokenExpiry) {
		t.Errorf("identity = %+v", got)
	}
	if name := got.Myinfo.Person.Field("name").String(); name != "TAN XIAO HUI" {
		t.Errorf("Myinfo name after storage = %q", name)
	}

	now = now.Add(2 * time.Hour)
	if _, ok, err := ls.Get(ctx, sid); ok || err != nil {
		t.Errorf("expired session: ok=%v err=%v, want not found", ok, err)
	}
	if n, err := s.DeleteExpired(ctx); err != nil || n != 1 {
		t.Errorf("DeleteExpired = %d, %v; want 1", n, err)
	}
	if err := ls.Delete(ctx, "absent"); err != nil {
		t.Errorf("deleting an absent session: %v", err)
	}
}

func TestPostgresPlaceholders(t *testing.T) {
	s := New(nil, Config{Dialect: Postgres})
	if got := s.q("SELECT a FROM t WHERE x = ? AND y > ?"); got != "SELECT a FROM t WHERE x = $1 AND y > $2" {
		t.Errorf("q = %q", got)
	}
}

func TestInvalidPrefixPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("no panic for a prefix containing SQL")
		}
	}()
	New(nil, Config{TablePrefix: "x; DROP TABLE users; --"})
}

// TestFullLoginThroughStore runs a real Myinfo login against singpasstest with
// this store holding the protocol session, then keeps the identity in a login
// session and reads it back.
func TestFullLoginThroughStore(t *testing.T) {
	ctx := context.Background()
	store := newStore(t, Config{})
	srv, err := singpasstest.NewServer(singpasstest.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })

	sig, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	enc, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	const redirect = "https://rp.example/mi/callback"
	if err := srv.RegisterClient(singpasstest.Client{
		ID: "mi", App: singpasstest.Myinfo, RedirectURIs: []string{redirect}, Scopes: []string{"name"},
		SigningKey: &sig.PublicKey, SigningKID: "s", EncryptionKey: &enc.PublicKey, EncryptionKID: "e",
	}); err != nil {
		t.Fatal(err)
	}
	c, err := singpass.NewMyinfo(ctx, singpass.MyinfoOptions{
		Issuer: srv.Issuer(), ClientID: "mi", RedirectURI: redirect, Scopes: []string{"openid", "name"},
		SigningKey: sig, SigningKID: "s", EncryptionKey: enc, EncryptionKID: "e",
	}, singpass.Dependencies{Sessions: store.Sessions(), AllowLoopbackHTTP: true})
	if err != nil {
		t.Fatalf("NewMyinfo: %v", err)
	}

	redirectURL, state, err := c.BeginLogin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	callback, err := srv.Authorize(ctx, redirectURL)
	if err != nil {
		t.Fatal(err)
	}
	id, err := c.Complete(ctx, callback, state)
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	// Replaying the callback finds the session already consumed.
	if _, err := c.Complete(ctx, callback, state); !errors.Is(err, singpass.ErrLoginExpired) {
		t.Errorf("replayed callback: %v, want ErrLoginExpired", err)
	}

	sid, err := store.LoginSessions().Create(ctx, id, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	back, ok, err := store.LoginSessions().Get(ctx, sid)
	if err != nil || !ok {
		t.Fatalf("Get: %v %v", ok, err)
	}
	if got := back.Myinfo.Person.Field("name").String(); got != "TAN XIAO HUI" {
		t.Errorf("stored identity name = %q", got)
	}
}

// The table holds only a hash of each session id: a copy of it doesn't give
// anyone a session id they could present, and Delete still finds the row.
func TestLoginSessionsStoreHashedIDs(t *testing.T) {
	ctx := context.Background()
	s := newStore(t, Config{})
	ls := s.LoginSessions()
	sid, err := ls.Create(ctx, &singpass.Identity{Subject: "a9865837"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := s.db.QueryRowContext(ctx, `SELECT sid FROM singpass_login_sessions`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored == sid || stored != sidHash(sid) {
		t.Errorf("stored key = %q, want the SHA-256 of the session id", stored)
	}
	if _, ok, _ := ls.Get(ctx, stored); ok {
		t.Error("the stored key works as a session id")
	}
	if err := ls.Delete(ctx, sid); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := ls.Get(ctx, sid); ok {
		t.Error("session still there after Delete")
	}
}

// MySQL and SQLite keep ? placeholders.
func TestQuestionMarkPlaceholders(t *testing.T) {
	for _, d := range []Dialect{MySQL, SQLite} {
		if got := New(nil, Config{Dialect: d}).q("x = ? AND y = ?"); got != "x = ? AND y = ?" {
			t.Errorf("dialect %d: q = %q", d, got)
		}
	}
}

// A store over a database that fails reports the failure from every call,
// rather than a missing session.
func TestStoreErrorsWhenTheDatabaseFails(t *testing.T) {
	ctx := context.Background()
	s := newStore(t, Config{})
	if err := s.db.Close(); err != nil {
		t.Fatal(err)
	}
	sessions, logins := s.Sessions(), s.LoginSessions()
	_, getErr := func() (bool, error) { _, ok, err := logins.Get(ctx, "sid"); return ok, err }()
	_, consumeErr := sessions.Consume(ctx, storage.SessionConsumption{State: "st"})
	_, createErr := logins.Create(ctx, &singpass.Identity{}, time.Hour)
	_, expiredErr := s.DeleteExpired(ctx)
	for name, err := range map[string]error{
		"CreateTables":         s.CreateTables(ctx),
		"DeleteExpired":        expiredErr,
		"Sessions.Create":      sessions.Create(ctx, storage.NewSession{State: "st", ExpiresAt: time.Now().Add(time.Minute)}),
		"Sessions.Consume":     consumeErr,
		"LoginSessions.Create": createErr,
		"LoginSessions.Get":    getErr,
		"LoginSessions.Delete": logins.Delete(ctx, "sid"),
	} {
		if err == nil || errors.Is(err, singpass.ErrLoginExpired) {
			t.Errorf("%s = %v, want a database error", name, err)
		}
	}
}
