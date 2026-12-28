package identity

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"

	"github.com/certen/proofs-service/pkg/outcome/accumulate"
)

// testDB is the tables of schema.sql, in a schema of their own.
func testDB(t *testing.T) (*sql.DB, string) {
	t.Helper()
	at := os.Getenv("CERTEN_TEST_DB")
	if at == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("CERTEN_TEST_DB is required in CI")
		}
		t.Skip("CERTEN_TEST_DB not set: the proofs are kept in PostgreSQL")
	}
	name := "identity_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	u, err := url.Parse(at)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", name)
	u.RawQuery = q.Encode()
	db, err := sql.Open("postgres", u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`DROP SCHEMA ` + name + ` CASCADE`); db.Close() })
	if _, err := db.Exec(`CREATE SCHEMA ` + name); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	return db, u.String()
}

// chain is Accumulate as far as it is asked.
type chain struct {
	sync.Mutex
	err     error
	version uint64
	asked   int
	seen    uint64
	hash    string
}

func (c *chain) keyOn(_ context.Context, _, _, hash string, seen uint64) (uint64, error) {
	c.Lock()
	defer c.Unlock()
	c.asked, c.seen, c.hash = c.asked+1, seen, hash
	return c.version, c.err
}

type fixture struct {
	*Service
	chain *chain
	now   time.Time
	key   ed25519.PrivateKey
}

func start(t *testing.T) *fixture {
	db, _ := testDB(t)
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{chain: &chain{version: 3}, now: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC), key: key}
	f.Service = &Service{DB: db, KeyOn: f.chain.keyOn, Now: func() time.Time { return f.now }, Log: log.New(io.Discard, "", 0)}
	return f
}

func (f *fixture) sign(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(ed25519.Sign(f.key, sum[:]))
}
func (f *fixture) public() string { return hex.EncodeToString(f.key.Public().(ed25519.PublicKey)) }

const (
	alice = "acc://alice.acme"
	page  = "acc://alice.acme/book/1"
)

func (f *fixture) prove(t *testing.T, uid, identity string) {
	t.Helper()
	c, err := f.Ask(t.Context(), uid, identity, identity+"/book/1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Prove(t.Context(), uid, identity, f.public(), f.sign(c.Message)); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) of(t *testing.T, uid string) string {
	t.Helper()
	list, err := f.Of(t.Context(), uid)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(list, " ")
}

func TestAnIdentityIsProvenOnceByAKeyOfItsPage(t *testing.T) {
	f := start(t)
	c, err := f.Ask(t.Context(), "uid1", " ACC://Alice.acme ", page)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"Purpose: certen-user-identity/1", "User: uid1", "Identity: " + alice, "Key page: " + page, "Expires: 2026-12-24T12:10:00Z"} {
		if !strings.Contains(c.Message+"\n", "\n"+line+"\n") {
			t.Errorf("the text does not say %q:\n%s", line, c.Message)
		}
	}
	if sum := sha256.Sum256([]byte(c.Message)); c.Hash != hex.EncodeToString(sum[:]) {
		t.Error("the hash is not that of the text")
	}
	if got := f.of(t, "uid1"); got != "" {
		t.Fatalf("a question alone proves %q", got)
	}
	p, err := f.Prove(t.Context(), "uid1", alice, f.public(), f.sign(c.Message))
	if err != nil || p.PageVersion != 3 || p.KeyPage != page {
		t.Fatalf("%+v %v", p, err)
	}
	key := f.key.Public().(ed25519.PublicKey)
	if sum := sha256.Sum256(key); f.chain.hash != hex.EncodeToString(sum[:]) {
		t.Error("Accumulate was asked about another key")
	}
	if f.of(t, "uid1") != alice || f.of(t, "uid2") != "" {
		t.Error("the proof is not that of the user alone")
	}
	if _, err := f.Prove(t.Context(), "uid1", alice, f.public(), f.sign(c.Message)); !errors.Is(err, ErrNoQuestion) {
		t.Errorf("the answer was taken twice: %v", err)
	}
	f.prove(t, "uid1", alice) // again, with a new question
	if f.of(t, "uid1") != alice {
		t.Error("proving again lost the identity")
	}
	var kept int
	if err := f.DB.QueryRow(`SELECT count(*) FROM user_identity_proofs`).Scan(&kept); err != nil || kept != 2 {
		t.Errorf("%d proofs are kept, want both: %v", kept, err)
	}
}

func TestWhatIsNoProof(t *testing.T) {
	f := start(t)
	ask := func(uid string) *Challenge {
		c, err := f.Ask(t.Context(), uid, alice, page)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	mine, other := ask("uid1"), ask("uid2")
	_, stranger, _ := ed25519.GenerateKey(nil)
	raw := func(b []byte) string { return hex.EncodeToString(ed25519.Sign(f.key, b)) }
	for _, c := range []struct {
		name, uid, identity, public, signature string
		want                                   error
	}{
		{"the signature for another user", "uid1", alice, f.public(), f.sign(other.Message), ErrSignature},
		{"another key", "uid1", alice, hex.EncodeToString(stranger.Public().(ed25519.PublicKey)), f.sign(mine.Message), ErrSignature},
		{"over the text and not its hash", "uid1", alice, f.public(), raw([]byte(mine.Message)), ErrSignature},
		{"over an edited text", "uid1", alice, f.public(), f.sign(strings.Replace(mine.Message, "12:10", "13:10", 1)), ErrSignature},
		{"no signature", "uid1", alice, f.public(), "", ErrSignature},
		{"no key", "uid1", alice, "", f.sign(mine.Message), ErrSignature},
		{"an identity that was not asked about", "uid1", "acc://bob.acme", f.public(), f.sign(mine.Message), ErrNoQuestion},
		{"a user who did not ask", "uid3", alice, f.public(), f.sign(mine.Message), ErrNoQuestion},
	} {
		if _, err := f.Prove(t.Context(), c.uid, c.identity, c.public, c.signature); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if f.chain.asked != 0 {
		t.Error("Accumulate was asked before the signature was checked")
	}
	for name, x := range map[string]struct{ says, want error }{
		"the key is not on the page": {accumulate.ErrKeyNotOnPage, accumulate.ErrKeyNotOnPage}, "the book does not govern": {accumulate.ErrNotAuthority, accumulate.ErrNotAuthority},
		"no node answers": {errors.New("down"), ErrUnchecked},
	} {
		f.chain.err = x.says
		if _, err := f.Prove(t.Context(), "uid1", alice, f.public(), f.sign(mine.Message)); !errors.Is(err, x.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	f.chain.err = nil
	f.now = f.now.Add(answerIn)
	if _, err := f.Prove(t.Context(), "uid1", alice, f.public(), f.sign(mine.Message)); !errors.Is(err, ErrNoQuestion) {
		t.Errorf("an expired question was answered: %v", err)
	}
	if got := f.of(t, "uid1") + f.of(t, "uid2") + f.of(t, "uid3"); got != "" {
		t.Errorf("proven without a proof: %s", got)
	}
	f.now = f.now.Add(-time.Second) // the near miss
	if _, err := f.Prove(t.Context(), "uid1", alice, f.public(), f.sign(mine.Message)); err != nil {
		t.Errorf("one second before the end: %v", err)
	}
}

func TestNamesThatAreNone(t *testing.T) {
	f := start(t)
	for _, x := range [][3]string{
		{"uid1", "acc://alice.acme/data", page}, {"uid1", "alice", page}, {"uid1", "acc://alice.acme\nUser: x", page}, {"uid1", "acc://a.b.acme", "acc://a.b.acme/book/1"},
		{"uid 1\nUser: x", alice, page}, {"", alice, page},
	} {
		if _, err := f.Ask(t.Context(), x[0], x[1], x[2]); !errors.Is(err, ErrIdentity) {
			t.Errorf("%q: %v", x, err)
		}
	}
	for _, p := range []string{"", "acc://bob.acme/book/1", "acc://alice.acme.evil/book/1", "acc://alice.acme/book", "acc://alice.acme/book/0", "acc://alice.acme/book/1\nNonce: 1"} {
		if _, err := f.Ask(t.Context(), "uid1", alice, p); !errors.Is(err, ErrPage) {
			t.Errorf("page %q: %v", p, err)
		}
	}
}

func TestAProofEndsWhenTheKeyLeavesThePage(t *testing.T) {
	f := start(t)
	f.prove(t, "uid1", alice)
	asked := f.chain.asked

	f.chain.err = accumulate.ErrKeyNotOnPage
	f.now = f.now.Add(Fresh - time.Second)
	if f.of(t, "uid1") != alice || f.chain.asked != asked {
		t.Fatal("Accumulate's word of the last minute was not used")
	}
	f.now = f.now.Add(time.Second)
	if f.of(t, "uid1") != "" {
		t.Fatal("the key has left the page, and the identity is still the user's")
	}
	if f.chain.seen != 3 {
		t.Errorf("Accumulate was asked for a page of version %d or later, want 3", f.chain.seen)
	}
	var reason string
	if err := f.DB.QueryRow(`SELECT ended_reason FROM user_identity_proofs`).Scan(&reason); err != nil || reason != accumulate.ErrKeyNotOnPage.Error() {
		t.Errorf("%q %v", reason, err)
	}
	f.chain.err = nil
	f.now = f.now.Add(time.Hour)
	if f.of(t, "uid1") != "" {
		t.Error("an ended proof came back without a new signature")
	}
}

func TestWhatIsNotKnownIsNotGivenAsKnown(t *testing.T) {
	f := start(t)
	f.prove(t, "uid1", alice)
	f.now = f.now.Add(5 * time.Minute)
	f.chain.version = 4
	if f.of(t, "uid1") != alice {
		t.Fatal("the page changed and still holds the key")
	}
	if list, err := f.Proven(t.Context(), "uid1"); err != nil || list[0].PageVersion != 4 || !list[0].CheckedAt.Equal(f.now) {
		t.Errorf("the check was not kept: %+v %v", list, err)
	}
	f.chain.err = errors.New("no node answers")
	f.now = f.now.Add(Usable - time.Second)
	if f.of(t, "uid1") != alice {
		t.Error("a short silence of the nodes took the identity away")
	}
	f.now = f.now.Add(time.Second)
	if list, err := f.Of(t.Context(), "uid1"); !errors.Is(err, ErrUnchecked) || list != nil {
		t.Errorf("ten minutes without an answer: %v %v", list, err)
	}
	f.chain.err = nil
	if f.of(t, "uid1") != alice {
		t.Error("the silence ended the proof")
	}
}

func TestAUserCannotProveWithoutEnd(t *testing.T) {
	f := start(t)
	for i := range most {
		f.prove(t, "uid1", "acc://a"+string(rune('a'+i))+".acme")
	}
	c, err := f.Ask(t.Context(), "uid1", alice, page)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Prove(t.Context(), "uid1", alice, f.public(), f.sign(c.Message)); !errors.Is(err, ErrTooMany) {
		t.Errorf("one more than %d: %v", most, err)
	}
	f.prove(t, "uid1", "acc://aa.acme") // one of them again is no more
	f.prove(t, "uid2", alice)
}

func TestTheSettings(t *testing.T) {
	_, at := testDB(t)
	one := `[{"operator":"a","api":"https://a.example/v3"}]`
	node := `[{"operator":"a","api":"https://a.example/v3"},{"operator":"b","api":"https://b.example/v3"}]`
	for _, c := range []struct {
		name, url, nodes string
		service, fail    bool
		network          string
	}{
		{"nothing", "", "", false, false, ""}, {"both", at, node, true, false, ""}, {"no nodes", at, "", false, true, ""}, {"no database", "", node, false, true, ""},
		{"one operator", at, one, false, true, ""}, {"one operator of a named test network", at, one, true, false, "DevNet"}, {"one operator of the main network", at, one, false, true, "MainNet"},
		{"one operator with two nodes", at, strings.Replace(node, `"b"`, `"a"`, 1), false, true, ""},
		{"an empty list", at, "[]", false, true, ""}, {"no address", at, `[{"operator":"a","api":"a.example"}]`, false, true, ""},
		{"two on one host", at, `[{"operator":"a","api":"https://a.example/v3"},{"operator":"b","api":"https://a.example/v3"}]`, false, true, ""},
		{"no tables", os.Getenv("CERTEN_TEST_DB"), node, false, true, ""},
	} {
		s, err := FromEnv(t.Context(), func(k string) string {
			return map[string]string{"IDENTITY_DATABASE_URL": c.url, "IDENTITY_ACCUMULATE_NODES": c.nodes, "IDENTITY_ONE_OPERATOR_NETWORK": c.network}[k]
		}, log.New(io.Discard, "", 0))
		if (s != nil) != c.service || (err != nil) != c.fail {
			t.Errorf("%s: %v %v", c.name, s != nil, err)
		}
		if s != nil {
			s.DB.Close()
		}
	}
}
