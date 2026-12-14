package gwclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

// standingAWSGateway answers AWS credential requests like a gateway whose
// standing AWS access binds credentials to the identity's source IP: with no
// stored address and none reported it asks for one (source_ip_required).
type standingAWSGateway struct {
	mu       sync.Mutex
	bind     bool // the template takes the agent's source IP
	stored   string
	requests []AWSSelection
}

func (g *standingAWSGateway) serve(baseNow time.Time) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var sel AWSSelection
		if err := json.NewDecoder(r.Body).Decode(&sel); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		g.requests = append(g.requests, sel)
		w.Header().Set("Content-Type", "application/json")
		if g.bind {
			if sel.SourceIP != "" {
				g.stored = sel.SourceIP
			}
			if g.stored == "" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":{"code":"source_ip_required","message":"This AWS template binds credentials to your public source IP. Supply source_ip."}}`))
				return
			}
		}
		creds := aws.Credentials{
			AccessKeyID: "ASIASTANDINGFIXTURE1", SecretAccessKey: secret.New("secret"), Token: secret.New("token"),
			Expiration: baseNow.Add(15 * time.Minute),
		}
		if g.bind {
			creds.ReportedSourceIP = g.stored
		}
		body, _ := creds.MarshalWireJSON()
		_, _ = w.Write(body)
	}
}

func (g *standingAWSGateway) trace() []AWSSelection {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.requests)
}

type standingAWSFixture struct {
	gw        *testGateway
	work      string // the workspace directory; its .gw is GW_DIR
	gateway   *standingAWSGateway
	workspace string
	gen       string
	target    string // GW_AWS_TARGET
	detected  atomic.Pointer[string]
	lookups   atomic.Int32
}

func newStandingAWSFixture(t *testing.T, bind bool) *standingAWSFixture {
	t.Helper()
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	f := &standingAWSFixture{gw: startTestGateway(t, baseNow), gateway: &standingAWSGateway{bind: bind}, target: "qa"}
	f.gw.mu.Lock()
	f.gw.awsHandler = f.gateway.serve(baseNow)
	f.gw.mu.Unlock()
	work := filepath.Join(t.TempDir(), "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	f.work = work
	res, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: f.env(""), Now: f.gw.Now})
	if err != nil {
		t.Fatal(err)
	}
	f.workspace, f.gen = res.WorkspacePath, res.Generation
	ip := "93.184.216.34"
	f.detected.Store(&ip)
	return f
}

func (f *standingAWSFixture) env(sourceIP string) GetenvFunc {
	return withStateDir(f.work, func(k string) string {
		switch k {
		case EnvOrigin:
			return f.gw.origin
		case EnvServerCert:
			return f.gw.pinFile
		case EnvClientToken:
			return f.gw.token
		case EnvAWSTarget:
			return f.target
		case EnvAWSSourceIP:
			return sourceIP
		default:
			return ""
		}
	})
}

func (f *standingAWSFixture) options(sourceIP string) SessionOptions {
	return SessionOptions{
		Getenv: f.env(sourceIP), Now: f.gw.Now,
		DetectSourceIP: func(context.Context, GetenvFunc) (string, error) {
			f.lookups.Add(1)
			ip := *f.detected.Load()
			if ip == "" {
				return "", errors.New("lookup failed")
			}
			return ip, nil
		},
	}
}

func (f *standingAWSFixture) vend(t *testing.T, sourceIP string) (AWSCredentialProcess, error) {
	t.Helper()
	return ReadAWSCredentialProcess(t.Context(), f.workspace, f.gen, f.options(sourceIP))
}

func (f *standingAWSFixture) recorded(t *testing.T) (string, bool) {
	t.Helper()
	opts := f.options("")
	opts.Cwd = f.workspace
	return RecordedAWSSourceIP(t.Context(), opts)
}

// The exchange with standing AWS access is invisible: the credential helper
// produces exactly what it produces when no source IP is asked for, after
// finding and reporting the public IP once.
func TestAWSStandingSourceIPExchange(t *testing.T) {
	plain := newStandingAWSFixture(t, false)
	want, err := plain.vend(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if plain.lookups.Load() != 0 || !slices.Equal(plain.gateway.trace(), []AWSSelection{{Target: "qa"}}) {
		t.Fatalf("a template without IP binding asked for a source IP: lookups=%d requests=%+v", plain.lookups.Load(), plain.gateway.trace())
	}
	if _, ok := plain.recorded(t); ok {
		t.Fatal("a source IP was recorded without IP binding")
	}

	bound := newStandingAWSFixture(t, true)
	got, err := bound.vend(t, "")
	if err != nil {
		t.Fatalf("standing AWS with IP binding: %v", err)
	}
	wantJSON, _ := want.MarshalWireJSON()
	gotJSON, _ := got.MarshalWireJSON()
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("output differs with the exchange:\n%s\n%s", gotJSON, wantJSON)
	}
	if bound.lookups.Load() != 1 || !slices.Equal(bound.gateway.trace(), []AWSSelection{{Target: "qa"}, {Target: "qa", SourceIP: "93.184.216.34"}}) {
		t.Fatalf("exchange: lookups=%d requests=%+v", bound.lookups.Load(), bound.gateway.trace())
	}
	if ip, ok := bound.recorded(t); !ok || ip != "93.184.216.34" {
		t.Fatalf("reported source IP not recorded: %q %t", ip, ok)
	}
	// The gateway keeps the address: later commands neither ask nor look up.
	if _, err := bound.vend(t, ""); err != nil || bound.lookups.Load() != 1 || len(bound.gateway.trace()) != 3 {
		t.Fatalf("second vend: %v lookups=%d requests=%+v", err, bound.lookups.Load(), bound.gateway.trace())
	}
}

// Only a real failure surfaces: a public IP that cannot be found.
func TestAWSStandingSourceIPLookupFailure(t *testing.T) {
	f := newStandingAWSFixture(t, true)
	none := ""
	f.detected.Store(&none)
	if _, err := f.vend(t, ""); !errors.Is(err, ErrAWSSourceIPLookup) {
		t.Fatalf("failed lookup: %v", err)
	}
	// GW_AWS_SOURCE_IP is reported as is, without a lookup.
	if _, err := f.vend(t, "93.184.216.99"); err != nil || f.lookups.Load() != 1 {
		t.Fatalf("explicit source IP: %v lookups=%d", err, f.lookups.Load())
	}
}

// After an AWS command fails, gw finds the public IP once and reports it
// only when it changed.
func TestAWSStandingSourceIPRecheck(t *testing.T) {
	f := newStandingAWSFixture(t, true)
	if _, err := f.vend(t, ""); err != nil {
		t.Fatal(err)
	}
	opts := f.options("")
	opts.Cwd = f.workspace
	before := len(f.gateway.trace())
	RecheckAWSSourceIP(t.Context(), opts, "93.184.216.34")
	if f.lookups.Load() != 2 || len(f.gateway.trace()) != before {
		t.Fatalf("unchanged IP was resubmitted: lookups=%d requests=%+v", f.lookups.Load(), f.gateway.trace())
	}
	moved := "93.184.216.77"
	f.detected.Store(&moved)
	RecheckAWSSourceIP(t.Context(), opts, "93.184.216.34")
	trace := f.gateway.trace()
	if len(trace) != before+1 || trace[len(trace)-1] != (AWSSelection{Target: "qa", SourceIP: moved}) {
		t.Fatalf("changed IP not resubmitted: %+v", trace)
	}
	if ip, ok := f.recorded(t); !ok || ip != moved {
		t.Fatalf("recorded IP after change: %q %t", ip, ok)
	}
	f.gateway.mu.Lock()
	stored := f.gateway.stored
	f.gateway.mu.Unlock()
	if stored != moved {
		t.Fatalf("gateway kept %q", stored)
	}
	// An explicit GW_AWS_SOURCE_IP is the agent's choice: no recheck.
	explicit := f.options("93.184.216.99")
	explicit.Cwd = f.workspace
	lookups := f.lookups.Load()
	RecheckAWSSourceIP(t.Context(), explicit, moved)
	if f.lookups.Load() != lookups {
		t.Fatal("explicit source IP was rechecked")
	}

	// Even when the leaf certificate expired while the AWS command was
	// running and OpenGatewaySession replaces it, RecheckAWSSourceIP prints
	// nothing to Notices or Warnings.
	f.gw.Advance(8 * 24 * time.Hour)
	again := "93.184.216.88"
	f.detected.Store(&again)
	var notices, warnings bytes.Buffer
	quiet := f.options("")
	quiet.Cwd = filepath.Dir(f.workspace)
	quiet.Notices = &notices
	quiet.Warnings = &warnings
	RecheckAWSSourceIP(t.Context(), quiet, moved)
	if notices.Len() != 0 || warnings.Len() != 0 {
		t.Fatalf("RecheckAWSSourceIP printed output: notices=%q warnings=%q", notices.String(), warnings.String())
	}
}

// gw records the bound address per selection, from every response, not
// only after an exchange: a target first used after the gateway already
// stored an address is rechecked too, and only selections whose
// credentials are bound to a reported address are.
func TestAWSStandingSourceIPRecordedPerTarget(t *testing.T) {
	f := newStandingAWSFixture(t, true)
	f.gateway.mu.Lock()
	f.gateway.stored = "93.184.216.34"
	f.gateway.mu.Unlock()
	if _, err := f.vend(t, ""); err != nil {
		t.Fatal(err)
	}
	if f.lookups.Load() != 0 {
		t.Fatal("looked up an address the gateway already had")
	}
	if ip, ok := f.recorded(t); !ok || ip != "93.184.216.34" {
		t.Fatalf("bound address not recorded without an exchange: %q %t", ip, ok)
	}
	f.target = "other"
	if _, ok := f.recorded(t); ok {
		t.Fatal("another selection shares the record")
	}
	// Credentials bound to no reported address forget the record.
	f.target = "qa"
	f.gateway.mu.Lock()
	f.gateway.bind = false
	f.gateway.mu.Unlock()
	if _, err := f.vend(t, ""); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.recorded(t); ok {
		t.Fatal("a record outlived the binding")
	}
}
