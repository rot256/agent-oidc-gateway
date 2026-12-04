package cloudflare_test

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testAccountID  = "0123456789abcdef0123456789abcdef"
	testAdminToken = "cfat_admin-minting-token-do-not-leak"
	dnsWriteID     = "4755a26eedb94da69e1066d98aa820be"
	zoneReadID     = "c8fed203ed3043cba015a93ad1616f1f"
	workersID      = "e086da7e2179491d91ee5f35b3ca210a"
)

// fakeCloudflare is an in-memory stand-in for the parts of the Cloudflare v4
// API the gateway uses, plus protected endpoints that enforce minted tokens
// the way Cloudflare does: live, in time, from an allowed IP, and with a
// policy covering the zone or account in the URL.
type fakeCloudflare struct {
	t     *testing.T
	srv   *httptest.Server
	caPEM string

	mu             sync.Mutex
	zones          map[string]string // name -> id
	tokens         map[string]*fakeToken
	order          []string
	deleteFailures int // fail this many deletes with HTTP 500
	createFailure  string
	deletes        int
	updates        int
	protectedAuth  []string
}

type fakeToken struct {
	ID        string
	Name      string
	Value     string
	Status    string
	Policies  []fakePolicy
	Condition *fakeCondition
	NotBefore time.Time
	ExpiresOn time.Time
}

type fakePolicy struct {
	Effect           string            `json:"effect"`
	PermissionGroups []fakeGroupRef    `json:"permission_groups"`
	Resources        map[string]string `json:"resources"`
}

type fakeGroupRef struct {
	ID string `json:"id"`
}

type fakeCondition struct {
	RequestIP struct {
		In    []string `json:"in"`
		NotIn []string `json:"not_in,omitempty"`
	} `json:"request_ip"`
}

// fakeTokenBody is the strict create/update body. Unknown fields, such as a
// condition spelled "request.ip", are rejected like a schema violation.
type fakeTokenBody struct {
	Name      string         `json:"name"`
	Policies  []fakePolicy   `json:"policies"`
	Condition *fakeCondition `json:"condition,omitempty"`
	NotBefore string         `json:"not_before,omitempty"`
	ExpiresOn string         `json:"expires_on,omitempty"`
	Status    string         `json:"status,omitempty"`
}

var fakeGroups = []map[string]any{
	{"id": dnsWriteID, "name": "DNS Write", "scopes": []string{"com.cloudflare.api.account.zone"}},
	{"id": zoneReadID, "name": "Zone Read", "scopes": []string{"com.cloudflare.api.account.zone"}},
	{"id": workersID, "name": "Workers Scripts Write", "scopes": []string{"com.cloudflare.api.account"}},
}

func newFakeCloudflare(t *testing.T) *fakeCloudflare {
	t.Helper()
	f := &fakeCloudflare{
		t: t,
		zones: map[string]string{
			"example.com":      "023e105f4ecef8ad9ca31a8372d0c353",
			"example.org":      "9a7806061c88ada191ed06f989cc3dac",
			"auto.example.com": "5f2a6d4b3c1e0f9a8b7c6d5e4f3a2b1c",
		},
		tokens: make(map[string]*fakeToken),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/client/v4/", f.serve)
	f.srv = httptest.NewTLSServer(mux)
	t.Cleanup(f.srv.Close)
	f.caPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.srv.Certificate().Raw}))
	return f
}

func (f *fakeCloudflare) baseURL() string { return f.srv.URL + "/client/v4" }

func (f *fakeCloudflare) zoneID(name string) string { return f.zones[name] }

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// seed adds a pre-existing token, as left behind by an earlier process.
func (f *fakeCloudflare) seed(name, status string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := randHex(16)
	f.tokens[id] = &fakeToken{ID: id, Name: name, Value: "cfat_" + randHex(20), Status: status, ExpiresOn: time.Now().Add(time.Hour)}
	f.order = append(f.order, id)
	return id
}

func (f *fakeCloudflare) snapshot() []fakeToken {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]fakeToken, 0, len(f.tokens))
	for _, id := range f.order {
		if t, ok := f.tokens[id]; ok {
			out = append(out, *t)
		}
	}
	return out
}

func (f *fakeCloudflare) names() []string {
	var out []string
	for _, t := range f.snapshot() {
		out = append(out, t.Name)
	}
	slices.Sort(out)
	return out
}

func (f *fakeCloudflare) setDeleteFailures(n int) {
	f.mu.Lock()
	f.deleteFailures = n
	f.mu.Unlock()
}

func (f *fakeCloudflare) setCreateFailure(msg string) {
	f.mu.Lock()
	f.createFailure = msg
	f.mu.Unlock()
}

func (f *fakeCloudflare) counts() (deletes, updates int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.deletes, f.updates
}

func (f *fakeCloudflare) seenProtectedAuth() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.protectedAuth)
}

func writeJSON(w http.ResponseWriter, status int, result any, extra map[string]any) {
	body := map[string]any{"success": status/100 == 2, "errors": []any{}, "messages": []any{}, "result": result}
	for k, v := range extra {
		body[k] = v
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeErr(w http.ResponseWriter, status, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success": false, "messages": []any{}, "result": nil,
		"errors": []any{map[string]any{"code": code, "message": msg}},
	})
}

func bearer(r *http.Request) string {
	v, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return v
}

func (f *fakeCloudflare) serve(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/client/v4")
	parts := strings.Split(strings.Trim(path, "/"), "/")
	tokensBase := "accounts/" + testAccountID + "/tokens"

	switch {
	case path == "/"+tokensBase+"/permission_groups" && r.Method == http.MethodGet:
		if !f.requireAdmin(w, r) {
			return
		}
		writeJSON(w, 200, fakeGroups, nil)
	case path == "/"+tokensBase && r.Method == http.MethodPost:
		if f.requireAdmin(w, r) {
			f.create(w, r)
		}
	case path == "/"+tokensBase && r.Method == http.MethodGet:
		if f.requireAdmin(w, r) {
			f.list(w, r)
		}
	case strings.HasPrefix(path, "/"+tokensBase+"/") && len(parts) == 4:
		if !f.requireAdmin(w, r) {
			return
		}
		switch r.Method {
		case http.MethodPut:
			f.update(w, r, parts[3])
		case http.MethodDelete:
			f.delete(w, parts[3])
		default:
			writeErr(w, 405, 10000, "method not allowed")
		}
	case path == "/zones" && r.Method == http.MethodGet:
		if !f.requireAdmin(w, r) {
			return
		}
		if r.URL.Query().Get("account.id") != testAccountID {
			writeErr(w, 400, 1001, "unexpected account.id")
			return
		}
		name := r.URL.Query().Get("name")
		var out []map[string]string
		if id, ok := f.zones[name]; ok {
			out = append(out, map[string]string{"id": id, "name": name})
		}
		writeJSON(w, 200, out, nil)
	case len(parts) == 3 && parts[0] == "zones" && parts[2] == "dns_records":
		f.protected(w, r, "com.cloudflare.api.account.zone."+parts[1])
	case len(parts) == 4 && parts[0] == "accounts" && parts[2] == "workers" && parts[3] == "scripts":
		f.protected(w, r, "com.cloudflare.api.account."+parts[1])
	default:
		writeErr(w, 404, 7003, "no route for "+r.Method+" "+path)
	}
}

func (f *fakeCloudflare) requireAdmin(w http.ResponseWriter, r *http.Request) bool {
	if bearer(r) != testAdminToken {
		writeErr(w, 403, 10000, "Authentication error")
		return false
	}
	return true
}

func (f *fakeCloudflare) decodeBody(w http.ResponseWriter, r *http.Request) (fakeTokenBody, bool) {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var body fakeTokenBody
	if err := dec.Decode(&body); err != nil {
		writeErr(w, 400, 6003, "invalid request body: "+err.Error())
		return body, false
	}
	if body.Name == "" || len(body.Policies) == 0 {
		writeErr(w, 400, 6003, "name and policies are required")
		return body, false
	}
	for _, p := range body.Policies {
		if p.Effect != "allow" && p.Effect != "deny" {
			writeErr(w, 400, 6003, "bad effect")
			return body, false
		}
		for _, g := range p.PermissionGroups {
			if !slices.ContainsFunc(fakeGroups, func(m map[string]any) bool { return m["id"] == g.ID }) {
				writeErr(w, 400, 1001, "unknown permission group "+g.ID)
				return body, false
			}
		}
		for res := range p.Resources {
			zid, isZone := strings.CutPrefix(res, "com.cloudflare.api.account.zone.")
			if isZone {
				known := false
				for _, id := range f.zones {
					known = known || id == zid
				}
				if !known {
					writeErr(w, 400, 1001, "unknown zone resource")
					return body, false
				}
			} else if res != "com.cloudflare.api.account."+testAccountID {
				writeErr(w, 400, 1001, "unsupported resource "+res)
				return body, false
			}
		}
	}
	return body, true
}

func parseTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, _ := time.Parse(time.RFC3339, s)
	return t
}

func (f *fakeCloudflare) create(w http.ResponseWriter, r *http.Request) {
	body, ok := f.decodeBody(w, r)
	if !ok {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.createFailure != "" {
		writeErr(w, 400, 1001, f.createFailure)
		return
	}
	tok := &fakeToken{
		ID:        randHex(16),
		Name:      body.Name,
		Value:     "cfat_" + randHex(20),
		Status:    "active",
		Policies:  body.Policies,
		Condition: body.Condition,
		NotBefore: parseTime(body.NotBefore),
		ExpiresOn: parseTime(body.ExpiresOn),
	}
	f.tokens[tok.ID] = tok
	f.order = append(f.order, tok.ID)
	writeJSON(w, 200, map[string]any{"id": tok.ID, "name": tok.Name, "status": tok.Status, "value": tok.Value}, nil)
}

func (f *fakeCloudflare) update(w http.ResponseWriter, r *http.Request, id string) {
	body, ok := f.decodeBody(w, r)
	if !ok {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	tok, exists := f.tokens[id]
	if !exists {
		writeErr(w, 404, 1003, "token not found")
		return
	}
	f.updates++
	tok.Name = body.Name
	tok.Policies = body.Policies
	tok.Condition = body.Condition
	tok.NotBefore = parseTime(body.NotBefore)
	tok.ExpiresOn = parseTime(body.ExpiresOn)
	writeJSON(w, 200, map[string]any{"id": tok.ID, "name": tok.Name, "status": tok.Status}, nil)
}

func (f *fakeCloudflare) delete(w http.ResponseWriter, id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.deleteFailures > 0 {
		f.deleteFailures--
		writeErr(w, 500, 10000, "internal error")
		return
	}
	if _, ok := f.tokens[id]; !ok {
		writeErr(w, 404, 1003, "token not found")
		return
	}
	f.deletes++
	delete(f.tokens, id)
	writeJSON(w, 200, map[string]string{"id": id}, nil)
}

func (f *fakeCloudflare) list(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	perPage, _ := strconv.Atoi(q.Get("per_page"))
	if page < 1 {
		page = 1
	}
	if perPage < 5 || perPage > 50 {
		writeErr(w, 400, 1001, "per_page must be 5..50")
		return
	}
	includeExpired := q.Get("include_expired") == "true"
	f.mu.Lock()
	var all []map[string]any
	for _, id := range f.order {
		t, ok := f.tokens[id]
		if !ok || (!includeExpired && t.Status == "expired") {
			continue
		}
		all = append(all, map[string]any{"id": t.ID, "name": t.Name, "status": t.Status})
	}
	f.mu.Unlock()
	start := min((page-1)*perPage, len(all))
	end := min(start+perPage, len(all))
	writeJSON(w, 200, all[start:end], map[string]any{
		"result_info": map[string]int{"page": page, "per_page": perPage, "count": end - start, "total_count": len(all)},
	})
}

// protected serves an endpoint that needs a minted token covering resource.
// It echoes the presented token back so tests can check the gateway redacts it.
func (f *fakeCloudflare) protected(w http.ResponseWriter, r *http.Request, resource string) {
	presented := bearer(r)
	f.mu.Lock()
	f.protectedAuth = append(f.protectedAuth, presented)
	var tok *fakeToken
	for _, t := range f.tokens {
		if t.Value == presented {
			tok = t
		}
	}
	f.mu.Unlock()
	now := time.Now()
	switch {
	case tok == nil || tok.Status != "active":
		writeErr(w, 401, 1000, "Invalid API Token")
		return
	case !tok.NotBefore.IsZero() && now.Add(2*time.Second).Before(tok.NotBefore),
		!tok.ExpiresOn.IsZero() && !now.Before(tok.ExpiresOn):
		writeErr(w, 401, 1000, "Invalid API Token")
		return
	}
	if tok.Condition != nil && len(tok.Condition.RequestIP.In) > 0 {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		addr, _ := netip.ParseAddr(host)
		allowed := false
		for _, c := range tok.Condition.RequestIP.In {
			if p, err := netip.ParsePrefix(c); err == nil && p.Contains(addr.Unmap()) {
				allowed = true
			}
		}
		if !allowed {
			writeErr(w, 403, 9109, "Cannot use the access token from location")
			return
		}
	}
	covered := false
	for _, p := range tok.Policies {
		if p.Effect == "allow" && p.Resources[resource] == "*" {
			covered = true
		}
	}
	if !covered {
		writeErr(w, 403, 10000, "Authentication error")
		return
	}
	writeJSON(w, 200, []any{map[string]string{"id": "rec1", "type": "A", "note": "authorized with " + presented}}, nil)
}
