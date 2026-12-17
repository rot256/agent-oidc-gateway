// Package cloudflare provides a local test fixture for the Cloudflare v4 API.
package cloudflare

import (
	"compress/gzip"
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
	AccountID   = "0123456789abcdef0123456789abcdef"
	AdminToken  = "cfat_admin-minting-token-do-not-leak"
	testAdminID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	DNSWriteID  = "4755a26eedb94da69e1066d98aa820be"
	ZoneReadID  = "c8fed203ed3043cba015a93ad1616f1f"
	WorkersID   = "e086da7e2179491d91ee5f35b3ca210a"
	// Token and member management groups, which no scope may hold.
	AccountTokensWriteID   = "5bc3f8b21c554832afc660159ab75fa4"
	UserTokensWriteID      = "686d18d5ac6c441c867cbf6771e58a0a"
	AccountSettingsWriteID = "1af1fa2adc104452b74a9a3364202f20"
	SCIMProvisioningID     = "9f1d0c3b2a4e5f6a7b8c9d0e1f2a3b4c"
	// A user-level group: refused because it is neither zone nor account level.
	UserDetailsReadID = "8acbe5bb0d54464ab867149d7f7cf8ac"
)

// Fake is an in-memory stand-in for the parts of the Cloudflare v4
// API Baxter uses, plus protected endpoints that enforce minted tokens
// the way Cloudflare does: live, in time, from an allowed IP, and with a
// policy covering the zone or account in the URL.
type Fake struct {
	Server     *httptest.Server
	CAPEM      string
	gzipEcho   bool
	gzipEchoes int

	mu                    sync.Mutex
	clock                 func() time.Time
	zones                 map[string]string // canonical lowercase name -> id
	zoneLookupUnavailable bool
	groups                []map[string]any
	permGroupPageSize     int // 0 disables pagination; >0 paginates permission_groups
	rateLimitFailures     int
	rateLimitRetryAfter   string
	tokens                map[string]*Token
	order                 []string
	deleteFailures        int // fail this many deletes with HTTP 500
	createFailure         string
	updateFailure         string
	omitCondition         bool // leave condition out of the create response
	createGate            map[string]*createGate
	creates               int
	deletes               int
	updates               int
	protectedAuth         []string
}

type Token struct {
	System    bool // the operator's own token: hidden from snapshot()
	ID        string
	Name      string
	Value     string
	Status    string
	Policies  []Policy
	Condition *Condition
	NotBefore time.Time
	ExpiresOn time.Time
}

type Policy struct {
	Effect           string            `json:"effect"`
	PermissionGroups []GroupRef        `json:"permission_groups"`
	Resources        map[string]string `json:"resources"`
}

type GroupRef struct {
	ID string `json:"id"`
}

type Condition struct {
	RequestIP struct {
		In    []string `json:"in"`
		NotIn []string `json:"not_in,omitempty"`
	} `json:"request_ip"`
}

// fakeTokenBody is the strict create/update body. Unknown fields, such as a
// condition spelled "request.ip", are rejected like a schema violation.
type fakeTokenBody struct {
	Name      string     `json:"name"`
	Policies  []Policy   `json:"policies"`
	Condition *Condition `json:"condition,omitempty"`
	NotBefore string     `json:"not_before,omitempty"`
	ExpiresOn string     `json:"expires_on,omitempty"`
	Status    string     `json:"status,omitempty"`
}

var fakeGroups = []map[string]any{
	{"id": DNSWriteID, "name": "DNS Write", "scopes": []string{"com.cloudflare.api.account.zone"}},
	{"id": ZoneReadID, "name": "Zone Read", "scopes": []string{"com.cloudflare.api.account.zone"}},
	{"id": WorkersID, "name": "Workers Scripts Write", "scopes": []string{"com.cloudflare.api.account"}},
	{"id": AccountTokensWriteID, "name": "Account API Tokens Write", "scopes": []string{"com.cloudflare.api.account"}},
	{"id": UserTokensWriteID, "name": "API Tokens Write", "scopes": []string{"com.cloudflare.api.user"}},
	{"id": AccountSettingsWriteID, "name": "Account Settings Write", "scopes": []string{"com.cloudflare.api.account"}},
	{"id": SCIMProvisioningID, "name": "SCIM Provisioning", "scopes": []string{"com.cloudflare.api.account"}},
	{"id": UserDetailsReadID, "name": "Notification Preferences Read", "scopes": []string{"com.cloudflare.api.user"}},
}

const AccountResource = "com.cloudflare.api.account." + AccountID

func New(t *testing.T, gzipEcho bool) *Fake {
	t.Helper()
	f := &Fake{
		gzipEcho: gzipEcho,
		zones: map[string]string{
			"example.com":      "023e105f4ecef8ad9ca31a8372d0c353",
			"example.org":      "9a7806061c88ada191ed06f989cc3dac",
			"auto.example.com": "5f2a6d4b3c1e0f9a8b7c6d5e4f3a2b1c",
		},
		groups:            slices.Clone(fakeGroups),
		permGroupPageSize: 5,
		tokens:            make(map[string]*Token),
		createGate:        make(map[string]*createGate),
	}
	// The operator's minting token: Account API Tokens Write and Zone Read on
	// the account. The fake authorizes every call by the caller's policy.
	f.tokens[testAdminID] = &Token{
		System: true, ID: testAdminID, Name: "baxter-minter", Value: AdminToken, Status: "active",
		Policies: []Policy{{
			Effect:           "allow",
			PermissionGroups: []GroupRef{{ID: AccountTokensWriteID}, {ID: ZoneReadID}},
			Resources:        map[string]string{AccountResource: "*"},
		}},
	}
	f.order = append(f.order, testAdminID)
	mux := http.NewServeMux()
	mux.HandleFunc("/client/v4/", f.serve)
	f.Server = httptest.NewTLSServer(mux)
	t.Cleanup(f.Server.Close)
	f.CAPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.Server.Certificate().Raw}))
	return f
}

func (f *Fake) BaseURL() string { return f.Server.URL + "/client/v4" }

func canonicalZoneName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

func (f *Fake) ZoneID(name string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.zones[canonicalZoneName(name)]
}

// SetZone changes the ID returned by a subsequent zone lookup.
func (f *Fake) SetZone(name, id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.zones[canonicalZoneName(name)] = id
}

// SetPermissionGroupPageSize configures how many permission groups are returned
// per page from GET /accounts/{id}/tokens/permission_groups. 0 returns all
// groups in one unpaginated page.
func (f *Fake) SetPermissionGroupPageSize(n int) {
	f.mu.Lock()
	f.permGroupPageSize = n
	f.mu.Unlock()
}

// SetPermissionGroups replaces the fake's permission group catalog.
func (f *Fake) SetPermissionGroups(groups []map[string]any) {
	f.mu.Lock()
	f.groups = slices.Clone(groups)
	f.mu.Unlock()
}

// SetRateLimitFailures makes the next n API requests return HTTP 429 with
// Retry-After set to retryAfter (if non-empty).
func (f *Fake) SetRateLimitFailures(n int, retryAfter string) {
	f.mu.Lock()
	f.rateLimitFailures = n
	f.rateLimitRetryAfter = retryAfter
	f.mu.Unlock()
}

// SetZoneLookupUnavailable controls whether zone lookups return HTTP 503.
func (f *Fake) SetZoneLookupUnavailable(unavailable bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.zoneLookupUnavailable = unavailable
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// seed adds a pre-existing token, as left behind by an earlier process.
func (f *Fake) Seed(name, status string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := randHex(16)
	f.tokens[id] = &Token{ID: id, Name: name, Value: "cfat_" + randHex(20), Status: status, ExpiresOn: time.Now().Add(time.Hour)}
	f.order = append(f.order, id)
	return id
}

func (f *Fake) Snapshot() []Token {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]Token, 0, len(f.tokens))
	for _, id := range f.order {
		if t, ok := f.tokens[id]; ok && !t.System {
			out = append(out, *t)
		}
	}
	return out
}

// remove deletes a token behind Baxter's back.
func (f *Fake) Remove(id string) {
	f.mu.Lock()
	delete(f.tokens, id)
	f.mu.Unlock()
}

func (f *Fake) SetOmitCondition(v bool) {
	f.mu.Lock()
	f.omitCondition = v
	f.mu.Unlock()
}

type createGate struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

// GateCreate holds matching creates and signals when the first one arrives.
func (f *Fake) GateCreate(zoneID string) (started <-chan struct{}, release func()) {
	gate := &createGate{started: make(chan struct{}), release: make(chan struct{})}
	f.mu.Lock()
	f.createGate[zoneID] = gate
	f.mu.Unlock()
	return gate.started, sync.OnceFunc(func() { close(gate.release) })
}

func (f *Fake) Names() []string {
	var out []string
	for _, t := range f.Snapshot() {
		out = append(out, t.Name)
	}
	slices.Sort(out)
	return out
}

func (f *Fake) SetDeleteFailures(n int) {
	f.mu.Lock()
	f.deleteFailures = n
	f.mu.Unlock()
}

func (f *Fake) SetCreateFailure(msg string) {
	f.mu.Lock()
	f.createFailure = msg
	f.mu.Unlock()
}

func (f *Fake) SetUpdateFailure(msg string) {
	f.mu.Lock()
	f.updateFailure = msg
	f.mu.Unlock()
}

// SetClock overrides the clock used for token not_before and expires_on checks.
func (f *Fake) SetClock(now func() time.Time) {
	f.mu.Lock()
	f.clock = now
	f.mu.Unlock()
}

func (f *Fake) now() time.Time {
	f.mu.Lock()
	clock := f.clock
	f.mu.Unlock()
	if clock != nil {
		return clock()
	}
	return time.Now()
}

func (f *Fake) Creates() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.creates
}

func (f *Fake) Counts() (deletes, updates int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.deletes, f.updates
}

func (f *Fake) SeenProtectedAuth() []string {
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

func (f *Fake) serve(w http.ResponseWriter, r *http.Request) {
	if len(r.Header.Values("Baxter-Cloudflare-Grant")) != 0 {
		writeErr(w, http.StatusBadRequest, 10000, "received an internal forwarding header")
		return
	}
	f.mu.Lock()
	if f.rateLimitFailures > 0 {
		f.rateLimitFailures--
		retryAfter := f.rateLimitRetryAfter
		f.mu.Unlock()
		if retryAfter != "" {
			w.Header().Set("Retry-After", retryAfter)
		}
		writeErr(w, http.StatusTooManyRequests, 971, "Rate limit exceeded")
		return
	}
	f.mu.Unlock()

	path := strings.TrimPrefix(r.URL.Path, "/client/v4")
	parts := strings.Split(strings.Trim(path, "/"), "/")
	tokensBase := "accounts/" + AccountID + "/tokens"

	switch {
	case path == "/"+tokensBase+"/verify" && r.Method == http.MethodGet:
		// Authenticated by the token being verified; exempt from IP filtering.
		f.verify(w, r)
	case strings.HasPrefix(path, "/"+tokensBase):
		// Every token-management call needs Account API Tokens Write on the
		// account in the caller's own policy.
		if _, ok := f.authorize(w, r, AccountTokensWriteID, AccountResource); !ok {
			return
		}
		switch {
		case path == "/"+tokensBase+"/permission_groups" && r.Method == http.MethodGet:
			f.listPermissionGroups(w, r)
		case path == "/"+tokensBase && r.Method == http.MethodPost:
			f.create(w, r)
		case path == "/"+tokensBase && r.Method == http.MethodGet:
			f.list(w, r)
		case len(parts) == 4 && r.Method == http.MethodGet:
			f.get(w, parts[3])
		case len(parts) == 4 && r.Method == http.MethodPut:
			f.update(w, r, parts[3])
		case len(parts) == 4 && r.Method == http.MethodDelete:
			f.delete(w, parts[3])
		default:
			writeErr(w, 405, 10000, "method not allowed")
		}
	case path == "/zones" && r.Method == http.MethodGet:
		f.mu.Lock()
		unavailable := f.zoneLookupUnavailable
		f.mu.Unlock()
		if unavailable {
			writeErr(w, http.StatusServiceUnavailable, 1000, "zone lookup unavailable")
			return
		}
		caller, ok := f.authorize(w, r, ZoneReadID, "")
		if !ok {
			return
		}
		if r.URL.Query().Get("account.id") != AccountID {
			writeErr(w, 400, 1001, "unexpected account.id")
			return
		}
		canon := canonicalZoneName(r.URL.Query().Get("name"))
		var out []map[string]any
		if id := f.ZoneID(canon); id != "" && covers(caller, ZoneReadID, "com.cloudflare.api.account.zone."+id) {
			out = append(out, map[string]any{"id": id, "name": canon, "account": map[string]string{"id": AccountID}})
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

// covers reports whether tok grants group on resource; the account resource
// covers its zones. An empty resource accepts any.
func covers(tok Token, group, resource string) bool {
	for _, p := range tok.Policies {
		if p.Effect != "allow" || !slices.ContainsFunc(p.PermissionGroups, func(g GroupRef) bool { return g.ID == group }) {
			continue
		}
		if resource == "" || p.Resources[resource] == "*" || p.Resources[AccountResource] == "*" {
			return true
		}
	}
	return false
}

func (f *Fake) listPermissionGroups(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	all := slices.Clone(f.groups)
	defaultPerPage := f.permGroupPageSize
	f.mu.Unlock()

	if defaultPerPage <= 0 {
		writeJSON(w, 200, all, nil)
		return
	}
	q := r.URL.Query()
	page := 1
	if p, err := strconv.Atoi(q.Get("page")); err == nil && p > 0 {
		page = p
	}
	perPage := defaultPerPage
	if pp, err := strconv.Atoi(q.Get("per_page")); err == nil && pp > 0 {
		perPage = pp
	}
	start := min((page-1)*perPage, len(all))
	end := min(start+perPage, len(all))
	totalPages := (len(all) + perPage - 1) / perPage
	if totalPages == 0 {
		totalPages = 1
	}
	writeJSON(w, 200, all[start:end], map[string]any{
		"result_info": map[string]int{
			"page":        page,
			"per_page":    perPage,
			"count":       end - start,
			"total_count": len(all),
			"total_pages": totalPages,
		},
	})
}

// lookup returns a copy of the live token presented by r, checking its time
// window and IP condition the way Cloudflare does.
func (f *Fake) lookup(r *http.Request) (Token, int, int, string) {
	presented := bearer(r)
	f.mu.Lock()
	var tok *Token
	for _, t := range f.tokens {
		if t.Value == presented {
			tok = t
		}
	}
	var cp Token
	if tok != nil {
		cp = *tok
	}
	f.mu.Unlock()
	now := f.now()
	switch {
	case tok == nil || cp.Status != "active":
		return cp, 401, 1000, "Invalid API Token"
	case !cp.NotBefore.IsZero() && now.Add(2*time.Second).Before(cp.NotBefore),
		!cp.ExpiresOn.IsZero() && !now.Before(cp.ExpiresOn):
		return cp, 401, 1000, "Invalid API Token"
	}
	if cp.Condition != nil && len(cp.Condition.RequestIP.In) > 0 {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		addr, _ := netip.ParseAddr(host)
		allowed := false
		for _, c := range cp.Condition.RequestIP.In {
			if p, err := netip.ParsePrefix(c); err == nil && p.Contains(addr.Unmap()) {
				allowed = true
			}
		}
		if !allowed {
			return cp, 403, 9109, "Cannot use the access token from location"
		}
	}
	return cp, 0, 0, ""
}

func (f *Fake) authorize(w http.ResponseWriter, r *http.Request, group, resource string) (Token, bool) {
	tok, status, code, msg := f.lookup(r)
	if status != 0 {
		writeErr(w, status, code, msg)
		return tok, false
	}
	if !covers(tok, group, resource) {
		writeErr(w, 403, 10000, "Authentication error")
		return tok, false
	}
	return tok, true
}

func (f *Fake) decodeBody(w http.ResponseWriter, r *http.Request) (fakeTokenBody, bool) {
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
		f.mu.Lock()
		groups := slices.Clone(f.groups)
		f.mu.Unlock()
		for _, g := range p.PermissionGroups {
			if !slices.ContainsFunc(groups, func(m map[string]any) bool { return m["id"] == g.ID }) {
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
			} else if res != "com.cloudflare.api.account."+AccountID {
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

func (f *Fake) create(w http.ResponseWriter, r *http.Request) {
	body, ok := f.decodeBody(w, r)
	if !ok {
		return
	}
	f.mu.Lock()
	var gate *createGate
	for res := range body.Policies[0].Resources {
		gate = f.createGate[strings.TrimPrefix(res, "com.cloudflare.api.account.zone.")]
	}
	f.mu.Unlock()
	if gate != nil {
		gate.once.Do(func() { close(gate.started) })
		<-gate.release
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.createFailure != "" {
		writeErr(w, 400, 1001, f.createFailure)
		return
	}
	tok := &Token{
		ID:        randHex(16),
		Name:      body.Name,
		Value:     "cfat_" + randHex(20),
		Status:    "active",
		Policies:  body.Policies,
		Condition: body.Condition,
		NotBefore: parseTime(body.NotBefore),
		ExpiresOn: parseTime(body.ExpiresOn),
	}
	f.creates++
	f.tokens[tok.ID] = tok
	f.order = append(f.order, tok.ID)
	resp := map[string]any{
		"id": tok.ID, "name": tok.Name, "status": tok.Status, "value": tok.Value,
		"policies": tok.Policies, "expires_on": body.ExpiresOn, "not_before": body.NotBefore,
	}
	if tok.Condition != nil && !f.omitCondition {
		resp["condition"] = tok.Condition
	}
	writeJSON(w, 200, resp, nil)
}

func (f *Fake) verify(w http.ResponseWriter, r *http.Request) {
	presented := bearer(r)
	now := f.now()
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, t := range f.tokens {
		if t.Value == presented && t.Status == "active" && (t.ExpiresOn.IsZero() || now.Before(t.ExpiresOn)) {
			writeJSON(w, 200, map[string]any{"id": t.ID, "status": t.Status}, nil)
			return
		}
	}
	writeErr(w, 401, 1000, "Invalid API Token")
}

// roll gives a token a new value behind Baxter's back, keeping its ID.
func (f *Fake) Roll(id string) {
	f.mu.Lock()
	f.tokens[id].Value = "cfat_" + randHex(20)
	f.mu.Unlock()
}

func (f *Fake) get(w http.ResponseWriter, id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	tok, ok := f.tokens[id]
	if !ok {
		writeErr(w, 404, 1003, "token not found")
		return
	}
	writeJSON(w, 200, map[string]any{"id": tok.ID, "name": tok.Name, "status": tok.Status}, nil)
}

func (f *Fake) update(w http.ResponseWriter, r *http.Request, id string) {
	body, ok := f.decodeBody(w, r)
	if !ok {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.updateFailure != "" {
		writeErr(w, 400, 1001, f.updateFailure)
		return
	}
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

func (f *Fake) delete(w http.ResponseWriter, id string) {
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

func (f *Fake) list(w http.ResponseWriter, r *http.Request) {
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
func (f *Fake) protected(w http.ResponseWriter, r *http.Request, resource string) {
	presented := bearer(r)
	f.mu.Lock()
	f.protectedAuth = append(f.protectedAuth, presented)
	f.mu.Unlock()
	tok, status, code, msg := f.lookup(r)
	if status != 0 {
		writeErr(w, status, code, msg)
		return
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
	if f.gzipEcho && r.URL.Query().Get("echo") == "gzip" {
		f.mu.Lock()
		f.gzipEchoes++
		f.mu.Unlock()
		w.Header().Set("Content-Encoding", "gzip")
		zip := gzip.NewWriter(w)
		defer zip.Close()
		w = gzipResponse{ResponseWriter: w, zip: zip}
	}
	writeJSON(w, 200, []any{map[string]string{"id": "rec1", "type": "A", "note": "ok"}}, nil)
}

type gzipResponse struct {
	http.ResponseWriter
	zip *gzip.Writer
}

func (w gzipResponse) Write(p []byte) (int, error) { return w.zip.Write(p) }

func (f *Fake) GzipEchoes() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.gzipEchoes
}

func (f *Fake) AddToken(token Token) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokens[token.ID] = &token
	f.order = append(f.order, token.ID)
}
