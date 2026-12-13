package hcloudproxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type recordedUpstreamReq struct {
	Method      string
	Path        string
	RawQuery    string
	Headers     http.Header
	AuthHeader  string
	Body        string
	Route       string
	ResourceID  string
	Class       RouteClass
	ProjectHint string
}

type fakeResource struct {
	Collection string
	ID         int64
	Type       string
	Name       string
	Labels     map[string]string
	Extra      map[string]any
	Drop       []string // fields removed from responses (incomplete upstream data)
}

// fakeHetznerAPI implements a TLS-backed fake Hetzner API driven directly from
// the package's route table. It validates project tokens, stores resources with
// labels, and records every request that reaches it.
type fakeHetznerAPI struct {
	srv     *httptest.Server
	caPEM   string
	matcher *routeMatcher

	mu            sync.Mutex
	tokens        map[string]string                             // bearer token -> project name
	resources     map[string]map[string]map[int64]*fakeResource // project -> collectionPath -> id -> resource
	nextID        int64
	recorded      []recordedUpstreamReq
	onRequest     func(r *http.Request, matched *MatchedRoute) // optional hook for slow/blocking tests
	omitPageMeta  bool                                         // list responses without meta.pagination
	listMangle    string                                       // "page_mismatch", "skip", "early_end" or "trailing": corrupt list responses
	getMangle     string                                       // "wrong_id" or "trailing": corrupt single-resource responses
	keepOnDelete  bool                                         // DELETE succeeds but the resource stays (asynchronous deletion)
	rateLimitNext int
	rateLimitHdrs http.Header
}

func (f *fakeHetznerAPI) setRateLimit(n int, limit, remaining, reset string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rateLimitNext = n
	hdrs := make(http.Header, 3)
	if limit != "" {
		hdrs.Set("RateLimit-Limit", limit)
	}
	if remaining != "" {
		hdrs.Set("RateLimit-Remaining", remaining)
	}
	if reset != "" {
		hdrs.Set("RateLimit-Reset", reset)
	}
	f.rateLimitHdrs = hdrs
}

func startFakeHetznerAPI(t testing.TB, projectTokens map[string]string, routes ...[]Route) *fakeHetznerAPI {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "fake-hetzner-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost", "api.hetzner.cloud", "api.hetzner.com"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}

	if len(routes) == 0 {
		routes = [][]Route{CloudRoutes, HetznerRoutes}
	}
	f := &fakeHetznerAPI{
		matcher:   newRouteMatcher(routes...),
		tokens:    make(map[string]string, len(projectTokens)),
		resources: make(map[string]map[string]map[int64]*fakeResource),
		nextID:    1000,
	}
	for proj, tok := range projectTokens {
		f.tokens["Bearer "+tok] = proj
		f.resources[proj] = make(map[string]map[int64]*fakeResource)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(f.serveHTTP))
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leafDER},
			PrivateKey:  leafKey,
		}},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	f.srv = srv
	f.caPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	return f
}

func (f *fakeHetznerAPI) cloudBaseURL() string {
	return f.srv.URL + "/v1"
}

func (f *fakeHetznerAPI) hetznerBaseURL() string {
	return f.srv.URL + "/hetzner-v1"
}

func (f *fakeHetznerAPI) seed(project, collectionPath string, id int64, name string, labels map[string]string, extra map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.resources[project] == nil {
		f.resources[project] = make(map[string]map[int64]*fakeResource)
	}
	if f.resources[project][collectionPath] == nil {
		f.resources[project][collectionPath] = make(map[int64]*fakeResource)
	}
	lblCopy := make(map[string]string, len(labels))
	for k, v := range labels {
		lblCopy[k] = v
	}
	extCopy := make(map[string]any, len(extra))
	for k, v := range extra {
		extCopy[k] = v
	}
	f.resources[project][collectionPath][id] = &fakeResource{
		Collection: collectionPath,
		ID:         id,
		Name:       name,
		Labels:     lblCopy,
		Extra:      extCopy,
	}
}

func (f *fakeHetznerAPI) requests() []recordedUpstreamReq {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recordedUpstreamReq(nil), f.recorded...)
}

func (f *fakeHetznerAPI) resetRequests() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recorded = nil
}

func (f *fakeHetznerAPI) setMangle(list, get string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listMangle, f.getMangle = list, get
}

func (f *fakeHetznerAPI) setKeepOnDelete(v bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keepOnDelete = v
}

func (f *fakeHetznerAPI) setOmitPageMeta(v bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.omitPageMeta = v
}

// preflightGETs counts the GETs recorded before the first forwarded mutation,
// leaving out the post-dispatch re-check that follows it.
func (f *fakeHetznerAPI) preflightGETs() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, r := range f.recorded {
		if r.Method != http.MethodGet {
			break
		}
		n++
	}
	return n
}

func (f *fakeHetznerAPI) nonPreflightRequests() []recordedUpstreamReq {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []recordedUpstreamReq
	for _, r := range f.recorded {
		if r.Method != http.MethodGet {
			out = append(out, r)
		}
	}
	return out
}

func (f *fakeHetznerAPI) serveHTTP(w http.ResponseWriter, r *http.Request) {
	bodyBytes, _ := io.ReadAll(r.Body)
	auth := r.Header.Get("Authorization")

	f.mu.Lock()
	proj, ok := f.tokens[auth]
	hook := f.onRequest
	f.mu.Unlock()

	if !ok {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"code":"unauthorized","message":"invalid token"}}`))
		return
	}

	var (
		matched *MatchedRoute
		found   bool
	)
	if strings.HasPrefix(r.URL.EscapedPath(), "/hetzner-v1") {
		subpath := strings.TrimPrefix(r.URL.EscapedPath(), "/hetzner-v1")
		matched, found = f.matcher.Match(APIHetzner, r.Method, subpath)
	} else {
		subpath := strings.TrimPrefix(r.URL.EscapedPath(), "/v1")
		matched, found = f.matcher.Match(APICloud, r.Method, subpath)
	}

	rec := recordedUpstreamReq{
		Method:      r.Method,
		Path:        r.URL.Path,
		RawQuery:    r.URL.RawQuery,
		Headers:     r.Header.Clone(),
		AuthHeader:  auth,
		Body:        string(bodyBytes),
		ProjectHint: proj,
	}
	if found {
		rec.Route = matched.Route.Template
		rec.ResourceID = matched.PrimaryID
		rec.Class = matched.Route.Class
	}
	f.mu.Lock()
	f.recorded = append(f.recorded, rec)
	f.mu.Unlock()

	if hook != nil {
		hook(r, matched)
	}

	w.Header().Set("Content-Type", "application/json")

	f.mu.Lock()
	if f.rateLimitNext > 0 {
		f.rateLimitNext--
		hdrs := f.rateLimitHdrs.Clone()
		f.mu.Unlock()
		for k, vals := range hdrs {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":{"code":"rate_limit_exceeded","message":"rate limit exceeded"}}`))
		return
	}
	f.mu.Unlock()

	if !found {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"unknown route"}}`))
		return
	}

	rt := matched.Route
	f.mu.Lock()
	defer f.mu.Unlock()

	colPath := rt.ResourcePath
	if colPath == "" {
		// Derive collection path from first segment for GET routes.
		segs := strings.Split(strings.TrimPrefix(rt.Template, "/"), "/")
		colPath = "/" + segs[0]
	}

	// Reject uppercase DNS RRSet names in path to match Hetzner Cloud API.
	if rrName := matched.Params["rr_name"]; rrName != "" && hasASCIIUpper(rrName) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"error":{"code":"invalid_input","message":"RRSet name must be in lower case"}}`))
		return
	}

	// RRSet GET.
	if rt.Method == http.MethodGet && rt.Template == "/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}" {
		zoneID, _ := strconv.ParseInt(matched.PrimaryID, 10, 64)
		if zoneID == 0 {
			for id, zone := range f.resources[proj]["/zones"] {
				if zone.Name == matched.PrimaryID {
					zoneID = id
					break
				}
			}
		}
		if zoneID == 0 {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"zone not found"}}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"rrset": map[string]any{
			"id": matched.Params["rr_name"] + "/" + matched.Params["rr_type"], "name": matched.Params["rr_name"],
			"type": matched.Params["rr_type"], "ttl": 3600, "labels": map[string]any{"owner": "x"}, "zone": zoneID,
			"records": []any{map[string]any{"value": "198.51.100.1", "comment": "c"}},
		}})
		return
	}

	// Storage Box snapshot or subaccount GET, stored under the collection
	// "/storage_boxes/<box>/snapshots" or ".../subaccounts".
	if rt.Method == http.MethodGet && (rt.Template == "/storage_boxes/{id}/snapshots/{snapshot_id}" || rt.Template == "/storage_boxes/{id}/subaccounts/{subaccount_id}") {
		kind, param, wrapper := "/snapshots", "snapshot_id", "snapshot"
		if strings.Contains(rt.Template, "subaccounts") {
			kind, param, wrapper = "/subaccounts", "subaccount_id", "subaccount"
		}
		childID, _ := strconv.ParseInt(matched.Params[param], 10, 64)
		if res := f.resources[proj]["/storage_boxes/"+matched.Params["id"]+kind][childID]; res != nil {
			obj := res.toMap()
			if _, ok := obj["storage_box"]; !ok {
				obj["storage_box"], _ = strconv.ParseInt(matched.Params["id"], 10, 64)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{wrapper: obj})
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"resource not found"}}`))
		return
	}

	// Single resource GET (supports numeric ID or zone name for /zones/{id_or_name}).
	if rt.Method == http.MethodGet && len(rt.IDParams) == 1 && strings.Count(rt.Template, "/") == 2 && !strings.Contains(rt.Template, "/actions") {
		var res *fakeResource
		if col := f.resources[proj][colPath]; col != nil {
			if id, err := strconv.ParseInt(matched.PrimaryID, 10, 64); err == nil {
				res = col[id]
			} else if colPath == "/zones" {
				for _, cand := range col {
					if cand.Name == matched.PrimaryID {
						res = cand
						break
					}
				}
			}
		}
		if res != nil {
			wrapper := wrapperKeyForResourceType(rt.ResourceType)
			obj := res.toMap()
			if f.getMangle == "wrong_id" {
				obj["id"] = res.ID + 1
			}
			respObj := map[string]any{wrapper: obj}
			_ = json.NewEncoder(w).Encode(respObj)
			if f.getMangle == "trailing" {
				_, _ = w.Write([]byte(`{"x":1}`))
			}
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"resource not found"}}`))
		return
	}

	// List GET (supports name, label_selector, page, per_page pagination)
	if rt.Method == http.MethodGet {
		q := r.URL.Query()
		filterName := q.Get("name")
		filterSel := q.Get("label_selector")
		page := 1
		if p, err := strconv.Atoi(q.Get("page")); err == nil && p > 0 {
			page = p
		}
		perPage := 25
		if rawPP := q.Get("per_page"); rawPP != "" {
			pp, err := strconv.Atoi(rawPP)
			if err != nil || pp < 1 || pp > 50 {
				w.WriteHeader(http.StatusUnprocessableEntity)
				_, _ = w.Write([]byte(`{"error":{"code":"invalid_input","message":"per_page must be between 1 and 50"}}`))
				return
			}
			perPage = pp
		}

		var all []*fakeResource
		if col := f.resources[proj][colPath]; col != nil {
			for _, res := range col {
				if filterName != "" && res.Name != filterName {
					continue
				}
				if filterSel != "" && !fakeMatchesLabelSelector(res.Labels, filterSel) {
					continue
				}
				if typ := q.Get("type"); typ != "" && fmt.Sprint(res.Extra["type"]) != typ {
					continue
				}
				if bound := q.Get("bound_to"); bound != "" && fmt.Sprint(res.Extra["bound_to"]) != bound {
					continue
				}
				all = append(all, res)
			}
		}
		sort.Slice(all, func(i, j int) bool { return all[i].ID < all[j].ID })

		total := len(all)
		start := (page - 1) * perPage
		if start > total {
			start = total
		}
		end := start + perPage
		if end > total {
			end = total
		}
		items := make([]map[string]any, 0, end-start)
		for _, res := range all[start:end] {
			items = append(items, res.toMap())
		}
		lastPage := 1
		if total > 0 {
			lastPage = (total + perPage - 1) / perPage
		}
		var nextPage any
		if page < lastPage {
			nextPage = page + 1
		}
		respObj := map[string]any{
			strings.TrimPrefix(colPath, "/"): items,
			"project":                        proj,
			"meta": map[string]any{
				"pagination": map[string]any{
					"page":          page,
					"per_page":      perPage,
					"next_page":     nextPage,
					"last_page":     lastPage,
					"total_entries": total,
				},
			},
		}
		if f.omitPageMeta {
			delete(respObj, "meta")
		} else {
			pag := respObj["meta"].(map[string]any)["pagination"].(map[string]any)
			switch f.listMangle {
			case "page_mismatch":
				pag["page"] = page + 1
			case "skip":
				if nextPage != nil {
					pag["next_page"] = page + 2
					pag["last_page"] = lastPage + 1
				}
			case "early_end":
				pag["next_page"] = nil
				pag["last_page"] = page + 1
			}
		}
		_ = json.NewEncoder(w).Encode(respObj)
		if f.listMangle == "trailing" {
			_, _ = w.Write([]byte(`{"x":1}`))
		}
		return
	}

	// Create POST
	if rt.ResourceType == "zone_rrset" && rt.Method == http.MethodPost && rt.Action == "" {
		var body map[string]any
		_ = json.Unmarshal(bodyBytes, &body)
		if name, ok := body["name"].(string); ok && hasASCIIUpper(name) {
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"error":{"code":"invalid_input","message":"RRSet name must be in lower case"}}`))
			return
		}
		name, _ := body["name"].(string)
		if name == "" {
			name = "created"
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"rrset": map[string]any{"name": name}})
		return
	}
	if rt.Class == ClassCreate || (rt.ResourceType == "zone" && rt.Method == http.MethodPost && rt.Action == "") {
		if rt.ResourceType == "zone" && rt.Method == http.MethodPost && rt.Action == "" {
			var body map[string]any
			_ = json.Unmarshal(bodyBytes, &body)
			if name, ok := body["name"].(string); ok && hasASCIIUpper(name) {
				w.WriteHeader(http.StatusUnprocessableEntity)
				_, _ = w.Write([]byte(`{"error":{"code":"invalid_input","message":"zone name must be in lower case"}}`))
				return
			}
			if rrsets, ok := body["rrsets"].([]any); ok {
				for _, elem := range rrsets {
					rr, ok := elem.(map[string]any)
					if !ok {
						continue
					}
					if name, ok := rr["name"].(string); ok && hasASCIIUpper(name) {
						w.WriteHeader(http.StatusUnprocessableEntity)
						_, _ = w.Write([]byte(`{"error":{"code":"invalid_input","message":"RRSet name must be in lower case"}}`))
						return
					}
				}
			}
		}
	}
	if rt.Class == ClassCreate {
		if rt.ResourceType == "storage_box_snapshot" || rt.ResourceType == "storage_box_subaccount" {
			f.nextID++
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"action": map[string]any{"id": f.nextID, "status": "running"},
			})
			return
		}
		var body map[string]any
		_ = json.Unmarshal(bodyBytes, &body)
		f.nextID++
		id := f.nextID
		labels := map[string]string{}
		if rawLbls, ok := body["labels"].(map[string]any); ok {
			for k, v := range rawLbls {
				if s, ok := v.(string); ok {
					labels[k] = s
				}
			}
		}
		name, _ := body["name"].(string)
		if f.resources[proj][colPath] == nil {
			f.resources[proj][colPath] = make(map[int64]*fakeResource)
		}
		res := &fakeResource{Collection: colPath, ID: id, Name: name, Labels: labels}
		f.resources[proj][colPath][id] = res
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			rt.WrapperKey: res.toMap(),
		})
		return
	}

	// Modify PUT
	if rt.Class == ClassModify {
		if rt.ResourceType == "zone_rrset" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"rrset": map[string]any{
					"name": matched.Params["rr_name"],
					"type": matched.Params["rr_type"],
				},
			})
			return
		}
		if rt.ResourceType == "storage_box_snapshot" || rt.ResourceType == "storage_box_subaccount" {
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
			return
		}
		var res *fakeResource
		if col := f.resources[proj][colPath]; col != nil {
			if id, err := strconv.ParseInt(matched.PrimaryID, 10, 64); err == nil {
				res = col[id]
			} else if colPath == "/zones" {
				for _, cand := range col {
					if cand.Name == matched.PrimaryID {
						res = cand
						break
					}
				}
			}
		}
		if res == nil {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":"not_found"}}`))
			return
		}
		var body map[string]any
		_ = json.Unmarshal(bodyBytes, &body)
		if name, ok := body["name"].(string); ok {
			res.Name = name
		}
		if rawLbls, ok := body["labels"].(map[string]any); ok {
			newLbls := make(map[string]string, len(rawLbls))
			for k, v := range rawLbls {
				if s, ok := v.(string); ok {
					newLbls[k] = s
				}
			}
			res.Labels = newLbls
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			rt.WrapperKey: res.toMap(),
		})
		return
	}

	// Delete DELETE
	if rt.Method == http.MethodDelete {
		if !f.keepOnDelete && rt.ResourceType != "zone_rrset" && rt.ResourceType != "storage_box_snapshot" && rt.ResourceType != "storage_box_subaccount" {
			id, _ := strconv.ParseInt(matched.PrimaryID, 10, 64)
			if col := f.resources[proj][colPath]; col != nil {
				delete(col, id)
			}
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"action":{"id":1,"status":"success"}}`))
		return
	}

	// Actions (including dangerous)
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"action": map[string]any{
			"id":      1,
			"command": rt.Action,
			"status":  "running",
		},
	})
}

func (r *fakeResource) toMap() map[string]any {
	m := fakeRequiredFields(r.Collection)
	m["id"] = r.ID
	m["name"] = r.Name
	m["labels"] = r.Labels
	for k, v := range r.Extra {
		m[k] = v
	}
	for _, k := range r.Drop {
		delete(m, k)
	}
	return m
}

// fakeRequiredFields returns the attachment fields the vendored spec marks as
// required, set to "nothing attached". Seeds override them through Extra.
func fakeRequiredFields(collection string) map[string]any {
	switch collection {
	case "/servers":
		return map[string]any{
			"public_net":      map[string]any{"ipv4": nil, "ipv6": nil, "floating_ips": []any{}, "firewalls": []any{}},
			"private_net":     []any{},
			"volumes":         []any{},
			"load_balancers":  []any{},
			"placement_group": nil,
			"backup_window":   nil,
		}
	case "/volumes":
		return map[string]any{"server": nil, "assignee": nil}
	case "/floating_ips":
		return map[string]any{"server": nil}
	case "/primary_ips":
		return map[string]any{"assignee_id": nil, "assignee_type": "server"}
	case "/firewalls":
		return map[string]any{"applied_to": []any{}}
	case "/networks":
		return map[string]any{"subnets": []any{}, "servers": []any{}, "load_balancers": []any{}, "expose_routes_to_vswitch": false}
	case "/load_balancers":
		return map[string]any{"targets": []any{}, "public_net": map[string]any{"ipv4": map[string]any{"ip": "203.0.113.10"}, "ipv6": nil}, "private_net": []any{}}
	case "/placement_groups":
		return map[string]any{"servers": []any{}}
	case "/certificates":
		return map[string]any{"used_by": []any{}, "type": "uploaded", "domain_names": []any{}}
	case "/images":
		return map[string]any{"bound_to": nil, "created_from": nil}
	}
	return map[string]any{}
}

func wrapperKeyForResourceType(rt string) string {
	switch rt {
	case "server", "volume", "floating_ip", "primary_ip", "firewall", "network",
		"load_balancer", "image", "ssh_key", "placement_group", "certificate", "zone",
		"action", "datacenter", "iso", "location", "server_type", "load_balancer_type":
		return rt
	default:
		return rt
	}
}

func fakeMatchesLabelSelector(labels map[string]string, sel string) bool {
	for _, clause := range strings.Split(sel, ",") {
		clause = strings.TrimSpace(clause)
		if clause == "" {
			continue
		}
		if k, v, ok := strings.Cut(clause, "=="); ok {
			if labels[strings.TrimSpace(k)] != strings.TrimSpace(v) {
				return false
			}
			continue
		}
		if k, v, ok := strings.Cut(clause, "="); ok {
			if labels[strings.TrimSpace(k)] != strings.TrimSpace(v) {
				return false
			}
			continue
		}
		return false
	}
	return true
}
