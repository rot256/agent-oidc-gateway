package hcloudproxy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

func pi(perm, target string) credservice.PairInput {
	return credservice.PairInput{Permission: perm, Target: target}
}

func TestServerDeleteAttachmentVariants(t *testing.T) {
	h := newTestHarness(t)
	tok, _, _ := h.grantToken(pi("hcloud:write", "staging[env=dev]"))
	srv := func(id int64, extra map[string]any) {
		h.api.seed("staging", "/servers", id, "s", map[string]string{"env": "dev"}, extra)
	}
	pub := func(m map[string]any) map[string]any {
		base := map[string]any{"ipv4": nil, "ipv6": nil, "floating_ips": []any{}, "firewalls": []any{}}
		for k, v := range m {
			base[k] = v
		}
		return map[string]any{"public_net": base}
	}
	h.api.seed("staging", "/firewalls", 53, "sel-fw", map[string]string{}, map[string]any{
		"applied_to": []any{map[string]any{"type": "label_selector", "label_selector": map[string]any{"selector": "env=dev"}}}})
	h.api.seed("staging", "/firewalls", 55, "other-sel-fw", map[string]string{}, map[string]any{
		"applied_to": []any{map[string]any{"type": "label_selector", "label_selector": map[string]any{"selector": "env=prod"}}}})
	h.api.seed("staging", "/firewalls", 56, "untyped-fw", map[string]string{}, map[string]any{
		"applied_to": []any{map[string]any{"label_selector": map[string]any{"selector": "env=dev"}}}})
	h.api.seed("staging", "/load_balancers", 72, "sel-lb", map[string]string{}, map[string]any{
		"targets": []any{map[string]any{"type": "label_selector", "label_selector": map[string]any{"selector": "env=dev"}}}})
	h.api.seed("staging", "/load_balancers", 73, "direct-lb", map[string]string{}, map[string]any{
		"targets": []any{map[string]any{"type": "server", "server": map[string]any{"id": int64(410)}}}})
	h.api.seed("staging", "/load_balancers", 74, "ip-lb", map[string]string{}, map[string]any{
		"targets": []any{map[string]any{"type": "ip", "ip": map[string]any{"ip": "10.0.0.5"}}}})
	h.api.seed("staging", "/load_balancers", 76, "odd-lb", map[string]string{}, map[string]any{
		"targets": []any{map[string]any{"type": "cloud_thing"}}})

	srv(400, map[string]any{"volumes": []any{int64(21)}})
	srv(401, pub(map[string]any{"ipv4": map[string]any{"id": int64(41), "ip": "1.2.3.4"}}))
	srv(402, pub(map[string]any{"ipv6": map[string]any{"id": int64(41)}}))
	srv(403, pub(map[string]any{"floating_ips": []any{int64(31)}}))
	srv(404, map[string]any{"private_net": []any{map[string]any{"network": int64(61)}}})
	srv(405, map[string]any{"placement_group": map[string]any{"id": int64(101)}})
	srv(406, pub(map[string]any{"firewalls": []any{map[string]any{"id": int64(51), "status": "applied"}}}))
	srv(407, pub(map[string]any{"firewalls": []any{map[string]any{"id": int64(53), "status": "applied"}}}))
	srv(408, map[string]any{"load_balancers": []any{int64(72)}})
	srv(409, pub(map[string]any{"firewalls": []any{map[string]any{"id": int64(55), "status": "applied"}}}))
	srv(410, map[string]any{"load_balancers": []any{int64(73)}})
	srv(411, map[string]any{"load_balancers": []any{int64(74)}})
	srv(412, pub(map[string]any{"ipv4": map[string]any{"ip": "1.2.3.4"}}))
	srv(413, pub(map[string]any{"floating_ips": []any{"31"}}))
	srv(414, map[string]any{"volumes": nil})
	srv(415, map[string]any{"placement_group": int64(101)})
	srv(416, map[string]any{"volumes": []any{int64(20)}, "private_net": []any{map[string]any{"network": int64(60)}}, "placement_group": map[string]any{"id": int64(100)}})
	srv(417, map[string]any{"volumes": []any{int64(9999)}})
	srv(418, pub(map[string]any{"firewalls": []any{map[string]any{"id": int64(56), "status": "applied"}}}))
	srv(419, map[string]any{"load_balancers": []any{int64(76)}})
	runProbes(t, h, tok, []probe{
		{"foreign volume", "DELETE", cl + "/servers/400", "", "deny"},
		{"foreign primary ipv4", "DELETE", cl + "/servers/401", "", "deny"},
		{"foreign primary ipv6", "DELETE", cl + "/servers/402", "", "deny"},
		{"foreign floating ip", "DELETE", cl + "/servers/403", "", "deny"},
		{"foreign network", "DELETE", cl + "/servers/404", "", "deny"},
		{"foreign placement group", "DELETE", cl + "/servers/405", "", "deny"},
		// Positive evidence is required for a foreign holder.
		{"foreign fw, not listing server", "DELETE", cl + "/servers/406", "", "deny"},
		{"foreign fw by matching selector", "DELETE", cl + "/servers/407", "", "allow"},
		{"foreign lb by matching selector", "DELETE", cl + "/servers/408", "", "allow"},
		{"foreign fw, selector does not match", "DELETE", cl + "/servers/409", "", "deny"},
		{"foreign lb direct", "DELETE", cl + "/servers/410", "", "deny"},
		{"foreign lb ip-target only", "DELETE", cl + "/servers/411", "", "deny"},
		{"foreign fw entry without type", "DELETE", cl + "/servers/418", "", "deny"},
		{"foreign lb unknown target type", "DELETE", cl + "/servers/419", "", "deny"},
		{"primary ip without id", "DELETE", cl + "/servers/412", "", "deny"},
		{"floating ip string id", "DELETE", cl + "/servers/413", "", "deny"},
		{"volumes null", "DELETE", cl + "/servers/414", "", "deny"},
		{"placement group bare id", "DELETE", cl + "/servers/415", "", "deny"},
		{"all deps in scope", "DELETE", cl + "/servers/416", "", "allow"},
		{"dangling volume", "DELETE", cl + "/servers/417", "", "deny"},
	})
}

// Leaving a placement group needs the group in scope, like deleting the server does.
func TestRemoveFromForeignPlacementGroup(t *testing.T) {
	h := newTestHarness(t)
	tok, _, _ := h.grantToken(pi("hcloud:write", "staging[env=dev]"))
	h.api.seed("staging", "/servers", 405, "s", map[string]string{"env": "dev"}, map[string]any{"placement_group": map[string]any{"id": int64(101)}})
	h.api.seed("staging", "/servers", 406, "s", map[string]string{"env": "dev"}, map[string]any{"placement_group": map[string]any{"id": int64(100)}})
	h.api.seed("staging", "/servers", 407, "s", map[string]string{"env": "dev"}, map[string]any{"placement_group": int64(100)})
	mustDeny(t, h, "DELETE", cl+"/servers/405", tok, "")
	mustDeny(t, h, "POST", cl+"/servers/405/actions/remove_from_placement_group", tok, "")
	mustDeny(t, h, "POST", cl+"/servers/407/actions/remove_from_placement_group", tok, "")
	mustForward(t, h, "POST", cl+"/servers/406/actions/remove_from_placement_group", tok, "")
	mustForward(t, h, "POST", cl+"/servers/10/actions/remove_from_placement_group", tok, "")
}

func TestDiskContentNeedsDangerous(t *testing.T) {
	h := newTestHarness(t)
	w, _, _ := h.grantToken(pi("hcloud:write", "staging[env=dev]"))
	wAll, _, _ := h.grantToken(pi("hcloud:write", "staging"))
	wd, _, _ := h.grantToken(pi("hcloud:write", "staging[env=dev]"), pi("hcloud:dangerous", "staging[env=dev]"))
	wAllD, _, _ := h.grantToken(pi("hcloud:write", "staging"), pi("hcloud:dangerous", "staging[env=dev]"))
	body := func(img string) string { return `{"name":"x","server_type":"cx22","image":` + img + `}` }
	for _, tok := range []string{w, wAll} {
		runProbes(t, h, tok, []probe{
			{"snapshot id", "POST", cl + "/servers", body(`80`), "deny"},
			{"snapshot string id", "POST", cl + "/servers", body(`"80"`), "deny"},
			{"backup id", "POST", cl + "/servers", body(`83`), "deny"},
			{"system by name", "POST", cl + "/servers", body(`"ubuntu-24.04"`), "allow"},
			{"system by id", "POST", cl + "/servers", body(`82`), "allow"},
			{"enable_backup", "POST", cl + "/servers/10/actions/enable_backup", "", "deny"},
			{"create_image", "POST", cl + "/servers/10/actions/create_image", "", "deny"},
			{"rebuild", "POST", cl + "/servers/10/actions/rebuild", `{"image":"ubuntu-24.04"}`, "deny"},
			{"attach_iso", "POST", cl + "/servers/10/actions/attach_iso", `{"iso":"x"}`, "deny"},
			{"enable_rescue", "POST", cl + "/servers/10/actions/enable_rescue", "", "deny"},
			{"reset_password", "POST", cl + "/servers/10/actions/reset_password", "", "deny"},
			{"request_console", "POST", cl + "/servers/10/actions/request_console", "", "deny"},
		})
	}
	runProbes(t, h, wd, []probe{
		{"in-scope snapshot", "POST", cl + "/servers", body(`80`), "allow"},
		{"in-scope backup", "POST", cl + "/servers", body(`83`), "allow"},
		{"foreign snapshot", "POST", cl + "/servers", body(`81`), "deny"},
		{"foreign backup", "POST", cl + "/servers", body(`84`), "deny"},
		{"enable_backup in scope", "POST", cl + "/servers/10/actions/enable_backup", "", "allow"},
		{"enable_backup foreign", "POST", cl + "/servers/12/actions/enable_backup", "", "deny"},
	})
	runProbes(t, h, wAllD, []probe{
		{"writeAll+scoped danger: in-scope snapshot", "POST", cl + "/servers", body(`80`), "allow"},
		{"writeAll+scoped danger: foreign snapshot", "POST", cl + "/servers", body(`81`), "deny"},
		{"writeAll+scoped danger: foreign backup", "POST", cl + "/servers", body(`84`), "deny"},
		{"writeAll+scoped danger: rescue foreign", "POST", cl + "/servers/12/actions/enable_rescue", "", "deny"},
	})
}

// hcloud:write can move volumes, which gives access to their contents
// (documented in permissions.md). This test pins that behaviour.
func TestVolumeMoveIsPlainWrite(t *testing.T) {
	h := newTestHarness(t)
	h.api.seed("staging", "/volumes", 23, "dev-vol-on-10", map[string]string{"env": "dev"}, map[string]any{"server": int64(10)})
	tok, _, _ := h.grantToken(pi("hcloud:write", "staging[env=dev]"))
	mustForward(t, h, "POST", cl+"/volumes/23/actions/detach", tok, "")
	mustForward(t, h, "POST", cl+"/servers", tok, `{"name":"x","server_type":"cx22","image":"ubuntu-24.04","ssh_keys":["dev-key"],"volumes":[23]}`)
	all, _, _ := h.grantToken(pi("hcloud:write", "staging"))
	mustForward(t, h, "POST", cl+"/volumes/22/actions/detach", all, "")
	mustForward(t, h, "POST", cl+"/servers", all, `{"name":"x","server_type":"cx22","image":"ubuntu-24.04","volumes":[22,21]}`)
}

// A project-wide write grant cannot put a scope label onto a resource, so a
// label-scoped dangerous grant next to it stays bounded by its label.
func TestWriteAllCannotRelabelIntoScopedDangerous(t *testing.T) {
	h := newTestHarness(t)
	tok, _, _ := h.grantToken(pi("hcloud:write", "staging"), pi("hcloud:dangerous", "staging[env=dev]"))
	mustDeny(t, h, "POST", cl+"/servers/12/actions/enable_rescue", tok, "")
	mustDeny(t, h, "POST", cl+"/servers", tok, `{"name":"x","server_type":"cx22","image":81}`)
	mustDeny(t, h, "PUT", cl+"/servers/12", tok, `{"labels":{"env":"dev"}}`)
	mustDeny(t, h, "PUT", cl+"/images/81", tok, `{"labels":{"env":"dev"}}`)
	mustDeny(t, h, "PUT", cl+"/servers/11", tok, `{"labels":{"env":"dev"}}`)
	mustDeny(t, h, "POST", cl+"/servers", tok, `{"name":"x","image":82,"labels":{"env":"dev"}}`)
	mustDeny(t, h, "POST", cl+"/servers/12/actions/create_image", tok, `{"labels":{"env":"dev"}}`)
	// The dangerous operations stay refused.
	mustDeny(t, h, "POST", cl+"/servers/12/actions/enable_rescue", tok, "")
	mustDeny(t, h, "POST", cl+"/servers", tok, `{"name":"x","server_type":"cx22","image":81}`)
	// Ordinary label work stays possible: updating other keys while keeping the label.
	mustForward(t, h, "PUT", cl+"/servers/12", tok, `{"labels":{"env":"prod","app":"web"}}`)
	mustForward(t, h, "PUT", cl+"/servers/10", tok, `{"labels":{"env":"dev","app":"web"}}`)
	mustDeny(t, h, "PUT", cl+"/servers/10", tok, `{"labels":{"app":"web"}}`)
	// The rule is per key: no value of a scope key can be set without the matching write scope.
	mustDeny(t, h, "POST", cl+"/servers", tok, `{"name":"x","image":82,"labels":{"env":"prod"}}`)
	mustForward(t, h, "POST", cl+"/servers", tok, `{"name":"x","image":82,"labels":{"app":"web"}}`)
	mustDeny(t, h, "POST", cl+"/servers", tok, `{"name":"x","image":82,"labels":{"env":""}}`)
	mustDeny(t, h, "PUT", cl+"/servers/11", tok, `{"labels":{"env":""}}`)
}

func TestScopeLabelWrites(t *testing.T) {
	h := newTestHarnessWithConfig(t, []string{"team"}, reserveTeamLabel)

	// A scoped write grant can stamp a new resource but cannot relabel an existing one.
	both, _, _ := h.grantToken(pi("hcloud:write", "staging"), pi("hcloud:write", "staging[env=dev]"), pi("hcloud:dangerous", "staging[env=dev]"))
	mustDeny(t, h, "PUT", cl+"/servers/11", both, `{"labels":{"env":"dev"}}`)
	mustDeny(t, h, "PUT", cl+"/servers/12", both, `{"labels":{"env":"dev"}}`)
	mustDeny(t, h, "PUT", cl+"/servers/12", both, `{"labels":{"env":"qa"}}`)
	// Scoped dangerous injecting its own label on create_image is allowed.
	d, _, _ := h.grantToken(pi("hcloud:dangerous", "staging[env=dev]"))
	w := mustForward(t, h, "POST", cl+"/servers/10/actions/create_image", d, `{"type":"snapshot"}`)
	if !strings.Contains(w.Body, `"env":"dev"`) {
		t.Fatalf("ownership label not injected: %s", w.Body)
	}
	// Unscoped dangerous next to a label-scoped grant cannot label a snapshot into that scope.
	dAll, _, _ := h.grantToken(pi("hcloud:dangerous", "staging"), pi("hcloud:write", "staging"), pi("hcloud:dangerous", "staging[env=dev]"))
	mustDeny(t, h, "POST", cl+"/servers/12/actions/create_image", dAll, `{"labels":{"env":"dev"}}`)

	// agent_label_keys cannot be used to set another grant's scope key.
	teamTok, _, _ := h.grantToken(pi("hcloud:write", "staging[env=dev]"))
	mustDeny(t, h, "PUT", cl+"/servers/10", teamTok, `{"labels":{"env":"dev","team":"a"}}`)
	mustDeny(t, h, "POST", cl+"/servers", teamTok, `{"name":"x","image":82,"labels":{"env":"dev","team":"a"}}`)
	plain, _, _ := h.grantToken(pi("hcloud:write", "staging[env=dev]"))
	mustDeny(t, h, "PUT", cl+"/servers/10", plain, `{"labels":{"env":"dev","team":"a"}}`)

	// An expanded project token still enforces the label-write policy.
	ctx := context.Background()
	identity := h.auth.admit(t)
	first, err := approveAccess(h.svc, ctx, credservice.RequestAccessInput{Lifetime: "default", Identity: identity, Pairs: []credservice.PairInput{pi("hcloud:write", "staging")}})
	if err != nil || !first.GrantedImmediately {
		t.Fatalf("first grant: %v %+v", err, first)
	}
	second, err := approveAccess(h.svc, ctx, credservice.RequestAccessInput{Lifetime: "default", Identity: identity, Pairs: []credservice.PairInput{pi("hcloud:dangerous", "staging[env=dev]")}})
	if err != nil || !second.GrantedImmediately {
		t.Fatalf("second grant: %v %+v", err, second)
	}
	if !second.GrantedImmediately || second.SessionID != first.SessionID {
		t.Fatalf("second grant not in the same session: %+v", second)
	}
	writeTok := h.auth.bind(identity, pi("hcloud:write", "staging"))
	h.api.seed("staging", "/servers", 12, "other-srv", map[string]string{"env": "prod"}, nil)
	mustDeny(t, h, "PUT", cl+"/servers/12", writeTok, `{"labels":{"env":"dev"}}`)
	mustForward(t, h, "PUT", cl+"/servers/12", writeTok, `{"labels":{"env":"prod","owner":"x"}}`)
}

func TestServerReferenceIDPinning(t *testing.T) {
	h := newTestHarness(t)
	h.api.seed("staging", "/ssh_keys", 92, "91", map[string]string{"env": "dev"}, nil)
	h.api.seed("staging", "/images", 85, "ubuntu-24.04", map[string]string{}, map[string]any{"type": "system", "architecture": "arm"})
	h.api.seed("staging", "/images", 86, "debian-12", map[string]string{}, map[string]any{"type": "system"})
	scoped, _, _ := h.grantToken(pi("hcloud:write", "staging[env=dev]"))
	all, _, _ := h.grantToken(pi("hcloud:write", "staging"))
	mk := func(keys, img string) string {
		return `{"name":"x","server_type":"cx22","image":` + img + `,"ssh_keys":` + keys + `}`
	}
	type tc struct {
		tok, keys, img string
		want           string // substring of forwarded body, or "" for deny
	}
	for i, c := range []tc{
		{scoped, `["dev-key"]`, `"debian-12"`, `"image":86`},
		{scoped, `["dev-key"]`, `"debian-12"`, `"ssh_keys":[90]`},
		{scoped, `["90"]`, `"86"`, `"ssh_keys":[90]`},
		{scoped, `[90,"dev-key"]`, `86`, `"ssh_keys":[90,90]`},
		{scoped, `["91"]`, `86`, ``},
		{scoped, `["other-key"]`, `86`, ``},
		{scoped, `["090"]`, `86`, ``},
		{scoped, `["+90"]`, `86`, ``},
		{scoped, `[" 90"]`, `86`, ``},
		{scoped, `["90 "]`, `86`, ``},
		{scoped, `[90.0]`, `86`, ``},
		{scoped, `[9e1]`, `86`, ``},
		{scoped, `["nope"]`, `86`, ``},
		{scoped, `[]`, `"ubuntu-24.04"`, `"image":"ubuntu-24.04"`},
		{all, `["other-key","dev-key"]`, `"debian-12"`, `"ssh_keys":[91,90]`},
		{all, `["91"]`, `"86"`, `"ssh_keys":[91]`},
		{all, `["nope"]`, `86`, ``},
		{all, `[]`, `"nope"`, ``},
	} {
		w, code, resp := h.forwarded("POST", cl+"/servers", c.tok, mk(c.keys, c.img))
		switch {
		case c.want == "" && w != nil:
			t.Errorf("#%d keys=%s img=%s: forwarded %s", i, c.keys, c.img, w.Body)
		case c.want != "" && w == nil:
			t.Errorf("#%d keys=%s img=%s: denied %d %s", i, c.keys, c.img, code, resp)
		case c.want != "" && !strings.Contains(w.Body, c.want):
			t.Errorf("#%d keys=%s img=%s: body %s lacks %s", i, c.keys, c.img, w.Body, c.want)
		}
	}
	d, _, _ := h.grantToken(pi("hcloud:dangerous", "staging[env=dev]"))
	w := mustForward(t, h, "POST", cl+"/servers/10/actions/enable_rescue", d, `{"ssh_keys":["dev-key"]}`)
	if !strings.Contains(w.Body, `"ssh_keys":[90]`) {
		t.Errorf("rescue keys not pinned: %s", w.Body)
	}
}

// Every leaf of every registered body schema: an object, an array of objects
// and a nested array must be refused unless the schema declares a nested
// allowlist for it.
func TestBodySchemaTypedLeafSweep(t *testing.T) {
	bad := []any{
		map[string]any{"x": map[string]any{"y": json.Number("1")}},
		[]any{map[string]any{"x": json.Number("1")}},
		[]any{[]any{"a"}},
	}
	var walk func(where string, s *ObjectSchema, seen map[*ObjectSchema]bool)
	walk = func(where string, s *ObjectSchema, seen map[*ObjectSchema]bool) {
		if s == nil || seen[s] {
			return
		}
		seen[s] = true
		for name, spec := range s.Fields {
			if spec.Nested != nil {
				walk(where+"."+name, spec.Nested, seen)
			}
			if spec.RefKind == RefTypedAssignee {
				continue // id/type pairs are validated together; covered by route probes in TestLabelsAndTargetSiblings
			}
			for bi, v := range bad {
				sub := &ObjectSchema{Fields: map[string]FieldSpec{name: spec}}
				if _, pErr := validateAndCollectBody(sub, map[string]any{name: v}); pErr == nil {
					if spec.Nested != nil && bi < 2 {
						continue
					}
					t.Errorf("%s.%s (kind=%s ref=%s array=%v nested=%v): accepted %T #%d", where, name, spec.Kind, spec.RefKind, spec.Array, spec.Nested != nil, v, bi)
				}
			}
		}
	}
	for _, routes := range sweepRoutes() {
		for _, rt := range routes {
			if rt.Method == http.MethodGet {
				continue
			}
			s, ok := bodySchemaForRoute(rt)
			if !ok {
				continue
			}
			walk(rt.Method+" "+rt.Template, s, map[*ObjectSchema]bool{})
		}
	}
}

func TestLabelsAndTargetSiblings(t *testing.T) {
	h := newTestHarness(t)
	tok, _, _ := h.grantToken(pi("hcloud:write", "staging[env=dev]"))
	all, _, _ := h.grantToken(pi("hcloud:write", "staging"))
	for _, tk := range []string{tok, all} {
		runProbes(t, h, tk, []probe{
			{"labels number value", "POST", cl + "/volumes", `{"name":"v","size":10,"location":"fsn1","labels":{"env":"dev","a":1}}`, "deny"},
			{"labels object value", "POST", cl + "/volumes", `{"name":"v","size":10,"location":"fsn1","labels":{"env":"dev","a":{"b":"c"}}}`, "deny"},
			{"labels array", "POST", cl + "/volumes", `{"name":"v","size":10,"location":"fsn1","labels":["env=dev"]}`, "deny"},
			{"labels string", "POST", cl + "/volumes", `{"name":"v","size":10,"location":"fsn1","labels":"env=dev"}`, "deny"},
			{"name object", "POST", cl + "/volumes", `{"name":{"a":1},"size":10,"location":"fsn1"}`, "deny"},
			{"lb target server+ip", "POST", cl + "/load_balancers/70/actions/add_target", `{"type":"server","server":{"id":10},"ip":{"ip":"203.0.113.7"}}`, "deny"},
			{"lb target server+selector", "POST", cl + "/load_balancers/70/actions/add_target", `{"type":"server","server":{"id":10},"label_selector":{"selector":"env=prod"}}`, "deny"},
			{"lb target selector+server", "POST", cl + "/load_balancers/70/actions/add_target", `{"type":"label_selector","label_selector":{"selector":"env=dev"},"server":{"id":12}}`, "deny"},
			{"lb create target sibling", "POST", cl + "/load_balancers", `{"name":"l","load_balancer_type":"lb11","location":"fsn1","targets":[{"type":"server","server":{"id":10},"ip":{"ip":"1.2.3.4"}}]}`, "deny"},
			{"fw apply sibling", "POST", cl + "/firewalls/50/actions/apply_to_resources", `{"apply_to":[{"type":"server","server":{"id":10},"label_selector":{"selector":"env=prod"}}]}`, "deny"},
			{"fw create sibling", "POST", cl + "/firewalls", `{"name":"f","apply_to":[{"type":"label_selector","label_selector":{"selector":"env=dev"},"server":{"id":12}}]}`, "deny"},
			{"pip assignee_id object", "POST", cl + "/primary_ips/40/actions/assign", `{"assignee_id":{"id":12},"assignee_type":"server"}`, "deny"},
			{"pip assignee_id array", "POST", cl + "/primary_ips/40/actions/assign", `{"assignee_id":[10,12],"assignee_type":"server"}`, "deny"},
			{"pip assignee_type object", "POST", cl + "/primary_ips/40/actions/assign", `{"assignee_id":10,"assignee_type":{"a":"server"}}`, "deny"},
			{"pip only id object", "POST", cl + "/primary_ips/40/actions/assign", `{"assignee_id":{"id":12}}`, "deny"},
			{"pip create id object", "POST", cl + "/primary_ips", `{"name":"p","type":"ipv4","assignee_id":{"id":12},"assignee_type":"server"}`, "deny"},
			{"pip create id object only", "POST", cl + "/primary_ips", `{"name":"p","type":"ipv4","datacenter":"fsn1-dc14","assignee_id":{"id":12}}`, "deny"},
			{"pip create type object only", "POST", cl + "/primary_ips", `{"name":"p","type":"ipv4","datacenter":"fsn1-dc14","assignee_type":{"a":1}}`, "deny"},
			{"vol assignee id object", "POST", cl + "/volumes/20/actions/attach", `{"assignee":{"id":{"x":12},"type":"server"}}`, "deny"},
			{"vol assignee type object", "POST", cl + "/volumes/20/actions/attach", `{"assignee":{"id":10,"type":{"x":"server"}}}`, "deny"},
			{"vol assignee only type obj", "POST", cl + "/volumes", `{"name":"v","size":10,"location":"fsn1","assignee":{"type":[["server"]]}}`, "deny"},
			{"lb target ok", "POST", cl + "/load_balancers/70/actions/add_target", `{"type":"server","server":{"id":10},"use_private_ip":false}`, "allow"},
		})
	}
}

// Backups are destroyed by deleting their server or the backup image itself,
// so both need hcloud:dangerous.
func TestBackupDestructionRequiresDangerous(t *testing.T) {
	h := newTestHarness(t)
	h.api.seed("staging", "/servers", 1601, "backups-on", map[string]string{"env": "dev"}, map[string]any{"backup_window": "22-02"})
	h.api.seed("staging", "/servers", 1602, "no-backups", map[string]string{"env": "dev"}, nil)
	h.api.seed("staging", "/servers", 1603, "no-window-field", map[string]string{"env": "dev"}, nil)
	h.api.mu.Lock()
	h.api.resources["staging"]["/servers"][1603].Drop = []string{"backup_window"}
	h.api.mu.Unlock()
	w, _, _ := h.grantToken(pi("hcloud:write", "staging[env=dev]"))
	wd, _, _ := h.grantToken(pi("hcloud:write", "staging[env=dev]"), pi("hcloud:dangerous", "staging[env=dev]"))
	wAll, _, _ := h.grantToken(pi("hcloud:write", "staging"))
	wAllDev, _, _ := h.grantToken(pi("hcloud:write", "staging"), pi("hcloud:dangerous", "staging[env=dev]"))
	wAllD, _, _ := h.grantToken(pi("hcloud:write", "staging"), pi("hcloud:dangerous", "staging"))
	runProbes(t, h, w, []probe{
		{"bound backup, write only", "DELETE", cl + "/servers/10", "", "deny"},
		{"backups enabled, write only", "DELETE", cl + "/servers/1601", "", "deny"},
		{"no backups", "DELETE", cl + "/servers/1602", "", "allow"},
		{"backup_window missing", "DELETE", cl + "/servers/1603", "", "deny"},
	})
	runProbes(t, h, wd, []probe{
		{"bound backup, dangerous in scope", "DELETE", cl + "/servers/10", "", "allow"},
		{"backups enabled, dangerous in scope", "DELETE", cl + "/servers/1601", "", "allow"},
	})
	runProbes(t, h, wAll, []probe{
		{"writeAll: prod server with backup", "DELETE", cl + "/servers/12", "", "deny"},
		{"writeAll: backup image", "DELETE", cl + "/images/84", "", "deny"},
		{"writeAll: snapshot image", "DELETE", cl + "/images/81", "", "allow"},
	})
	h.api.seed("staging", "/servers", 10, "dev-srv", map[string]string{"env": "dev"}, nil)
	runProbes(t, h, wAllDev, []probe{
		{"scoped dangerous: foreign server with backup", "DELETE", cl + "/servers/12", "", "deny"},
		{"scoped dangerous: foreign backup image", "DELETE", cl + "/images/84", "", "deny"},
		{"scoped dangerous: own backup image", "DELETE", cl + "/images/83", "", "allow"},
	})
	runProbes(t, h, wAllD, []probe{
		{"unscoped dangerous: server with backup", "DELETE", cl + "/servers/12", "", "allow"},
		{"unscoped dangerous: backup image", "DELETE", cl + "/images/84", "", "allow"},
	})
	// The backup list must be complete and well formed.
	h.api.setMangle("trailing", "")
	mustDeny(t, h, "DELETE", cl+"/servers/1602", wd, "")
	h.api.setMangle("", "")
}

// Evidence must belong to the requested object and lists must be complete.
func TestUpstreamEvidenceBinding(t *testing.T) {
	h := newTestHarness(t)
	for i := int64(0); i < 60; i++ {
		h.api.seed("staging", "/volumes", 3000+i, fmt.Sprintf("v-%d", i), map[string]string{"env": "dev"}, nil)
	}
	tok, _, _ := h.grantToken(pi("hcloud:write", "staging[env=dev]"))
	twoPages := `{"name":"s","image":82,"volumes":[3000,3059]}`
	single := `{"server":10}`
	mustForward(t, h, "POST", cl+"/servers", tok, twoPages)
	mustForward(t, h, "POST", cl+"/volumes/20/actions/attach", tok, single)
	for _, m := range []struct{ list, get string }{
		{"page_mismatch", ""},
		{"skip", ""},
		{"early_end", ""},
		{"trailing", ""},
	} {
		h.api.setMangle(m.list, m.get)
		mustDeny(t, h, "POST", cl+"/servers", tok, twoPages)
	}
	for _, get := range []string{"wrong_id", "trailing"} {
		h.api.setMangle("", get)
		mustDeny(t, h, "POST", cl+"/volumes/20/actions/attach", tok, single)
	}
	h.api.setMangle("", "")
	mustForward(t, h, "POST", cl+"/servers", tok, twoPages)
}

func TestExtractNextPage(t *testing.T) {
	mk := func(page, next, last any) map[string]any {
		return map[string]any{"meta": map[string]any{"pagination": map[string]any{"page": page, "next_page": next, "last_page": last}}}
	}
	n := func(i int) json.Number { return json.Number(fmt.Sprint(i)) }
	for _, c := range []struct {
		root map[string]any
		page int
		want int
		ok   bool
	}{
		{mk(n(1), nil, n(1)), 1, 0, true},
		{mk(n(1), nil, nil), 1, 0, true},
		{mk(n(1), n(2), n(3)), 1, 2, true},
		{mk(n(1), n(2), nil), 1, 2, true},
		{mk(n(2), nil, n(2)), 1, 0, false},  // wrong page
		{mk(n(1), n(3), n(3)), 1, 0, false}, // skips a page
		{mk(n(1), nil, n(2)), 1, 0, false},  // ends before last_page
		{mk(n(2), n(3), n(2)), 2, 0, false}, // next past last
		{mk(n(1), "2", nil), 1, 0, false},
		{map[string]any{"meta": map[string]any{"pagination": map[string]any{"page": n(1), "next_page": nil}}}, 1, 0, false},
		{map[string]any{}, 1, 0, false},
	} {
		got, err := extractNextPage(c.root, c.page)
		if (err == nil) != c.ok || (c.ok && got != c.want) {
			t.Errorf("%v page %d: got %d, %v", c.root, c.page, got, err)
		}
	}
}

func TestSelectorMatches(t *testing.T) {
	labels := map[string]string{"env": "dev", "team": "a"}
	for sel, want := range map[string]bool{
		"env=dev":             true,
		"env==dev":            true,
		"env=prod":            false,
		"env!=prod":           true,
		"env":                 true,
		"!env":                false,
		"!other":              true,
		"env in (dev,prod)":   true,
		"env notin (dev)":     false,
		"other notin (x)":     true,
		"env=dev,team=b":      false,
		"env=dev,team in (a)": true,
	} {
		got, err := selectorMatches(sel, labels)
		if err != nil || got != want {
			t.Errorf("%q: got %v, %v; want %v", sel, got, err, want)
		}
	}
	if _, err := selectorMatches("env=(", labels); err == nil {
		t.Errorf("malformed selector accepted")
	}
}

// A hung upstream mutation holds its project's lock without a gateway-added
// dispatch timeout and releases the lock promptly when the request ends via
// client disconnect, grant revocation, or Baxter shutdown.
func TestMutationReleasesProjectLockOnEnd(t *testing.T) {
	for _, endBy := range []string{"client_disconnect", "grant_revocation", "gateway_shutdown"} {
		t.Run(endBy, func(t *testing.T) {
			h := newTestHarness(t)
			proxy := NewHandler(h.svc, nil, WithCloudBaseURL(h.api.cloudBaseURL()), WithUpstreamCA(h.api.caPEM))
			defer proxy.CloseIdleConnections()

			tok, grants, peer := issueRealProjectBearer(t, h.svc, "staging",
				pi("hcloud:write", "staging[env=dev]"),
				pi("hcloud:read", "staging"),
			)
			otherTok, _, otherPeer := issueRealProjectBearer(t, h.svc, "staging", pi("hcloud:write", "staging"))

			entered := make(chan struct{})
			upstreamCanceled := make(chan struct{})
			release := make(chan struct{})
			var enteredOnce, canceledOnce sync.Once
			h.api.mu.Lock()
			h.api.onRequest = func(r *http.Request, _ *MatchedRoute) {
				if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/poweroff") {
					enteredOnce.Do(func() { close(entered) })
					select {
					case <-r.Context().Done():
						canceledOnce.Do(func() { close(upstreamCanceled) })
					case <-release:
					}
				}
			}
			h.api.mu.Unlock()
			defer close(release)

			reqCtx, cancelReq := context.WithCancel(t.Context())
			defer cancelReq()
			rec := httptest.NewRecorder()
			done := make(chan struct{})
			go func() {
				defer close(done)
				req := httptest.NewRequest(http.MethodPost, enrolled.Origin+cl+"/servers/10/actions/poweroff", nil).WithContext(reqCtx)
				req.Header.Set("Authorization", "Bearer "+tok)
				withForwardingPeer(h.svc, peer, proxy).ServeHTTP(rec, req)
			}()
			awaitHetznerFence(t, entered, "mutation dispatch to reach upstream")

			switch endBy {
			case "client_disconnect":
				cancelReq()
			case "grant_revocation":
				if err := h.svc.RevokeGrant(t.Context(), grants[0].SessionID, grants[0].GrantID, "approver", nil); err != nil {
					t.Fatalf("RevokeGrant: %v", err)
				}
			case "gateway_shutdown":
				if err := h.svc.Close(); err != nil {
					t.Fatalf("svc.Close: %v", err)
				}
			}

			awaitHetznerFence(t, upstreamCanceled, "upstream dispatch cancellation")
			awaitHetznerFence(t, done, "mutation handler completion")

			switch endBy {
			case "client_disconnect":
				if rec.Code == http.StatusGatewayTimeout {
					t.Fatalf("unexpected Baxter timeout 504 on client disconnect")
				}
			case "grant_revocation", "gateway_shutdown":
				if rec.Code != http.StatusForbidden {
					t.Fatalf("status = %d, want 403 (body=%q)", rec.Code, rec.Body.String())
				}
			}

			// Verify the per-project lock was released.
			if endBy == "gateway_shutdown" {
				lockCtx, cancelLock := context.WithTimeout(t.Context(), time.Second)
				defer cancelLock()
				unlock, err := proxy.lockProject(lockCtx, "staging")
				if err != nil {
					t.Fatalf("project lock still held after Baxter shutdown: %v", err)
				}
				unlock()
				return
			}

			h.api.mu.Lock()
			h.api.onRequest = nil
			h.api.mu.Unlock()
			rec2 := httptest.NewRecorder()
			req2 := httptest.NewRequest(http.MethodPost, enrolled.Origin+cl+"/servers/10/actions/poweron", nil)
			req2.Header.Set("Authorization", "Bearer "+otherTok)
			withForwardingPeer(h.svc, otherPeer, proxy).ServeHTTP(rec2, req2)
			if rec2.Code != http.StatusCreated {
				t.Fatalf("project still locked after %s: status=%d body=%q", endBy, rec2.Code, rec2.Body.String())
			}
		})
	}
}

func (h *testHarness) doCtx(ctx context.Context, method, path, token, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "https://gateway.internal"+path, nil)
	if body != "" {
		req = httptest.NewRequest(method, "https://gateway.internal"+path, strings.NewReader(body))
	}
	req = req.WithContext(ctx)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	enrolled.WithTLSPeer(h.proxy).ServeHTTP(rec, req)
	return rec
}

// One session whose dispatch hangs upstream blocks every other session's
// mutation in the project (reads pass) until its client disconnects, its grant
// ends, or Baxter shuts down. Other projects are unaffected, and a waiter
// leaves when its own client cancels.
func TestProjectLockBlocksConcurrentMutations(t *testing.T) {
	h := newTestHarness(t)
	a, _, _ := h.grantToken(pi("hcloud:write", "staging[env=dev]"))
	b, _, _ := h.grantToken(pi("hcloud:write", "staging"))
	p, _, _ := h.grantToken(pi("hcloud:write", "prod"))
	ro, _, _ := h.grantToken(pi("hcloud:read", "staging"))

	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	h.api.mu.Lock()
	h.api.onRequest = func(r *http.Request, _ *MatchedRoute) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/servers/10/actions/poweroff") {
			once.Do(func() { close(entered) })
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}
	}
	h.api.mu.Unlock()

	actx, cancelA := context.WithCancel(context.Background())
	doneA := make(chan int, 1)
	go func() { doneA <- h.doCtx(actx, "POST", cl+"/servers/10/actions/poweroff", a, "").Code }()
	<-entered

	if rec := h.do("GET", cl+"/servers", b, ""); rec.Code != 200 {
		t.Fatalf("GET blocked: %d", rec.Code)
	}
	if rec := h.do("POST", "/hcloud/prod/v1/servers/500/actions/poweron", p, ""); rec.Code >= 300 {
		t.Fatalf("other project blocked: %d", rec.Code)
	}

	doneRO := make(chan int, 1)
	go func() { doneRO <- h.do("POST", cl+"/servers/10/actions/poweron", ro, "").Code }()
	doneB := make(chan int, 1)
	go func() { doneB <- h.do("POST", cl+"/servers/11/actions/poweron", b, "").Code }()
	wctx, cancelW := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancelW()
	if rec := h.doCtx(wctx, "POST", cl+"/servers/11/actions/reboot", b, ""); rec.Code != http.StatusForbidden {
		t.Errorf("cancelled waiter: %d", rec.Code)
	}

	select {
	case c := <-doneB:
		t.Fatalf("B was not blocked (code %d)", c)
	case c := <-doneRO:
		t.Fatalf("read-only POST was not queued (code %d)", c)
	case <-time.After(500 * time.Millisecond):
	}

	cancelA()
	select {
	case c := <-doneB:
		if c >= 300 {
			t.Errorf("B after release: %d", c)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("B still blocked after A's client cancelled")
	}
	<-doneRO
	<-doneA
	close(release)
}

// The post-dispatch check runs before the handler returns, so the client's
// response is not complete until it finishes.
func TestPostCheckDelaysResponse(t *testing.T) {
	h := newTestHarness(t)
	tok, _, _ := h.grantToken(pi("hcloud:write", "staging[env=dev]"))
	var mu sync.Mutex
	posted := false
	h.api.mu.Lock()
	h.api.onRequest = func(r *http.Request, _ *MatchedRoute) {
		mu.Lock()
		after := posted
		if r.Method == http.MethodPost {
			posted = true
		}
		mu.Unlock()
		if after && r.Method == http.MethodGet {
			time.Sleep(300 * time.Millisecond)
		}
	}
	h.api.mu.Unlock()
	start := time.Now()
	h.do("POST", cl+"/servers/10/actions/poweroff", tok, "")
	if el := time.Since(start); el < 250*time.Millisecond {
		t.Errorf("expected the response to wait for the post-dispatch check, took %v", el)
	}
}

// No alert for ordinary allowed label-scoped operations.
func TestPostCheckNoFalseAlerts(t *testing.T) {
	h := newTestHarnessWithAgentLabels(t, []string{"note"})
	h.api.seed("staging", "/volumes", 23, "v", map[string]string{"env": "dev"}, map[string]any{"server": int64(10)})
	tok, _, _ := h.grantToken(pi("hcloud:write", "staging[env=dev]"), pi("hcloud:dangerous", "staging[env=dev]"))
	for _, c := range postCheckCases(tok) {
		h.logBuf.Reset()
		w, code, resp := h.forwarded(c.m, c.p, c.tok, c.b)
		if w == nil {
			t.Errorf("%s %s denied: %d %s", c.m, c.p, code, resp)
			continue
		}
		if l := h.logBuf.String(); strings.Contains(l, "hcloud_post_dispatch_scope_mismatch") {
			t.Errorf("%s %s: false alert: %s", c.m, c.p, l)
		}
	}
}

type postCheckCase struct{ tok, m, p, b string }

func postCheckCases(tok string) []postCheckCase {
	return []postCheckCase{
		{tok, "POST", cl + "/servers", `{"name":"x","server_type":"cx22","image":"ubuntu-24.04","ssh_keys":["dev-key"],"volumes":[20],"networks":[60],"firewalls":[{"firewall":50}],"placement_group":100}`},
		{tok, "POST", cl + "/servers", `{"name":"x","server_type":"cx22","image":80}`},
		{tok, "PUT", cl + "/servers/10", `{"labels":{"env":"dev","note":"n"}}`},
		{tok, "POST", cl + "/volumes/23/actions/detach", ``},
		{tok, "POST", cl + "/volumes/20/actions/attach", `{"server":10}`},
		{tok, "POST", cl + "/floating_ips/30/actions/assign", `{"server":10}`},
		{tok, "POST", cl + "/primary_ips/40/actions/assign", `{"assignee_id":10,"assignee_type":"server"}`},
		{tok, "POST", cl + "/firewalls/50/actions/apply_to_resources", `{"apply_to":[{"type":"server","server":{"id":10}},{"type":"label_selector","label_selector":{"selector":"env=dev"}}]}`},
		{tok, "POST", cl + "/load_balancers/70/actions/add_target", `{"type":"server","server":{"id":10}}`},
		{tok, "POST", cl + "/load_balancers", `{"name":"l","load_balancer_type":"lb11","location":"fsn1","network":60,"targets":[{"type":"server","server":{"id":10}}]}`},
		{tok, "POST", cl + "/servers/10/actions/attach_to_network", `{"network":60}`},
		{tok, "POST", cl + "/servers/10/actions/enable_rescue", `{"ssh_keys":["dev-key"]}`},
		{tok, "POST", cl + "/servers/10/actions/rebuild", `{"image":"ubuntu-24.04"}`},
		{tok, "POST", cl + "/servers/10/actions/create_image", `{"type":"snapshot"}`},
		{tok, "DELETE", cl + "/servers/10", ``},
	}
}

// A delete is re-checked too: a resource that still exists after the delete
// (asynchronous deletion) and was relabelled out of scope in the meantime
// raises an alert, while a resource that is gone, as expected, does not.
func TestPostCheckCoversDeletes(t *testing.T) {
	h := newTestHarness(t)
	tok, _, _ := h.grantToken(pi("hcloud:write", "staging[env=dev]"))
	h.api.mu.Lock()
	h.api.onRequest = func(r *http.Request, _ *MatchedRoute) {
		if r.Method == http.MethodDelete {
			h.api.seed("staging", "/volumes", 20, "x", map[string]string{"env": "prod"}, nil)
		}
	}
	h.api.mu.Unlock()

	h.logBuf.Reset()
	mustForward(t, h, "DELETE", cl+"/volumes/20", tok, "")
	if strings.Contains(h.logBuf.String(), "hcloud_post_dispatch_scope_mismatch") {
		t.Errorf("completed delete raised an alert: %s", h.logBuf.String())
	}

	h.api.seed("staging", "/volumes", 20, "dev-vol", map[string]string{"env": "dev"}, nil)
	h.api.setKeepOnDelete(true)
	h.logBuf.Reset()
	mustForward(t, h, "DELETE", cl+"/volumes/20", tok, "")
	if !strings.Contains(h.logBuf.String(), "hcloud_post_dispatch_scope_mismatch") {
		t.Errorf("relabel race on an asynchronous delete raised no alert")
	}
}

func TestProjectTokenUsesOnlyTheAuthorizedPair(t *testing.T) {
	h := newTestHarness(t)
	ctx := t.Context()
	token, sessionID, _ := h.grantToken(
		pi("hcloud:write", "staging[env=dev]"),
		pi("hcloud:write", "staging[env=prod]"),
	)
	mustForward(t, h, "PUT", cl+"/servers/10", token, `{"name":"new-name"}`)
	status, err := h.svc.StatusSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, session := range status.Sessions {
		if session.ID != sessionID || len(session.Grants) != 2 {
			t.Fatalf("expected two grants for the project token: %+v", session)
		}
		for _, grant := range session.Grants {
			switch grant.Pairs[0].Target.LabelValue {
			case "dev":
				if grant.LastUsedAt.IsZero() {
					t.Error("authorized pair did not record activity")
				}
			case "prod":
				if !grant.LastUsedAt.IsZero() {
					t.Error("unrelated pair recorded activity")
				}
			default:
				t.Fatalf("unexpected scope: %+v", grant.Pairs[0])
			}
		}
	}
}

func TestProjectTokenLosingWriteDoesNotBroadenDangerousScope(t *testing.T) {
	h := newTestHarness(t)
	ctx := t.Context()
	token, sessionID, _ := h.grantToken(
		pi("hcloud:dangerous", "staging"),
		pi("hcloud:write", "staging[env=dev]"),
	)
	status, err := h.svc.StatusSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, session := range status.Sessions {
		for _, g := range session.Grants {
			if g.Pairs[0].Permission == "hcloud:write" {
				if err := h.svc.RevokeGrant(ctx, sessionID, g.ID, "approver", nil); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	mustDeny(t, h, "POST", cl+"/servers/12/actions/create_image", token, `{"type":"snapshot"}`)
	mustForward(t, h, "POST", cl+"/servers/10/actions/create_image", token, `{"type":"snapshot"}`)
}

func TestDangerousScopeUsesFullRequestAcrossApprovalBoundaries(t *testing.T) {
	for _, alreadyHeld := range []bool{false, true} {
		t.Run(fmt.Sprintf("held=%t", alreadyHeld), func(t *testing.T) {
			h := newTestHarnessWithConfig(t, nil, func(cfg *config.Config) {
				cfg.CredentialGroups["all-hcloud"] = []string{"hcloud:write *"}
				cfg.Access["all-hcloud"] = &config.AccessEntry{None: true}
				cfg.CredentialGroups["dangerous"] = []string{"hcloud:dangerous *"}
				cfg.Access["dangerous"] = &config.AccessEntry{Principals: []string{"user:approver"}}
			})
			ctx := t.Context()
			write := pi("hcloud:write", "staging[env=dev]")
			identity := h.auth.admit(t)
			request := func(pairs ...credservice.PairInput) *credservice.RequestAccessResult {
				t.Helper()
				r, err := h.svc.RequestAccess(ctx, credservice.RequestAccessInput{Lifetime: "default", Identity: identity, Pairs: pairs})
				if err != nil {
					t.Fatal(err)
				}
				return r
			}
			var token string
			if alreadyHeld {
				request(write)
				token = h.auth.bind(identity, write)
			}
			r := request(write, pi("hcloud:dangerous", "staging"))
			if !alreadyHeld {
				token = h.auth.bind(identity, write)
			}
			view, err := h.svc.ApprovePageView(ctx, r.RequestID)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := h.svc.ApproveRequest(credservice.WithRequestNonce(credservice.WithApprovalTerms(ctx, view.Terms), view.RequestNonce), r.RequestID, "approver", nil); err != nil {
				t.Fatal(err)
			}
			status, err := h.svc.StatusSnapshot(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, g := range status.Sessions[0].Grants {
				if g.Pairs[0].Permission == "hcloud:write" {
					if err := h.svc.RevokeGrant(ctx, r.SessionID, g.ID, "approver", nil); err != nil {
						t.Fatal(err)
					}
				}
			}
			mustDeny(t, h, "POST", cl+"/servers/12/actions/create_image", token, `{"type":"snapshot"}`)
			mustForward(t, h, "POST", cl+"/servers/10/actions/create_image", token, `{"type":"snapshot"}`)
		})
	}
}

func TestUnrelatedHetznerGrantExpiryDoesNotCancelRead(t *testing.T) {
	start := time.Now()
	var advance atomic.Int64
	clock := func() time.Time { return start.Add(time.Duration(advance.Load())) }
	h := newTestHarnessWithConfig(t, nil, nil, credservice.WithClock(clock))
	read, storage := pi("hcloud:read", "staging"), pi("hetzner:storage:read", "staging")
	read.Lifetime, storage.Lifetime = "never", "1m"
	token, _, _ := h.grantToken(read, storage)
	entered, release := make(chan struct{}), make(chan struct{})
	h.api.mu.Lock()
	h.api.onRequest = func(r *http.Request, _ *MatchedRoute) {
		if strings.HasSuffix(r.URL.Path, "/servers") {
			close(entered)
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}
	}
	h.api.mu.Unlock()
	done := make(chan int, 1)
	go func() { done <- h.do("GET", cl+"/servers", token, "").Code }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("request did not reach provider")
	}
	advance.Store(int64(2 * time.Minute))
	if _, err := h.svc.StatusSnapshot(t.Context()); err != nil {
		t.Fatal(err)
	}
	close(release)
	select {
	case code := <-done:
		if code != http.StatusOK {
			t.Fatalf("authorized read ended with HTTP %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("request did not finish")
	}
}
