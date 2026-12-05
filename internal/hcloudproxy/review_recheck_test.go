package hcloudproxy

// Regression tests for the second security review round: the re-check probe
// tables, the new findings (each subtest now asserts the fix), and the fixes
// for the follow-up findings (server delete, upstream evidence, ID pinning,
// typed leaves, the project lock and the post-dispatch check).

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
)

type probe struct {
	name   string
	method string
	path   string
	body   string
	want   string // "deny" or "allow"
}

// forwarded runs the request and returns the first mutation it forwarded
// upstream (nil if the proxy denied it).
func (h *testHarness) forwarded(method, path, tok, body string) (*recordedUpstreamReq, int, string) {
	h.t.Helper()
	h.api.resetRequests()
	rec := h.do(method, path, tok, body)
	writes := h.api.nonPreflightRequests()
	if len(writes) == 0 {
		return nil, rec.Code, rec.Body.String()
	}
	return &writes[0], rec.Code, rec.Body.String()
}

func runProbes(t *testing.T, h *testHarness, tok string, probes []probe) {
	t.Helper()
	for _, p := range probes {
		w, code, resp := h.forwarded(p.method, p.path, tok, p.body)
		got := "deny"
		detail := fmt.Sprintf("%d %s", code, strings.TrimSpace(resp))
		if w != nil {
			got = "allow"
			detail = "forwarded body=" + w.Body
		}
		if got != p.want {
			t.Errorf("%-45s want=%s got=%s  %s %s %s -> %s", p.name, p.want, got, p.method, p.path, p.body, detail)
		}
	}
}

func mustForward(t *testing.T, h *testHarness, method, path, tok, body string) *recordedUpstreamReq {
	t.Helper()
	w, code, resp := h.forwarded(method, path, tok, body)
	if w == nil {
		t.Fatalf("%s %s denied: %d %s", method, path, code, resp)
	}
	return w
}

func mustDeny(t *testing.T, h *testHarness, method, path, tok, body string) {
	t.Helper()
	if w, _, _ := h.forwarded(method, path, tok, body); w != nil {
		t.Fatalf("%s %s was forwarded: %s", method, path, w.Body)
	}
}

const (
	cl = "/hcloud/staging/v1"
)

func TestRecheckCloudLabelScoped(t *testing.T) {
	h := newTestHarness(t)
	h.api.seed("staging", "/images", 85, "ubuntu-24.04", map[string]string{}, map[string]any{"type": "system", "architecture": "arm"})
	h.api.seed("staging", "/images", 86, "shadow", map[string]string{}, map[string]any{"type": "system"})
	h.api.seed("staging", "/images", 87, "shadow", map[string]string{}, map[string]any{"type": "snapshot"})
	h.api.seed("staging", "/images", 88, "weird", map[string]string{"env": "dev"}, map[string]any{"type": "temporary"})
	h.api.seed("staging", "/images", 89, "sys-bound", map[string]string{}, map[string]any{"type": "system", "bound_to": int64(12)})
	h.api.seed("staging", "/images", 79, "bk-created-from-prod", map[string]string{"env": "dev"}, map[string]any{"type": "backup", "created_from": map[string]any{"id": int64(12), "name": "x"}})
	h.api.seed("staging", "/primary_ips", 42, "dev-pip-on-prod", map[string]string{"env": "dev"}, map[string]any{"assignee_id": int64(12), "assignee_type": "server"})
	h.api.seed("staging", "/networks", 62, "dev-net-shared", map[string]string{"env": "dev"}, map[string]any{"servers": []any{int64(10), int64(12)}})
	h.api.seed("staging", "/networks", 63, "dev-net-vswitch", map[string]string{"env": "dev"}, map[string]any{"subnets": []any{map[string]any{"type": "vswitch", "vswitch_id": int64(4711)}}})
	h.api.seed("staging", "/load_balancers", 72, "dev-lb-prod-target", map[string]string{"env": "dev"}, map[string]any{"targets": []any{map[string]any{"type": "server", "server": map[string]any{"id": int64(12)}}}})
	h.api.seed("staging", "/load_balancers", 73, "dev-lb-ip-target", map[string]string{"env": "dev"}, map[string]any{"targets": []any{map[string]any{"type": "ip", "ip": map[string]any{"ip": "10.0.0.9"}}}})
	h.api.seed("staging", "/volumes", 23, "dev-vol-assignee-prod", map[string]string{"env": "dev"}, map[string]any{"assignee": map[string]any{"id": int64(12), "type": "server"}})
	h.api.seed("staging", "/floating_ips", 32, "dev-fip-on-prod", map[string]string{"env": "dev"}, map[string]any{"server": int64(12)})

	tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"})
	writeDanger, _, _ := h.grantToken(
		credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"},
		credservice.PairInput{Permission: "hcloud:dangerous", Target: "staging[env=dev]"})

	t.Run("F1_images", func(t *testing.T) {
		runProbes(t, h, tok, []probe{
			{"snapshot id out of scope", "POST", cl + "/servers", `{"name":"c","image":81}`, "deny"},
			{"snapshot id as string", "POST", cl + "/servers", `{"name":"c","image":"81"}`, "deny"},
			{"snapshot id padded string", "POST", cl + "/servers", `{"name":"c","image":" 81"}`, "deny"},
			{"snapshot by name", "POST", cl + "/servers", `{"name":"c","image":"other-img"}`, "deny"},
			{"prod backup", "POST", cl + "/servers", `{"name":"c","image":84}`, "deny"},
			{"prod backup by name", "POST", cl + "/servers", `{"name":"c","image":"prod-backup"}`, "deny"},
			{"backup created_from prod, labelled dev", "POST", cl + "/servers", `{"name":"c","image":79}`, "deny"},
			{"name shared by system+private", "POST", cl + "/servers", `{"name":"c","image":"shadow"}`, "deny"},
			{"unknown image type", "POST", cl + "/servers", `{"name":"c","image":88}`, "deny"},
			{"system image bound to server", "POST", cl + "/servers", `{"name":"c","image":89}`, "deny"},
			{"missing image", "POST", cl + "/servers", `{"name":"c","image":99999}`, "deny"},
			{"image float", "POST", cl + "/servers", `{"name":"c","image":81.0}`, "deny"},
			{"image object", "POST", cl + "/servers", `{"name":"c","image":{"id":81}}`, "deny"},
			{"image array", "POST", cl + "/servers", `{"name":"c","image":[81]}`, "deny"},
			{"case variant Image", "POST", cl + "/servers", `{"name":"c","image":82,"Image":81}`, "deny"},
			{"system by id", "POST", cl + "/servers", `{"name":"c","image":82}`, "allow"},
			{"system by name (two archs)", "POST", cl + "/servers", `{"name":"c","image":"ubuntu-24.04"}`, "allow"},
			// N1: private images need hcloud:dangerous.
			{"in-scope snapshot without dangerous", "POST", cl + "/servers", `{"name":"c","image":80}`, "deny"},
			{"in-scope backup without dangerous", "POST", cl + "/servers", `{"name":"c","image":83}`, "deny"},
		})
		runProbes(t, h, writeDanger, []probe{
			{"in-scope snapshot", "POST", cl + "/servers", `{"name":"c","image":80}`, "allow"},
			{"in-scope backup", "POST", cl + "/servers", `{"name":"c","image":83}`, "allow"},
			{"prod backup with dangerous", "POST", cl + "/servers", `{"name":"c","image":84}`, "deny"},
		})
		// Private image by name must be rewritten to the immutable ID.
		w, _, _ := h.forwarded("POST", cl+"/servers", writeDanger, `{"name":"c","image":"dev-img"}`)
		if w == nil || !strings.Contains(w.Body, `"image":80`) {
			t.Errorf("private image name not rewritten to ID: %+v", w)
		}
	})

	t.Run("Astra1_ssh_keys", func(t *testing.T) {
		runProbes(t, h, tok, []probe{
			{"key id out of scope", "POST", cl + "/servers", `{"name":"c","image":82,"ssh_keys":[91]}`, "deny"},
			{"key name out of scope", "POST", cl + "/servers", `{"name":"c","image":82,"ssh_keys":["other-key"]}`, "deny"},
			{"key id string out of scope", "POST", cl + "/servers", `{"name":"c","image":82,"ssh_keys":["91"]}`, "deny"},
			{"mixed in+out", "POST", cl + "/servers", `{"name":"c","image":82,"ssh_keys":[90,"other-key"]}`, "deny"},
			{"unknown name", "POST", cl + "/servers", `{"name":"c","image":82,"ssh_keys":["attacker"]}`, "deny"},
			{"key object", "POST", cl + "/servers", `{"name":"c","image":82,"ssh_keys":[{"id":91}]}`, "deny"},
			{"in scope id+name", "POST", cl + "/servers", `{"name":"c","image":82,"ssh_keys":[90,"dev-key"]}`, "allow"},
		})
	})

	t.Run("F2_Astra3_load_balancers", func(t *testing.T) {
		runProbes(t, h, tok, []probe{
			{"lb public_net ipv4 prod", "POST", cl + "/load_balancers", `{"name":"lb","public_net":{"ipv4":41}}`, "deny"},
			{"lb public_net ipv6 prod", "POST", cl + "/load_balancers", `{"name":"lb","public_net":{"ipv6":41}}`, "deny"},
			{"lb public_net string id", "POST", cl + "/load_balancers", `{"name":"lb","public_net":{"ipv4":"41"}}`, "deny"},
			{"lb public_net case variant", "POST", cl + "/load_balancers", `{"name":"lb","public_net":{"IPv4":41}}`, "deny"},
			{"lb public_net array", "POST", cl + "/load_balancers", `{"name":"lb","public_net":[{"ipv4":41}]}`, "deny"},
			{"lb dev pip attached to prod server", "POST", cl + "/load_balancers", `{"name":"lb","public_net":{"ipv4":42}}`, "deny"},
			{"server dev pip attached to prod", "POST", cl + "/servers", `{"name":"s","image":82,"public_net":{"ipv4":42}}`, "deny"},
			{"lb network prod", "POST", cl + "/load_balancers", `{"name":"lb","network":61}`, "deny"},
			{"lb cert prod", "POST", cl + "/load_balancers", `{"name":"lb","services":[{"protocol":"https","http":{"certificates":[111]}}]}`, "deny"},
			{"lb ip target create", "POST", cl + "/load_balancers", `{"name":"lb","targets":[{"type":"ip","ip":{"ip":"10.0.0.5"}}]}`, "deny"},
			{"lb ip target add", "POST", cl + "/load_balancers/70/actions/add_target", `{"type":"ip","ip":{"ip":"10.0.0.5"}}`, "deny"},
			{"lb target prod server", "POST", cl + "/load_balancers/70/actions/add_target", `{"type":"server","server":{"id":12}}`, "deny"},
			{"lb target type mismatch", "POST", cl + "/load_balancers/70/actions/add_target", `{"type":"label_selector","label_selector":{"selector":"env=dev"},"server":{"id":12}}`, "deny"},
			{"lb target unknown type", "POST", cl + "/load_balancers/70/actions/add_target", `{"type":"IP","ip":{"ip":"10.0.0.5"}}`, "deny"},
			{"lb target no type", "POST", cl + "/load_balancers/70/actions/add_target", `{"ip":{"ip":"10.0.0.5"}}`, "deny"},
			{"lb target selector foreign", "POST", cl + "/load_balancers/70/actions/add_target", `{"type":"label_selector","label_selector":{"selector":"app=web"}}`, "deny"},
			{"lb target selector negated", "POST", cl + "/load_balancers/70/actions/add_target", `{"type":"label_selector","label_selector":{"selector":"env!=prod"}}`, "deny"},
			{"svc change on lb with prod target", "POST", cl + "/load_balancers/72/actions/add_service", `{"protocol":"tcp","listen_port":80,"destination_port":80}`, "deny"},
			{"svc change on lb with ip target", "POST", cl + "/load_balancers/73/actions/update_service", `{"listen_port":80}`, "deny"},
			{"attach lb w/ prod target to dev net", "POST", cl + "/load_balancers/72/actions/attach_to_network", `{"network":60}`, "deny"},
			{"delete lb with prod target", "DELETE", cl + "/load_balancers/72", ``, "deny"},
			{"lb ok", "POST", cl + "/load_balancers", `{"name":"lb","network":60,"public_net":{"ipv4":40},"targets":[{"type":"server","server":{"id":10}}],"services":[{"protocol":"https","http":{"certificates":[110]}}]}`, "allow"},
		})
	})

	t.Run("F3_Astra2_networks", func(t *testing.T) {
		runProbes(t, h, tok, []probe{
			{"create vswitch subnet", "POST", cl + "/networks", `{"name":"n","ip_range":"10.0.0.0/8","subnets":[{"type":"vswitch","ip_range":"10.1.0.0/24","network_zone":"eu-central","vswitch_id":4711}]}`, "deny"},
			{"create vswitch_id w/ cloud type", "POST", cl + "/networks", `{"name":"n","ip_range":"10.0.0.0/8","subnets":[{"type":"cloud","ip_range":"10.1.0.0/24","vswitch_id":4711}]}`, "deny"},
			{"create vswitch type no id", "POST", cl + "/networks", `{"name":"n","ip_range":"10.0.0.0/8","subnets":[{"type":"vswitch","ip_range":"10.1.0.0/24"}]}`, "deny"},
			{"create vswitch_id no type", "POST", cl + "/networks", `{"name":"n","ip_range":"10.0.0.0/8","subnets":[{"ip_range":"10.1.0.0/24","vswitch_id":4711}]}`, "deny"},
			{"create expose routes", "POST", cl + "/networks", `{"name":"n","ip_range":"10.0.0.0/8","expose_routes_to_vswitch":true}`, "deny"},
			{"create second subnet vswitch", "POST", cl + "/networks", `{"name":"n","ip_range":"10.0.0.0/8","subnets":[{"type":"cloud","ip_range":"10.1.0.0/24"},{"type":"vswitch","ip_range":"10.2.0.0/24","vswitch_id":1}]}`, "deny"},
			{"add_subnet vswitch", "POST", cl + "/networks/60/actions/add_subnet", `{"type":"vswitch","ip_range":"10.1.0.0/24","network_zone":"eu-central","vswitch_id":4711}`, "deny"},
			{"add_subnet vswitch_id string", "POST", cl + "/networks/60/actions/add_subnet", `{"type":"cloud","ip_range":"10.1.0.0/24","vswitch_id":"4711"}`, "deny"},
			{"add_subnet case variant", "POST", cl + "/networks/60/actions/add_subnet", `{"type":"cloud","ip_range":"10.1.0.0/24","Vswitch_Id":4711}`, "deny"},
			{"put expose true", "PUT", cl + "/networks/60", `{"expose_routes_to_vswitch":true}`, "deny"},
			{"put expose false on vswitch net", "PUT", cl + "/networks/63", `{"expose_routes_to_vswitch":false}`, "deny"},
			{"add_route on shared net", "POST", cl + "/networks/62/actions/add_route", `{"destination":"0.0.0.0/0","gateway":"10.0.0.2"}`, "deny"},
			{"delete_route on shared net", "POST", cl + "/networks/62/actions/delete_route", `{"destination":"0.0.0.0/0","gateway":"10.0.0.2"}`, "deny"},
			{"change_ip_range on shared net", "POST", cl + "/networks/62/actions/change_ip_range", `{"ip_range":"10.0.0.0/7"}`, "deny"},
			{"delete_subnet on shared net", "POST", cl + "/networks/62/actions/delete_subnet", `{"ip_range":"10.0.1.0/24"}`, "deny"},
			{"delete shared net", "DELETE", cl + "/networks/62", ``, "deny"},
			{"add_route on vswitch net", "POST", cl + "/networks/63/actions/add_route", `{"destination":"0.0.0.0/0","gateway":"10.0.0.2"}`, "deny"},
			{"attach server to prod net", "POST", cl + "/servers/10/actions/attach_to_network", `{"network":61}`, "deny"},
			{"change alias ips prod net", "POST", cl + "/servers/10/actions/change_alias_ips", `{"network":61,"alias_ips":["10.0.0.9"]}`, "deny"},
			{"add_route own net", "POST", cl + "/networks/60/actions/add_route", `{"destination":"10.9.0.0/16","gateway":"10.0.0.2"}`, "allow"},
		})
	})

	t.Run("F4_Astra9_labels", func(t *testing.T) {
		runProbes(t, h, tok, []probe{
			{"create extra label", "POST", cl + "/servers", `{"name":"m","image":82,"labels":{"env":"dev","app":"web"}}`, "deny"},
			{"put extra label", "PUT", cl + "/servers/10", `{"labels":{"env":"dev","app":"web"}}`, "deny"},
			{"volume extra label", "POST", cl + "/volumes", `{"name":"v","size":10,"labels":{"env":"dev","app":"web"}}`, "deny"},
			{"lb extra label", "PUT", cl + "/load_balancers/70", `{"labels":{"env":"dev","app":"web"}}`, "deny"},
			{"image extra label", "PUT", cl + "/images/80", `{"labels":{"env":"dev","app":"web"}}`, "deny"},
			{"case variant labels", "PUT", cl + "/servers/10", `{"Labels":{"app":"web"}}`, "deny"},
			{"labels null", "PUT", cl + "/servers/10", `{"labels":null}`, "deny"},
			{"labels empty", "PUT", cl + "/servers/10", `{"labels":{}}`, "deny"},
			{"labels array", "PUT", cl + "/servers/10", `{"labels":[]}`, "deny"},
			{"ownership value change", "PUT", cl + "/servers/10", `{"labels":{"env":"prod"}}`, "deny"},
			{"put same labels", "PUT", cl + "/servers/10", `{"labels":{"env":"dev"}}`, "allow"},
		})
	})

	t.Run("F5_F6_F8", func(t *testing.T) {
		runProbes(t, h, tok, []probe{
			{"create_image without dangerous", "POST", cl + "/servers/10/actions/create_image", `{"type":"snapshot"}`, "deny"},
			{"create_image backup type", "POST", cl + "/servers/10/actions/create_image", `{"type":"backup"}`, "deny"},
			{"case variant keys", "POST", cl + "/servers", `{"name":"s","image":82,"volumes":[20],"Volumes":[21]}`, "deny"},
			{"unknown key", "POST", cl + "/volumes/20/actions/attach", `{"server":10,"future_server_ref":12}`, "deny"},
			{"nested unknown firewall key", "POST", cl + "/servers", `{"name":"s","image":82,"firewalls":[{"firewall":50,"Firewall":51}]}`, "deny"},
			{"nested unknown target key", "POST", cl + "/load_balancers/70/actions/add_target", `{"type":"server","server":{"id":10,"ID":12}}`, "deny"},
			{"nested unknown rule key", "POST", cl + "/firewalls", `{"name":"f","rules":[{"direction":"in","protocol":"tcp","x":1}]}`, "deny"},
			{"body on bodyless action", "POST", cl + "/servers/10/actions/poweroff", `{"force":true}`, "deny"},
			{"array body", "POST", cl + "/servers", `[{"name":"s"}]`, "deny"},
			{"duplicate key", "POST", cl + "/servers", `{"name":"s","image":82,"image":81}`, "deny"},
			{"managed cert no dns", "POST", cl + "/certificates", `{"name":"c","type":"managed","domain_names":["login.example.com"]}`, "deny"},
			{"managed cert type case", "POST", cl + "/certificates", `{"name":"c","type":"Managed","domain_names":["login.example.com"]}`, "deny"},
			{"cert type null + domains", "POST", cl + "/certificates", `{"name":"c","type":null,"domain_names":["login.example.com"]}`, "allow"},
		})
	})

	t.Run("F13_Astra7_attachments", func(t *testing.T) {
		runProbes(t, h, tok, []probe{
			{"attach vol attached to prod (server)", "POST", cl + "/volumes/22/actions/attach", `{"server":10}`, "deny"},
			{"attach vol attached to prod (assignee)", "POST", cl + "/volumes/23/actions/attach", `{"server":10}`, "deny"},
			{"detach vol from prod", "POST", cl + "/volumes/23/actions/detach", ``, "deny"},
			{"delete vol on prod", "DELETE", cl + "/volumes/23", ``, "deny"},
			{"server create w/ vol on prod", "POST", cl + "/servers", `{"name":"s","image":82,"volumes":[23]}`, "deny"},
			{"server create w/ vols on prod (list path)", "POST", cl + "/servers", `{"name":"s","image":82,"volumes":[20,23]}`, "deny"},
			{"attach assignee prod", "POST", cl + "/volumes/20/actions/attach", `{"assignee":{"id":12,"type":"server"}}`, "deny"},
			{"attach assignee no type prod", "POST", cl + "/volumes/20/actions/attach", `{"assignee":{"id":12}}`, "deny"},
			{"attach assignee other type", "POST", cl + "/volumes/20/actions/attach", `{"assignee":{"id":10,"type":"load_balancer"}}`, "deny"},
			{"attach server+assignee disagree", "POST", cl + "/volumes/20/actions/attach", `{"server":10,"assignee":{"id":12,"type":"server"}}`, "deny"},
			{"attach assignee array", "POST", cl + "/volumes/20/actions/attach", `{"assignee":[{"id":12,"type":"server"}]}`, "deny"},
			{"vol create on prod", "POST", cl + "/volumes", `{"name":"v","size":10,"assignee":{"id":12,"type":"server"}}`, "deny"},
			{"pip create assignee prod no type", "POST", cl + "/primary_ips", `{"name":"p","type":"ipv4","assignee_id":12}`, "deny"},
			{"pip assign prod", "POST", cl + "/primary_ips/40/actions/assign", `{"assignee_id":12,"assignee_type":"server"}`, "deny"},
			{"pip on prod unassign", "POST", cl + "/primary_ips/42/actions/unassign", ``, "deny"},
			{"pip on prod delete", "DELETE", cl + "/primary_ips/42", ``, "deny"},
			{"fip on prod assign", "POST", cl + "/floating_ips/32/actions/assign", `{"server":10}`, "deny"},
			{"fip on prod unassign", "POST", cl + "/floating_ips/32/actions/unassign", ``, "deny"},
			{"fip on prod delete", "DELETE", cl + "/floating_ips/32", ``, "deny"},
			{"fip create on prod", "POST", cl + "/floating_ips", `{"type":"ipv4","server":12}`, "deny"},
			{"fw on prod set_rules", "POST", cl + "/firewalls/52/actions/set_rules", `{"rules":[]}`, "deny"},
			{"fw on prod delete", "DELETE", cl + "/firewalls/52", ``, "deny"},
			{"fw apply to prod", "POST", cl + "/firewalls/50/actions/apply_to_resources", `{"apply_to":[{"type":"server","server":{"id":12}}]}`, "deny"},
			{"fw apply selector foreign", "POST", cl + "/firewalls/50/actions/apply_to_resources", `{"apply_to":[{"type":"label_selector","label_selector":{"selector":"app"}}]}`, "deny"},
			{"fw create apply prod", "POST", cl + "/firewalls", `{"name":"f","apply_to":[{"type":"server","server":{"id":12}}]}`, "deny"},
			{"server create prod firewall", "POST", cl + "/servers", `{"name":"s","image":82,"firewalls":[{"firewall":51}]}`, "deny"},
			{"server create prod pg", "POST", cl + "/servers", `{"name":"s","image":82,"placement_group":101}`, "deny"},
			{"attach ok", "POST", cl + "/volumes/20/actions/attach", `{"server":10}`, "allow"},
		})
	})

	t.Run("F13_query_and_headers_stripped", func(t *testing.T) {
		h.api.resetRequests()
		req := newReq("POST", cl+"/servers/10/actions/poweroff?force=1&label_selector=x", tok, "")
		req.Header.Set("X-HTTP-Method-Override", "DELETE")
		req.Header.Set("X-Forwarded-For", "1.2.3.4")
		req.Header.Set("Cookie", "a=b")
		req.Header.Set("Content-Encoding", "gzip")
		h.serve(req)
		ws := h.api.nonPreflightRequests()
		if len(ws) != 1 {
			t.Fatalf("expected one write, got %d", len(ws))
		}
		if ws[0].RawQuery != "" {
			t.Errorf("query forwarded on write: %q", ws[0].RawQuery)
		}
		for k := range ws[0].Headers {
			switch k {
			case "Accept", "User-Agent", "Authorization", "Accept-Encoding", "Content-Type", "Content-Length":
			default:
				t.Errorf("unexpected header forwarded: %s=%v", k, ws[0].Headers[k])
			}
		}
	})

	t.Run("F10_fanout", func(t *testing.T) {
		for i := int64(0); i < 120; i++ {
			h.api.seed("staging", "/volumes", 5000+i, fmt.Sprintf("bulk-%d", i), map[string]string{"env": "dev"}, nil)
		}
		count := func(body string) (int, bool) {
			h.api.resetRequests()
			h.do("POST", cl+"/servers", tok, body)
			return h.api.preflightGETs(), len(h.api.nonPreflightRequests()) == 1
		}
		dup := make([]string, 300)
		for i := range dup {
			dup[i] = "20"
		}
		if n, _ := count(fmt.Sprintf(`{"name":"s","image":82,"volumes":[%s]}`, strings.Join(dup, ","))); n > 5 {
			t.Errorf("duplicate ids not deduplicated: %d GETs", n)
		}
		distinct := make([]string, 0, 3000)
		for i := 0; i < 3000; i++ {
			distinct = append(distinct, fmt.Sprint(100000+i))
		}
		if n, fw := count(fmt.Sprintf(`{"name":"s","image":82,"volumes":[%s]}`, strings.Join(distinct, ","))); n > 10 || fw {
			t.Errorf("distinct ids fan out: %d GETs forwarded=%v", n, fw)
		}
		if _, fw := count(`{"name":"s","image":82,"volumes":[5118,5119]}`); !fw {
			t.Errorf("in-scope volumes on a later list page were not resolved")
		}
	})
}

func newReq(method, path, tok, body string) *http.Request {
	var r *http.Request
	if body == "" {
		r, _ = http.NewRequest(method, "https://gateway.internal"+path, nil)
	} else {
		r, _ = http.NewRequest(method, "https://gateway.internal"+path, strings.NewReader(body))
	}
	r.Header.Set("Authorization", "Bearer "+tok)
	return r
}

type nullWriter struct {
	h    http.Header
	code int
	b    strings.Builder
}

func (n *nullWriter) Header() http.Header         { return n.h }
func (n *nullWriter) Write(p []byte) (int, error) { return n.b.Write(p) }
func (n *nullWriter) WriteHeader(c int)           { n.code = c }

func (h *testHarness) serve(r *http.Request) *nullWriter {
	w := &nullWriter{h: http.Header{}}
	h.proxy.ServeHTTP(w, r)
	return w
}

func TestRecheckDangerousScope(t *testing.T) {
	h := newTestHarness(t)

	dOnly, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:dangerous", Target: "staging[env=dev]"})
	runProbes(t, h, dOnly, []probe{
		{"F1b rebuild out-of-scope image", "POST", cl + "/servers/10/actions/rebuild", `{"image":81}`, "deny"},
		{"F1b rebuild image string", "POST", cl + "/servers/10/actions/rebuild", `{"image":"81"}`, "deny"},
		{"F1b rebuild prod backup", "POST", cl + "/servers/10/actions/rebuild", `{"image":84}`, "deny"},
		{"F1b rebuild by name", "POST", cl + "/servers/10/actions/rebuild", `{"image":"other-img"}`, "deny"},
		{"rebuild prod server", "POST", cl + "/servers/12/actions/rebuild", `{"image":82}`, "deny"},
		{"rescue with prod key", "POST", cl + "/servers/10/actions/enable_rescue", `{"ssh_keys":[91]}`, "deny"},
		{"rebuild system", "POST", cl + "/servers/10/actions/rebuild", `{"image":82}`, "allow"},
		{"create_image extra label", "POST", cl + "/servers/10/actions/create_image", `{"labels":{"app":"web"}}`, "deny"},
		{"create_image", "POST", cl + "/servers/10/actions/create_image", `{"type":"snapshot"}`, "allow"},
		{"enable_backup prod", "POST", cl + "/servers/12/actions/enable_backup", ``, "deny"},
		{"enable_backup dev", "POST", cl + "/servers/10/actions/enable_backup", ``, "allow"},
	})

	mixed, _, _ := h.grantToken(
		credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"},
		credservice.PairInput{Permission: "hcloud:dangerous", Target: "staging"},
	)
	runProbes(t, h, mixed, []probe{
		{"F9 reset_password prod", "POST", cl + "/servers/12/actions/reset_password", ``, "deny"},
		{"F9 reset_password unlabeled", "POST", cl + "/servers/11/actions/reset_password", ``, "deny"},
		{"F9 import_zonefile no dns", "POST", cl + "/zones/example.com/actions/import_zonefile", `{"zonefile":"x"}`, "deny"},
		{"F9 zone delete no dns", "DELETE", cl + "/zones/example.com", ``, "deny"},
		{"F9 vswitch with scoped-down dangerous", "POST", cl + "/networks/60/actions/add_subnet", `{"type":"vswitch","ip_range":"10.1.0.0/24","vswitch_id":4711}`, "deny"},
		{"F9 rebuild dev from prod image", "POST", cl + "/servers/10/actions/rebuild", `{"image":81}`, "deny"},
		{"F9 server from prod backup", "POST", cl + "/servers", `{"name":"s","image":84}`, "deny"},
		{"reset_password dev", "POST", cl + "/servers/10/actions/reset_password", ``, "allow"},
		{"server from dev backup", "POST", cl + "/servers", `{"name":"s","image":83}`, "allow"},
	})

	disjoint, _, _ := h.grantToken(
		credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"},
		credservice.PairInput{Permission: "hcloud:dangerous", Target: "staging[env=prod]"},
	)
	runProbes(t, h, disjoint, []probe{
		{"disjoint dangerous prod", "POST", cl + "/servers/12/actions/reset_password", ``, "deny"},
		{"disjoint dangerous dev", "POST", cl + "/servers/10/actions/reset_password", ``, "deny"},
		{"disjoint server from dev backup", "POST", cl + "/servers", `{"name":"s","image":83}`, "deny"},
	})

	wAll, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging"})
	runProbes(t, h, wAll, []probe{
		{"writeAll vswitch without dangerous", "POST", cl + "/networks", `{"name":"n","ip_range":"10.0.0.0/8","subnets":[{"type":"vswitch","vswitch_id":4711}]}`, "deny"},
		{"writeAll managed cert without dns", "POST", cl + "/certificates", `{"name":"c","type":"managed","domain_names":["example.com"]}`, "deny"},
		{"writeAll create_image", "POST", cl + "/servers/12/actions/create_image", `{}`, "deny"},
		{"writeAll enable_backup", "POST", cl + "/servers/12/actions/enable_backup", ``, "deny"},
		{"writeAll server from backup", "POST", cl + "/servers", `{"name":"s","image":84}`, "deny"},
		{"writeAll server from snapshot", "POST", cl + "/servers", `{"name":"s","image":"other-img"}`, "deny"},
		{"writeAll unknown key", "POST", cl + "/servers", `{"name":"s","Image":81}`, "deny"},
		{"writeAll zone delete", "DELETE", cl + "/zones/example.com", ``, "deny"},
		{"writeAll system image", "POST", cl + "/servers", `{"name":"s","image":"ubuntu-24.04"}`, "allow"},
	})
}

// TestRecheckNewFindings covers the new findings of the second review round
// that belong to the Cloud API core. Each subtest reproduced a weakness before
// the fix and now asserts that it is closed. N7 (unbounded list paging) is left
// open by design: the gateway sets no request caps.
func TestRecheckNewFindings(t *testing.T) {
	// N1: disk contents are readable only with hcloud:dangerous.
	t.Run("N1_disk_contents_need_dangerous", func(t *testing.T) {
		h := newTestHarness(t)
		tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"})
		mustDeny(t, h, "POST", cl+"/servers/10/actions/create_image", tok, `{"type":"snapshot"}`)
		mustDeny(t, h, "POST", cl+"/servers/10/actions/enable_backup", tok, ``)
		mustDeny(t, h, "POST", cl+"/servers", tok, `{"name":"reader","image":83,"ssh_keys":[90]}`)
		mustDeny(t, h, "POST", cl+"/servers", tok, `{"name":"reader2","image":80,"ssh_keys":[90]}`)
		all, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging"})
		mustDeny(t, h, "POST", cl+"/servers/12/actions/create_image", all, `{}`)
		mustDeny(t, h, "POST", cl+"/servers/12/actions/enable_backup", all, ``)
		mustDeny(t, h, "POST", cl+"/servers", all, `{"name":"reader3","image":84}`)

		// With dangerous on the same label the in-scope paths work.
		wd, _, _ := h.grantToken(
			credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"},
			credservice.PairInput{Permission: "hcloud:dangerous", Target: "staging[env=dev]"})
		mustForward(t, h, "POST", cl+"/servers/10/actions/enable_backup", wd, ``)
		mustForward(t, h, "POST", cl+"/servers", wd, `{"name":"reader","image":83,"ssh_keys":[90]}`)
		mustDeny(t, h, "POST", cl+"/servers", wd, `{"name":"reader","image":84}`)
		// Unscoped write + unscoped dangerous may use any private image.
		wdAll, _, _ := h.grantToken(
			credservice.PairInput{Permission: "hcloud:write", Target: "staging"},
			credservice.PairInput{Permission: "hcloud:dangerous", Target: "staging"})
		mustForward(t, h, "POST", cl+"/servers", wdAll, `{"name":"reader3","image":84}`)
	})

	// N5: a target may not carry the object of another variant.
	t.Run("N5_target_sibling_variant_refused", func(t *testing.T) {
		h := newTestHarness(t)
		tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"})
		all, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging"})
		for _, tk := range []string{tok, all} {
			mustDeny(t, h, "POST", cl+"/load_balancers/70/actions/add_target", tk,
				`{"type":"server","server":{"id":10},"ip":{"ip":"203.0.113.7"}}`)
			mustDeny(t, h, "POST", cl+"/load_balancers", tk,
				`{"name":"lb","targets":[{"type":"server","server":{"id":10},"ip":{"ip":"203.0.113.7"}}]}`)
			mustDeny(t, h, "POST", cl+"/load_balancers/70/actions/add_target", tk,
				`{"type":"label_selector","label_selector":{"selector":"env=dev"},"server":{"id":10}}`)
			mustDeny(t, h, "POST", cl+"/firewalls/50/actions/apply_to_resources", tk,
				`{"apply_to":[{"type":"label_selector","label_selector":{"selector":"env=dev"},"server":{"id":10}}]}`)
		}
		mustForward(t, h, "POST", cl+"/load_balancers/70/actions/add_target", tok,
			`{"type":"server","server":{"id":10},"use_private_ip":true}`)
	})
}

// Astra recheck 1: deleting a server must not detach or delete anything
// outside the grant. This is the reverse direction of the volume and IP tests.
func TestRecheckServerDeleteDependencies(t *testing.T) {
	h := newTestHarness(t)
	tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"})
	dev := map[string]string{"env": "dev"}
	srv := func(id int64, extra map[string]any) {
		h.api.seed("staging", "/servers", id, fmt.Sprintf("srv-%d", id), dev, extra)
	}
	pub := func(ipv4, ipv6 any, fips, fws []any) map[string]any {
		return map[string]any{"ipv4": ipv4, "ipv6": ipv6, "floating_ips": fips, "firewalls": fws}
	}
	none := []any{}
	h.api.seed("staging", "/primary_ips", 43, "dev-pip-2", dev, nil)
	h.api.seed("staging", "/floating_ips", 33, "dev-fip-2", dev, nil)
	h.api.seed("staging", "/firewalls", 53, "other-fw-direct", map[string]string{}, map[string]any{
		"applied_to": []any{map[string]any{"type": "server", "server": map[string]any{"id": int64(1410)}}},
	})
	h.api.seed("staging", "/firewalls", 54, "other-fw-selector", map[string]string{}, map[string]any{
		"applied_to": []any{map[string]any{"type": "label_selector", "label_selector": map[string]any{"selector": "env=dev"}}},
	})
	h.api.seed("staging", "/load_balancers", 74, "other-lb-direct", map[string]string{}, map[string]any{
		"targets": []any{map[string]any{"type": "server", "server": map[string]any{"id": int64(1412)}}},
	})
	h.api.seed("staging", "/load_balancers", 75, "other-lb-selector", map[string]string{}, map[string]any{
		"targets": []any{map[string]any{"type": "label_selector", "label_selector": map[string]any{"selector": "env=dev"}}},
	})

	srv(1401, map[string]any{"volumes": []any{int64(21)}})
	srv(1402, map[string]any{"public_net": pub(map[string]any{"id": int64(41), "ip": "198.51.100.1"}, nil, none, none)})
	srv(1403, map[string]any{"public_net": pub(nil, map[string]any{"id": int64(41), "ip": "2001:db8::/64"}, none, none)})
	srv(1404, map[string]any{"public_net": pub(nil, nil, []any{int64(31)}, none)})
	srv(1405, map[string]any{"private_net": []any{map[string]any{"network": int64(61), "ip": "10.0.0.2"}}})
	srv(1406, map[string]any{"placement_group": map[string]any{"id": int64(101), "name": "other-pg"}})
	srv(1410, map[string]any{"public_net": pub(nil, nil, none, []any{map[string]any{"id": int64(53), "status": "applied"}})})
	srv(1411, map[string]any{"public_net": pub(nil, nil, none, []any{map[string]any{"id": int64(54), "status": "applied"}})})
	srv(1412, map[string]any{"load_balancers": []any{int64(74)}})
	srv(1413, map[string]any{"load_balancers": []any{int64(75)}})
	srv(1414, map[string]any{
		"volumes":         []any{int64(20)},
		"public_net":      pub(map[string]any{"id": int64(43), "ip": "198.51.100.2"}, nil, []any{int64(33)}, []any{map[string]any{"id": int64(50), "status": "applied"}}),
		"private_net":     []any{map[string]any{"network": int64(60)}},
		"load_balancers":  []any{int64(70)},
		"placement_group": map[string]any{"id": int64(100)},
	})
	srv(1430, nil)
	// Responses that do not list the attachments are not proof of none.
	srv(1420, map[string]any{"volumes": nil})
	srv(1421, map[string]any{"public_net": map[string]any{"ipv4": nil, "ipv6": nil, "floating_ips": none}})
	srv(1422, map[string]any{"private_net": []any{"bogus"}})
	srv(1423, map[string]any{"load_balancers": "74"})

	runProbes(t, h, tok, []probe{
		{"prod volume attached", "DELETE", cl + "/servers/1401", ``, "deny"},
		{"prod primary ipv4", "DELETE", cl + "/servers/1402", ``, "deny"},
		{"prod primary ipv6", "DELETE", cl + "/servers/1403", ``, "deny"},
		{"foreign floating ip", "DELETE", cl + "/servers/1404", ``, "deny"},
		{"prod network", "DELETE", cl + "/servers/1405", ``, "deny"},
		{"foreign placement group", "DELETE", cl + "/servers/1406", ``, "deny"},
		{"foreign firewall applied directly", "DELETE", cl + "/servers/1410", ``, "deny"},
		{"foreign firewall via selector", "DELETE", cl + "/servers/1411", ``, "allow"},
		{"foreign lb direct target", "DELETE", cl + "/servers/1412", ``, "deny"},
		{"foreign lb via selector", "DELETE", cl + "/servers/1413", ``, "allow"},
		{"everything in scope", "DELETE", cl + "/servers/1414", ``, "allow"},
		{"volumes null", "DELETE", cl + "/servers/1420", ``, "deny"},
		{"firewalls missing", "DELETE", cl + "/servers/1421", ``, "deny"},
		{"private_net malformed", "DELETE", cl + "/servers/1422", ``, "deny"},
		{"load_balancers malformed", "DELETE", cl + "/servers/1423", ``, "deny"},
		{"plain server", "DELETE", cl + "/servers/1430", ``, "allow"},
		{"server with a bound backup", "DELETE", cl + "/servers/10", ``, "deny"},
	})
}

// Astra recheck 4: absent or malformed attachment evidence fails closed.
func TestRecheckIncompleteUpstreamEvidence(t *testing.T) {
	h := newTestHarness(t)
	tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"})
	dev := map[string]string{"env": "dev"}
	strip := func(collection string, id int64, name string, drop ...string) {
		h.api.seed("staging", collection, id, name, dev, nil)
		h.api.mu.Lock()
		h.api.resources["staging"][collection][id].Drop = drop
		h.api.mu.Unlock()
	}
	strip("/volumes", 1501, "vol-no-evidence", "server", "assignee")
	strip("/volumes", 1502, "vol-assignee-only", "server")
	strip("/networks", 1503, "net-no-servers", "servers")
	strip("/networks", 1504, "net-no-lbs", "load_balancers")
	strip("/networks", 1505, "net-no-expose", "expose_routes_to_vswitch")
	h.api.seed("staging", "/networks", 1506, "net-bad-subnet", dev, map[string]any{"subnets": []any{"vswitch"}})
	strip("/floating_ips", 1507, "fip-no-server", "server")
	strip("/primary_ips", 1508, "pip-no-assignee", "assignee_id")
	strip("/firewalls", 1509, "fw-no-applied", "applied_to")
	strip("/load_balancers", 1510, "lb-no-targets", "targets")
	h.api.seed("staging", "/load_balancers", 1511, "lb-bad-private", dev, map[string]any{"private_net": []any{"x"}})
	strip("/placement_groups", 1512, "pg-no-servers", "servers")
	strip("/certificates", 1513, "cert-no-used-by", "used_by")

	runProbes(t, h, tok, []probe{
		{"volume without server or assignee", "POST", cl + "/volumes/1501/actions/detach", ``, "deny"},
		{"volume with assignee only", "POST", cl + "/volumes/1502/actions/detach", ``, "allow"},
		{"network without servers", "POST", cl + "/networks/1503/actions/add_route", `{"destination":"10.9.0.0/16","gateway":"10.0.0.2"}`, "deny"},
		{"network without load_balancers", "DELETE", cl + "/networks/1504", ``, "deny"},
		{"network without expose flag", "DELETE", cl + "/networks/1505", ``, "deny"},
		{"network with malformed subnet", "DELETE", cl + "/networks/1506", ``, "deny"},
		{"floating ip without server", "DELETE", cl + "/floating_ips/1507", ``, "deny"},
		{"primary ip without assignee", "DELETE", cl + "/primary_ips/1508", ``, "deny"},
		{"firewall without applied_to", "DELETE", cl + "/firewalls/1509", ``, "deny"},
		{"lb without targets", "DELETE", cl + "/load_balancers/1510", ``, "deny"},
		{"lb with malformed private_net", "DELETE", cl + "/load_balancers/1511", ``, "deny"},
		{"placement group without servers", "DELETE", cl + "/placement_groups/1512", ``, "deny"},
		{"certificate without used_by", "DELETE", cl + "/certificates/1513", ``, "deny"},
	})

	// A list response without pagination metadata cannot prove completeness.
	h.api.setOmitPageMeta(true)
	mustDeny(t, h, "POST", cl+"/servers", tok, `{"name":"s","image":82,"volumes":[20,22]}`)
	mustDeny(t, h, "POST", cl+"/servers", tok, `{"name":"s","image":"ubuntu-24.04"}`)
	h.api.setOmitPageMeta(false)
	mustForward(t, h, "POST", cl+"/servers", tok, `{"name":"s","image":"ubuntu-24.04"}`)
}

// Astra recheck 8: every reference is forwarded as the immutable ID it was
// authorized as.
func TestRecheckReferencesPinnedToIDs(t *testing.T) {
	h := newTestHarness(t)
	h.api.seed("staging", "/images", 85, "ubuntu-24.04", map[string]string{}, map[string]any{"type": "system", "architecture": "arm"})
	h.api.seed("staging", "/images", 86, "debian-12", map[string]string{}, map[string]any{"type": "system"})
	scoped, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"})
	all, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging"})
	danger, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:dangerous", Target: "staging"})

	for _, tc := range []struct {
		name, tok, path, body, want string
	}{
		{"scoped key name", scoped, "/servers", `{"name":"s","image":82,"ssh_keys":["dev-key"]}`, `"ssh_keys":[90]`},
		{"scoped key id string", scoped, "/servers", `{"name":"s","image":82,"ssh_keys":["90"]}`, `"ssh_keys":[90]`},
		{"scoped key name and id", scoped, "/servers", `{"name":"s","image":82,"ssh_keys":[90,"dev-key"]}`, `"ssh_keys":[90,90]`},
		{"unscoped key name", all, "/servers", `{"name":"s","image":82,"ssh_keys":["other-key"]}`, `"ssh_keys":[91]`},
		{"image id string", scoped, "/servers", `{"name":"s","image":"82"}`, `"image":82`},
		{"single-match image name", scoped, "/servers", `{"name":"s","image":"debian-12"}`, `"image":86`},
		{"multi-arch image name kept", scoped, "/servers", `{"name":"s","image":"ubuntu-24.04"}`, `"image":"ubuntu-24.04"`},
		{"unscoped dangerous rebuild by name", danger, "/servers/12/actions/rebuild", `{"image":"other-img"}`, `"image":81`},
		{"unscoped dangerous rescue key name", danger, "/servers/12/actions/enable_rescue", `{"ssh_keys":["other-key"]}`, `"ssh_keys":[91]`},
	} {
		w := mustForward(t, h, "POST", cl+tc.path, tc.tok, tc.body)
		if !strings.Contains(w.Body, tc.want) {
			t.Errorf("%s: forwarded %s, want it to contain %s", tc.name, w.Body, tc.want)
		}
	}
	mustDeny(t, h, "POST", cl+"/servers", all, `{"name":"s","image":82,"ssh_keys":["no-such-key"]}`)
}

// Astra recheck 9: plain leaves are scalars and label maps are string maps.
func TestRecheckTypedLeaves(t *testing.T) {
	h := newTestHarness(t)
	all, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging"})
	runProbes(t, h, all, []probe{
		{"object in name", "POST", cl + "/servers", `{"name":{"x":1},"image":82}`, "deny"},
		{"array in user_data", "POST", cl + "/servers", `{"name":"s","image":82,"user_data":["x"]}`, "deny"},
		{"object in source_ips", "POST", cl + "/firewalls", `{"name":"f","rules":[{"direction":"in","protocol":"tcp","source_ips":[{"a":1}]}]}`, "deny"},
		{"scalar in array leaf", "POST", cl + "/firewalls", `{"name":"f","rules":[{"direction":"in","protocol":"tcp","source_ips":"0.0.0.0/0"}]}`, "deny"},
		{"non-string label", "PUT", cl + "/servers/12", `{"labels":{"env":1}}`, "deny"},
		{"invalid label key", "PUT", cl + "/servers/12", `{"labels":{"bad key":"x"}}`, "deny"},
		{"nested object label", "PUT", cl + "/servers/12", `{"labels":{"env":{"x":"y"}}}`, "deny"},
		{"valid update", "PUT", cl + "/servers/12", `{"name":"n","labels":{"env":"prod"}}`, "allow"},
		{"valid rules", "POST", cl + "/firewalls", `{"name":"f","rules":[{"direction":"in","protocol":"tcp","port":"22","source_ips":["0.0.0.0/0"]}]}`, "allow"},
	})
}

// Astra 8: mutations on one project are serialized from the first pre-flight
// read until dispatch.
func TestProjectLockSerializesPreflightAndDispatch(t *testing.T) {
	h := newTestHarness(t)
	tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"})

	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	h.api.mu.Lock()
	h.api.onRequest = func(r *http.Request, _ *MatchedRoute) {
		if r.Method == http.MethodGet && r.URL.Path == "/v1/servers/10" {
			once.Do(func() {
				close(entered)
				<-release
			})
		}
	}
	h.api.mu.Unlock()
	h.api.resetRequests()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		h.do(http.MethodPost, cl+"/servers/10/actions/poweroff", tok, "")
	}()
	<-entered
	go func() {
		defer wg.Done()
		h.do(http.MethodPost, cl+"/servers/10/actions/poweron", tok, "")
	}()
	time.Sleep(100 * time.Millisecond)
	if n := len(h.api.requests()); n != 1 {
		t.Errorf("second mutation started pre-flight while the first held the project lock: %d upstream requests", n)
	}
	close(release)
	wg.Wait()

	reqs := h.api.requests()
	if len(reqs) < 2 || reqs[1].Method != http.MethodPost || !strings.HasSuffix(reqs[1].Path, "/poweroff") {
		t.Fatalf("first request's dispatch did not directly follow its pre-flight: %+v", reqs)
	}
	writes := h.api.nonPreflightRequests()
	if len(writes) != 2 {
		t.Fatalf("expected both mutations to be forwarded, got %d", len(writes))
	}

	// Reads never take the lock.
	h.api.resetRequests()
	if rec := h.do(http.MethodGet, cl+"/servers", tok, ""); rec.Code != http.StatusOK {
		t.Fatalf("GET /servers = %d", rec.Code)
	}
}

// Astra 8: a change by a writer outside the gateway between pre-flight and
// dispatch is detected after dispatch and logged as an alert.
func TestPostDispatchScopeCheckAlerts(t *testing.T) {
	h := newTestHarness(t)
	tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"})

	mustForward(t, h, http.MethodPost, cl+"/volumes/20/actions/attach", tok, `{"server":10}`)
	if strings.Contains(h.logBuf.String(), "hcloud_post_dispatch_scope_mismatch") {
		t.Fatalf("unexpected post-dispatch alert: %s", h.logBuf.String())
	}

	// Simulate an outside writer relabelling the target server while the
	// attach is in flight.
	h.api.mu.Lock()
	h.api.onRequest = func(r *http.Request, _ *MatchedRoute) {
		if r.Method == http.MethodPost {
			h.api.seed("staging", "/servers", 10, "dev-srv", map[string]string{"env": "prod"}, nil)
		}
	}
	h.api.mu.Unlock()
	mustForward(t, h, http.MethodPost, cl+"/volumes/20/actions/attach", tok, `{"server":10}`)
	logs := h.logBuf.String()
	if !strings.Contains(logs, "hcloud_post_dispatch_scope_mismatch") || !strings.Contains(logs, "referenced server") {
		t.Fatalf("expected post-dispatch alert naming the server, logs: %s", logs)
	}

	// The primary resource is re-checked as well.
	h.api.mu.Lock()
	h.api.onRequest = func(r *http.Request, _ *MatchedRoute) {
		if r.Method == http.MethodPost {
			h.api.seed("staging", "/volumes", 20, "dev-vol", map[string]string{"env": "prod"}, nil)
		}
	}
	h.api.mu.Unlock()
	h.logBuf.Reset()
	h.api.seed("staging", "/servers", 10, "dev-srv", map[string]string{"env": "dev"}, nil)
	mustForward(t, h, http.MethodPost, cl+"/volumes/20/actions/resize", tok, `{"size":20}`)
	if logs := h.logBuf.String(); !strings.Contains(logs, "hcloud_post_dispatch_scope_mismatch") || !strings.Contains(logs, "volume 20") {
		t.Fatalf("expected post-dispatch alert naming the volume, logs: %s", logs)
	}
}
