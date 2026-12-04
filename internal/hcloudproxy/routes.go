package hcloudproxy

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// APIGroup identifies which Hetzner upstream API a route belongs to.
type APIGroup string

const (
	APICloud   APIGroup = "cloud"
	APIHetzner APIGroup = "hetzner"
)

// RouteClass classifies the policy category of a Hetzner API operation.
type RouteClass string

const (
	ClassRead      RouteClass = "read"
	ClassCreate    RouteClass = "create"
	ClassModify    RouteClass = "modify"
	ClassDelete    RouteClass = "delete"
	ClassAction    RouteClass = "action"
	ClassDangerous RouteClass = "dangerous"
	ClassRefused   RouteClass = "refused"
)

// Route describes one classified Hetzner API operation derived from the
// vendored OpenAPI specification.
type Route struct {
	API          APIGroup
	Method       string
	Template     string
	ResourceType string
	ResourcePath string // collection path for pre-flight GET, e.g. "/servers"
	WrapperKey   string // JSON wrapper key on single-resource GET, e.g. "server"
	IDParams     []string
	Action       string
	Class        RouteClass
	Reason       string // non-empty for dangerous and refused operations
	HasLabels    bool
	DNSRoute     bool // true for DNS zone/RRSet write routes
}

// EffectiveClass returns the spec-level class string, using "action:<name>"
// for non-dangerous resource actions.
func (r Route) EffectiveClass() string {
	if r.Class == ClassAction && r.Action != "" {
		return "action:" + r.Action
	}
	return string(r.Class)
}

// MatchedRoute pairs a matched Route with its validated path parameters and
// canonical re-encoded upstream path.
type MatchedRoute struct {
	Route         Route
	Params        map[string]string
	PrimaryID     string
	CanonicalPath string // decoded path starting with "/"
	EscapedPath   string // safely escaped path starting with "/"
}

// CloudRoutes lists every classified operation from spec/cloud.spec.json.
// Any method or path not present here is refused by default.
var CloudRoutes = []Route{
	// Actions
	{API: APICloud, Method: http.MethodGet, Template: "/actions", ResourceType: "action", Class: ClassRead},
	{API: APICloud, Method: http.MethodGet, Template: "/actions/{id}", ResourceType: "action", IDParams: []string{"id"}, Class: ClassRead},

	// Certificates
	{API: APICloud, Method: http.MethodGet, Template: "/certificates", ResourceType: "certificate", Class: ClassRead},
	{API: APICloud, Method: http.MethodPost, Template: "/certificates", ResourceType: "certificate", ResourcePath: "/certificates", WrapperKey: "certificate", Class: ClassCreate, HasLabels: true},
	{API: APICloud, Method: http.MethodGet, Template: "/certificates/actions", ResourceType: "certificate_action", Class: ClassRead},
	{API: APICloud, Method: http.MethodGet, Template: "/certificates/actions/{id}", ResourceType: "certificate_action", IDParams: []string{"id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodGet, Template: "/certificates/{id}", ResourceType: "certificate", IDParams: []string{"id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodPut, Template: "/certificates/{id}", ResourceType: "certificate", ResourcePath: "/certificates", WrapperKey: "certificate", IDParams: []string{"id"}, Class: ClassModify, HasLabels: true},
	{API: APICloud, Method: http.MethodDelete, Template: "/certificates/{id}", ResourceType: "certificate", ResourcePath: "/certificates", WrapperKey: "certificate", IDParams: []string{"id"}, Class: ClassDelete, HasLabels: true},
	{API: APICloud, Method: http.MethodGet, Template: "/certificates/{id}/actions", ResourceType: "certificate_action", IDParams: []string{"id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodPost, Template: "/certificates/{id}/actions/retry", ResourceType: "certificate", ResourcePath: "/certificates", WrapperKey: "certificate", IDParams: []string{"id"}, Action: "retry", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodGet, Template: "/certificates/{id}/actions/{action_id}", ResourceType: "certificate_action", IDParams: []string{"id", "action_id"}, Class: ClassRead},

	// Datacenters (deprecated, read-only)
	{API: APICloud, Method: http.MethodGet, Template: "/datacenters", ResourceType: "datacenter", Class: ClassRead},
	{API: APICloud, Method: http.MethodGet, Template: "/datacenters/{id}", ResourceType: "datacenter", IDParams: []string{"id"}, Class: ClassRead},

	// Firewalls
	{API: APICloud, Method: http.MethodGet, Template: "/firewalls", ResourceType: "firewall", Class: ClassRead},
	{API: APICloud, Method: http.MethodPost, Template: "/firewalls", ResourceType: "firewall", ResourcePath: "/firewalls", WrapperKey: "firewall", Class: ClassCreate, HasLabels: true},
	{API: APICloud, Method: http.MethodGet, Template: "/firewalls/actions", ResourceType: "firewall_action", Class: ClassRead},
	{API: APICloud, Method: http.MethodGet, Template: "/firewalls/actions/{id}", ResourceType: "firewall_action", IDParams: []string{"id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodGet, Template: "/firewalls/{id}", ResourceType: "firewall", IDParams: []string{"id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodPut, Template: "/firewalls/{id}", ResourceType: "firewall", ResourcePath: "/firewalls", WrapperKey: "firewall", IDParams: []string{"id"}, Class: ClassModify, HasLabels: true},
	{API: APICloud, Method: http.MethodDelete, Template: "/firewalls/{id}", ResourceType: "firewall", ResourcePath: "/firewalls", WrapperKey: "firewall", IDParams: []string{"id"}, Class: ClassDelete, HasLabels: true},
	{API: APICloud, Method: http.MethodGet, Template: "/firewalls/{id}/actions", ResourceType: "firewall_action", IDParams: []string{"id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodPost, Template: "/firewalls/{id}/actions/apply_to_resources", ResourceType: "firewall", ResourcePath: "/firewalls", WrapperKey: "firewall", IDParams: []string{"id"}, Action: "apply_to_resources", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/firewalls/{id}/actions/remove_from_resources", ResourceType: "firewall", ResourcePath: "/firewalls", WrapperKey: "firewall", IDParams: []string{"id"}, Action: "remove_from_resources", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/firewalls/{id}/actions/set_rules", ResourceType: "firewall", ResourcePath: "/firewalls", WrapperKey: "firewall", IDParams: []string{"id"}, Action: "set_rules", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodGet, Template: "/firewalls/{id}/actions/{action_id}", ResourceType: "firewall_action", IDParams: []string{"id", "action_id"}, Class: ClassRead},

	// Floating IPs
	{API: APICloud, Method: http.MethodGet, Template: "/floating_ips", ResourceType: "floating_ip", Class: ClassRead},
	{API: APICloud, Method: http.MethodPost, Template: "/floating_ips", ResourceType: "floating_ip", ResourcePath: "/floating_ips", WrapperKey: "floating_ip", Class: ClassCreate, HasLabels: true},
	{API: APICloud, Method: http.MethodGet, Template: "/floating_ips/actions", ResourceType: "floating_ip_action", Class: ClassRead},
	{API: APICloud, Method: http.MethodGet, Template: "/floating_ips/actions/{id}", ResourceType: "floating_ip_action", IDParams: []string{"id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodGet, Template: "/floating_ips/{id}", ResourceType: "floating_ip", IDParams: []string{"id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodPut, Template: "/floating_ips/{id}", ResourceType: "floating_ip", ResourcePath: "/floating_ips", WrapperKey: "floating_ip", IDParams: []string{"id"}, Class: ClassModify, HasLabels: true},
	{API: APICloud, Method: http.MethodDelete, Template: "/floating_ips/{id}", ResourceType: "floating_ip", ResourcePath: "/floating_ips", WrapperKey: "floating_ip", IDParams: []string{"id"}, Class: ClassDelete, HasLabels: true},
	{API: APICloud, Method: http.MethodGet, Template: "/floating_ips/{id}/actions", ResourceType: "floating_ip_action", IDParams: []string{"id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodPost, Template: "/floating_ips/{id}/actions/assign", ResourceType: "floating_ip", ResourcePath: "/floating_ips", WrapperKey: "floating_ip", IDParams: []string{"id"}, Action: "assign", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/floating_ips/{id}/actions/change_dns_ptr", ResourceType: "floating_ip", ResourcePath: "/floating_ips", WrapperKey: "floating_ip", IDParams: []string{"id"}, Action: "change_dns_ptr", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/floating_ips/{id}/actions/change_protection", ResourceType: "floating_ip", ResourcePath: "/floating_ips", WrapperKey: "floating_ip", IDParams: []string{"id"}, Action: "change_protection", Class: ClassDangerous, Reason: "modifies or removes delete protection on a Floating IP", HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/floating_ips/{id}/actions/unassign", ResourceType: "floating_ip", ResourcePath: "/floating_ips", WrapperKey: "floating_ip", IDParams: []string{"id"}, Action: "unassign", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodGet, Template: "/floating_ips/{id}/actions/{action_id}", ResourceType: "floating_ip_action", IDParams: []string{"id", "action_id"}, Class: ClassRead},

	// Images
	{API: APICloud, Method: http.MethodGet, Template: "/images", ResourceType: "image", Class: ClassRead},
	{API: APICloud, Method: http.MethodGet, Template: "/images/actions", ResourceType: "image_action", Class: ClassRead},
	{API: APICloud, Method: http.MethodGet, Template: "/images/actions/{id}", ResourceType: "image_action", IDParams: []string{"id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodGet, Template: "/images/{id}", ResourceType: "image", IDParams: []string{"id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodPut, Template: "/images/{id}", ResourceType: "image", ResourcePath: "/images", WrapperKey: "image", IDParams: []string{"id"}, Class: ClassModify, HasLabels: true},
	{API: APICloud, Method: http.MethodDelete, Template: "/images/{id}", ResourceType: "image", ResourcePath: "/images", WrapperKey: "image", IDParams: []string{"id"}, Class: ClassDelete, HasLabels: true},
	{API: APICloud, Method: http.MethodGet, Template: "/images/{id}/actions", ResourceType: "image_action", IDParams: []string{"id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodPost, Template: "/images/{id}/actions/change_protection", ResourceType: "image", ResourcePath: "/images", WrapperKey: "image", IDParams: []string{"id"}, Action: "change_protection", Class: ClassDangerous, Reason: "modifies or removes delete protection on an Image", HasLabels: true},
	{API: APICloud, Method: http.MethodGet, Template: "/images/{id}/actions/{action_id}", ResourceType: "image_action", IDParams: []string{"id", "action_id"}, Class: ClassRead},

	// ISOs
	{API: APICloud, Method: http.MethodGet, Template: "/isos", ResourceType: "iso", Class: ClassRead},
	{API: APICloud, Method: http.MethodGet, Template: "/isos/{id}", ResourceType: "iso", IDParams: []string{"id"}, Class: ClassRead},

	// Load Balancer Types
	{API: APICloud, Method: http.MethodGet, Template: "/load_balancer_types", ResourceType: "load_balancer_type", Class: ClassRead},
	{API: APICloud, Method: http.MethodGet, Template: "/load_balancer_types/{id}", ResourceType: "load_balancer_type", IDParams: []string{"id"}, Class: ClassRead},

	// Load Balancers
	{API: APICloud, Method: http.MethodGet, Template: "/load_balancers", ResourceType: "load_balancer", Class: ClassRead},
	{API: APICloud, Method: http.MethodPost, Template: "/load_balancers", ResourceType: "load_balancer", ResourcePath: "/load_balancers", WrapperKey: "load_balancer", Class: ClassCreate, HasLabels: true},
	{API: APICloud, Method: http.MethodGet, Template: "/load_balancers/actions", ResourceType: "load_balancer_action", Class: ClassRead},
	{API: APICloud, Method: http.MethodGet, Template: "/load_balancers/actions/{id}", ResourceType: "load_balancer_action", IDParams: []string{"id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodGet, Template: "/load_balancers/{id}", ResourceType: "load_balancer", IDParams: []string{"id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodPut, Template: "/load_balancers/{id}", ResourceType: "load_balancer", ResourcePath: "/load_balancers", WrapperKey: "load_balancer", IDParams: []string{"id"}, Class: ClassModify, HasLabels: true},
	{API: APICloud, Method: http.MethodDelete, Template: "/load_balancers/{id}", ResourceType: "load_balancer", ResourcePath: "/load_balancers", WrapperKey: "load_balancer", IDParams: []string{"id"}, Class: ClassDelete, HasLabels: true},
	{API: APICloud, Method: http.MethodGet, Template: "/load_balancers/{id}/actions", ResourceType: "load_balancer_action", IDParams: []string{"id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodPost, Template: "/load_balancers/{id}/actions/add_service", ResourceType: "load_balancer", ResourcePath: "/load_balancers", WrapperKey: "load_balancer", IDParams: []string{"id"}, Action: "add_service", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/load_balancers/{id}/actions/add_target", ResourceType: "load_balancer", ResourcePath: "/load_balancers", WrapperKey: "load_balancer", IDParams: []string{"id"}, Action: "add_target", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/load_balancers/{id}/actions/attach_to_network", ResourceType: "load_balancer", ResourcePath: "/load_balancers", WrapperKey: "load_balancer", IDParams: []string{"id"}, Action: "attach_to_network", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/load_balancers/{id}/actions/change_algorithm", ResourceType: "load_balancer", ResourcePath: "/load_balancers", WrapperKey: "load_balancer", IDParams: []string{"id"}, Action: "change_algorithm", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/load_balancers/{id}/actions/change_dns_ptr", ResourceType: "load_balancer", ResourcePath: "/load_balancers", WrapperKey: "load_balancer", IDParams: []string{"id"}, Action: "change_dns_ptr", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/load_balancers/{id}/actions/change_protection", ResourceType: "load_balancer", ResourcePath: "/load_balancers", WrapperKey: "load_balancer", IDParams: []string{"id"}, Action: "change_protection", Class: ClassDangerous, Reason: "modifies or removes delete protection on a Load Balancer", HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/load_balancers/{id}/actions/change_type", ResourceType: "load_balancer", ResourcePath: "/load_balancers", WrapperKey: "load_balancer", IDParams: []string{"id"}, Action: "change_type", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/load_balancers/{id}/actions/delete_service", ResourceType: "load_balancer", ResourcePath: "/load_balancers", WrapperKey: "load_balancer", IDParams: []string{"id"}, Action: "delete_service", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/load_balancers/{id}/actions/detach_from_network", ResourceType: "load_balancer", ResourcePath: "/load_balancers", WrapperKey: "load_balancer", IDParams: []string{"id"}, Action: "detach_from_network", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/load_balancers/{id}/actions/disable_public_interface", ResourceType: "load_balancer", ResourcePath: "/load_balancers", WrapperKey: "load_balancer", IDParams: []string{"id"}, Action: "disable_public_interface", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/load_balancers/{id}/actions/enable_public_interface", ResourceType: "load_balancer", ResourcePath: "/load_balancers", WrapperKey: "load_balancer", IDParams: []string{"id"}, Action: "enable_public_interface", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/load_balancers/{id}/actions/remove_target", ResourceType: "load_balancer", ResourcePath: "/load_balancers", WrapperKey: "load_balancer", IDParams: []string{"id"}, Action: "remove_target", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/load_balancers/{id}/actions/update_service", ResourceType: "load_balancer", ResourcePath: "/load_balancers", WrapperKey: "load_balancer", IDParams: []string{"id"}, Action: "update_service", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodGet, Template: "/load_balancers/{id}/actions/{action_id}", ResourceType: "load_balancer_action", IDParams: []string{"id", "action_id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodGet, Template: "/load_balancers/{id}/metrics", ResourceType: "load_balancer", IDParams: []string{"id"}, Class: ClassRead},

	// Locations
	{API: APICloud, Method: http.MethodGet, Template: "/locations", ResourceType: "location", Class: ClassRead},
	{API: APICloud, Method: http.MethodGet, Template: "/locations/{id}", ResourceType: "location", IDParams: []string{"id"}, Class: ClassRead},

	// Networks
	{API: APICloud, Method: http.MethodGet, Template: "/networks", ResourceType: "network", Class: ClassRead},
	{API: APICloud, Method: http.MethodPost, Template: "/networks", ResourceType: "network", ResourcePath: "/networks", WrapperKey: "network", Class: ClassCreate, HasLabels: true},
	{API: APICloud, Method: http.MethodGet, Template: "/networks/actions", ResourceType: "network_action", Class: ClassRead},
	{API: APICloud, Method: http.MethodGet, Template: "/networks/actions/{id}", ResourceType: "network_action", IDParams: []string{"id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodGet, Template: "/networks/{id}", ResourceType: "network", IDParams: []string{"id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodPut, Template: "/networks/{id}", ResourceType: "network", ResourcePath: "/networks", WrapperKey: "network", IDParams: []string{"id"}, Class: ClassModify, HasLabels: true},
	{API: APICloud, Method: http.MethodDelete, Template: "/networks/{id}", ResourceType: "network", ResourcePath: "/networks", WrapperKey: "network", IDParams: []string{"id"}, Class: ClassDelete, HasLabels: true},
	{API: APICloud, Method: http.MethodGet, Template: "/networks/{id}/actions", ResourceType: "network_action", IDParams: []string{"id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodPost, Template: "/networks/{id}/actions/add_route", ResourceType: "network", ResourcePath: "/networks", WrapperKey: "network", IDParams: []string{"id"}, Action: "add_route", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/networks/{id}/actions/add_subnet", ResourceType: "network", ResourcePath: "/networks", WrapperKey: "network", IDParams: []string{"id"}, Action: "add_subnet", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/networks/{id}/actions/change_ip_range", ResourceType: "network", ResourcePath: "/networks", WrapperKey: "network", IDParams: []string{"id"}, Action: "change_ip_range", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/networks/{id}/actions/change_protection", ResourceType: "network", ResourcePath: "/networks", WrapperKey: "network", IDParams: []string{"id"}, Action: "change_protection", Class: ClassDangerous, Reason: "modifies or removes delete protection on a Network", HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/networks/{id}/actions/delete_route", ResourceType: "network", ResourcePath: "/networks", WrapperKey: "network", IDParams: []string{"id"}, Action: "delete_route", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/networks/{id}/actions/delete_subnet", ResourceType: "network", ResourcePath: "/networks", WrapperKey: "network", IDParams: []string{"id"}, Action: "delete_subnet", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodGet, Template: "/networks/{id}/actions/{action_id}", ResourceType: "network_action", IDParams: []string{"id", "action_id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodGet, Template: "/networks/{id}/members", ResourceType: "network", IDParams: []string{"id"}, Class: ClassRead},

	// Placement Groups
	{API: APICloud, Method: http.MethodGet, Template: "/placement_groups", ResourceType: "placement_group", Class: ClassRead},
	{API: APICloud, Method: http.MethodPost, Template: "/placement_groups", ResourceType: "placement_group", ResourcePath: "/placement_groups", WrapperKey: "placement_group", Class: ClassCreate, HasLabels: true},
	{API: APICloud, Method: http.MethodGet, Template: "/placement_groups/{id}", ResourceType: "placement_group", IDParams: []string{"id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodPut, Template: "/placement_groups/{id}", ResourceType: "placement_group", ResourcePath: "/placement_groups", WrapperKey: "placement_group", IDParams: []string{"id"}, Class: ClassModify, HasLabels: true},
	{API: APICloud, Method: http.MethodDelete, Template: "/placement_groups/{id}", ResourceType: "placement_group", ResourcePath: "/placement_groups", WrapperKey: "placement_group", IDParams: []string{"id"}, Class: ClassDelete, HasLabels: true},

	// Pricing
	{API: APICloud, Method: http.MethodGet, Template: "/pricing", ResourceType: "pricing", Class: ClassRead},

	// Primary IPs
	{API: APICloud, Method: http.MethodGet, Template: "/primary_ips", ResourceType: "primary_ip", Class: ClassRead},
	{API: APICloud, Method: http.MethodPost, Template: "/primary_ips", ResourceType: "primary_ip", ResourcePath: "/primary_ips", WrapperKey: "primary_ip", Class: ClassCreate, HasLabels: true},
	{API: APICloud, Method: http.MethodGet, Template: "/primary_ips/actions", ResourceType: "primary_ip_action", Class: ClassRead},
	{API: APICloud, Method: http.MethodGet, Template: "/primary_ips/actions/{id}", ResourceType: "primary_ip_action", IDParams: []string{"id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodGet, Template: "/primary_ips/{id}", ResourceType: "primary_ip", IDParams: []string{"id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodPut, Template: "/primary_ips/{id}", ResourceType: "primary_ip", ResourcePath: "/primary_ips", WrapperKey: "primary_ip", IDParams: []string{"id"}, Class: ClassModify, HasLabels: true},
	{API: APICloud, Method: http.MethodDelete, Template: "/primary_ips/{id}", ResourceType: "primary_ip", ResourcePath: "/primary_ips", WrapperKey: "primary_ip", IDParams: []string{"id"}, Class: ClassDelete, HasLabels: true},
	{API: APICloud, Method: http.MethodGet, Template: "/primary_ips/{id}/actions", ResourceType: "primary_ip_action", IDParams: []string{"id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodPost, Template: "/primary_ips/{id}/actions/assign", ResourceType: "primary_ip", ResourcePath: "/primary_ips", WrapperKey: "primary_ip", IDParams: []string{"id"}, Action: "assign", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/primary_ips/{id}/actions/change_dns_ptr", ResourceType: "primary_ip", ResourcePath: "/primary_ips", WrapperKey: "primary_ip", IDParams: []string{"id"}, Action: "change_dns_ptr", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/primary_ips/{id}/actions/change_protection", ResourceType: "primary_ip", ResourcePath: "/primary_ips", WrapperKey: "primary_ip", IDParams: []string{"id"}, Action: "change_protection", Class: ClassDangerous, Reason: "modifies or removes delete protection on a Primary IP", HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/primary_ips/{id}/actions/unassign", ResourceType: "primary_ip", ResourcePath: "/primary_ips", WrapperKey: "primary_ip", IDParams: []string{"id"}, Action: "unassign", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodGet, Template: "/primary_ips/{id}/actions/{action_id}", ResourceType: "primary_ip_action", IDParams: []string{"id", "action_id"}, Class: ClassRead},

	// Server Types
	{API: APICloud, Method: http.MethodGet, Template: "/server_types", ResourceType: "server_type", Class: ClassRead},
	{API: APICloud, Method: http.MethodGet, Template: "/server_types/{id}", ResourceType: "server_type", IDParams: []string{"id"}, Class: ClassRead},

	// Servers
	{API: APICloud, Method: http.MethodGet, Template: "/servers", ResourceType: "server", Class: ClassRead},
	{API: APICloud, Method: http.MethodPost, Template: "/servers", ResourceType: "server", ResourcePath: "/servers", WrapperKey: "server", Class: ClassCreate, HasLabels: true},
	{API: APICloud, Method: http.MethodGet, Template: "/servers/actions", ResourceType: "server_action", Class: ClassRead},
	{API: APICloud, Method: http.MethodGet, Template: "/servers/actions/{id}", ResourceType: "server_action", IDParams: []string{"id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodGet, Template: "/servers/{id}", ResourceType: "server", IDParams: []string{"id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodPut, Template: "/servers/{id}", ResourceType: "server", ResourcePath: "/servers", WrapperKey: "server", IDParams: []string{"id"}, Class: ClassModify, HasLabels: true},
	{API: APICloud, Method: http.MethodDelete, Template: "/servers/{id}", ResourceType: "server", ResourcePath: "/servers", WrapperKey: "server", IDParams: []string{"id"}, Class: ClassDelete, HasLabels: true},
	{API: APICloud, Method: http.MethodGet, Template: "/servers/{id}/actions", ResourceType: "server_action", IDParams: []string{"id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodPost, Template: "/servers/{id}/actions/add_to_placement_group", ResourceType: "server", ResourcePath: "/servers", WrapperKey: "server", IDParams: []string{"id"}, Action: "add_to_placement_group", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/servers/{id}/actions/attach_iso", ResourceType: "server", ResourcePath: "/servers", WrapperKey: "server", IDParams: []string{"id"}, Action: "attach_iso", Class: ClassDangerous, Reason: "mounts a bootable ISO ahead of disk boot, enabling live-OS root access to server disks", HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/servers/{id}/actions/attach_to_network", ResourceType: "server", ResourcePath: "/servers", WrapperKey: "server", IDParams: []string{"id"}, Action: "attach_to_network", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/servers/{id}/actions/change_alias_ips", ResourceType: "server", ResourcePath: "/servers", WrapperKey: "server", IDParams: []string{"id"}, Action: "change_alias_ips", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/servers/{id}/actions/change_dns_ptr", ResourceType: "server", ResourcePath: "/servers", WrapperKey: "server", IDParams: []string{"id"}, Action: "change_dns_ptr", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/servers/{id}/actions/change_protection", ResourceType: "server", ResourcePath: "/servers", WrapperKey: "server", IDParams: []string{"id"}, Action: "change_protection", Class: ClassDangerous, Reason: "modifies or removes delete and rebuild protection on a Server", HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/servers/{id}/actions/change_type", ResourceType: "server", ResourcePath: "/servers", WrapperKey: "server", IDParams: []string{"id"}, Action: "change_type", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/servers/{id}/actions/create_image", ResourceType: "server", ResourcePath: "/servers", WrapperKey: "server", IDParams: []string{"id"}, Action: "create_image", Class: ClassDangerous, Reason: "snapshots a Server disk into a bootable Image, enabling disk data extraction", HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/servers/{id}/actions/detach_from_network", ResourceType: "server", ResourcePath: "/servers", WrapperKey: "server", IDParams: []string{"id"}, Action: "detach_from_network", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/servers/{id}/actions/detach_iso", ResourceType: "server", ResourcePath: "/servers", WrapperKey: "server", IDParams: []string{"id"}, Action: "detach_iso", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/servers/{id}/actions/disable_backup", ResourceType: "server", ResourcePath: "/servers", WrapperKey: "server", IDParams: []string{"id"}, Action: "disable_backup", Class: ClassDangerous, Reason: "immediately deletes all existing backups for a Server", HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/servers/{id}/actions/disable_rescue", ResourceType: "server", ResourcePath: "/servers", WrapperKey: "server", IDParams: []string{"id"}, Action: "disable_rescue", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/servers/{id}/actions/enable_backup", ResourceType: "server", ResourcePath: "/servers", WrapperKey: "server", IDParams: []string{"id"}, Action: "enable_backup", Class: ClassDangerous, Reason: "starts automatic backups, which are bootable copies of the Server disk", HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/servers/{id}/actions/enable_rescue", ResourceType: "server", ResourcePath: "/servers", WrapperKey: "server", IDParams: []string{"id"}, Action: "enable_rescue", Class: ClassDangerous, Reason: "boots Server into rescue system with root disk access and returns root credentials", HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/servers/{id}/actions/poweroff", ResourceType: "server", ResourcePath: "/servers", WrapperKey: "server", IDParams: []string{"id"}, Action: "poweroff", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/servers/{id}/actions/poweron", ResourceType: "server", ResourcePath: "/servers", WrapperKey: "server", IDParams: []string{"id"}, Action: "poweron", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/servers/{id}/actions/reboot", ResourceType: "server", ResourcePath: "/servers", WrapperKey: "server", IDParams: []string{"id"}, Action: "reboot", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/servers/{id}/actions/rebuild", ResourceType: "server", ResourcePath: "/servers", WrapperKey: "server", IDParams: []string{"id"}, Action: "rebuild", Class: ClassDangerous, Reason: "destroys server disk, reinstalls OS with arbitrary image/user_data, and returns new root password", HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/servers/{id}/actions/remove_from_placement_group", ResourceType: "server", ResourcePath: "/servers", WrapperKey: "server", IDParams: []string{"id"}, Action: "remove_from_placement_group", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/servers/{id}/actions/request_console", ResourceType: "server", ResourcePath: "/servers", WrapperKey: "server", IDParams: []string{"id"}, Action: "request_console", Class: ClassDangerous, Reason: "returns VNC WebSocket URL and password granting direct console access to a Server", HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/servers/{id}/actions/reset", ResourceType: "server", ResourcePath: "/servers", WrapperKey: "server", IDParams: []string{"id"}, Action: "reset", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/servers/{id}/actions/reset_password", ResourceType: "server", ResourcePath: "/servers", WrapperKey: "server", IDParams: []string{"id"}, Action: "reset_password", Class: ClassDangerous, Reason: "resets and returns the root password for a Server", HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/servers/{id}/actions/shutdown", ResourceType: "server", ResourcePath: "/servers", WrapperKey: "server", IDParams: []string{"id"}, Action: "shutdown", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodGet, Template: "/servers/{id}/actions/{action_id}", ResourceType: "server_action", IDParams: []string{"id", "action_id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodGet, Template: "/servers/{id}/metrics", ResourceType: "server", IDParams: []string{"id"}, Class: ClassRead},

	// SSH Keys
	{API: APICloud, Method: http.MethodGet, Template: "/ssh_keys", ResourceType: "ssh_key", Class: ClassRead},
	{API: APICloud, Method: http.MethodPost, Template: "/ssh_keys", ResourceType: "ssh_key", ResourcePath: "/ssh_keys", WrapperKey: "ssh_key", Class: ClassCreate, HasLabels: true},
	{API: APICloud, Method: http.MethodGet, Template: "/ssh_keys/{id}", ResourceType: "ssh_key", IDParams: []string{"id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodPut, Template: "/ssh_keys/{id}", ResourceType: "ssh_key", ResourcePath: "/ssh_keys", WrapperKey: "ssh_key", IDParams: []string{"id"}, Class: ClassModify, HasLabels: true},
	{API: APICloud, Method: http.MethodDelete, Template: "/ssh_keys/{id}", ResourceType: "ssh_key", ResourcePath: "/ssh_keys", WrapperKey: "ssh_key", IDParams: []string{"id"}, Class: ClassDelete, HasLabels: true},

	// Volumes
	{API: APICloud, Method: http.MethodGet, Template: "/volumes", ResourceType: "volume", Class: ClassRead},
	{API: APICloud, Method: http.MethodPost, Template: "/volumes", ResourceType: "volume", ResourcePath: "/volumes", WrapperKey: "volume", Class: ClassCreate, HasLabels: true},
	{API: APICloud, Method: http.MethodGet, Template: "/volumes/actions", ResourceType: "volume_action", Class: ClassRead},
	{API: APICloud, Method: http.MethodGet, Template: "/volumes/actions/{id}", ResourceType: "volume_action", IDParams: []string{"id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodGet, Template: "/volumes/{id}", ResourceType: "volume", IDParams: []string{"id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodPut, Template: "/volumes/{id}", ResourceType: "volume", ResourcePath: "/volumes", WrapperKey: "volume", IDParams: []string{"id"}, Class: ClassModify, HasLabels: true},
	{API: APICloud, Method: http.MethodDelete, Template: "/volumes/{id}", ResourceType: "volume", ResourcePath: "/volumes", WrapperKey: "volume", IDParams: []string{"id"}, Class: ClassDelete, HasLabels: true},
	{API: APICloud, Method: http.MethodGet, Template: "/volumes/{id}/actions", ResourceType: "volume_action", IDParams: []string{"id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodPost, Template: "/volumes/{id}/actions/attach", ResourceType: "volume", ResourcePath: "/volumes", WrapperKey: "volume", IDParams: []string{"id"}, Action: "attach", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/volumes/{id}/actions/change_protection", ResourceType: "volume", ResourcePath: "/volumes", WrapperKey: "volume", IDParams: []string{"id"}, Action: "change_protection", Class: ClassDangerous, Reason: "modifies or removes delete protection on a Volume", HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/volumes/{id}/actions/detach", ResourceType: "volume", ResourcePath: "/volumes", WrapperKey: "volume", IDParams: []string{"id"}, Action: "detach", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodPost, Template: "/volumes/{id}/actions/resize", ResourceType: "volume", ResourcePath: "/volumes", WrapperKey: "volume", IDParams: []string{"id"}, Action: "resize", Class: ClassAction, HasLabels: true},
	{API: APICloud, Method: http.MethodGet, Template: "/volumes/{id}/actions/{action_id}", ResourceType: "volume_action", IDParams: []string{"id", "action_id"}, Class: ClassRead},

	// DNS Zones & RRSets (reads allowed via hcloud:read; writes gated by DNS policy)
	{API: APICloud, Method: http.MethodGet, Template: "/zones", ResourceType: "zone", Class: ClassRead},
	{API: APICloud, Method: http.MethodPost, Template: "/zones", ResourceType: "zone", ResourcePath: "/zones", WrapperKey: "zone", Class: ClassDangerous, Reason: "creates a DNS Zone and may bulk-load arbitrary RRSets or a zonefile", DNSRoute: true},
	{API: APICloud, Method: http.MethodGet, Template: "/zones/actions", ResourceType: "zone_action", Class: ClassRead},
	{API: APICloud, Method: http.MethodGet, Template: "/zones/actions/{id}", ResourceType: "zone_action", IDParams: []string{"id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodGet, Template: "/zones/{id_or_name}", ResourceType: "zone", IDParams: []string{"id_or_name"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodPut, Template: "/zones/{id_or_name}", ResourceType: "zone", ResourcePath: "/zones", WrapperKey: "zone", IDParams: []string{"id_or_name"}, Class: ClassModify, DNSRoute: true},
	{API: APICloud, Method: http.MethodDelete, Template: "/zones/{id_or_name}", ResourceType: "zone", ResourcePath: "/zones", WrapperKey: "zone", IDParams: []string{"id_or_name"}, Class: ClassDangerous, Reason: "deletes an entire DNS Zone and all its records", DNSRoute: true},
	{API: APICloud, Method: http.MethodGet, Template: "/zones/{id_or_name}/actions", ResourceType: "zone_action", IDParams: []string{"id_or_name"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodPost, Template: "/zones/{id_or_name}/actions/change_primary_nameservers", ResourceType: "zone", ResourcePath: "/zones", WrapperKey: "zone", IDParams: []string{"id_or_name"}, Action: "change_primary_nameservers", Class: ClassAction, DNSRoute: true},
	{API: APICloud, Method: http.MethodPost, Template: "/zones/{id_or_name}/actions/change_protection", ResourceType: "zone", ResourcePath: "/zones", WrapperKey: "zone", IDParams: []string{"id_or_name"}, Action: "change_protection", Class: ClassDangerous, Reason: "modifies or removes delete protection on a DNS Zone", DNSRoute: true},
	{API: APICloud, Method: http.MethodPost, Template: "/zones/{id_or_name}/actions/change_ttl", ResourceType: "zone", ResourcePath: "/zones", WrapperKey: "zone", IDParams: []string{"id_or_name"}, Action: "change_ttl", Class: ClassAction, DNSRoute: true},
	{API: APICloud, Method: http.MethodPost, Template: "/zones/{id_or_name}/actions/import_zonefile", ResourceType: "zone", ResourcePath: "/zones", WrapperKey: "zone", IDParams: []string{"id_or_name"}, Action: "import_zonefile", Class: ClassDangerous, Reason: "replaces all RRSets in a DNS Zone at once", DNSRoute: true},
	{API: APICloud, Method: http.MethodGet, Template: "/zones/{id_or_name}/actions/{action_id}", ResourceType: "zone_action", IDParams: []string{"id_or_name", "action_id"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodGet, Template: "/zones/{id_or_name}/rrsets", ResourceType: "zone_rrset", IDParams: []string{"id_or_name"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodPost, Template: "/zones/{id_or_name}/rrsets", ResourceType: "zone_rrset", ResourcePath: "/zones", WrapperKey: "rrset", IDParams: []string{"id_or_name"}, Class: ClassCreate, DNSRoute: true},
	{API: APICloud, Method: http.MethodGet, Template: "/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}", ResourceType: "zone_rrset", IDParams: []string{"id_or_name", "rr_name", "rr_type"}, Class: ClassRead},
	{API: APICloud, Method: http.MethodPut, Template: "/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}", ResourceType: "zone_rrset", ResourcePath: "/zones", WrapperKey: "rrset", IDParams: []string{"id_or_name", "rr_name", "rr_type"}, Class: ClassModify, DNSRoute: true},
	{API: APICloud, Method: http.MethodDelete, Template: "/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}", ResourceType: "zone_rrset", ResourcePath: "/zones", WrapperKey: "rrset", IDParams: []string{"id_or_name", "rr_name", "rr_type"}, Class: ClassDelete, DNSRoute: true},
	{API: APICloud, Method: http.MethodPost, Template: "/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}/actions/add_records", ResourceType: "zone_rrset", ResourcePath: "/zones", WrapperKey: "rrset", IDParams: []string{"id_or_name", "rr_name", "rr_type"}, Action: "add_records", Class: ClassAction, DNSRoute: true},
	{API: APICloud, Method: http.MethodPost, Template: "/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}/actions/change_protection", ResourceType: "zone_rrset", ResourcePath: "/zones", WrapperKey: "zone", IDParams: []string{"id_or_name", "rr_name", "rr_type"}, Action: "change_protection", Class: ClassDangerous, Reason: "modifies or removes change protection on a DNS RRSet", DNSRoute: true},
	{API: APICloud, Method: http.MethodPost, Template: "/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}/actions/change_ttl", ResourceType: "zone_rrset", ResourcePath: "/zones", WrapperKey: "rrset", IDParams: []string{"id_or_name", "rr_name", "rr_type"}, Action: "change_ttl", Class: ClassAction, DNSRoute: true},
	{API: APICloud, Method: http.MethodPost, Template: "/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}/actions/remove_records", ResourceType: "zone_rrset", ResourcePath: "/zones", WrapperKey: "rrset", IDParams: []string{"id_or_name", "rr_name", "rr_type"}, Action: "remove_records", Class: ClassAction, DNSRoute: true},
	{API: APICloud, Method: http.MethodPost, Template: "/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}/actions/set_records", ResourceType: "zone_rrset", ResourcePath: "/zones", WrapperKey: "rrset", IDParams: []string{"id_or_name", "rr_name", "rr_type"}, Action: "set_records", Class: ClassAction, DNSRoute: true},
	{API: APICloud, Method: http.MethodPost, Template: "/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}/actions/update_records", ResourceType: "zone_rrset", ResourcePath: "/zones", WrapperKey: "rrset", IDParams: []string{"id_or_name", "rr_name", "rr_type"}, Action: "update_records", Class: ClassAction, DNSRoute: true},
	{API: APICloud, Method: http.MethodGet, Template: "/zones/{id_or_name}/zonefile", ResourceType: "zone", IDParams: []string{"id_or_name"}, Class: ClassRead},
}

// HetznerRoutes lists every classified operation from spec/hetzner.spec.json
// (https://api.hetzner.com/v1). Inference endpoints are refused outright so a
// shared project token cannot mint or manage unexpiring inference credentials.
var HetznerRoutes = []Route{
	// Inference Models, Token Types, and Inference Tokens — refused outright.
	{API: APIHetzner, Method: http.MethodGet, Template: "/inference_models", ResourceType: "inference_model", Class: ClassRefused, Reason: "inference API is outside Storage Box scope and disabled on the Hetzner proxy"},
	{API: APIHetzner, Method: http.MethodGet, Template: "/inference_models/{id}", ResourceType: "inference_model", IDParams: []string{"id"}, Class: ClassRefused, Reason: "inference API is outside Storage Box scope and disabled on the Hetzner proxy"},
	{API: APIHetzner, Method: http.MethodGet, Template: "/inference_token_types", ResourceType: "inference_token_type", Class: ClassRefused, Reason: "inference API is outside Storage Box scope and disabled on the Hetzner proxy"},
	{API: APIHetzner, Method: http.MethodGet, Template: "/inference_token_types/{id}", ResourceType: "inference_token_type", IDParams: []string{"id"}, Class: ClassRefused, Reason: "inference API is outside Storage Box scope and disabled on the Hetzner proxy"},
	{API: APIHetzner, Method: http.MethodGet, Template: "/inference_tokens", ResourceType: "inference_token", Class: ClassRefused, Reason: "inference tokens mint unexpiring project-billed API credentials with soft cost caps"},
	{API: APIHetzner, Method: http.MethodPost, Template: "/inference_tokens", ResourceType: "inference_token", Class: ClassRefused, Reason: "inference tokens mint unexpiring project-billed API credentials with soft cost caps"},
	{API: APIHetzner, Method: http.MethodGet, Template: "/inference_tokens/{id}", ResourceType: "inference_token", IDParams: []string{"id"}, Class: ClassRefused, Reason: "inference tokens mint unexpiring project-billed API credentials with soft cost caps"},
	{API: APIHetzner, Method: http.MethodPut, Template: "/inference_tokens/{id}", ResourceType: "inference_token", IDParams: []string{"id"}, Class: ClassRefused, Reason: "inference tokens mint unexpiring project-billed API credentials with soft cost caps"},
	{API: APIHetzner, Method: http.MethodDelete, Template: "/inference_tokens/{id}", ResourceType: "inference_token", IDParams: []string{"id"}, Class: ClassRefused, Reason: "inference tokens mint unexpiring project-billed API credentials with soft cost caps"},
	{API: APIHetzner, Method: http.MethodGet, Template: "/inference_tokens/{id}/models", ResourceType: "inference_token", IDParams: []string{"id"}, Class: ClassRefused, Reason: "inference tokens mint unexpiring project-billed API credentials with soft cost caps"},

	// Storage Box Types
	{API: APIHetzner, Method: http.MethodGet, Template: "/storage_box_types", ResourceType: "storage_box_type", Class: ClassRead},
	{API: APIHetzner, Method: http.MethodGet, Template: "/storage_box_types/{id}", ResourceType: "storage_box_type", IDParams: []string{"id"}, Class: ClassRead},

	// Storage Boxes
	{API: APIHetzner, Method: http.MethodGet, Template: "/storage_boxes", ResourceType: "storage_box", Class: ClassRead},
	{API: APIHetzner, Method: http.MethodPost, Template: "/storage_boxes", ResourceType: "storage_box", ResourcePath: "/storage_boxes", WrapperKey: "storage_box", Class: ClassDangerous, Reason: "creates a Storage Box with persistent password, SSH keys, and access settings that outlive the gateway grant", HasLabels: true},
	{API: APIHetzner, Method: http.MethodGet, Template: "/storage_boxes/actions", ResourceType: "storage_box_action", Class: ClassRead},
	{API: APIHetzner, Method: http.MethodGet, Template: "/storage_boxes/actions/{id}", ResourceType: "storage_box_action", IDParams: []string{"id"}, Class: ClassRead},
	{API: APIHetzner, Method: http.MethodGet, Template: "/storage_boxes/{id}", ResourceType: "storage_box", IDParams: []string{"id"}, Class: ClassRead},
	{API: APIHetzner, Method: http.MethodPut, Template: "/storage_boxes/{id}", ResourceType: "storage_box", ResourcePath: "/storage_boxes", WrapperKey: "storage_box", IDParams: []string{"id"}, Class: ClassModify, HasLabels: true},
	{API: APIHetzner, Method: http.MethodDelete, Template: "/storage_boxes/{id}", ResourceType: "storage_box", ResourcePath: "/storage_boxes", WrapperKey: "storage_box", IDParams: []string{"id"}, Class: ClassDelete, HasLabels: true},
	{API: APIHetzner, Method: http.MethodGet, Template: "/storage_boxes/{id}/actions", ResourceType: "storage_box_action", IDParams: []string{"id"}, Class: ClassRead},
	{API: APIHetzner, Method: http.MethodPost, Template: "/storage_boxes/{id}/actions/change_protection", ResourceType: "storage_box", ResourcePath: "/storage_boxes", WrapperKey: "storage_box", IDParams: []string{"id"}, Action: "change_protection", Class: ClassDangerous, Reason: "modifies or removes delete protection on a Storage Box", HasLabels: true},
	{API: APIHetzner, Method: http.MethodPost, Template: "/storage_boxes/{id}/actions/change_type", ResourceType: "storage_box", ResourcePath: "/storage_boxes", WrapperKey: "storage_box", IDParams: []string{"id"}, Action: "change_type", Class: ClassAction, HasLabels: true},
	{API: APIHetzner, Method: http.MethodPost, Template: "/storage_boxes/{id}/actions/disable_snapshot_plan", ResourceType: "storage_box", ResourcePath: "/storage_boxes", WrapperKey: "storage_box", IDParams: []string{"id"}, Action: "disable_snapshot_plan", Class: ClassAction, HasLabels: true},
	{API: APIHetzner, Method: http.MethodPost, Template: "/storage_boxes/{id}/actions/enable_snapshot_plan", ResourceType: "storage_box", ResourcePath: "/storage_boxes", WrapperKey: "storage_box", IDParams: []string{"id"}, Action: "enable_snapshot_plan", Class: ClassAction, HasLabels: true},
	{API: APIHetzner, Method: http.MethodPost, Template: "/storage_boxes/{id}/actions/reset_password", ResourceType: "storage_box", ResourcePath: "/storage_boxes", WrapperKey: "storage_box", IDParams: []string{"id"}, Action: "reset_password", Class: ClassDangerous, Reason: "resets the main Storage Box password granting full access to all files", HasLabels: true},
	{API: APIHetzner, Method: http.MethodPost, Template: "/storage_boxes/{id}/actions/rollback_snapshot", ResourceType: "storage_box", ResourcePath: "/storage_boxes", WrapperKey: "storage_box", IDParams: []string{"id"}, Action: "rollback_snapshot", Class: ClassDangerous, Reason: "overwrites the entire Storage Box filesystem state to an older snapshot", HasLabels: true},
	{API: APIHetzner, Method: http.MethodPost, Template: "/storage_boxes/{id}/actions/update_access_settings", ResourceType: "storage_box", ResourcePath: "/storage_boxes", WrapperKey: "storage_box", IDParams: []string{"id"}, Action: "update_access_settings", Class: ClassDangerous, Reason: "changes external reachability and SSH/Samba/WebDAV/ZFS access settings on a Storage Box", HasLabels: true},
	{API: APIHetzner, Method: http.MethodGet, Template: "/storage_boxes/{id}/actions/{action_id}", ResourceType: "storage_box_action", IDParams: []string{"id", "action_id"}, Class: ClassRead},
	{API: APIHetzner, Method: http.MethodGet, Template: "/storage_boxes/{id}/folders", ResourceType: "storage_box", IDParams: []string{"id"}, Class: ClassRead},

	// Storage Box Snapshots (scoped by parent Storage Box labels)
	{API: APIHetzner, Method: http.MethodGet, Template: "/storage_boxes/{id}/snapshots", ResourceType: "storage_box_snapshot", IDParams: []string{"id"}, Class: ClassRead},
	{API: APIHetzner, Method: http.MethodPost, Template: "/storage_boxes/{id}/snapshots", ResourceType: "storage_box_snapshot", ResourcePath: "/storage_boxes", WrapperKey: "storage_box", IDParams: []string{"id"}, Class: ClassCreate, HasLabels: true},
	{API: APIHetzner, Method: http.MethodGet, Template: "/storage_boxes/{id}/snapshots/{snapshot_id}", ResourceType: "storage_box_snapshot", IDParams: []string{"id", "snapshot_id"}, Class: ClassRead},
	{API: APIHetzner, Method: http.MethodPut, Template: "/storage_boxes/{id}/snapshots/{snapshot_id}", ResourceType: "storage_box_snapshot", ResourcePath: "/storage_boxes", WrapperKey: "storage_box", IDParams: []string{"id", "snapshot_id"}, Class: ClassModify, HasLabels: true},
	{API: APIHetzner, Method: http.MethodDelete, Template: "/storage_boxes/{id}/snapshots/{snapshot_id}", ResourceType: "storage_box_snapshot", ResourcePath: "/storage_boxes", WrapperKey: "storage_box", IDParams: []string{"id", "snapshot_id"}, Class: ClassDelete, HasLabels: true},

	// Storage Box Subaccounts (scoped by parent Storage Box labels)
	{API: APIHetzner, Method: http.MethodGet, Template: "/storage_boxes/{id}/subaccounts", ResourceType: "storage_box_subaccount", IDParams: []string{"id"}, Class: ClassRead},
	{API: APIHetzner, Method: http.MethodPost, Template: "/storage_boxes/{id}/subaccounts", ResourceType: "storage_box_subaccount", ResourcePath: "/storage_boxes", WrapperKey: "storage_box", IDParams: []string{"id"}, Class: ClassDangerous, Reason: "creates a Storage Box subaccount with caller-chosen password, home directory, and access settings that outlives the gateway grant", HasLabels: true},
	{API: APIHetzner, Method: http.MethodGet, Template: "/storage_boxes/{id}/subaccounts/{subaccount_id}", ResourceType: "storage_box_subaccount", IDParams: []string{"id", "subaccount_id"}, Class: ClassRead},
	{API: APIHetzner, Method: http.MethodPut, Template: "/storage_boxes/{id}/subaccounts/{subaccount_id}", ResourceType: "storage_box_subaccount", ResourcePath: "/storage_boxes", WrapperKey: "storage_box", IDParams: []string{"id", "subaccount_id"}, Class: ClassModify, HasLabels: true},
	{API: APIHetzner, Method: http.MethodDelete, Template: "/storage_boxes/{id}/subaccounts/{subaccount_id}", ResourceType: "storage_box_subaccount", ResourcePath: "/storage_boxes", WrapperKey: "storage_box", IDParams: []string{"id", "subaccount_id"}, Class: ClassDelete, HasLabels: true},
	{API: APIHetzner, Method: http.MethodPost, Template: "/storage_boxes/{id}/subaccounts/{subaccount_id}/actions/change_home_directory", ResourceType: "storage_box_subaccount", ResourcePath: "/storage_boxes", WrapperKey: "storage_box", IDParams: []string{"id", "subaccount_id"}, Action: "change_home_directory", Class: ClassDangerous, Reason: "moves a subaccount home directory, potentially exposing another directory tree to existing credentials", HasLabels: true},
	{API: APIHetzner, Method: http.MethodPost, Template: "/storage_boxes/{id}/subaccounts/{subaccount_id}/actions/reset_subaccount_password", ResourceType: "storage_box_subaccount", ResourcePath: "/storage_boxes", WrapperKey: "storage_box", IDParams: []string{"id", "subaccount_id"}, Action: "reset_subaccount_password", Class: ClassDangerous, Reason: "resets credentials for a Storage Box subaccount", HasLabels: true},
	{API: APIHetzner, Method: http.MethodPost, Template: "/storage_boxes/{id}/subaccounts/{subaccount_id}/actions/update_access_settings", ResourceType: "storage_box_subaccount", ResourcePath: "/storage_boxes", WrapperKey: "storage_box", IDParams: []string{"id", "subaccount_id"}, Action: "update_access_settings", Class: ClassDangerous, Reason: "changes readonly, external reachability, and protocol access settings on a Storage Box subaccount", HasLabels: true},
}

type routeNode struct {
	literals map[string]*routeNode
	param    *paramEdge
	methods  map[string]Route
}

type paramEdge struct {
	name string
	node *routeNode
}

type routeMatcher struct {
	roots map[APIGroup]*routeNode
}

func newRouteMatcher(routes ...[]Route) *routeMatcher {
	m := &routeMatcher{roots: make(map[APIGroup]*routeNode)}
	for _, list := range routes {
		for _, rt := range list {
			m.add(rt)
		}
	}
	return m
}

func (m *routeMatcher) add(rt Route) {
	root := m.roots[rt.API]
	if root == nil {
		root = &routeNode{}
		m.roots[rt.API] = root
	}
	segs := strings.Split(strings.TrimPrefix(rt.Template, "/"), "/")
	cur := root
	for _, seg := range segs {
		if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") {
			paramName := seg[1 : len(seg)-1]
			if cur.param == nil {
				cur.param = &paramEdge{name: paramName, node: &routeNode{}}
			} else if cur.param.name != paramName {
				panic(fmt.Sprintf("conflicting route param %q vs %q in %s", cur.param.name, paramName, rt.Template))
			}
			cur = cur.param.node
		} else {
			if cur.literals == nil {
				cur.literals = make(map[string]*routeNode)
			}
			next := cur.literals[seg]
			if next == nil {
				next = &routeNode{}
				cur.literals[seg] = next
			}
			cur = next
		}
	}
	if cur.methods == nil {
		cur.methods = make(map[string]Route)
	}
	if _, dup := cur.methods[rt.Method]; dup {
		panic(fmt.Sprintf("duplicate route %s %s (%s)", rt.Method, rt.Template, rt.API))
	}
	cur.methods[rt.Method] = rt
}

// Match parses rawEscapedSubpath (relative to /v1, starting with "/") strictly,
// rejecting path traversal, encoded slashes, backslashes, empty segments, and
// malformed parameter values, and looks up the matching classified route.
func (m *routeMatcher) Match(api APIGroup, method, rawEscapedSubpath string) (*MatchedRoute, bool) {
	root := m.roots[api]
	if root == nil {
		return nil, false
	}
	decodedSegs, ok := splitAndValidateSubpath(rawEscapedSubpath)
	if !ok {
		return nil, false
	}

	params := make(map[string]string, 3)
	cur := root
	for _, seg := range decodedSegs {
		if next, ok := cur.literals[seg]; ok {
			cur = next
			continue
		}
		if cur.param != nil && validParamValue(cur.param.name, seg) {
			params[cur.param.name] = seg
			cur = cur.param.node
			continue
		}
		return nil, false
	}

	rt, ok := cur.methods[method]
	if !ok {
		return nil, false
	}

	var canonical, escaped strings.Builder
	for _, seg := range decodedSegs {
		canonical.WriteByte('/')
		canonical.WriteString(seg)
		escaped.WriteByte('/')
		escaped.WriteString(url.PathEscape(seg))
	}

	primaryID := ""
	if len(rt.IDParams) > 0 {
		primaryID = params[rt.IDParams[0]]
	}
	return &MatchedRoute{
		Route:         rt,
		Params:        params,
		PrimaryID:     primaryID,
		CanonicalPath: canonical.String(),
		EscapedPath:   escaped.String(),
	}, true
}

// splitAndValidateSubpath splits rawEscapedSubpath (e.g. "/servers/42") into
// unescaped segments, rejecting empty segments, dot segments, encoded slashes,
// backslashes, and control characters.
func splitAndValidateSubpath(rawEscapedSubpath string) ([]string, bool) {
	if !strings.HasPrefix(rawEscapedSubpath, "/") || len(rawEscapedSubpath) <= 1 {
		return nil, false
	}
	rawParts := strings.Split(rawEscapedSubpath[1:], "/")
	if len(rawParts) == 0 || len(rawParts) > 16 {
		return nil, false
	}
	out := make([]string, len(rawParts))
	for i, rp := range rawParts {
		if rp == "" {
			return nil, false
		}
		// Reject encoded slash, backslash, or NUL before unescaping.
		lower := strings.ToLower(rp)
		if strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") || strings.Contains(lower, "%00") {
			return nil, false
		}
		unesc, err := url.PathUnescape(rp)
		if err != nil || unesc == "" || unesc == "." || unesc == ".." {
			return nil, false
		}
		if strings.ContainsAny(unesc, "/\\\x00\r\n\t") {
			return nil, false
		}
		for j := 0; j < len(unesc); j++ {
			if unesc[j] < 0x20 || unesc[j] == 0x7f {
				return nil, false
			}
		}
		out[i] = unesc
	}
	return out, true
}

func validParamValue(paramName, val string) bool {
	if val == "" || len(val) > 255 {
		return false
	}
	switch paramName {
	case "id", "action_id", "snapshot_id", "subaccount_id":
		return isPositiveInt64(val)
	case "id_or_name":
		if isPositiveInt64(val) {
			return true
		}
		return isValidZoneNameParam(val)
	case "rr_name":
		return isValidRRNameParam(val)
	case "rr_type":
		return isValidRRTypeParam(val)
	default:
		return false
	}
}

func isPositiveInt64(s string) bool {
	if s == "" || s[0] < '1' || s[0] > '9' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return err == nil && n > 0
}

func isValidZoneNameParam(s string) bool {
	if len(s) < 3 || len(s) > 253 || strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") {
		return false
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return false
	}
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 || lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return false
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

func isValidRRNameParam(s string) bool {
	if s == "@" {
		return true
	}
	if len(s) == 0 || len(s) > 253 || strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") || strings.Contains(s, "..") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '*') {
			return false
		}
	}
	return true
}

func isValidRRTypeParam(s string) bool {
	if len(s) == 0 || len(s) > 16 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

var defaultRouteMatcher = newRouteMatcher(CloudRoutes, HetznerRoutes)
