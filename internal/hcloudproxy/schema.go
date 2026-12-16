package hcloudproxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"net/http"
	"strings"
)

// FieldKind classifies how a request-body JSON property is validated and enforced.
type FieldKind string

const (
	// FieldPlain is an ordinary scalar, array, or object with no resource reference
	// (though if Nested is set, its nested keys are still recursively allowlisted).
	FieldPlain FieldKind = "plain"
	// FieldOwnershipLabels is a resource's labels map governed by grant ownership
	// injection, immutability, and per-project agent_label_keys restrictions.
	FieldOwnershipLabels FieldKind = "ownership_labels"
	// FieldLabelsMap is a non-ownership labels map (for example on DNS zones or
	// RRSets), validated as string->string with valid Hetzner label syntax.
	FieldLabelsMap FieldKind = "labels_map"
	// FieldRef references another Hetzner resource or cross-boundary capability
	// checked by the generic reference enforcement mechanism.
	FieldRef FieldKind = "ref"
)

// RefKind specifies the exact reference resolution rule for a FieldRef property.
type RefKind string

const (
	RefNone               RefKind = ""
	RefResourceID         RefKind = "resource_id"
	RefResourceIDList     RefKind = "resource_id_list"
	RefImage              RefKind = "image"
	RefSSHKeyList         RefKind = "ssh_key_list"
	RefLabelSelector      RefKind = "label_selector"
	RefFirewallResource   RefKind = "firewall_resource"
	RefLoadBalancerTarget RefKind = "load_balancer_target"
	RefTypedAssignee      RefKind = "typed_assignee"
	RefVSwitch            RefKind = "vswitch"
	RefManagedCertDomains RefKind = "managed_cert_domains"
	RefStorageBoxSnapshot RefKind = "storage_box_snapshot"
)

// FieldSpec describes one allowed request-body property from the vendored OpenAPI spec.
type FieldSpec struct {
	Kind        FieldKind
	RefKind     RefKind
	RefResource string        // canonical resource type: "server", "volume", "network", "firewall", "primary_ip", "placement_group", "certificate"
	Array       bool          // true when the property is a JSON array
	Nullable    bool          // true when JSON null is permitted
	Nested      *ObjectSchema // non-nil for nested objects or arrays of objects
}

// ObjectSchema defines the exact, case-sensitive allowlist of keys for a JSON object.
type ObjectSchema struct {
	Fields           map[string]FieldSpec
	TypedAssigneeID  string  // e.g. "assignee_id" or "id" when object carries a typed assignee pair
	TypedAssigneeTyp string  // e.g. "assignee_type" or "type"
	TargetKind       RefKind // RefLoadBalancerTarget or RefFirewallResource for discriminated target objects
	VSwitchTypeField string  // e.g. "type" on subnet objects where value "vswitch" is dangerous
	CertTypeField    string  // e.g. "type" on POST /certificates where "managed" triggers DNS checks
}

type routeSchemaKey struct {
	API      APIGroup
	Method   string
	Template string
}

// Shared nested object schemas matching the vendored OpenAPI specifications.
var (
	firewallRuleSchema = &ObjectSchema{
		Fields: map[string]FieldSpec{
			"description":     {Kind: FieldPlain, Nullable: true},
			"destination_ips": {Kind: FieldPlain, Array: true},
			"direction":       {Kind: FieldPlain},
			"port":            {Kind: FieldPlain, Nullable: true},
			"protocol":        {Kind: FieldPlain},
			"source_ips":      {Kind: FieldPlain, Array: true},
		},
	}

	firewallResourceSchema = &ObjectSchema{
		TargetKind: RefFirewallResource,
		Fields: map[string]FieldSpec{
			"type": {Kind: FieldPlain},
			"server": {
				Kind: FieldRef,
				Nested: &ObjectSchema{
					Fields: map[string]FieldSpec{
						"id": {Kind: FieldRef, RefKind: RefResourceID, RefResource: "server"},
					},
				},
			},
			"label_selector": {
				Kind: FieldRef,
				Nested: &ObjectSchema{
					Fields: map[string]FieldSpec{
						"selector": {Kind: FieldRef, RefKind: RefLabelSelector},
					},
				},
			},
		},
	}

	lbHealthCheckHTTPSchema = &ObjectSchema{
		Fields: map[string]FieldSpec{
			"domain":       {Kind: FieldPlain, Nullable: true},
			"path":         {Kind: FieldPlain},
			"response":     {Kind: FieldPlain},
			"status_codes": {Kind: FieldPlain, Array: true},
			"tls":          {Kind: FieldPlain},
		},
	}

	lbHealthCheckSchema = &ObjectSchema{
		Fields: map[string]FieldSpec{
			"http":     {Kind: FieldPlain, Nested: lbHealthCheckHTTPSchema},
			"interval": {Kind: FieldPlain},
			"port":     {Kind: FieldPlain},
			"protocol": {Kind: FieldPlain},
			"retries":  {Kind: FieldPlain},
			"timeout":  {Kind: FieldPlain},
		},
	}

	lbServiceHTTPSchema = &ObjectSchema{
		Fields: map[string]FieldSpec{
			"certificates":    {Kind: FieldRef, RefKind: RefResourceIDList, RefResource: "certificate", Array: true},
			"cookie_lifetime": {Kind: FieldPlain},
			"cookie_name":     {Kind: FieldPlain},
			"redirect_http":   {Kind: FieldPlain},
			"sticky_sessions": {Kind: FieldPlain},
			"timeout_idle":    {Kind: FieldPlain},
		},
	}

	lbServiceSchema = &ObjectSchema{
		Fields: map[string]FieldSpec{
			"destination_port": {Kind: FieldPlain},
			"health_check":     {Kind: FieldPlain, Nested: lbHealthCheckSchema},
			"http":             {Kind: FieldPlain, Nested: lbServiceHTTPSchema},
			"listen_port":      {Kind: FieldPlain},
			"protocol":         {Kind: FieldPlain},
			"proxyprotocol":    {Kind: FieldPlain},
		},
	}

	lbTargetServerSchema = &ObjectSchema{
		Fields: map[string]FieldSpec{
			"id": {Kind: FieldRef, RefKind: RefResourceID, RefResource: "server"},
			"ip": {Kind: FieldPlain},
		},
	}

	lbTargetSelectorSchema = &ObjectSchema{
		Fields: map[string]FieldSpec{
			"selector": {Kind: FieldRef, RefKind: RefLabelSelector},
		},
	}

	lbTargetIPSchema = &ObjectSchema{
		Fields: map[string]FieldSpec{
			"ip": {Kind: FieldPlain},
		},
	}

	lbTargetAddSchema = &ObjectSchema{
		TargetKind: RefLoadBalancerTarget,
		Fields: map[string]FieldSpec{
			"type":           {Kind: FieldPlain},
			"ip":             {Kind: FieldRef, Nested: lbTargetIPSchema},
			"label_selector": {Kind: FieldRef, Nested: lbTargetSelectorSchema},
			"server":         {Kind: FieldRef, Nested: lbTargetServerSchema},
			"use_private_ip": {Kind: FieldPlain},
		},
	}

	lbTargetRemoveSchema = &ObjectSchema{
		TargetKind: RefLoadBalancerTarget,
		Fields: map[string]FieldSpec{
			"type":           {Kind: FieldPlain},
			"ip":             {Kind: FieldRef, Nested: lbTargetIPSchema},
			"label_selector": {Kind: FieldRef, Nested: lbTargetSelectorSchema},
			"server":         {Kind: FieldRef, Nested: lbTargetServerSchema},
		},
	}

	networkRouteSchema = &ObjectSchema{
		Fields: map[string]FieldSpec{
			"destination": {Kind: FieldPlain},
			"gateway":     {Kind: FieldPlain},
		},
	}

	networkSubnetSchema = &ObjectSchema{
		VSwitchTypeField: "type",
		Fields: map[string]FieldSpec{
			"ip_range":     {Kind: FieldPlain},
			"network_zone": {Kind: FieldPlain},
			"type":         {Kind: FieldPlain},
			"vswitch_id":   {Kind: FieldRef, RefKind: RefVSwitch, Nullable: true},
		},
	}

	volumeAssigneeSchema = &ObjectSchema{
		TypedAssigneeID:  "id",
		TypedAssigneeTyp: "type",
		Fields: map[string]FieldSpec{
			"id":   {Kind: FieldRef, RefKind: RefTypedAssignee},
			"type": {Kind: FieldRef, RefKind: RefTypedAssignee},
		},
	}

	dnsPrimaryNameserverSchema = &ObjectSchema{
		Fields: map[string]FieldSpec{
			"address":        {Kind: FieldPlain},
			"port":           {Kind: FieldPlain},
			"tsig_algorithm": {Kind: FieldPlain},
			"tsig_key":       {Kind: FieldPlain},
		},
	}

	dnsRecordSchema = &ObjectSchema{
		Fields: map[string]FieldSpec{
			"comment": {Kind: FieldPlain},
			"value":   {Kind: FieldPlain},
		},
	}

	dnsRRSetCreateSchema = &ObjectSchema{
		Fields: map[string]FieldSpec{
			"labels":  {Kind: FieldLabelsMap},
			"name":    {Kind: FieldPlain},
			"records": {Kind: FieldPlain, Array: true, Nested: dnsRecordSchema},
			"ttl":     {Kind: FieldPlain, Nullable: true},
			"type":    {Kind: FieldPlain},
		},
	}

	deleteProtectionSchema = &ObjectSchema{
		Fields: map[string]FieldSpec{
			"delete": {Kind: FieldPlain},
		},
	}

	changeDNSPtrSchema = &ObjectSchema{
		Fields: map[string]FieldSpec{
			"dns_ptr": {Kind: FieldPlain, Nullable: true},
			"ip":      {Kind: FieldPlain},
		},
	}

	nameLabelsUpdateSchema = &ObjectSchema{
		Fields: map[string]FieldSpec{
			"labels": {Kind: FieldOwnershipLabels},
			"name":   {Kind: FieldPlain},
		},
	}

	storageBoxAccessSettingsSchema = &ObjectSchema{
		Fields: map[string]FieldSpec{
			"reachable_externally": {Kind: FieldPlain},
			"samba_enabled":        {Kind: FieldPlain},
			"ssh_enabled":          {Kind: FieldPlain},
			"webdav_enabled":       {Kind: FieldPlain},
			"zfs_enabled":          {Kind: FieldPlain},
		},
	}

	storageBoxSubaccountAccessSettingsSchema = &ObjectSchema{
		Fields: map[string]FieldSpec{
			"reachable_externally": {Kind: FieldPlain},
			"readonly":             {Kind: FieldPlain},
			"samba_enabled":        {Kind: FieldPlain},
			"ssh_enabled":          {Kind: FieldPlain},
			"webdav_enabled":       {Kind: FieldPlain},
		},
	}
)

// cloudBodySchemas maps every non-GET Cloud API operation to its exact
// case-sensitive request-body allowlist. A nil *ObjectSchema means the route
// accepts no body properties (DELETE forbids any body; POST permits only an
// empty body or {}).
var cloudBodySchemas = map[routeSchemaKey]*ObjectSchema{
	// Certificates
	{APICloud, http.MethodPost, "/certificates"}: {
		CertTypeField: "type",
		Fields: map[string]FieldSpec{
			"certificate":  {Kind: FieldPlain},
			"domain_names": {Kind: FieldRef, RefKind: RefManagedCertDomains, Array: true},
			"labels":       {Kind: FieldOwnershipLabels},
			"name":         {Kind: FieldPlain},
			"private_key":  {Kind: FieldPlain},
			"type":         {Kind: FieldPlain},
		},
	},
	{APICloud, http.MethodDelete, "/certificates/{id}"}:             nil,
	{APICloud, http.MethodPut, "/certificates/{id}"}:                nameLabelsUpdateSchema,
	{APICloud, http.MethodPost, "/certificates/{id}/actions/retry"}: nil,

	// Firewalls
	{APICloud, http.MethodPost, "/firewalls"}: {
		Fields: map[string]FieldSpec{
			"apply_to": {Kind: FieldRef, RefKind: RefFirewallResource, Array: true, Nested: firewallResourceSchema},
			"labels":   {Kind: FieldOwnershipLabels},
			"name":     {Kind: FieldPlain},
			"rules":    {Kind: FieldPlain, Array: true, Nested: firewallRuleSchema},
		},
	},
	{APICloud, http.MethodDelete, "/firewalls/{id}"}: nil,
	{APICloud, http.MethodPut, "/firewalls/{id}"}:    nameLabelsUpdateSchema,
	{APICloud, http.MethodPost, "/firewalls/{id}/actions/apply_to_resources"}: {
		Fields: map[string]FieldSpec{
			"apply_to": {Kind: FieldRef, RefKind: RefFirewallResource, Array: true, Nested: firewallResourceSchema},
		},
	},
	{APICloud, http.MethodPost, "/firewalls/{id}/actions/remove_from_resources"}: {
		Fields: map[string]FieldSpec{
			"remove_from": {Kind: FieldRef, RefKind: RefFirewallResource, Array: true, Nested: firewallResourceSchema},
		},
	},
	{APICloud, http.MethodPost, "/firewalls/{id}/actions/set_rules"}: {
		Fields: map[string]FieldSpec{
			"rules": {Kind: FieldPlain, Array: true, Nested: firewallRuleSchema},
		},
	},

	// Floating IPs
	{APICloud, http.MethodPost, "/floating_ips"}: {
		Fields: map[string]FieldSpec{
			"description":   {Kind: FieldPlain, Nullable: true},
			"home_location": {Kind: FieldPlain},
			"labels":        {Kind: FieldOwnershipLabels},
			"name":          {Kind: FieldPlain},
			"server":        {Kind: FieldRef, RefKind: RefResourceID, RefResource: "server", Nullable: true},
			"type":          {Kind: FieldPlain},
		},
	},
	{APICloud, http.MethodDelete, "/floating_ips/{id}"}: nil,
	{APICloud, http.MethodPut, "/floating_ips/{id}"}: {
		Fields: map[string]FieldSpec{
			"description": {Kind: FieldPlain, Nullable: true},
			"labels":      {Kind: FieldOwnershipLabels},
			"name":        {Kind: FieldPlain},
		},
	},
	{APICloud, http.MethodPost, "/floating_ips/{id}/actions/assign"}: {
		Fields: map[string]FieldSpec{
			"server": {Kind: FieldRef, RefKind: RefResourceID, RefResource: "server", Nullable: true},
		},
	},
	{APICloud, http.MethodPost, "/floating_ips/{id}/actions/change_dns_ptr"}:    changeDNSPtrSchema,
	{APICloud, http.MethodPost, "/floating_ips/{id}/actions/change_protection"}: deleteProtectionSchema,
	{APICloud, http.MethodPost, "/floating_ips/{id}/actions/unassign"}:          nil,

	// Images
	{APICloud, http.MethodDelete, "/images/{id}"}: nil,
	{APICloud, http.MethodPut, "/images/{id}"}: {
		Fields: map[string]FieldSpec{
			"description": {Kind: FieldPlain},
			"labels":      {Kind: FieldOwnershipLabels},
			"type":        {Kind: FieldPlain},
		},
	},
	{APICloud, http.MethodPost, "/images/{id}/actions/change_protection"}: deleteProtectionSchema,

	// Load Balancers
	{APICloud, http.MethodPost, "/load_balancers"}: {
		Fields: map[string]FieldSpec{
			"algorithm": {
				Kind: FieldPlain,
				Nested: &ObjectSchema{
					Fields: map[string]FieldSpec{"type": {Kind: FieldPlain}},
				},
			},
			"labels":             {Kind: FieldOwnershipLabels},
			"load_balancer_type": {Kind: FieldPlain},
			"location":           {Kind: FieldPlain},
			"name":               {Kind: FieldPlain},
			"network":            {Kind: FieldRef, RefKind: RefResourceID, RefResource: "network"},
			"network_zone":       {Kind: FieldPlain},
			"public_interface":   {Kind: FieldPlain},
			"public_net": {
				Kind: FieldRef,
				Nested: &ObjectSchema{
					Fields: map[string]FieldSpec{
						"ipv4": {Kind: FieldRef, RefKind: RefResourceID, RefResource: "primary_ip", Nullable: true},
						"ipv6": {Kind: FieldRef, RefKind: RefResourceID, RefResource: "primary_ip", Nullable: true},
					},
				},
			},
			"services": {Kind: FieldPlain, Array: true, Nested: lbServiceSchema},
			"targets":  {Kind: FieldRef, RefKind: RefLoadBalancerTarget, Array: true, Nested: lbTargetAddSchema},
		},
	},
	{APICloud, http.MethodDelete, "/load_balancers/{id}"}:                   nil,
	{APICloud, http.MethodPut, "/load_balancers/{id}"}:                      nameLabelsUpdateSchema,
	{APICloud, http.MethodPost, "/load_balancers/{id}/actions/add_service"}: lbServiceSchema,
	{APICloud, http.MethodPost, "/load_balancers/{id}/actions/add_target"}:  lbTargetAddSchema,
	{APICloud, http.MethodPost, "/load_balancers/{id}/actions/attach_to_network"}: {
		Fields: map[string]FieldSpec{
			"ip":       {Kind: FieldPlain},
			"ip_range": {Kind: FieldPlain},
			"network":  {Kind: FieldRef, RefKind: RefResourceID, RefResource: "network"},
		},
	},
	{APICloud, http.MethodPost, "/load_balancers/{id}/actions/change_algorithm"}: {
		Fields: map[string]FieldSpec{"type": {Kind: FieldPlain}},
	},
	{APICloud, http.MethodPost, "/load_balancers/{id}/actions/change_dns_ptr"}:    changeDNSPtrSchema,
	{APICloud, http.MethodPost, "/load_balancers/{id}/actions/change_protection"}: deleteProtectionSchema,
	{APICloud, http.MethodPost, "/load_balancers/{id}/actions/change_type"}: {
		Fields: map[string]FieldSpec{"load_balancer_type": {Kind: FieldPlain}},
	},
	{APICloud, http.MethodPost, "/load_balancers/{id}/actions/delete_service"}: {
		Fields: map[string]FieldSpec{"listen_port": {Kind: FieldPlain}},
	},
	{APICloud, http.MethodPost, "/load_balancers/{id}/actions/detach_from_network"}: {
		Fields: map[string]FieldSpec{
			"network": {Kind: FieldRef, RefKind: RefResourceID, RefResource: "network"},
		},
	},
	{APICloud, http.MethodPost, "/load_balancers/{id}/actions/disable_public_interface"}: nil,
	{APICloud, http.MethodPost, "/load_balancers/{id}/actions/enable_public_interface"}:  nil,
	{APICloud, http.MethodPost, "/load_balancers/{id}/actions/remove_target"}:            lbTargetRemoveSchema,
	{APICloud, http.MethodPost, "/load_balancers/{id}/actions/update_service"}:           lbServiceSchema,

	// Networks
	{APICloud, http.MethodPost, "/networks"}: {
		Fields: map[string]FieldSpec{
			"expose_routes_to_vswitch": {Kind: FieldRef, RefKind: RefVSwitch},
			"ip_range":                 {Kind: FieldPlain},
			"labels":                   {Kind: FieldOwnershipLabels},
			"name":                     {Kind: FieldPlain},
			"routes":                   {Kind: FieldPlain, Array: true, Nested: networkRouteSchema},
			"subnets":                  {Kind: FieldRef, RefKind: RefVSwitch, Array: true, Nested: networkSubnetSchema},
		},
	},
	{APICloud, http.MethodDelete, "/networks/{id}"}: nil,
	{APICloud, http.MethodPut, "/networks/{id}"}: {
		Fields: map[string]FieldSpec{
			"expose_routes_to_vswitch": {Kind: FieldRef, RefKind: RefVSwitch},
			"labels":                   {Kind: FieldOwnershipLabels},
			"name":                     {Kind: FieldPlain},
		},
	},
	{APICloud, http.MethodPost, "/networks/{id}/actions/add_route"}:         networkRouteSchema,
	{APICloud, http.MethodPost, "/networks/{id}/actions/add_subnet"}:        networkSubnetSchema,
	{APICloud, http.MethodPost, "/networks/{id}/actions/change_ip_range"}:   {Fields: map[string]FieldSpec{"ip_range": {Kind: FieldPlain}}},
	{APICloud, http.MethodPost, "/networks/{id}/actions/change_protection"}: deleteProtectionSchema,
	{APICloud, http.MethodPost, "/networks/{id}/actions/delete_route"}:      networkRouteSchema,
	{APICloud, http.MethodPost, "/networks/{id}/actions/delete_subnet"}:     {Fields: map[string]FieldSpec{"ip_range": {Kind: FieldPlain}}},

	// Placement Groups
	{APICloud, http.MethodPost, "/placement_groups"}: {
		Fields: map[string]FieldSpec{
			"labels": {Kind: FieldOwnershipLabels},
			"name":   {Kind: FieldPlain},
			"type":   {Kind: FieldPlain},
		},
	},
	{APICloud, http.MethodDelete, "/placement_groups/{id}"}: nil,
	{APICloud, http.MethodPut, "/placement_groups/{id}"}:    nameLabelsUpdateSchema,

	// Primary IPs
	{APICloud, http.MethodPost, "/primary_ips"}: {
		TypedAssigneeID:  "assignee_id",
		TypedAssigneeTyp: "assignee_type",
		Fields: map[string]FieldSpec{
			"assignee_id":   {Kind: FieldRef, RefKind: RefTypedAssignee, Nullable: true},
			"assignee_type": {Kind: FieldRef, RefKind: RefTypedAssignee},
			"auto_delete":   {Kind: FieldPlain},
			"labels":        {Kind: FieldOwnershipLabels},
			"location":      {Kind: FieldPlain},
			"name":          {Kind: FieldPlain},
			"type":          {Kind: FieldPlain},
		},
	},
	{APICloud, http.MethodDelete, "/primary_ips/{id}"}: nil,
	{APICloud, http.MethodPut, "/primary_ips/{id}"}: {
		Fields: map[string]FieldSpec{
			"auto_delete": {Kind: FieldPlain},
			"labels":      {Kind: FieldOwnershipLabels},
			"name":        {Kind: FieldPlain},
		},
	},
	{APICloud, http.MethodPost, "/primary_ips/{id}/actions/assign"}: {
		TypedAssigneeID:  "assignee_id",
		TypedAssigneeTyp: "assignee_type",
		Fields: map[string]FieldSpec{
			"assignee_id":   {Kind: FieldRef, RefKind: RefTypedAssignee},
			"assignee_type": {Kind: FieldRef, RefKind: RefTypedAssignee},
		},
	},
	{APICloud, http.MethodPost, "/primary_ips/{id}/actions/change_dns_ptr"}:    changeDNSPtrSchema,
	{APICloud, http.MethodPost, "/primary_ips/{id}/actions/change_protection"}: deleteProtectionSchema,
	{APICloud, http.MethodPost, "/primary_ips/{id}/actions/unassign"}:          nil,

	// Servers
	{APICloud, http.MethodPost, "/servers"}: {
		Fields: map[string]FieldSpec{
			"automount": {Kind: FieldPlain},
			"firewalls": {
				Kind:  FieldRef,
				Array: true,
				Nested: &ObjectSchema{
					Fields: map[string]FieldSpec{
						"firewall": {Kind: FieldRef, RefKind: RefResourceID, RefResource: "firewall"},
					},
				},
			},
			"image":           {Kind: FieldRef, RefKind: RefImage},
			"labels":          {Kind: FieldOwnershipLabels},
			"location":        {Kind: FieldPlain},
			"name":            {Kind: FieldPlain},
			"networks":        {Kind: FieldRef, RefKind: RefResourceIDList, RefResource: "network", Array: true},
			"placement_group": {Kind: FieldRef, RefKind: RefResourceID, RefResource: "placement_group"},
			"public_net": {
				Kind: FieldRef,
				Nested: &ObjectSchema{
					Fields: map[string]FieldSpec{
						"enable_ipv4": {Kind: FieldPlain},
						"enable_ipv6": {Kind: FieldPlain},
						"ipv4":        {Kind: FieldRef, RefKind: RefResourceID, RefResource: "primary_ip", Nullable: true},
						"ipv6":        {Kind: FieldRef, RefKind: RefResourceID, RefResource: "primary_ip", Nullable: true},
					},
				},
			},
			"server_type":        {Kind: FieldPlain},
			"ssh_keys":           {Kind: FieldRef, RefKind: RefSSHKeyList, Array: true},
			"start_after_create": {Kind: FieldPlain},
			"user_data":          {Kind: FieldPlain},
			"volumes":            {Kind: FieldRef, RefKind: RefResourceIDList, RefResource: "volume", Array: true},
		},
	},
	{APICloud, http.MethodDelete, "/servers/{id}"}: nil,
	{APICloud, http.MethodPut, "/servers/{id}"}:    nameLabelsUpdateSchema,
	{APICloud, http.MethodPost, "/servers/{id}/actions/add_to_placement_group"}: {
		Fields: map[string]FieldSpec{
			"placement_group": {Kind: FieldRef, RefKind: RefResourceID, RefResource: "placement_group"},
		},
	},
	{APICloud, http.MethodPost, "/servers/{id}/actions/attach_iso"}: {
		Fields: map[string]FieldSpec{"iso": {Kind: FieldPlain}},
	},
	{APICloud, http.MethodPost, "/servers/{id}/actions/attach_to_network"}: {
		Fields: map[string]FieldSpec{
			"alias_ips": {Kind: FieldPlain, Array: true},
			"ip":        {Kind: FieldPlain},
			"ip_range":  {Kind: FieldPlain},
			"network":   {Kind: FieldRef, RefKind: RefResourceID, RefResource: "network"},
		},
	},
	{APICloud, http.MethodPost, "/servers/{id}/actions/change_alias_ips"}: {
		Fields: map[string]FieldSpec{
			"alias_ips": {Kind: FieldPlain, Array: true},
			"network":   {Kind: FieldRef, RefKind: RefResourceID, RefResource: "network"},
		},
	},
	{APICloud, http.MethodPost, "/servers/{id}/actions/change_dns_ptr"}: changeDNSPtrSchema,
	{APICloud, http.MethodPost, "/servers/{id}/actions/change_protection"}: {
		Fields: map[string]FieldSpec{
			"delete":  {Kind: FieldPlain},
			"rebuild": {Kind: FieldPlain},
		},
	},
	{APICloud, http.MethodPost, "/servers/{id}/actions/change_type"}: {
		Fields: map[string]FieldSpec{
			"server_type":  {Kind: FieldPlain},
			"upgrade_disk": {Kind: FieldPlain},
		},
	},
	{APICloud, http.MethodPost, "/servers/{id}/actions/create_image"}: {
		Fields: map[string]FieldSpec{
			"description": {Kind: FieldPlain},
			"labels":      {Kind: FieldOwnershipLabels},
			"type":        {Kind: FieldPlain},
		},
	},
	{APICloud, http.MethodPost, "/servers/{id}/actions/detach_from_network"}: {
		Fields: map[string]FieldSpec{
			"network": {Kind: FieldRef, RefKind: RefResourceID, RefResource: "network"},
		},
	},
	{APICloud, http.MethodPost, "/servers/{id}/actions/detach_iso"}:     nil,
	{APICloud, http.MethodPost, "/servers/{id}/actions/disable_backup"}: nil,
	{APICloud, http.MethodPost, "/servers/{id}/actions/disable_rescue"}: nil,
	{APICloud, http.MethodPost, "/servers/{id}/actions/enable_backup"}:  nil,
	{APICloud, http.MethodPost, "/servers/{id}/actions/enable_rescue"}: {
		Fields: map[string]FieldSpec{
			"ssh_keys": {Kind: FieldRef, RefKind: RefSSHKeyList, Array: true},
			"type":     {Kind: FieldPlain},
		},
	},
	{APICloud, http.MethodPost, "/servers/{id}/actions/poweroff"}: nil,
	{APICloud, http.MethodPost, "/servers/{id}/actions/poweron"}:  nil,
	{APICloud, http.MethodPost, "/servers/{id}/actions/reboot"}:   nil,
	{APICloud, http.MethodPost, "/servers/{id}/actions/rebuild"}: {
		Fields: map[string]FieldSpec{
			"image":     {Kind: FieldRef, RefKind: RefImage},
			"user_data": {Kind: FieldPlain},
		},
	},
	{APICloud, http.MethodPost, "/servers/{id}/actions/remove_from_placement_group"}: nil,
	{APICloud, http.MethodPost, "/servers/{id}/actions/request_console"}:             nil,
	{APICloud, http.MethodPost, "/servers/{id}/actions/reset"}:                       nil,
	{APICloud, http.MethodPost, "/servers/{id}/actions/reset_password"}:              nil,
	{APICloud, http.MethodPost, "/servers/{id}/actions/shutdown"}:                    nil,

	// SSH Keys
	{APICloud, http.MethodPost, "/ssh_keys"}: {
		Fields: map[string]FieldSpec{
			"labels":     {Kind: FieldOwnershipLabels},
			"name":       {Kind: FieldPlain},
			"public_key": {Kind: FieldPlain},
		},
	},
	{APICloud, http.MethodDelete, "/ssh_keys/{id}"}: nil,
	{APICloud, http.MethodPut, "/ssh_keys/{id}"}:    nameLabelsUpdateSchema,

	// Volumes
	{APICloud, http.MethodPost, "/volumes"}: {
		Fields: map[string]FieldSpec{
			"assignee":  {Kind: FieldRef, RefKind: RefTypedAssignee, Nullable: true, Nested: volumeAssigneeSchema},
			"automount": {Kind: FieldPlain},
			"format":    {Kind: FieldPlain},
			"labels":    {Kind: FieldOwnershipLabels},
			"location":  {Kind: FieldPlain},
			"name":      {Kind: FieldPlain},
			"server":    {Kind: FieldRef, RefKind: RefResourceID, RefResource: "server", Nullable: true},
			"size":      {Kind: FieldPlain},
		},
	},
	{APICloud, http.MethodDelete, "/volumes/{id}"}: nil,
	{APICloud, http.MethodPut, "/volumes/{id}"}:    nameLabelsUpdateSchema,
	{APICloud, http.MethodPost, "/volumes/{id}/actions/attach"}: {
		Fields: map[string]FieldSpec{
			"assignee":  {Kind: FieldRef, RefKind: RefTypedAssignee, Nullable: true, Nested: volumeAssigneeSchema},
			"automount": {Kind: FieldPlain},
			"server":    {Kind: FieldRef, RefKind: RefResourceID, RefResource: "server", Nullable: true},
		},
	},
	{APICloud, http.MethodPost, "/volumes/{id}/actions/change_protection"}: deleteProtectionSchema,
	{APICloud, http.MethodPost, "/volumes/{id}/actions/detach"}:            nil,
	{APICloud, http.MethodPost, "/volumes/{id}/actions/resize"}: {
		Fields: map[string]FieldSpec{"size": {Kind: FieldPlain}},
	},

	// DNS Zones & RRSets (schema registered here so vendored cloud.spec.json is 100% covered)
	{APICloud, http.MethodPost, "/zones"}: {
		Fields: map[string]FieldSpec{
			"labels":              {Kind: FieldLabelsMap},
			"mode":                {Kind: FieldPlain},
			"name":                {Kind: FieldPlain},
			"primary_nameservers": {Kind: FieldPlain, Array: true, Nested: dnsPrimaryNameserverSchema},
			"rrsets":              {Kind: FieldPlain, Array: true, Nested: dnsRRSetCreateSchema},
			"ttl":                 {Kind: FieldPlain},
			"zonefile":            {Kind: FieldPlain},
		},
	},
	{APICloud, http.MethodDelete, "/zones/{id_or_name}"}: nil,
	{APICloud, http.MethodPut, "/zones/{id_or_name}"}: {
		Fields: map[string]FieldSpec{"labels": {Kind: FieldLabelsMap}},
	},
	{APICloud, http.MethodPost, "/zones/{id_or_name}/actions/change_primary_nameservers"}: {
		Fields: map[string]FieldSpec{
			"primary_nameservers": {Kind: FieldPlain, Array: true, Nested: dnsPrimaryNameserverSchema},
		},
	},
	{APICloud, http.MethodPost, "/zones/{id_or_name}/actions/change_protection"}: deleteProtectionSchema,
	{APICloud, http.MethodPost, "/zones/{id_or_name}/actions/change_ttl"}: {
		Fields: map[string]FieldSpec{"ttl": {Kind: FieldPlain}},
	},
	{APICloud, http.MethodPost, "/zones/{id_or_name}/actions/import_zonefile"}: {
		Fields: map[string]FieldSpec{"zonefile": {Kind: FieldPlain}},
	},
	{APICloud, http.MethodPost, "/zones/{id_or_name}/rrsets"}:                       dnsRRSetCreateSchema,
	{APICloud, http.MethodDelete, "/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}"}: nil,
	{APICloud, http.MethodPut, "/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}"}: {
		Fields: map[string]FieldSpec{"labels": {Kind: FieldLabelsMap}},
	},
	{APICloud, http.MethodPost, "/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}/actions/add_records"}: {
		Fields: map[string]FieldSpec{
			"records": {Kind: FieldPlain, Array: true, Nested: dnsRecordSchema},
			"ttl":     {Kind: FieldPlain, Nullable: true},
		},
	},
	{APICloud, http.MethodPost, "/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}/actions/change_protection"}: {
		Fields: map[string]FieldSpec{"change": {Kind: FieldPlain}},
	},
	{APICloud, http.MethodPost, "/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}/actions/change_ttl"}: {
		Fields: map[string]FieldSpec{"ttl": {Kind: FieldPlain, Nullable: true}},
	},
	{APICloud, http.MethodPost, "/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}/actions/remove_records"}: {
		Fields: map[string]FieldSpec{
			"records": {Kind: FieldPlain, Array: true, Nested: dnsRecordSchema},
		},
	},
	{APICloud, http.MethodPost, "/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}/actions/set_records"}: {
		Fields: map[string]FieldSpec{
			"records": {Kind: FieldPlain, Array: true, Nested: dnsRecordSchema},
		},
	},
	{APICloud, http.MethodPost, "/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}/actions/update_records"}: {
		Fields: map[string]FieldSpec{
			"records": {Kind: FieldPlain, Array: true, Nested: dnsRecordSchema},
		},
	},
}

// hetznerBodySchemas maps every non-GET, non-refused api.hetzner.com Storage
// Box operation to its exact case-sensitive request-body allowlist.
var hetznerBodySchemas = map[routeSchemaKey]*ObjectSchema{
	{APIHetzner, http.MethodPost, "/storage_boxes"}: {
		Fields: map[string]FieldSpec{
			"access_settings":  {Kind: FieldPlain, Nested: storageBoxAccessSettingsSchema},
			"labels":           {Kind: FieldOwnershipLabels},
			"location":         {Kind: FieldPlain},
			"name":             {Kind: FieldPlain},
			"password":         {Kind: FieldPlain},
			"ssh_keys":         {Kind: FieldPlain, Array: true}, // raw OpenSSH public keys, not Cloud SSH key IDs
			"storage_box_type": {Kind: FieldPlain},
		},
	},
	{APIHetzner, http.MethodDelete, "/storage_boxes/{id}"}:                         nil,
	{APIHetzner, http.MethodPut, "/storage_boxes/{id}"}:                            nameLabelsUpdateSchema,
	{APIHetzner, http.MethodPost, "/storage_boxes/{id}/actions/change_protection"}: deleteProtectionSchema,
	{APIHetzner, http.MethodPost, "/storage_boxes/{id}/actions/change_type"}: {
		Fields: map[string]FieldSpec{"storage_box_type": {Kind: FieldPlain}},
	},
	{APIHetzner, http.MethodPost, "/storage_boxes/{id}/actions/disable_snapshot_plan"}: nil,
	{APIHetzner, http.MethodPost, "/storage_boxes/{id}/actions/enable_snapshot_plan"}: {
		Fields: map[string]FieldSpec{
			"day_of_month":  {Kind: FieldPlain, Nullable: true},
			"day_of_week":   {Kind: FieldPlain, Nullable: true},
			"hour":          {Kind: FieldPlain},
			"max_snapshots": {Kind: FieldPlain},
			"minute":        {Kind: FieldPlain},
		},
	},
	{APIHetzner, http.MethodPost, "/storage_boxes/{id}/actions/reset_password"}: {
		Fields: map[string]FieldSpec{"password": {Kind: FieldPlain}},
	},
	{APIHetzner, http.MethodPost, "/storage_boxes/{id}/actions/rollback_snapshot"}: {
		Fields: map[string]FieldSpec{
			"snapshot": {Kind: FieldRef, RefKind: RefStorageBoxSnapshot},
		},
	},
	{APIHetzner, http.MethodPost, "/storage_boxes/{id}/actions/update_access_settings"}: storageBoxAccessSettingsSchema,
	{APIHetzner, http.MethodPost, "/storage_boxes/{id}/snapshots"}: {
		Fields: map[string]FieldSpec{
			"description": {Kind: FieldPlain},
			"labels":      {Kind: FieldOwnershipLabels},
		},
	},
	{APIHetzner, http.MethodDelete, "/storage_boxes/{id}/snapshots/{snapshot_id}"}: nil,
	{APIHetzner, http.MethodPut, "/storage_boxes/{id}/snapshots/{snapshot_id}"}: {
		Fields: map[string]FieldSpec{
			"description": {Kind: FieldPlain},
			"labels":      {Kind: FieldOwnershipLabels},
		},
	},
	{APIHetzner, http.MethodPost, "/storage_boxes/{id}/subaccounts"}: {
		Fields: map[string]FieldSpec{
			"access_settings": {Kind: FieldPlain, Nested: storageBoxSubaccountAccessSettingsSchema},
			"description":     {Kind: FieldPlain},
			"home_directory":  {Kind: FieldPlain},
			"labels":          {Kind: FieldOwnershipLabels},
			"name":            {Kind: FieldPlain},
			"password":        {Kind: FieldPlain},
		},
	},
	{APIHetzner, http.MethodDelete, "/storage_boxes/{id}/subaccounts/{subaccount_id}"}: nil,
	{APIHetzner, http.MethodPut, "/storage_boxes/{id}/subaccounts/{subaccount_id}"}: {
		Fields: map[string]FieldSpec{
			"description": {Kind: FieldPlain},
			"labels":      {Kind: FieldOwnershipLabels},
			"name":        {Kind: FieldPlain},
		},
	},
	{APIHetzner, http.MethodPost, "/storage_boxes/{id}/subaccounts/{subaccount_id}/actions/change_home_directory"}: {
		Fields: map[string]FieldSpec{"home_directory": {Kind: FieldPlain}},
	},
	{APIHetzner, http.MethodPost, "/storage_boxes/{id}/subaccounts/{subaccount_id}/actions/reset_subaccount_password"}: {
		Fields: map[string]FieldSpec{"password": {Kind: FieldPlain}},
	},
	{APIHetzner, http.MethodPost, "/storage_boxes/{id}/subaccounts/{subaccount_id}/actions/update_access_settings"}: storageBoxSubaccountAccessSettingsSchema,
}

func bodySchemaForRoute(rt Route) (*ObjectSchema, bool) {
	k := routeSchemaKey{API: rt.API, Method: rt.Method, Template: rt.Template}
	if rt.API == APIHetzner {
		sc, ok := hetznerBodySchemas[k]
		return sc, ok
	}
	sc, ok := cloudBodySchemas[k]
	return sc, ok
}

// imageRef tracks a single image field in a decoded request body so the policy
// layer can resolve it and rewrite private image references to their immutable ID.
type imageRef struct {
	parent map[string]any
	key    string
	id     int64
	isID   bool
	name   string
}

// bodyFieldRef locates a field in a decoded request body so policy can rewrite
// it to the immutable ID it was authorized as.
type bodyFieldRef struct {
	parent map[string]any
	key    string
}

// collectedRefs holds all deduplicated references and security-relevant signals
// extracted by walking a request body against its route ObjectSchema.
type collectedRefs struct {
	labels             []bodyLabels
	idsByResource      map[string]map[int64]struct{}
	images             []imageRef
	sshKeyIDs          map[int64]struct{}
	sshKeyNames        map[string]struct{}
	sshKeyLists        []bodyFieldRef
	selectors          []string
	hasIPTarget        bool
	hasVSwitch         bool
	exposeRoutesSet    bool
	exposeRoutesVal    bool
	isManagedCert      bool
	managedCertDomains []string
}

func newCollectedRefs() *collectedRefs {
	return &collectedRefs{
		idsByResource: make(map[string]map[int64]struct{}),
		sshKeyIDs:     make(map[int64]struct{}),
		sshKeyNames:   make(map[string]struct{}),
	}
}

func (c *collectedRefs) addResourceID(resType string, id int64) {
	if c.idsByResource[resType] == nil {
		c.idsByResource[resType] = make(map[int64]struct{})
	}
	c.idsByResource[resType][id] = struct{}{}
}

func (c *collectedRefs) idsFor(resType string) []int64 {
	m := c.idsByResource[resType]
	if len(m) == 0 {
		return nil
	}
	out := make([]int64, 0, len(m))
	for id := range m {
		out = append(out, id)
	}
	return out
}

// validateAndCollectBody validates body against schema (rejecting unknown or
// case-variant keys at every nesting depth) and collects every resource
// reference, selector, vSwitch coupling, and managed certificate domain into col.
func validateAndCollectBody(schema *ObjectSchema, body map[string]any) (*collectedRefs, *policyError) {
	col := newCollectedRefs()
	if body == nil {
		return col, nil
	}
	if schema == nil {
		if len(body) > 0 {
			return nil, &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialUnknownBodyField,
				refused: true,
				message: "request body fields are not permitted for this route",
			}
		}
		return col, nil
	}
	if pErr := walkObjectSchema(schema, body, "", col); pErr != nil {
		return nil, pErr
	}
	return col, nil
}

func walkObjectSchema(schema *ObjectSchema, obj map[string]any, prefix string, col *collectedRefs) *policyError {
	// 1. Strict case-sensitive key allowlist check.
	for k := range obj {
		if _, allowed := schema.Fields[k]; !allowed {
			path := k
			if prefix != "" {
				path = prefix + "." + k
			}
			return &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialUnknownBodyField,
				refused: true,
				message: fmt.Sprintf("body field %q is not allowed for this route", path),
			}
		}
	}

	// 2. Discriminated union checks (firewall resource refs, load balancer targets).
	if schema.TargetKind == RefFirewallResource {
		if pErr := validateDiscriminatedFirewallTarget(obj, prefix); pErr != nil {
			return pErr
		}
	}
	if schema.TargetKind == RefLoadBalancerTarget {
		if pErr := validateDiscriminatedLBTarget(obj, prefix, col); pErr != nil {
			return pErr
		}
	}

	// 3. Subnet vswitch type check (e.g. subnets[].type == "vswitch" or add_subnet.type == "vswitch").
	if schema.VSwitchTypeField != "" {
		if rawType, ok := obj[schema.VSwitchTypeField]; ok && rawType != nil {
			s, ok := rawType.(string)
			if !ok {
				return badCrossResourceBody(fmt.Errorf("field %q must be a string", joinFieldPath(prefix, schema.VSwitchTypeField)))
			}
			if s == "vswitch" {
				col.hasVSwitch = true
			}
		}
	}

	// 4. Typed assignee pair (e.g. primary_ip assignee_id/assignee_type or volume assignee {id, type}).
	if schema.TypedAssigneeID != "" && schema.TypedAssigneeTyp != "" {
		if pErr := collectTypedAssignee(obj, schema.TypedAssigneeID, schema.TypedAssigneeTyp, prefix, col); pErr != nil {
			return pErr
		}
	}

	// 5. Certificate type check (POST /certificates).
	if schema.CertTypeField != "" {
		certType, hasType, err := extractOptionalString(obj, schema.CertTypeField)
		if err != nil {
			return badCrossResourceBody(err)
		}
		if hasType && certType != "uploaded" && certType != "managed" {
			return badCrossResourceBody(fmt.Errorf("unsupported certificate type %q", certType))
		}
		if certType == "managed" {
			col.isManagedCert = true
		}
	}

	// 6. Walk every present key according to its FieldSpec.
	for k, v := range obj {
		spec := schema.Fields[k]
		fp := joinFieldPath(prefix, k)

		if v == nil {
			if spec.Kind == FieldOwnershipLabels || spec.Kind == FieldLabelsMap {
				// Keep explicit null distinct from an absent label map.
				col.labels = append(col.labels, bodyLabels{path: fp})
			}
			continue
		}

		// Handle special RefKind values first.
		switch spec.RefKind {
		case RefResourceID:
			id, err := parsePositiveJSONInt64(v)
			if err != nil {
				return badCrossResourceBody(fmt.Errorf("field %q: %w", fp, err))
			}
			col.addResourceID(spec.RefResource, id)
			continue

		case RefResourceIDList:
			arr, ok := v.([]any)
			if !ok {
				return badCrossResourceBody(fmt.Errorf("field %q must be an array", fp))
			}
			for i, item := range arr {
				id, err := parsePositiveJSONInt64(item)
				if err != nil {
					return badCrossResourceBody(fmt.Errorf("field %q[%d]: %w", fp, i, err))
				}
				col.addResourceID(spec.RefResource, id)
			}
			continue

		case RefImage:
			ref, err := parseImageRef(obj, k, v)
			if err != nil {
				return badCrossResourceBody(fmt.Errorf("field %q: %w", fp, err))
			}
			col.images = append(col.images, ref)
			continue

		case RefSSHKeyList:
			arr, ok := v.([]any)
			if !ok {
				return badCrossResourceBody(fmt.Errorf("field %q must be an array", fp))
			}
			for i, item := range arr {
				if err := collectSSHKeyRef(item, col); err != nil {
					return badCrossResourceBody(fmt.Errorf("field %q[%d]: %w", fp, i, err))
				}
			}
			col.sshKeyLists = append(col.sshKeyLists, bodyFieldRef{parent: obj, key: k})
			continue

		case RefLabelSelector:
			s, ok := v.(string)
			if !ok || strings.TrimSpace(s) == "" {
				return &policyError{
					status:  http.StatusForbidden,
					reason:  auditlog.DenialLabelSelectorUnproven,
					message: fmt.Sprintf("field %q must be a non-empty label selector string", fp),
				}
			}
			col.selectors = append(col.selectors, s)
			continue

		case RefTypedAssignee:
			if spec.Nested != nil {
				sub, ok := v.(map[string]any)
				if !ok {
					return badCrossResourceBody(fmt.Errorf("field %q must be an object", fp))
				}
				if pErr := walkObjectSchema(spec.Nested, sub, fp, col); pErr != nil {
					return pErr
				}
			}
			// Scalar assignee_id/assignee_type handled by collectTypedAssignee above.
			continue

		case RefVSwitch:
			if spec.Nested != nil && spec.Array {
				arr, ok := v.([]any)
				if !ok {
					return badCrossResourceBody(fmt.Errorf("field %q must be an array", fp))
				}
				for i, item := range arr {
					sub, ok := item.(map[string]any)
					if !ok {
						return badCrossResourceBody(fmt.Errorf("field %q[%d] must be an object", fp, i))
					}
					if pErr := walkObjectSchema(spec.Nested, sub, fmt.Sprintf("%s[%d]", fp, i), col); pErr != nil {
						return pErr
					}
				}
				continue
			}
			if k == "expose_routes_to_vswitch" {
				b, ok := v.(bool)
				if !ok {
					return badCrossResourceBody(fmt.Errorf("field %q must be a boolean", fp))
				}
				col.exposeRoutesSet = true
				col.exposeRoutesVal = b
				if b {
					col.hasVSwitch = true
				}
				continue
			}
			if k == "vswitch_id" {
				if _, err := parsePositiveJSONInt64(v); err != nil {
					return badCrossResourceBody(fmt.Errorf("field %q: %w", fp, err))
				}
				col.hasVSwitch = true
				continue
			}

		case RefManagedCertDomains:
			arr, ok := v.([]any)
			if !ok {
				return badCrossResourceBody(fmt.Errorf("field %q must be an array", fp))
			}
			for i, item := range arr {
				s, ok := item.(string)
				if !ok || strings.TrimSpace(s) == "" {
					return badCrossResourceBody(fmt.Errorf("field %q[%d] must be a non-empty string", fp, i))
				}
				col.managedCertDomains = append(col.managedCertDomains, s)
			}
			continue

		case RefStorageBoxSnapshot:
			s, ok := v.(string)
			if !ok || strings.TrimSpace(s) == "" {
				return badCrossResourceBody(fmt.Errorf("field %q must be a non-empty string", fp))
			}
			continue
		}

		// Typed leaves: labels must be string maps with valid label syntax, and
		// plain leaves without a nested allowlist must be scalars (or arrays of
		// scalars), so no unchecked object can ride inside a declared field.
		switch spec.Kind {
		case FieldOwnershipLabels, FieldLabelsMap:
			labels, err := extractLabelsMap(v)
			if err != nil {
				return badCrossResourceBody(fmt.Errorf("field %q: %w", fp, err))
			}
			col.labels = append(col.labels, bodyLabels{path: fp, values: labels})
			continue
		case FieldPlain:
			if spec.Nested == nil {
				if pErr := checkPlainLeaf(v, spec.Array, fp); pErr != nil {
					return pErr
				}
				continue
			}
		}

		// Generic nested object or array-of-objects recursion.
		if spec.Nested != nil {
			if spec.Array {
				arr, ok := v.([]any)
				if !ok {
					return badCrossResourceBody(fmt.Errorf("field %q must be an array", fp))
				}
				for i, item := range arr {
					sub, ok := item.(map[string]any)
					if !ok {
						return badCrossResourceBody(fmt.Errorf("field %q[%d] must be an object", fp, i))
					}
					if pErr := walkObjectSchema(spec.Nested, sub, fmt.Sprintf("%s[%d]", fp, i), col); pErr != nil {
						return pErr
					}
				}
			} else {
				sub, ok := v.(map[string]any)
				if !ok {
					return badCrossResourceBody(fmt.Errorf("field %q must be an object", fp))
				}
				if pErr := walkObjectSchema(spec.Nested, sub, fp, col); pErr != nil {
					return pErr
				}
			}
		}
	}

	return nil
}

func validateDiscriminatedFirewallTarget(obj map[string]any, prefix string) *policyError {
	refType, hasType, err := extractOptionalString(obj, "type")
	if err != nil || !hasType {
		return badCrossResourceBody(fmt.Errorf("%s: firewall resource ref requires type", prefix))
	}
	if pErr := checkExclusiveVariant(obj, prefix, refType, firewallTargetVariantKeys); pErr != nil {
		return pErr
	}
	switch refType {
	case "server":
		srvObj, ok := obj["server"].(map[string]any)
		if !ok {
			return badCrossResourceBody(fmt.Errorf("%s: server ref requires server object", prefix))
		}
		if _, hasID, err := extractOptionalPositiveInt(srvObj, "id"); err != nil || !hasID {
			return badCrossResourceBody(fmt.Errorf("%s: server ref requires positive integer server.id", prefix))
		}
	case "label_selector":
		selObj, ok := obj["label_selector"].(map[string]any)
		if !ok {
			return badCrossResourceBody(fmt.Errorf("%s: label_selector ref requires label_selector object", prefix))
		}
		if sel, hasSel, err := extractOptionalString(selObj, "selector"); err != nil || !hasSel || strings.TrimSpace(sel) == "" {
			return &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialLabelSelectorUnproven,
				message: "label selector missing or invalid",
			}
		}
	default:
		return &policyError{
			status:  http.StatusForbidden,
			reason:  auditlog.DenialCrossResourceDenied,
			refused: true,
			message: "unsupported firewall resource ref type",
		}
	}
	return nil
}

func validateDiscriminatedLBTarget(obj map[string]any, prefix string, col *collectedRefs) *policyError {
	tType, hasType, err := extractOptionalString(obj, "type")
	if err != nil || !hasType {
		return badCrossResourceBody(fmt.Errorf("%s: load balancer target requires type", prefix))
	}
	if pErr := checkExclusiveVariant(obj, prefix, tType, lbTargetVariantKeys); pErr != nil {
		return pErr
	}
	switch tType {
	case "server":
		srvObj, ok := obj["server"].(map[string]any)
		if !ok {
			return badCrossResourceBody(fmt.Errorf("%s: server target requires server object", prefix))
		}
		if _, hasID, err := extractOptionalPositiveInt(srvObj, "id"); err != nil || !hasID {
			return badCrossResourceBody(fmt.Errorf("%s: server target requires positive integer server.id", prefix))
		}
	case "label_selector":
		selObj, ok := obj["label_selector"].(map[string]any)
		if !ok {
			return badCrossResourceBody(fmt.Errorf("%s: label_selector target requires label_selector object", prefix))
		}
		if sel, hasSel, err := extractOptionalString(selObj, "selector"); err != nil || !hasSel || strings.TrimSpace(sel) == "" {
			return &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialLabelSelectorUnproven,
				message: "load balancer label selector missing or invalid",
			}
		}
	case "ip":
		ipObj, ok := obj["ip"].(map[string]any)
		if !ok {
			return badCrossResourceBody(fmt.Errorf("%s: ip target requires ip object", prefix))
		}
		if ipStr, hasIP, err := extractOptionalString(ipObj, "ip"); err != nil || !hasIP || strings.TrimSpace(ipStr) == "" {
			return badCrossResourceBody(fmt.Errorf("%s: ip target requires ip.ip string", prefix))
		}
		col.hasIPTarget = true
	default:
		return &policyError{
			status:  http.StatusForbidden,
			reason:  auditlog.DenialCrossResourceDenied,
			refused: true,
			message: "unsupported load balancer target type",
		}
	}
	return nil
}

// Keys permitted next to each discriminator value of a target object. A key of
// another variant (for example "ip" on a type "server" target) is refused, so
// the provider can never act on a sibling the policy did not check (N5).
var (
	lbTargetVariantKeys = map[string]map[string]bool{
		"server":         {"type": true, "server": true, "use_private_ip": true},
		"label_selector": {"type": true, "label_selector": true, "use_private_ip": true},
		"ip":             {"type": true, "ip": true},
	}
	firewallTargetVariantKeys = map[string]map[string]bool{
		"server":         {"type": true, "server": true},
		"label_selector": {"type": true, "label_selector": true},
	}
)

func checkExclusiveVariant(obj map[string]any, prefix, variant string, variants map[string]map[string]bool) *policyError {
	allowed, ok := variants[variant]
	if !ok {
		return nil // the caller rejects unknown discriminators
	}
	for k := range obj {
		if !allowed[k] {
			return badCrossResourceBody(fmt.Errorf("%s: field %q is not allowed on a %q target", prefix, k, variant))
		}
	}
	return nil
}

// checkPlainLeaf requires a plain field without a nested allowlist to be a
// JSON scalar, or an array of scalars when the field is an array.
func checkPlainLeaf(v any, isArray bool, fp string) *policyError {
	if isArray {
		arr, ok := v.([]any)
		if !ok {
			return badCrossResourceBody(fmt.Errorf("field %q must be an array", fp))
		}
		for i, item := range arr {
			if !isJSONScalar(item) {
				return badCrossResourceBody(fmt.Errorf("field %q[%d] must be a scalar", fp, i))
			}
		}
		return nil
	}
	if !isJSONScalar(v) {
		return badCrossResourceBody(fmt.Errorf("field %q must be a scalar", fp))
	}
	return nil
}

func isJSONScalar(v any) bool {
	switch v.(type) {
	case nil, string, bool, json.Number:
		return true
	default:
		return false
	}
}

func collectTypedAssignee(obj map[string]any, idField, typeField, prefix string, col *collectedRefs) *policyError {
	rawID, hasRawID := obj[idField]
	hasID := hasRawID && rawID != nil
	aType, hasType, err := extractOptionalString(obj, typeField)
	if err != nil {
		return badCrossResourceBody(fmt.Errorf("field %q: %w", joinFieldPath(prefix, typeField), err))
	}
	if !hasID {
		// If assignee object has type without id (e.g. volume assignee object), require id.
		if prefix != "" && hasType {
			return badCrossResourceBody(fmt.Errorf("field %q requires positive integer %s", prefix, idField))
		}
		if hasType && aType != "server" {
			return &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialCrossResourceDenied,
				refused: true,
				message: fmt.Sprintf("unsupported assignee type %q", aType),
			}
		}
		return nil
	}
	aid, err := parsePositiveJSONInt64(rawID)
	if err != nil {
		return badCrossResourceBody(fmt.Errorf("field %q: %w", joinFieldPath(prefix, idField), err))
	}
	if hasType && aType != "server" {
		return &policyError{
			status:  http.StatusForbidden,
			reason:  auditlog.DenialCrossResourceDenied,
			refused: true,
			message: fmt.Sprintf("unsupported assignee type %q", aType),
		}
	}
	// On primary_ip assign, assignee_type is required to be "server" (or empty on volume create).
	col.addResourceID("server", aid)
	return nil
}

func parseImageRef(parent map[string]any, key string, v any) (imageRef, error) {
	switch tv := v.(type) {
	case json.Number:
		id, err := parsePositiveJSONInt64(tv)
		if err != nil {
			return imageRef{}, err
		}
		return imageRef{parent: parent, key: key, id: id, isID: true}, nil
	case string:
		s := strings.TrimSpace(tv)
		if s == "" {
			return imageRef{}, errors.New("image must not be empty")
		}
		if isPositiveInt64(s) {
			id, err := parsePositiveJSONInt64(json.Number(s))
			if err != nil {
				return imageRef{}, err
			}
			return imageRef{parent: parent, key: key, id: id, isID: true}, nil
		}
		return imageRef{parent: parent, key: key, name: tv}, nil
	default:
		return imageRef{}, errors.New("image must be a positive integer or non-empty string")
	}
}

func collectSSHKeyRef(v any, col *collectedRefs) error {
	switch tv := v.(type) {
	case json.Number:
		id, err := parsePositiveJSONInt64(tv)
		if err != nil {
			return err
		}
		col.sshKeyIDs[id] = struct{}{}
		return nil
	case string:
		if strings.TrimSpace(tv) == "" {
			return errors.New("ssh_keys entry must not be empty")
		}
		if isPositiveInt64(tv) {
			id, err := parsePositiveJSONInt64(json.Number(tv))
			if err != nil {
				return err
			}
			col.sshKeyIDs[id] = struct{}{}
			return nil
		}
		col.sshKeyNames[tv] = struct{}{}
		return nil
	default:
		return errors.New("ssh_keys entry must be a positive integer or non-empty string")
	}
}

func joinFieldPath(prefix, key string) string {
	if prefix == "" {
		return key
	}
	return prefix + "." + key
}
