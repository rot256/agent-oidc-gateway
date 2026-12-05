// Package hetznerpolicy is the Hetzner backend's policy surface that the
// core calls by name: the hcloud:* and hetzner:storage:* permissions, the
// project, label selector and DNS target grammar with its covering and
// wide-index rules, the project, label and DNS name validators the Hetzner
// API proxy runtime shares, the `hetzner` configuration with its
// validation and credential rows, and the parsing and matching of the
// hcloud:* and hetzner:storage:* credential group rules. It also holds the
// pure credential logic credservice calls (TokenSpecs, SecretName,
// CatalogProjects, AuthorizeProject, AppendProjectPairs), the
// HetznerAuthResult the proxy runtime receives, the /hcloud and /hetzner
// proxy endpoint prefixes (CloudEndpoint, StorageEndpoint) that
// credservice and docs render, and the capability and MCP capabilities
// text descriptions of the configured projects. The hooks
// that run under the credservice core lock must stay pure: no locks, no
// I/O. It imports only the stdlib and the shared grantval and cfgval
// leaves, never grants, config, credservice, mcpserver, statuspage, docs,
// idp or a backend runtime package, so the core can call it by name; the
// policy proxy runtime lives in package hcloudproxy.
package hetznerpolicy
