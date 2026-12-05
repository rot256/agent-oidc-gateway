// Package hetznerpolicy is the Hetzner backend's policy surface that the
// core calls by name: the hcloud:* and hetzner:storage:* permissions, the
// project, label selector and DNS target grammar with its covering and
// wide-index rules, and the project, label and DNS name validators the
// Hetzner API proxy runtime shares. The covering and wide-index hooks run
// under the credservice core lock, so they must stay pure: no locks, no
// I/O. It imports only the stdlib and the shared grantval leaf, never
// grants, config, credservice, mcpserver, statuspage, docs, idp or a
// backend runtime package, so the core can call it by name; the policy
// proxy runtime lives in package hcloudproxy.
package hetznerpolicy
