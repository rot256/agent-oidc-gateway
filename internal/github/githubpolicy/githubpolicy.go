// Package githubpolicy is the GitHub backend's policy surface that the core
// calls by name: the `github` configuration, its validation and credential
// summaries. It imports only the shared grantval and cfgval leaves, never
// grants, config, credservice, mcpserver, statuspage, docs, idp or a backend
// runtime package, so the core can call it by name; the GitHub REST tools
// live in package github.
package githubpolicy
