// Package gitpolicy is the git-over-SSH backend's policy surface that the
// core calls by name: the `limits` configuration (the git mirror disk
// budget) with its validation, and the git gateway's /log audit event
// names. The git gateway has no permissions of its own: it authorizes fetch
// and push with the github:read and github:write permissions, which belong
// to package githubpolicy together with the upstream SSH key and host keys
// of the `github` configuration. It imports only the shared cfgval leaf,
// never grants, config, credservice, mcpserver, statuspage, docs, idp or a
// backend runtime package, so the core can call it by name; the git
// handler, mirrors, hooks and upstream runtime live in package gitgw.
package gitpolicy
