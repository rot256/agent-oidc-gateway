// Package gitpolicy is the git-over-SSH backend's policy surface that the
// core calls by name: the git Bastion's /log audit event names. The git
// Bastion has no permissions of its own: it authorizes fetch and push with the
// github:contents:read and github:contents:write permissions, which belong to
// package githubpolicy together with the upstream SSH key and host keys of the
// `github` configuration. The stateless SSH relay runtime lives in package
// gitgw.
package gitpolicy
