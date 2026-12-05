// Package sshpolicy is the SSH backend's policy surface that the core calls
// by name: the sign:commit permission, the `ssh:<box>:<account>[:mode]`
// permission and box target grammar with its covering and wide-index rules,
// the `ssh`, `signing` and `boxes` configuration with its validation,
// credential rows and box summaries, and the sign:commit and ssh:* credential
// group rules. The covering and wide-index hooks run under the credservice
// core lock, so they must stay pure: no locks, no I/O. It imports only the
// shared grantval and cfgval leaves, never grants, config, credservice,
// mcpserver, statuspage, docs, idp or a backend runtime package, so the core
// can call it by name; the SSH listener, bastion and signing runtime lives in
// package sshgw.
package sshpolicy
