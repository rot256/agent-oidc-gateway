// Package sshpolicy is the SSH backend's policy surface that the core calls
// by name: the `ssh`, `signing` and `boxes` configuration with its
// validation, credential rows and box summaries. It imports only the shared
// grantval and cfgval leaves, never grants, config, credservice, mcpserver,
// statuspage, docs, idp or a backend runtime package, so the core can call it
// by name; the SSH listener, bastion and signing runtime lives in package
// sshgw.
package sshpolicy
