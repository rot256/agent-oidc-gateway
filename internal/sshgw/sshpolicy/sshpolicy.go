// Package sshpolicy is the SSH backend's policy surface that the core calls
// by name: the sign:commit permission, the `ssh:<box>:<account>[:mode]`
// permission and box target grammar with its covering and wide-index rules,
// the `ssh`, `signing` and `boxes` configuration with its validation,
// credential rows and box summaries, and the validation and matching of the
// ssh:* credential group rule and the target check of the sign:commit rule.
// It also holds the pure credential logic credservice calls: parsing the
// session CA and signing keys, validating agent public keys and building
// session certificates, box credential lookup, commit signing with the
// SSHSIG signer, the SSH sentinel errors and result types, and the
// capability, MCP capabilities text, approve-page and /log descriptions of
// boxes and signing, plus the ssh_certificate MCP tool (RegisterTools) and
// its error mapping (MapToolError). The MCP tool lives here rather than in
// package sshgw because mcpserver must not import the sshgw runtime. The
// covering and wide-index hooks run under the credservice core lock, so
// they must stay pure: no locks, no I/O. It imports only the stdlib,
// golang.org/x/crypto/ssh, the MCP SDK and the shared grantval and cfgval
// leaves, never grants, config, credservice, mcpserver, statuspage, docs,
// idp or a backend runtime package, so the core can call it by name; the
// SSH listener, bastion and signing runtime lives in package sshgw.
package sshpolicy
