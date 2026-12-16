// Package sshpolicy is the SSH backend's policy surface that the core calls
// by name: the sign:commit and sign:tag permissions, the `ssh:<box>:<account>[:mode]`
// permission and box target grammar with its covering and wide-index rules,
// the `ssh`, `signing` and `boxes` configuration with its validation,
// credential rows and box summaries, and the validation and matching of the
// ssh:* credential group rule and the target check of the sign:* rules.
// It also holds the pure credential logic credservice calls: parsing the
// session CA and signing keys, validating agent public keys and building
// session certificates, box credential lookup, commit and tag signing with the
// SSHSIG signer, the SSH sentinel errors and result types, and the
// capability and approval-page descriptions of boxes and signing. The
// covering and wide-index hooks run under the core lock and perform no I/O.
// The SSH listener, box relay and signing runtime lives in package sshgw.
package sshpolicy
