// Package githubpolicy is the GitHub backend's policy surface that the core
// calls by name: the repo-scoped github:* permissions and the repo target
// grammar (owner/name, owner/name@branch, owner/name#123) with its covering
// and wide-index rules, the `github` configuration, its validation and
// credential summaries, the github:* credential group rules, and the
// capability, approve-page and /log descriptions of the permissions and
// configured repo policies, including the capability text sections
// and the branch prefix
// (BranchPrefix) that the GitHub tools and the git gateway enforce. The
// covering and wide-index hooks run under the credservice core lock, so they
// must stay pure: no locks, no I/O. It imports only the shared grantval and
// cfgval leaves, never grants, config, credservice, statuspage,
// docs, idp or a backend runtime package, so the core can call it by name;
// GitHub REST operations live in package github.
package githubpolicy
