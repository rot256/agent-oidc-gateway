package statuspage

import (
	"cmp"
	"slices"
	"sync"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
)

const (
	// /log retains at most 200 entries across fixed, orthogonal rings whose
	// capacities sum to the page budget:
	//   64 operator + 16 unattributed + 12 clients * (2 alerts + 8 events) = 200.
	// When more than maxUILogClients distinct enrolled clients emit /log events,
	// clientRingLocked evicts the least-recently-active client ring (lowest
	// lastSeq); unattributed traffic uses its own ring and never shares or
	// evicts any client ring.
	operatorUILogRingCap     = 64
	unattributedUILogRingCap = 16
	maxUILogClients          = 12
	clientUILogAlertCap      = 2
	clientUILogEventCap      = 8
)

type uiLogSinkKey struct{}

// operatorUILogEvents are allowlisted /log events emitted only by local
// Baxter lifecycle transitions, config/cert reloads, request approvals, and
// authorized revocations. UI sign-in/logout events, denied sign-ins,
// unauthorized revoke attempts, agent traffic, and unauthenticated network
// traffic cannot write to the operator ring.
var operatorUILogEvents = map[string]struct{}{
	"agent_named":        {},
	"agent_name_removed": {},
	"client_revoked":     {},
	"client_blocked":     {},
	"client_unblocked":   {},

	"agent_cert_reload_failed":       {},
	"agent_cert_reloaded":            {},
	"agent_listener_started":         {},
	"all_revoked":                    {},
	"cloudflare_disabled":            {},
	"cloudflare_egress_unrestricted": {},
	"config_reload_failed":           {},
	"config_reloaded":                {},

	"tokenized_snapshot_write_failed":  {},
	"approval_snapshot_write_failed":   {},
	"approval_snapshot_removal_failed": {},
	"approval_snapshot_rejected":       {},

	"gateway_locked":                 {},
	"gateway_shutting_down":          {},
	"gateway_unlocked":               {},
	"grant_approved":                 {},
	"grant_revoked":                  {},
	"grant_revoked_policy_change":    {},
	"intent_approved":                {},
	"intent_cache_cleared":           {},
	"intent_replaced":                {},
	"intent_revoked":                 {},
	"intent_revoked_policy_change":   {},
	"session_revoked":                {},
	"ssh_listener_started":           {},
	"status_cert_reload_failed":      {},
	"status_cert_reloaded":           {},
	"status_listener_started":        {},
	"stored_secret_deleted_by_owner": {},
	"stored_secret_shared":           {},
}

// unattributedUILogEvents are allowlisted /log events that occur without an
// authenticated enrolled client: UI sign-in/logout events, UI authentication or
// unlock failures, unauthorized UI action denials, pre-proof-of-possession SSH
// handshake rejections, local shim socket handshake rejections, and proxy panic
// recovery logs. They always land in the fixed unattributed ring so they cannot
// rotate the operator ring or an enrolled client's ring.
var unattributedUILogEvents = map[string]struct{}{
	"all_revoke_denied":           {},
	"grant_revoke_denied":         {},
	"hcloud_proxy_panic":          {},
	"http_handler_panic":          {},
	"intent_cache_clear_denied":   {},
	"intent_revoke_denied":        {},
	"session_revoke_denied":       {},
	"ssh_auth_rejected":           {},
	"stored_secret_delete_denied": {},
	"token_proxy_panic":           {},
	"ui_login_failed":             {},
	"ui_login_not_authorized":     {},
	"ui_login_start_failed":       {},
	"ui_login_succeeded":          {},
	"ui_logout":                   {},
	"unlock_failed":               {},
}

// clientAlertUILogEvents are within-client security boundary alerts reserved in
// each client's dedicated alert sub-ring (alongside any event tagged
// alert=true) so high-rate normal activity or refusals from that client cannot
// overwrite its security alerts.
var clientAlertUILogEvents = map[string]struct{}{
	"bearer_peer_mismatch":                   {},
	"cloudflare_resource_mismatch":           {},
	"cloudflare_token_condition_unconfirmed": {},
	"cloudflare_token_delete_abandoned":      {},
	"github_repo_identity_mismatch":          {},
	"hcloud_post_dispatch_scope_mismatch":    {},
	"hcloud_project_mismatch":                {},
	"token_destination_mismatch":             {},
}

type seqLogEntry struct {
	seq   uint64
	entry auditlog.Entry
}

type seqRing struct {
	entries []seqLogEntry
	next    int
	full    bool
}

func newSeqRing(size int) seqRing {
	if size < 1 {
		size = 1
	}
	return seqRing{entries: make([]seqLogEntry, size)}
}

func (r *seqRing) push(e seqLogEntry) {
	r.entries[r.next] = e
	r.next = (r.next + 1) % len(r.entries)
	if r.next == 0 {
		r.full = true
	}
}

func (r *seqRing) appendAll(dst []seqLogEntry) []seqLogEntry {
	if !r.full {
		return append(dst, r.entries[:r.next]...)
	}
	dst = append(dst, r.entries[r.next:]...)
	return append(dst, r.entries[:r.next]...)
}

type clientLogRing struct {
	alerts  seqRing
	events  seqRing
	lastSeq uint64
}

// uiLogTail retains allowlisted /log entries across fixed operator,
// unattributed, and per-client rings keyed by the opaque ClientKey derived
// from the trusted "client" attribute set at emission time.
type uiLogTail struct {
	mu           sync.Mutex
	seq          uint64
	operator     seqRing
	unattributed seqRing
	clients      map[string]*clientLogRing
}

func attachUILogTail(log *auditlog.Logger) *uiLogTail {
	if log == nil {
		return nil
	}
	sink := log.AttachSink(uiLogSinkKey{}, func(initial []auditlog.Entry, _ int) auditlog.Sink {
		t := newUILogTail()
		for _, e := range initial {
			t.Record(e)
		}
		return t
	})
	tail, _ := sink.(*uiLogTail)
	return tail
}

func newUILogTail() *uiLogTail {
	return &uiLogTail{
		operator:     newSeqRing(operatorUILogRingCap),
		unattributed: newSeqRing(unattributedUILogRingCap),
		clients:      make(map[string]*clientLogRing),
	}
}

func entryAttr(e auditlog.Entry, key string) string {
	for _, a := range e.Attrs {
		if a.Key == key {
			return a.Value
		}
	}
	return ""
}

func (t *uiLogTail) Record(raw auditlog.Entry) {
	filtered, ok := filterLogEntryForUI(raw)
	if !ok {
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	t.seq++
	se := seqLogEntry{seq: t.seq, entry: filtered}

	if _, isOp := operatorUILogEvents[filtered.Message]; isOp {
		t.operator.push(se)
		return
	}
	if _, isUnattr := unattributedUILogEvents[filtered.Message]; isUnattr || raw.ClientKey == "" {
		t.unattributed.push(se)
		return
	}

	cr := t.clientRingLocked(raw.ClientKey)
	cr.lastSeq = t.seq
	if _, isAlert := clientAlertUILogEvents[filtered.Message]; isAlert || entryAttr(raw, "alert") == "true" {
		cr.alerts.push(se)
	} else {
		cr.events.push(se)
	}
}

func (t *uiLogTail) clientRingLocked(clientKey string) *clientLogRing {
	if cr, ok := t.clients[clientKey]; ok {
		return cr
	}
	if len(t.clients) >= maxUILogClients {
		var oldestKey string
		var oldestSeq uint64
		for k, cr := range t.clients {
			if oldestKey == "" || cr.lastSeq < oldestSeq {
				oldestKey = k
				oldestSeq = cr.lastSeq
			}
		}
		if oldestKey != "" {
			delete(t.clients, oldestKey)
		}
	}
	cr := &clientLogRing{
		alerts: newSeqRing(clientUILogAlertCap),
		events: newSeqRing(clientUILogEventCap),
	}
	t.clients[clientKey] = cr
	return cr
}

// Snapshot merges all retained allowlisted UI audit entries across the fixed
// operator, unattributed, and per-client rings in chronological order (oldest
// first). Because the ring capacities sum to at most 200 entries, no ring can
// displace entries retained in another ring.
func (t *uiLogTail) Snapshot() []auditlog.Entry {
	t.mu.Lock()
	defer t.mu.Unlock()

	selected := make([]seqLogEntry, 0, operatorUILogRingCap+unattributedUILogRingCap+len(t.clients)*(clientUILogAlertCap+clientUILogEventCap))
	selected = t.operator.appendAll(selected)
	selected = t.unattributed.appendAll(selected)
	for _, cr := range t.clients {
		selected = cr.alerts.appendAll(selected)
		selected = cr.events.appendAll(selected)
	}
	slices.SortFunc(selected, func(a, b seqLogEntry) int {
		return cmp.Compare(a.seq, b.seq)
	})
	out := make([]auditlog.Entry, len(selected))
	for i, se := range selected {
		out[i] = se.entry
	}
	return out
}
