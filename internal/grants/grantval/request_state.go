package grantval

// RequestState is the lifecycle state of a grant or intent approval request.
type RequestState string

const (
	RequestStatePending  RequestState = "pending"
	RequestStateApproved RequestState = "approved"
	RequestStateDeclined RequestState = "declined"
	RequestStateExpired  RequestState = "expired"
	RequestStateCanceled RequestState = "canceled"
)

// Disposition describes how a submitted pair was handled in a request batch.
type Disposition string

const (
	DispositionGrantedNow      Disposition = "granted_now"
	DispositionHeld            Disposition = "held"
	DispositionSentForApproval Disposition = "sent_for_approval"
	DispositionStanding        Disposition = "standing"
)

// PairOutcome describes the effect of a requested pair relative to the
// identity's existing grants.
type PairOutcome string

const (
	PairOutcomeNew       PairOutcome = "new"
	PairOutcomeExtension PairOutcome = "extension"
	PairOutcomeHeld      PairOutcome = "held"
	PairOutcomeStanding  PairOutcome = "standing"
)

// IntentDeleteStatus is the status returned by DELETE /gw/v1/intents/{id}.
type IntentDeleteStatus string

const (
	IntentDeleteRevoked  IntentDeleteStatus = "revoked"
	IntentDeleteCanceled IntentDeleteStatus = IntentDeleteStatus(RequestStateCanceled)
)
