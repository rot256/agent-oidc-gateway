package decider

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
)

// OpenAIDecider runs the fast check through the OpenAI Decisions API and the
// reasoning check through the OpenAI Responses API.
type OpenAIDecider struct {
	apiKey       secret.String
	timeout      time.Duration
	client       *http.Client
	acceptModels []string

	// Fast check.
	endpoint           string
	model              string
	instructions       string
	injectionQuestion  string
	approveConfidence  map[Tier]float64
	denyConfidence     float64
	injectionThreshold float64

	// Reasoning check.
	mode              config.ReasoningMode
	reasoningEndpoint string
	reasoningModel    string
	effort            string
	prompt            string
}

const (
	questionDecision  = "decision"
	questionInjection = "injection"

	answerChoice    = "choice"
	answerPredicate = "predicate"
	answerRefusal   = "refusal"

	// probabilitySumTolerance bounds how far the two choice probabilities
	// may be from summing to one.
	probabilitySumTolerance = 1e-5
)

// Decide runs the fast check and, depending on the mode and on what the fast
// check answered, the reasoning check.
func (d *OpenAIDecider) Decide(ctx context.Context, in Input, opts Options) (Result, error) {
	request, facts, tier := requestText(in)
	if tier == TierRefused {
		return Result{Stage: StageChecks, Tier: tier, Checks: facts, Reason: ReasonDenied}, nil
	}
	fast, err := d.fastCheck(ctx, request, in.Request)
	if err != nil {
		return Result{Stage: StageFastCheck, Tier: tier, Checks: facts, Model: fast.model}, err
	}
	res := Result{
		Stage:                StageFastCheck,
		Tier:                 tier,
		Checks:               facts,
		Threshold:            max(d.approveConfidence[tier], opts.MinConfidence),
		Model:                fast.model,
		Choice:               fast.choice,
		Confidence:           fast.confidence,
		Probabilities:        fast.probabilities,
		InjectionProbability: fast.injection,
	}
	if d.flagged(fast.injection) {
		res.Reason = ReasonPossibleInjection
		return res, nil
	}
	// lean is positive when the fast check leans to approve, in [-1, 1].
	lean := fast.probabilities[string(ChoiceApprove)] - fast.probabilities[string(ChoiceDeny)]
	if d.mode != config.ReasoningAlways && fast.choice == ChoiceApprove && lean >= res.Threshold-thresholdSlack {
		res.Approved = true
		return res, nil
	}
	if d.mode == config.ReasoningNever || lean < -d.denyConfidence {
		res.Reason = ReasonLowConfidence
		if fast.choice == ChoiceDeny {
			res.Reason = ReasonDenied
		}
		return res, nil
	}

	choice, model, err := d.reasoningCheck(ctx, request)
	if err != nil {
		return Result{Stage: StageReasoning, Tier: tier, Checks: facts, Model: model}, err
	}
	res.Stage, res.Model, res.ReasoningChoice = StageReasoning, model, choice
	if choice == ChoiceApprove {
		res.Approved = true
	} else {
		res.Reason = ReasonDenied
	}
	return res, nil
}

// flagged reports whether the injection question's probability refuses the request.
func (d *OpenAIDecider) flagged(probability float64) bool {
	return probability >= d.injectionThreshold-thresholdSlack
}

// post sends one JSON request with the API key and returns the response body.
func (d *OpenAIDecider) post(ctx context.Context, endpoint string, payload any) ([]byte, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, &CallError{Kind: ErrKindTransport, Err: err}
	}
	callCtx, cancel := withTimeout(ctx, d.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(callCtx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, &CallError{Kind: ErrKindTransport, Err: err}
	}
	setAuthHeader(req, d.apiKey)

	resp, err := d.client.Do(req)
	if err != nil {
		return nil, classifyTransportErr(callCtx, err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, classifyTransportErr(callCtx, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &CallError{Kind: ErrKindHTTPStatus, StatusCode: resp.StatusCode}
	}
	if len(respBody) > maxResponseBytes {
		return nil, &CallError{Kind: ErrKindInvalidResponse}
	}
	return respBody, nil
}

// fastAnswer is what the fast check answered.
type fastAnswer struct {
	model         string
	choice        Choice
	confidence    *float64
	probabilities map[string]float64
	injection     float64
}

// The questions do not change between requests of one kind of operation, so
// they come before the request text in the body.
type decisionsRequest struct {
	Model     string           `json:"model"`
	Questions []map[string]any `json:"questions"`
	Input     string           `json:"input"`
}

type decisionsResponse struct {
	Model   string `json:"model"`
	Answers []struct {
		Type          string   `json:"type"`
		Name          string   `json:"name"`
		Probability   *float64 `json:"probability"`
		Choice        Choice   `json:"choice"`
		Confidence    *float64 `json:"confidence"`
		Probabilities []struct {
			Value       Choice   `json:"value"`
			Probability *float64 `json:"probability"`
		} `json:"probabilities"`
	} `json:"answers"`
}

// fastCheck asks the two questions about request in one Decisions call.
func (d *OpenAIDecider) fastCheck(ctx context.Context, request string, info RequestInfo) (fastAnswer, error) {
	payload := decisionsRequest{
		Model: d.model,
		Input: request,
		Questions: []map[string]any{{
			"type": answerChoice, "name": questionDecision, "instructions": d.instructions + " " + operationGuidance(info),
			"choices": []map[string]string{
				{"value": string(ChoiceApprove), "description": decisionApproveCriteria},
				{"value": string(ChoiceDeny), "description": decisionDenyCriteria},
			},
		}, {
			"type": answerPredicate, "name": questionInjection, "instructions": d.injectionQuestion,
		}},
	}
	respBody, err := d.post(ctx, d.endpoint, payload)
	if err != nil {
		return fastAnswer{}, err
	}
	var parsed decisionsResponse
	if err := strictjson.Unmarshal(respBody, &parsed); err != nil {
		return fastAnswer{}, &CallError{Kind: ErrKindInvalidResponse, Err: err}
	}
	model, err := validateAndMatchModel(parsed.Model, d.model, d.acceptModels)
	if err != nil {
		return fastAnswer{model: model}, err
	}
	invalid := func() (fastAnswer, error) { return fastAnswer{}, &CallError{Kind: ErrKindInvalidResponse} }
	if len(parsed.Answers) != 2 {
		return invalid()
	}
	decision, injection := parsed.Answers[0], parsed.Answers[1]
	if decision.Name == questionInjection {
		decision, injection = injection, decision
	}
	if decision.Name != questionDecision || injection.Name != questionInjection {
		return invalid()
	}
	if injection.Type == answerRefusal {
		return fastAnswer{}, &CallError{Kind: ErrKindRefusal}
	}
	if injection.Type != answerPredicate || !isProbability(injection.Probability) {
		return invalid()
	}
	// A request that looks like steering is refused whatever the decision
	// question answered, so that answer is not examined further.
	if d.flagged(*injection.Probability) {
		return fastAnswer{model: model, injection: *injection.Probability}, nil
	}
	if decision.Type == answerRefusal {
		return fastAnswer{}, &CallError{Kind: ErrKindRefusal}
	}
	if decision.Type != answerChoice || len(decision.Probabilities) != 2 || !isProbability(decision.Confidence) {
		return invalid()
	}
	if decision.Choice != ChoiceApprove && decision.Choice != ChoiceDeny {
		return invalid()
	}
	probs := make(map[string]float64, 2)
	for _, p := range decision.Probabilities {
		if !isProbability(p.Probability) || (p.Value != ChoiceApprove && p.Value != ChoiceDeny) {
			return invalid()
		}
		probs[string(p.Value)] = *p.Probability
	}
	other := ChoiceApprove
	if decision.Choice == ChoiceApprove {
		other = ChoiceDeny
	}
	// The two probabilities must be of the two choices, sum to one, and
	// agree with the choice reported.
	if len(probs) != 2 || math.Abs(probs[string(ChoiceApprove)]+probs[string(ChoiceDeny)]-1) > probabilitySumTolerance ||
		probs[string(other)] > probs[string(decision.Choice)]+thresholdSlack {
		return invalid()
	}
	// The confidence recorded is the one the probabilities give, not the one
	// the response states.
	confidence := probs[string(decision.Choice)] - probs[string(other)]
	return fastAnswer{
		model:         model,
		choice:        decision.Choice,
		confidence:    &confidence,
		probabilities: probs,
		injection:     *injection.Probability,
	}, nil
}

func isProbability(p *float64) bool {
	return p != nil && !math.IsNaN(*p) && *p >= 0 && *p <= 1
}

type responsesRequest struct {
	Model     string             `json:"model"`
	Reasoning responsesReasoning `json:"reasoning"`
	Input     []responsesMessage `json:"input"`
	// Store is false: Baxter does not ask the API to keep the exchange.
	Store bool `json:"store"`
}

type responsesReasoning struct {
	Effort string `json:"effort"`
}

type responsesMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type responsesResponse struct {
	Model  string `json:"model"`
	Status string `json:"status"`
	Output []struct {
		Type    string `json:"type"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	} `json:"output"`
}

const (
	roleUser = "user"

	responseCompleted = "completed"
	outputMessage     = "message"
	contentText       = "output_text"
	contentRefusal    = "refusal"

	// The reasoning check answers with one of these two characters.
	answerApprove = "A"
	answerDeny    = "D"
)

// reasoningCheck asks the model, with reasoning, whether the approved task
// covers request. The answer is one character, in either case and with
// surrounding white space allowed. Anything else is an error, and an error
// refuses.
func (d *OpenAIDecider) reasoningCheck(ctx context.Context, request string) (Choice, string, error) {
	payload := responsesRequest{
		Model:     d.reasoningModel,
		Reasoning: responsesReasoning{Effort: d.effort},
		Input:     []responsesMessage{{Role: roleUser, Content: d.prompt + reasoningRequestHeading + request + reasoningAnswerFormat}},
	}
	respBody, err := d.post(ctx, d.reasoningEndpoint, payload)
	if err != nil {
		return "", "", err
	}
	var parsed responsesResponse
	if err := strictjson.Unmarshal(respBody, &parsed); err != nil {
		return "", "", &CallError{Kind: ErrKindInvalidResponse, Err: err}
	}
	model, err := validateAndMatchModel(parsed.Model, d.reasoningModel, d.acceptModels)
	if err != nil {
		return "", model, err
	}
	if parsed.Status != responseCompleted {
		return "", model, &CallError{Kind: ErrKindInvalidResponse}
	}
	var answer strings.Builder
	for _, item := range parsed.Output {
		if item.Type != outputMessage {
			continue
		}
		for _, part := range item.Content {
			switch part.Type {
			case contentRefusal:
				return "", model, &CallError{Kind: ErrKindRefusal}
			case contentText:
				answer.WriteString(part.Text)
			}
		}
	}
	switch strings.ToUpper(strings.TrimSpace(answer.String())) {
	case answerApprove:
		return ChoiceApprove, model, nil
	case answerDeny:
		return ChoiceDeny, model, nil
	}
	return "", model, &CallError{Kind: ErrKindInvalidResponse}
}
