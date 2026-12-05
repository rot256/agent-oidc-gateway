package aws

import (
	"fmt"
	"regexp"
	"strings"
)

// Target is a role template with an optional, exact resource restriction.
type Target struct {
	Template string
	Resource string
}

var (
	templateName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	// Excludes IAM wildcard characters and policy variables.
	resourceARN = regexp.MustCompile(`^arn:[a-z0-9-]+:[a-z0-9-]+:[a-z0-9-]*:([0-9]{12})?:[A-Za-z0-9_+=,.@:/-]+$`)
)

func ParseTarget(raw string) (Target, error) {
	name, resource, scoped := strings.Cut(raw, "@")
	if !templateName.MatchString(name) || (scoped && !resourceARN.MatchString(resource)) {
		return Target{}, fmt.Errorf("aws: expected target <template> or <template>@<exact-resource-arn>")
	}
	return Target{Template: name, Resource: resource}, nil
}

// ParseGrantTarget parses a requested aws:assume target. A nil templates set
// checks syntax only; otherwise the template must be in templates.
func ParseGrantTarget(raw string, templates map[string]struct{}) (Target, error) {
	target, err := ParseTarget(raw)
	if err != nil {
		return Target{}, err
	}
	if templates != nil {
		if _, ok := templates[target.Template]; !ok {
			return Target{}, fmt.Errorf("unknown AWS template %q", target.Template)
		}
	}
	return target, nil
}

func (t Target) String() string {
	if t.Resource != "" {
		return t.Template + "@" + t.Resource
	}
	return t.Template
}

// Endpoint returns the container-credentials path of the target's template,
// the destination of its gateway token.
func (t Target) Endpoint() string {
	return Endpoint + t.Template
}

// Matches reports whether an ACL target allows the requested AWS target.
func (rule Target) Matches(request Target) bool {
	return request.Template != "" && rule.Template == request.Template &&
		(rule.Resource == "" || rule.Resource == request.Resource)
}
