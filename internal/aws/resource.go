package aws

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	accountNumber = regexp.MustCompile(`^[0-9]{12}$`)
	queueName     = regexp.MustCompile(`^[A-Za-z0-9_-]+(\.fifo)?$`)
	functionName  = regexp.MustCompile(`^function:[A-Za-z0-9_-]{1,64}(:(\$LATEST|[A-Za-z0-9_-]{1,128}))?$`)
	mappingName   = regexp.MustCompile(`^event-source-mapping:[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$`)
	streamName    = regexp.MustCompile(`^stream/[A-Za-z0-9_.-]{1,128}$`)
	tableStream   = regexp.MustCompile(`^table/[A-Za-z0-9_.-]{3,255}/stream/[0-9T:.-]+$`)
)

func validQueue(name string) bool { return len(name) <= 80 && queueName.MatchString(name) }

// splitARN accepts only commercial regional resources. IAM roles and S3
// objects have different ARN shapes and are checked separately.
func splitARN(arn, region string) (service, owner, name string) {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) != 6 || parts[0] != "arn" || parts[1] != "aws" || !commercialRegion.MatchString(parts[3]) ||
		(region != "*" && parts[3] != region) || !accountNumber.MatchString(parts[4]) {
		return "", "", ""
	}
	return parts[2], parts[4], parts[5]
}

// MappingDescription makes both ends visible without asking a decider to
// infer the function name and qualifier from an embedded ARN.
func (t Target) MappingDescription() string {
	service, _, source := splitARN(t.Resource, t.Region)
	_, _, dest := splitARN(t.FunctionARN, t.Region)
	return fmt.Sprintf("Source %s %q. Destination Lambda function %q.", service, source, strings.TrimPrefix(dest, "function:"))
}

func (t Target) valid(kind resourceKind, rule bool) bool {
	switch kind {
	case account:
		return t.Resource == ""
	case bucket, object:
		arn := t.Resource
		if rule && kind == object && strings.HasSuffix(arn, "/*") {
			arn = strings.TrimSuffix(arn, "*") + "key"
		}
		return validS3Resource(kind, arn)
	case role:
		return roleARN.MatchString(t.Resource)
	}
	service, owner, name := splitARN(t.Resource, t.Region)
	if t.FunctionARN != "" {
		s, a, f := splitARN(t.FunctionARN, t.Region)
		if s != "lambda" || a != owner || !functionName.MatchString(f) {
			return false
		}
	}
	switch kind {
	case queue:
		return service == "sqs" && validQueue(name)
	case function:
		return service == "lambda" && functionName.MatchString(name)
	case eventMapping:
		return service == "lambda" && mappingName.MatchString(name)
	case lambdaResource:
		return service == "lambda" && (functionName.MatchString(name) || mappingName.MatchString(name))
	case eventSource:
		return t.FunctionARN != "" && (service == "sqs" && validQueue(name) ||
			service == "kinesis" && streamName.MatchString(name) || service == "dynamodb" && tableStream.MatchString(name))
	}
	return false
}
