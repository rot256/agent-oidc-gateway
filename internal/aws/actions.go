package aws

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

const (
	PermFull    = "aws:full"
	FullLabel   = "AWS:Full"
	FullWarning = "Use every AWS operation and resource allowed by the dedicated IAM role for the lifetime of this grant. This can include issuing credentials and changing permissions."
)

// Each scoped grant covers one IAM action, region and, where applicable, ARN.
type actionSpec struct {
	Description string
	resource    resourceKind
}

type resourceKind uint8

const (
	account resourceKind = iota
	bucket
	object
	queue
	function
	eventMapping
	eventSource
	role
	lambdaResource
)

var actions = map[string]actionSpec{
	"aws:sts:GetCallerIdentity":         {"Read the account and identity of the configured AWS role.", account},
	"aws:ec2:DescribeAvailabilityZones": {"List availability zones in this region.", account},
	"aws:ec2:DescribeInstances":         {"Read all EC2 instance descriptions in this region.", account},
	"aws:ec2:DescribeRegions":           {"List AWS regions available to this account.", account},
	"aws:ec2:DescribeSecurityGroups":    {"Read EC2 security groups in this region.", account},
	"aws:ec2:DescribeSubnets":           {"Read EC2 subnets in this region.", account},
	"aws:ec2:DescribeVolumes":           {"Read EBS volume descriptions in this region.", account},
	"aws:ec2:DescribeVpcs":              {"Read VPC descriptions in this region.", account},
	"aws:s3:ListAllMyBuckets":           {"List buckets in this AWS account.", account},
	"aws:s3:GetBucketLocation":          {"Read the region of this S3 bucket.", bucket},
	"aws:s3:ListBucket":                 {"List objects in this S3 bucket and check the bucket.", bucket},
	"aws:s3:GetObject":                  {"Read this S3 object and its metadata.", object},
	"aws:s3:PutObject":                  {"Upload or replace this S3 object.", object},
	"aws:s3:AbortMultipartUpload":       {"Abort multipart uploads for this S3 object.", object},
	"aws:s3:DeleteObject":               {"Delete this S3 object.", object},

	"aws:sqs:ListQueues":                 {"List queues in this region.", account},
	"aws:sqs:GetQueueUrl":                {"Look up the URL of this queue.", queue},
	"aws:sqs:GetQueueAttributes":         {"Read this queue's settings, policy and approximate counts.", queue},
	"aws:sqs:ListDeadLetterSourceQueues": {"List which queues use this dead-letter queue.", queue},
	"aws:sqs:ListQueueTags":              {"Read this queue's tags.", queue},
	"aws:sqs:SendMessage":                {"Send messages to this queue, individually or in batches.", queue},
	"aws:sqs:ReceiveMessage":             {"Read messages from this queue and temporarily hide them from other receivers.", queue},
	"aws:sqs:ChangeMessageVisibility":    {"Change visibility timeouts for messages on this queue, individually or in batches.", queue},
	"aws:sqs:DeleteMessage":              {"Acknowledge and remove messages on this queue, individually or in batches.", queue},
	"aws:sqs:CreateQueue":                {"Create this queue with its initial configuration and access policy.", queue},
	"aws:sqs:SetQueueAttributes":         {"Change this queue's configuration, including its access and redrive policies.", queue},
	"aws:sqs:PurgeQueue":                 {"Discard every message in this queue, including in-flight messages.", queue},
	"aws:sqs:DeleteQueue":                {"Delete this queue and its messages.", queue},
	"aws:sqs:TagQueue":                   {"Add or replace tags on this queue.", queue},
	"aws:sqs:UntagQueue":                 {"Remove tags from this queue.", queue},
	"aws:sqs:AddPermission":              {"Grant other AWS accounts access to this queue.", queue},
	"aws:sqs:RemovePermission":           {"Remove a named permission from this queue's access policy.", queue},

	"aws:lambda:ListFunctions":               {"List Lambda functions in this region.", account},
	"aws:lambda:GetFunction":                 {"Inspect this function without a code download URL or environment values.", function},
	"aws:lambda:GetFunctionConfiguration":    {"Inspect this function's configuration without environment values.", function},
	"aws:lambda:InvokeFunction":              {"Invoke this function with arbitrary input under its execution role.", function},
	"aws:lambda:CreateFunction":              {"Create this function with agent-supplied code. Passing the execution role needs a separate grant.", function},
	"aws:lambda:UpdateFunctionCode":          {"Deploy code that can run with this function's execution role, including publishing a version.", function},
	"aws:lambda:UpdateFunctionConfiguration": {"Change this function's runtime and configuration. Changing its execution role needs a separate grant.", function},
	"aws:lambda:DeleteFunction":              {"Delete this function or the specified version.", function},
	"aws:lambda:ListVersionsByFunction":      {"List published versions of this function.", function},
	"aws:lambda:PublishVersion":              {"Publish a new version of this function.", function},
	"aws:lambda:ListAliases":                 {"List aliases for this function.", function},
	"aws:lambda:GetAlias":                    {"Read any alias for this function.", function},
	"aws:lambda:CreateAlias":                 {"Create aliases for this function.", function},
	"aws:lambda:UpdateAlias":                 {"Change alias routing between versions of this function.", function},
	"aws:lambda:DeleteAlias":                 {"Remove aliases from this function.", function},
	"aws:lambda:ListEventSourceMappings":     {"List event source mappings in this region.", account},
	"aws:lambda:CreateEventSourceMapping":    {"Connect this event source to the named Lambda function. The function can consume events using its execution role.", eventSource},
	"aws:lambda:GetEventSourceMapping":       {"Read this event source mapping.", eventMapping},
	"aws:lambda:UpdateEventSourceMapping":    {"Change how this mapping delivers events, including its enabled state.", eventMapping},
	"aws:lambda:DeleteEventSourceMapping":    {"Remove this event source mapping.", eventMapping},
	"aws:lambda:ListTags":                    {"List this Lambda resource's tags.", lambdaResource},
	"aws:lambda:TagResource":                 {"Add or replace tags on this Lambda resource.", lambdaResource},
	"aws:lambda:UntagResource":               {"Remove tags from this Lambda resource.", lambdaResource},
	"aws:iam:PassRole":                       {"Pass this exact execution role to AWS Lambda. Function code can use the role's permissions.", role},
}

// Permissions returns the supported operations in display order.
func Permissions() []string { return slices.Sorted(maps.Keys(actions)) }

func IsPermission(permission string) bool {
	_, ok := actions[permission]
	return ok || permission == PermFull
}

func Description(permission string) string { return actions[permission].Description }

func TargetFormat(permission string) string {
	format, _ := TargetShape(permission)
	return format
}

// TargetShape returns the request format and its syntax in bx help.
func TargetShape(permission string) (format, syntax string) {
	switch actions[permission].resource {
	case account:
		return "REGION", "<region>"
	case eventSource:
		return "REGION@SOURCE-ARN@FUNCTION-ARN", "<region>@<source-arn>@<function-arn>"
	}
	if permission == "aws:lambda:UpdateEventSourceMapping" {
		return "REGION@MAPPING-ARN[@FUNCTION-ARN]", "<region>@<mapping-arn>[@<function-arn>]"
	}
	return "REGION@EXACT-RESOURCE-ARN", "<region>@<arn>"
}

var (
	commercialRegion = regexp.MustCompile(`^(af|ap|ca|eu|il|me|mx|sa|us)-[a-z]+-[1-9][0-9]?$`)
	bucketName       = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
)

func validBucket(name string) bool {
	return bucketName.MatchString(name) && !strings.Contains(name, "..")
}

func validS3Resource(kind resourceKind, arn string) bool {
	resource, ok := strings.CutPrefix(arn, "arn:aws:s3:::")
	name, key, hasKey := strings.Cut(resource, "/")
	if !ok || !validBucket(name) || !resourceARN.MatchString(arn) {
		return false
	}
	if kind == bucket {
		return !hasKey
	}
	if !hasKey || key == "" || len(key) > 1024 {
		return false
	}
	for part := range strings.SplitSeq(key, "/") {
		if part == "." || part == ".." {
			return false
		}
	}
	return true
}

// Specific grants name one region and the exact affected resource.
func ParseTarget(permission, raw string) (Target, error) {
	return parseTarget(permission, raw, false)
}

// Only an operator rule may match all regions, all resources or an S3 key prefix.
func ParseRule(permission, raw string) (Target, error) {
	return parseTarget(permission, raw, true)
}

func parseTarget(permission, raw string, rule bool) (Target, error) {
	action, ok := actions[permission]
	region, resource, scoped := strings.Cut(raw, "@")
	t := Target{Region: region, Resource: resource}
	if action.resource == eventSource || permission == "aws:lambda:UpdateEventSourceMapping" {
		t.Resource, t.FunctionARN, _ = strings.Cut(resource, "@")
	}
	if !ok || len(raw) > maxTargetLength || t.String() != raw || scoped && t.Resource == "" ||
		!commercialRegion.MatchString(region) && !(rule && region == "*") ||
		!(rule && !scoped) && !t.valid(action.resource, rule) {
		return Target{}, fmt.Errorf("aws: expected %s for %s", TargetFormat(permission), permission)
	}
	return t, nil
}

func (rule Target) Matches(request Target) bool {
	if request.Region == "" || rule.Region != "*" && rule.Region != request.Region {
		return false
	}
	if prefix, ok := strings.CutSuffix(rule.Resource, "*"); ok {
		return strings.HasPrefix(request.Resource, prefix)
	}
	return rule.Resource == "" || rule.Resource == request.Resource && rule.FunctionARN == request.FunctionARN
}
