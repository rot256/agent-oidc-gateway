package aws

import "regexp"

const maxTargetLength = 512

// Target is the signing region, exact resource (if any), and the destination
// function for an event source binding. Only ACL rules may contain wildcards.
type Target struct {
	Region      string
	Resource    string
	FunctionARN string
}

// Exclude IAM wildcards and policy variables.
var resourceARN = regexp.MustCompile(`^arn:aws:s3:::[A-Za-z0-9_+=,.@:/-]+$`)

func (t Target) String() string {
	if t.FunctionARN != "" {
		return t.Region + "@" + t.Resource + "@" + t.FunctionARN
	}
	if t.Resource != "" {
		return t.Region + "@" + t.Resource
	}
	return t.Region
}
