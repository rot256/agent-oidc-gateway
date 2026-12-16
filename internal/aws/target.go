package aws

import "regexp"

const maxTargetLength = 512

// Target is the region and optional exact ARN of a request.
type Target struct {
	Region   string
	Resource string
}

// Exclude IAM wildcards and policy variables.
var resourceARN = regexp.MustCompile(`^arn:aws:s3:::[A-Za-z0-9_+=,.@:/-]+$`)

func (t Target) String() string {
	if t.Resource != "" {
		return t.Region + "@" + t.Resource
	}
	return t.Region
}
