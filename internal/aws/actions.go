package aws

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// Each grant is for a single IAM action, region and (where applicable) ARN.
type actionSpec struct {
	Description string
	resource    resourceKind
}

type resourceKind uint8

const (
	account resourceKind = iota
	bucket
	object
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
}

// Permissions returns the supported operations in display order.
func Permissions() []string { return slices.Sorted(maps.Keys(actions)) }

func IsPermission(permission string) bool {
	_, ok := actions[permission]
	return ok
}

func Description(permission string) string { return actions[permission].Description }

func TargetFormat(permission string) string {
	if actions[permission].resource == account {
		return "REGION"
	}
	return "REGION@EXACT-RESOURCE-ARN"
}

var (
	commercialRegion = regexp.MustCompile(`^(af|ap|ca|eu|il|me|mx|sa|us)-[a-z]+-[1-9][0-9]?$`)
	bucketName       = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
)

func validBucket(name string) bool {
	return bucketName.MatchString(name) && !strings.Contains(name, "..")
}

func validResource(kind resourceKind, arn string) bool {
	if kind == account {
		return arn == ""
	}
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

// Specific grants always name one region and the exact affected resource.
func ParseTarget(permission, raw string) (Target, error) {
	action, ok := actions[permission]
	region, arn, scoped := strings.Cut(raw, "@")
	if !ok || !commercialRegion.MatchString(region) || scoped && arn == "" || !validResource(action.resource, arn) {
		return Target{}, fmt.Errorf("aws: expected %s for %s", TargetFormat(permission), permission)
	}
	return Target{Region: region, Resource: arn}, nil
}

// A rule may cover all regions, all resources or an S3 key prefix. The
// wildcard is exclusively policy syntax, never a requested grant or IAM ARN.
func ParseRule(permission, raw string) (Target, error) {
	action, ok := actions[permission]
	region, arn, scoped := strings.Cut(raw, "@")
	if !ok || region != "*" && !commercialRegion.MatchString(region) {
		return Target{}, fmt.Errorf("aws: expected an AWS region or *")
	}
	if scoped {
		check := arn
		if action.resource == object && strings.HasSuffix(arn, "/*") {
			check = strings.TrimSuffix(arn, "*") + "key"
		}
		if arn == "" || !validResource(action.resource, check) {
			return Target{}, fmt.Errorf("aws: invalid resource for %s", permission)
		}
	}
	return Target{Region: region, Resource: arn}, nil
}

func (rule Target) Matches(request Target) bool {
	if request.Region == "" || rule.Region != "*" && rule.Region != request.Region {
		return false
	}
	if prefix, ok := strings.CutSuffix(rule.Resource, "*"); ok {
		return strings.HasPrefix(request.Resource, prefix)
	}
	return rule.Resource == "" || rule.Resource == request.Resource
}
