package aws

// UILogFields allows the operator to see the action and its scope.
var UILogFields = map[string][]string{
	"aws_request": {"principal_id", "grant", "permission", "target", "status"},
}
