package aws

type policy struct {
	Version   string      `json:"Version"`
	Statement []statement `json:"Statement"`
}

type statement struct {
	Effect      string                       `json:"Effect"`
	Action      string                       `json:"Action,omitempty"`
	NotAction   []string                     `json:"NotAction,omitempty"`
	Resource    string                       `json:"Resource,omitempty"`
	NotResource string                       `json:"NotResource,omitempty"`
	Condition   map[string]map[string]string `json:"Condition,omitempty"`
}
