package docs

import (
	"strings"
	"testing"
)

func TestEmbeddedDocs_NoMentionOfStatusPage(t *testing.T) {
	forbidden := []string{
		"status page",
		"status_page",
		"status.gateway",
		"8444",
		"/revoke",
		"/unlock",
	}

	check := func(name, content string) {
		if strings.TrimSpace(content) == "" {
			t.Errorf("%s is empty", name)
		}
		lower := strings.ToLower(content)
		for _, term := range forbidden {
			if strings.Contains(lower, term) {
				t.Errorf("%s must not mention %q (§10b)", name, term)
			}
		}
	}

	check("instructions", Instructions())
	for _, topic := range Topics {
		body, err := Topic(topic)
		if err != nil {
			t.Errorf("Topic(%q) error: %v", topic, err)
			continue
		}
		check("topic:"+topic, body)
	}
	if _, err := Topic("nonexistent"); err == nil {
		t.Errorf("expected error for unknown topic")
	}
}
