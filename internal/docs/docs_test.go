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

func TestTopicWithCatalog_CredentialsAndErrors(t *testing.T) {
	cat := Catalog{
		Secrets: []SecretDoc{
			{
				Name:         "example-api",
				Destinations: []string{"https://api.example.com", "https://alt.example.com"},
				Description:  "Line one.\nLine two.\n",
			},
			{
				Name:         "plain-api",
				Destinations: []string{"https://plain.example.com"},
			},
		},
		Boxes: []BoxDoc{
			{
				Name:        "box1",
				Host:        "box1.example.internal:22",
				Accounts:    []string{"agent", "deploy"},
				Description: "Build machine.\nUse `make test`.",
			},
			{
				Name:     "box2",
				Host:     "box2.example.internal:22",
				Accounts: []string{"agent"},
			},
		},
		HetznerProjects: []HetznerProjectDoc{
			{
				Name:        "staging",
				Description: "Staging cloud project.",
			},
		},
	}

	idx, err := TopicWithCatalog("", cat)
	if err != nil {
		t.Fatalf("TopicWithCatalog index error: %v", err)
	}
	for _, want := range []string{"secret:example-api", "secret:plain-api", "box:box1", "box:box2", "hetzner:staging"} {
		if !strings.Contains(idx, want) {
			t.Errorf("index missing %q:\n%s", want, idx)
		}
	}

	secDoc, err := TopicWithCatalog("secret:example-api", cat)
	if err != nil {
		t.Fatalf("TopicWithCatalog secret:example-api error: %v", err)
	}
	for _, want := range []string{
		"example-api",
		"https://alt.example.com",
		"https://api.example.com",
		"token:use",
		"example-api@",
		"## Description",
		"Line one.\nLine two.",
	} {
		if !strings.Contains(secDoc, want) {
			t.Errorf("secret doc missing %q:\n%s", want, secDoc)
		}
	}

	plainSecDoc, err := TopicWithCatalog("secret:plain-api", cat)
	if err != nil {
		t.Fatalf("TopicWithCatalog secret:plain-api error: %v", err)
	}
	if strings.Contains(plainSecDoc, "## Description") {
		t.Errorf("undescribed secret should omit Description section:\n%s", plainSecDoc)
	}
	if !strings.Contains(plainSecDoc, "plain-api@https://plain.example.com") {
		t.Errorf("plain secret doc missing exact target:\n%s", plainSecDoc)
	}

	boxDoc, err := TopicWithCatalog("box:box1", cat)
	if err != nil {
		t.Fatalf("TopicWithCatalog box:box1 error: %v", err)
	}
	for _, want := range []string{
		"box1",
		"box1.example.internal:22",
		"agent",
		"deploy",
		"ssh:box1:<account>",
		"## Description",
		"Build machine.\nUse `make test`.",
	} {
		if !strings.Contains(boxDoc, want) {
			t.Errorf("box doc missing %q:\n%s", want, boxDoc)
		}
	}

	plainBoxDoc, err := TopicWithCatalog("box:box2", cat)
	if err != nil {
		t.Fatalf("TopicWithCatalog box:box2 error: %v", err)
	}
	if strings.Contains(plainBoxDoc, "## Description") {
		t.Errorf("undescribed box should omit Description section:\n%s", plainBoxDoc)
	}

	hzDoc, err := TopicWithCatalog("hetzner:staging", cat)
	if err != nil {
		t.Fatalf("TopicWithCatalog hetzner:staging error: %v", err)
	}
	for _, want := range []string{"staging", "/hcloud/staging/v1", "hcloud:read staging", "Staging cloud project."} {
		if !strings.Contains(hzDoc, want) {
			t.Errorf("hetzner doc missing %q:\n%s", want, hzDoc)
		}
	}

	for _, bad := range []string{"nonexistent", "secret:missing", "box:missing", "secret:", "box:"} {
		_, err := TopicWithCatalog(bad, cat)
		if err == nil {
			t.Errorf("TopicWithCatalog(%q) succeeded, want error", bad)
			continue
		}
		if !strings.Contains(err.Error(), "unknown docs topic") || !strings.Contains(err.Error(), "secret:example-api") || !strings.Contains(err.Error(), "box:box1") {
			t.Errorf("TopicWithCatalog(%q) error = %q, want clear unknown topic message with available topics", bad, err.Error())
		}
	}
}
