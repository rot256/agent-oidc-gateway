package main

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

// capsSummary is the JSON form of plain `gw caps`: the capabilities the
// agent's client sees, the agent's access grouped by capability, the live
// grants requested pair by pair, and the standing access rules.
type capsSummary struct {
	Name             string                           `json:"name"`
	Client           string                           `json:"client"`
	Capabilities     []gwclient.CapabilityDescription `json:"capabilities"`
	CapabilityAccess []gwclient.CapabilityAccess      `json:"capability_access"`
	LiveGrants       []gwclient.RequestPairResult     `json:"live_grants"`
	Standing         []gwclient.RuleSummary           `json:"standing"`
}

// summarizeCapabilities keeps what plain `gw caps` shows.
func summarizeCapabilities(caps gwclient.CapabilitiesResponse) capsSummary {
	summaryCaps := make([]gwclient.CapabilityDescription, len(caps.Capabilities))
	for i, c := range caps.Capabilities {
		c.AvailabilityUnverified = false
		summaryCaps[i] = c
	}
	out := capsSummary{
		Name: caps.Name, Client: caps.Client,
		Capabilities:     summaryCaps,
		CapabilityAccess: caps.CapabilityAccess,
		LiveGrants:       individualGrants(caps.LiveGrants, caps.CapabilityAccess),
		Standing:         caps.Standing,
	}
	if out.CapabilityAccess == nil {
		out.CapabilityAccess = []gwclient.CapabilityAccess{}
	}
	if out.Standing == nil {
		out.Standing = []gwclient.RuleSummary{}
	}
	return out
}

// individualGrants returns live grants not represented in access.
func individualGrants(grants []gwclient.RequestPairResult, access []gwclient.CapabilityAccess) []gwclient.RequestPairResult {
	represented := make(map[string]struct{})
	for _, a := range access {
		for _, p := range a.Pairs {
			if p.GrantID != "" {
				represented[p.GrantID] = struct{}{}
			}
		}
	}
	out := []gwclient.RequestPairResult{}
	for _, g := range grants {
		if g.GrantID != "" {
			if _, ok := represented[g.GrantID]; ok {
				continue
			}
		} else if g.Capability != nil {
			continue
		}
		out = append(out, g)
	}
	return out
}

// formatCapabilityName is "<name>=<target-format>", or the name alone for
// a capability that takes no target: the form gw add takes.
func formatCapabilityName(name, target string) string {
	if target == "" {
		return gwclient.SanitizeDisplayText(name)
	}
	return gwclient.SanitizeDisplayText(name) + "=" + gwclient.EscapeDisplayName(target)
}

// printCapabilityList lists the capabilities the agent can request.
func printCapabilityList(w io.Writer, caps []gwclient.CapabilityDescription, withPairs bool) {
	if len(caps) == 0 {
		if withPairs {
			fmt.Fprintln(w, "capabilities: none available")
		} else {
			fmt.Fprintln(w, "capabilities: none available; run \"gw caps --full\" to see every permission you can request")
		}
		return
	}
	fmt.Fprintln(w, "capabilities:")
	for _, c := range caps {
		line := formatCapabilityName(c.Name, c.TargetFormat)
		if c.Description != "" {
			line += " - " + gwclient.SanitizeDisplayText(c.Description)
		}
		if withPairs && c.AvailabilityUnverified {
			line += " (availability not verified)"
		}
		fmt.Fprintf(w, "  %s\n", line)
		if withPairs {
			for _, p := range c.Pairs {
				fmt.Fprintf(w, "    %s\n", gwclient.EscapeDisplayName(p))
			}
		}
	}
}

// formatCapabilityAccess is one grouped line: name, target and terms, e.g.
// "repo-dev acme/app (until 2026-12-14T12:00:00Z)" or "(partial, ...)".
func formatCapabilityAccess(a gwclient.CapabilityAccess) string {
	line := gwclient.SanitizeDisplayText(a.Name)
	if a.Target != "" {
		line += " " + gwclient.EscapeDisplayName(a.Target)
	}
	var terms []string
	if a.Partial {
		terms = append(terms, "partial")
	}
	switch {
	case a.ExpiresAt != nil && !a.ExpiresAt.IsZero():
		terms = append(terms, "until "+a.ExpiresAt.UTC().Format(time.RFC3339))
	case a.Standing:
		terms = append(terms, "standing")
	case !a.Partial || hasLivePair(a):
		terms = append(terms, "no expiry")
	}
	return line + " (" + strings.Join(terms, ", ") + ")"
}

func hasLivePair(a gwclient.CapabilityAccess) bool {
	for _, p := range a.Pairs {
		if p.Live {
			return true
		}
	}
	return false
}

// printAccess lists the agent's access: one line per capability set, then
// each grant requested pair by pair. With full, every pair of a capability
// set follows its line, marked live or ended.
func printAccess(w io.Writer, caps gwclient.CapabilitiesResponse, full bool) {
	individual := individualGrants(caps.LiveGrants, caps.CapabilityAccess)
	if len(caps.CapabilityAccess) == 0 && len(individual) == 0 {
		if len(caps.Standing) > 0 {
			fmt.Fprintln(w, "live_grants: none")
		} else {
			fmt.Fprintln(w, "access: none")
		}
		return
	}
	fmt.Fprintln(w, "access:")
	for _, a := range caps.CapabilityAccess {
		fmt.Fprintf(w, "  %s\n", formatCapabilityAccess(a))
		if !full {
			continue
		}
		for _, p := range a.Pairs {
			state := "ended"
			switch {
			case p.Standing:
				state = "standing"
			case p.Live:
				state = "live"
			}
			parts := []string{state, gwclient.SanitizeDisplayText(p.Permission)}
			if p.Target != "" {
				parts = append(parts, gwclient.EscapeDisplayName(p.Target))
			}
			if p.GrantID != "" {
				parts = append(parts, gwclient.SanitizeDisplayText(p.GrantID))
			}
			fmt.Fprintf(w, "    %s\n", strings.Join(parts, " "))
		}
	}
	for _, g := range individual {
		fmt.Fprintf(w, "  %s\n", formatLiveGrantLine(g))
	}
}

// printCapabilitySummary is plain `gw caps`: the capabilities the agent
// can request, its access, and its standing access rules.
func printCapabilitySummary(w io.Writer, caps gwclient.CapabilitiesResponse) {
	fmt.Fprintf(w, "name: %s\n", gwclient.SanitizeDisplayText(caps.Name))
	fmt.Fprintf(w, "client: %s\n", gwclient.SanitizeDisplayText(caps.Client))
	printCapabilityList(w, caps.Capabilities, false)
	printAccess(w, caps, false)
	printRuleSummaries(w, "standing", caps.Standing)
}
