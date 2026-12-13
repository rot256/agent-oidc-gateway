// Package agentname generates the names the gateway gives enrolled agents.
//
// A name is an adjective and a noun from the embedded word lists, joined by
// a hyphen (for example "brisk-otter"). The lists hold plain lowercase ASCII
// words only, so every name is a valid enrollment slug and is safe in branch
// refs (agent/<name>/...), the {agent} rule placeholder, URLs and logs. The
// gateway's name store adds a numeric suffix ("brisk-otter-2") only when it
// cannot find an unused pair, and never hands out a name twice.
//
// The lists are reviewed by hand: no word is offensive, refers to a person's
// body or character in a negative way, names a git concept or a gateway role,
// sounds like another common word, or is within one edit of another word in
// either list. TestWordLists enforces the mechanical part of that review.
package agentname

import (
	"crypto/rand"
	_ "embed"
	"fmt"
	"io"
	"math/big"
	"strings"
)

//go:embed adjectives.txt
var adjectivesText string

//go:embed nouns.txt
var nounsText string

var (
	adjectives = strings.Fields(adjectivesText)
	nouns      = strings.Fields(nounsText)
)

// Pairs reports how many distinct adjective-noun names exist.
func Pairs() int { return len(adjectives) * len(nouns) }

// Random returns a uniformly chosen adjective-noun name.
func Random() (string, error) { return Pick(rand.Reader) }

// Pick returns the adjective-noun name chosen uniformly with randomness
// from r.
func Pick(r io.Reader) (string, error) {
	n, err := rand.Int(r, big.NewInt(int64(Pairs())))
	if err != nil {
		return "", fmt.Errorf("agentname: choose a name: %w", err)
	}
	i := int(n.Int64())
	return adjectives[i/len(nouns)] + "-" + nouns[i%len(nouns)], nil
}
