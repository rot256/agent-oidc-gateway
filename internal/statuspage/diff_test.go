package statuspage

import "testing"

func TestComputeIntentSideDiff(t *testing.T) {
	oldText := "Line 1: read acme/app\nLine 2: fix unit test\nLine 3: open PR"
	newText := "Line 1: read acme/app\nLine 2: fix unit and integration tests\nLine 3: open PR\nLine 4: check CI logs"
	cur, prop := computeIntentSideDiff(oldText, newText)
	if len(cur) != 3 {
		t.Fatalf("len(cur) = %d, want 3: %+v", len(cur), cur)
	}
	if cur[0].Kind != intentDiffContext || cur[1].Kind != intentDiffRemoved || cur[2].Kind != intentDiffContext {
		t.Fatalf("unexpected cur kinds: %+v", cur)
	}
	if len(prop) != 4 {
		t.Fatalf("len(prop) = %d, want 4: %+v", len(prop), prop)
	}
	if prop[0].Kind != intentDiffContext || prop[1].Kind != intentDiffAdded || prop[2].Kind != intentDiffContext || prop[3].Kind != intentDiffAdded {
		t.Fatalf("unexpected prop kinds: %+v", prop)
	}
	if cur[1].Prefix != "-" || prop[1].Prefix != "+" || cur[0].Prefix != " " || prop[0].Prefix != " " {
		t.Fatalf("unexpected prefixes: cur=%+v prop=%+v", cur, prop)
	}
}
