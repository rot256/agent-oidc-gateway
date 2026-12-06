package gitident

import "testing"

func TestValidName(t *testing.T) {
	for _, ok := range []string{"Agent", "Gateway Agent", "Zoë Müller", "A"} {
		if err := ValidName(ok); err != nil {
			t.Errorf("ValidName(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{"", " Agent", "Agent ", "\tAgent", "Agent\n", "A<B", "A>B", "A\x00B", "A\nB", "A\x7fB", "A\xffB", " Agent"} {
		if err := ValidName(bad); err != ErrName {
			t.Errorf("ValidName(%q) = %v, want ErrName", bad, err)
		}
	}
}

func TestValidEmail(t *testing.T) {
	for _, ok := range []string{"agent@example.com", "a+b@example.com", "x"} {
		if err := ValidEmail(ok); err != nil {
			t.Errorf("ValidEmail(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{"", "a b@example.com", " a@example.com", "a@example.com ", "a<b@example.com", "a@b>", "a\tb@example.com", "a\x00@b", "a\xff@b", "a b@c"} {
		if err := ValidEmail(bad); err != ErrEmail {
			t.Errorf("ValidEmail(%q) = %v, want ErrEmail", bad, err)
		}
	}
}

func TestValid(t *testing.T) {
	if err := Valid("Agent", "agent@example.com"); err != nil {
		t.Fatal(err)
	}
	if Valid("Agent ", "agent@example.com") == nil || Valid("Agent", "a b") == nil {
		t.Fatal("invalid identity accepted")
	}
}
