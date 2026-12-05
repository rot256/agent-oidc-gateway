package grants

import "testing"

func TestHetznerPermissionsAndTargets(t *testing.T) {
	cat := &Catalog{
		HetznerProjects: map[string][]string{
			"staging": {"env", "example.com/team"},
			"prod":    {"env"},
		},
	}

	valid := []struct {
		perm   string
		target string
		want   string
	}{
		{"hcloud:read", "staging", "hcloud:read staging"},
		{"hcloud:write", "staging", "hcloud:write staging"},
		{"hcloud:write", "staging[env=dev]", "hcloud:write staging[env=dev]"},
		{"hcloud:write", "staging[example.com/team=core-1]", "hcloud:write staging[example.com/team=core-1]"},
		{"hcloud:dangerous", "prod", "hcloud:dangerous prod"},
		{"hcloud:dangerous", "prod[env=dev]", "hcloud:dangerous prod[env=dev]"},
		{"hcloud:dns", "staging/example.com", "hcloud:dns staging/example.com"},
		{"hcloud:dns", "staging/EXAMPLE.COM/WWW", "hcloud:dns staging/example.com/www"},
		{"hcloud:dns", "staging/example.com/@", "hcloud:dns staging/example.com/@"},
		{"hcloud:dns", "staging/example.com/_acme-challenge.app", "hcloud:dns staging/example.com/_acme-challenge.app"},
		{"hetzner:storage:read", "staging", "hetzner:storage:read staging"},
		{"hetzner:storage:write", "staging", "hetzner:storage:write staging"},
		{"hetzner:storage:write", "staging[env=dev]", "hetzner:storage:write staging[env=dev]"},
		{"hetzner:storage:dangerous", "prod[env=dev]", "hetzner:storage:dangerous prod[env=dev]"},
	}
	for _, tc := range valid {
		p, err := ParsePair(tc.perm, tc.target, cat)
		if err != nil {
			t.Errorf("ParsePair(%q, %q) unexpected error: %v", tc.perm, tc.target, err)
			continue
		}
		if p.String() != tc.want {
			t.Errorf("ParsePair(%q, %q).String() = %q, want %q", tc.perm, tc.target, p.String(), tc.want)
		}
	}

	invalid := []struct {
		perm   string
		target string
	}{
		{"hcloud:read", ""},
		{"hcloud:read", "unknown-proj"},
		{"hcloud:read", "staging[env=dev]"},
		{"hcloud:write", "staging[]"},
		{"hcloud:write", "staging[env=]"},
		{"hcloud:write", "staging[=dev]"},
		{"hcloud:write", "staging[env=dev=extra]"},
		{"hcloud:write", "staging[hetzner.cloud/k=v]"},
		{"hcloud:write", "staging[env=*]"},
		{"hcloud:write", "staging[app=dev]"},
		{"hcloud:dangerous", "staging[ENV=dev]"},
		{"hetzner:storage:dangerous", "prod[example.com/team=dev]"},
		{"hcloud:write", "staging*"},
		{"hcloud:write", "staging[env=dev]extra"},
		{"hcloud:dangerous", "staging[bad key=v]"},
		{"hcloud:dns", "staging"},
		{"hcloud:dns", "staging/localhost"},
		{"hcloud:dns", "staging/example.com."},
		{"hcloud:dns", "staging/example.com/www."},
		{"hcloud:dns", "staging/example.com/*"},
		{"hcloud:dns", "staging/example.com/a/b"},
		{"hetzner:storage:read", "staging[env=dev]"},
		{"hetzner:storage:write", "staging[env=]"},
		{"hetzner:storage:unknown", "staging"},
		{"hcloud:unknown", "staging"},
	}
	for _, tc := range invalid {
		if p, err := ParsePair(tc.perm, tc.target, cat); err == nil {
			t.Errorf("ParsePair(%q, %q) unexpectedly succeeded: %+v", tc.perm, tc.target, p)
		}
	}
}

func TestHetznerCovers(t *testing.T) {
	readStaging, _ := ParsePair("hcloud:read", "staging", nil)
	writeStaging, _ := ParsePair("hcloud:write", "staging", nil)
	writeDev, _ := ParsePair("hcloud:write", "staging[env=dev]", nil)
	writeProd, _ := ParsePair("hcloud:write", "staging[env=prod]", nil)
	dangerStaging, _ := ParsePair("hcloud:dangerous", "staging", nil)
	dangerDev, _ := ParsePair("hcloud:dangerous", "staging[env=dev]", nil)

	if !Covers(writeStaging, readStaging) {
		t.Errorf("hcloud:write staging should cover hcloud:read staging")
	}
	if !Covers(writeStaging, writeDev) {
		t.Errorf("hcloud:write staging should cover hcloud:write staging[env=dev]")
	}
	if Covers(writeDev, writeStaging) {
		t.Errorf("labeled write must not cover project-wide write")
	}
	if Covers(writeDev, writeProd) {
		t.Errorf("staging[env=dev] must not cover staging[env=prod]")
	}
	if Covers(writeStaging, dangerStaging) {
		t.Errorf("hcloud:write must not cover hcloud:dangerous")
	}
	if !Covers(dangerStaging, dangerDev) {
		t.Errorf("hcloud:dangerous staging should cover hcloud:dangerous staging[env=dev]")
	}
	if Covers(dangerDev, dangerStaging) {
		t.Errorf("labeled dangerous must not cover project-wide dangerous")
	}

	dnsZone, _ := ParsePair("hcloud:dns", "staging/example.com", nil)
	dnsRec, _ := ParsePair("hcloud:dns", "staging/example.com/www", nil)
	dnsOtherZone, _ := ParsePair("hcloud:dns", "staging/other.example.net/www", nil)
	if !Covers(dnsZone, dnsRec) {
		t.Errorf("zone-wide hcloud:dns should cover record-level hcloud:dns")
	}
	if Covers(dnsRec, dnsZone) {
		t.Errorf("record-level hcloud:dns must not cover zone-wide hcloud:dns")
	}
	if Covers(dnsZone, dnsOtherZone) {
		t.Errorf("hcloud:dns for example.com must not cover other.example.net")
	}

	stRead, _ := ParsePair("hetzner:storage:read", "staging", nil)
	stWrite, _ := ParsePair("hetzner:storage:write", "staging", nil)
	stWriteDev, _ := ParsePair("hetzner:storage:write", "staging[env=dev]", nil)
	stDanger, _ := ParsePair("hetzner:storage:dangerous", "staging", nil)
	stDangerDev, _ := ParsePair("hetzner:storage:dangerous", "staging[env=dev]", nil)
	if !Covers(stWrite, stRead) || !Covers(stWrite, stWriteDev) {
		t.Errorf("hetzner:storage:write staging should cover read and labeled write")
	}
	if Covers(stWrite, stDanger) || !Covers(stDanger, stDangerDev) {
		t.Errorf("hetzner:storage:dangerous coverage mismatch")
	}
	if Covers(writeStaging, stRead) {
		t.Errorf("hcloud:write must not cover hetzner:storage:read")
	}
}
