package releasenotes

import (
	"errors"
	"testing"
	"testing/fstest"
)

var existingTags = []string{"v0.2.3", "v0.3.0", "v0.3.1", "not-a-release", "v0.10", "v1.0"}

func notesFS(files map[string]string) fstest.MapFS {
	fsys := fstest.MapFS{}
	for name, text := range files {
		fsys[name] = &fstest.MapFile{Data: []byte(text)}
	}
	return fsys
}

func TestLatest(t *testing.T) {
	for _, tc := range []struct {
		tags []string
		want string
	}{
		{nil, ""},
		{[]string{"junk", "v1", "v1.2"}, ""},
		{existingTags, "v0.3.1"},
		{[]string{"v0.9.0", "v0.10.0", "v0.10.0-rc.1"}, "v0.10.0"},
		{[]string{"v1.0.0-rc.2", "v1.0.0-rc.10"}, "v1.0.0-rc.10"},
	} {
		if got := Latest(tc.tags); got != tc.want {
			t.Errorf("Latest(%q) = %q, want %q", tc.tags, got, tc.want)
		}
	}
}

func TestCheckAdded(t *testing.T) {
	fsys := notesFS(map[string]string{
		"release-notes/v0.4.0.md":       "# v0.4.0\n\n- Signed releases.\n",
		"release-notes/v0.3.2.md":       "notes\n",
		"release-notes/v0.3.1.md":       "notes\n",
		"release-notes/v0.3.0.md":       "notes\n",
		"release-notes/v1.0.0-rc.1.md":  "notes\n",
		"release-notes/v0.5.0.md":       "notes\n",
		"release-notes/v0.6.0.md":       " \n\t\n",
		"release-notes/v0.4.0.txt":      "notes\n",
		"release-notes/0.4.0.md":        "notes\n",
		"release-notes/v0.4.md":         "notes\n",
		"release-notes/v0.4.0-01.md":    "notes\n",
		"release-notes/sub/v0.4.0.md":   "notes\n",
		"docs/release-notes/v0.4.0.md":  "notes\n",
		"release-notes/v0.4.0+build.md": "notes\n",
	})
	for _, tc := range []struct {
		name    string
		added   []string
		want    string
		wantErr error
	}{
		{"no release", nil, "", nil},
		{"higher minor", []string{"release-notes/v0.4.0.md"}, "v0.4.0", nil},
		{"higher patch", []string{"release-notes/v0.3.2.md"}, "v0.3.2", nil},
		{"prerelease above the latest", []string{"release-notes/v1.0.0-rc.1.md"}, "v1.0.0-rc.1", nil},
		{"equal to the latest tag", []string{"release-notes/v0.3.1.md"}, "", ErrNotHigher},
		{"lower than the latest tag", []string{"release-notes/v0.3.0.md"}, "", ErrNotHigher},
		{"two files", []string{"release-notes/v0.4.0.md", "release-notes/v0.5.0.md"}, "", ErrSeveral},
		{"missing file", []string{"release-notes/v0.7.0.md"}, "", ErrMissing},
		{"empty notes", []string{"release-notes/v0.6.0.md"}, "", ErrEmpty},
		{"wrong extension", []string{"release-notes/v0.4.0.txt"}, "", ErrName},
		{"no v prefix", []string{"release-notes/0.4.0.md"}, "", ErrName},
		{"not a full version", []string{"release-notes/v0.4.md"}, "", ErrName},
		{"leading zero prerelease", []string{"release-notes/v0.4.0-01.md"}, "", ErrName},
		{"build metadata", []string{"release-notes/v0.4.0+build.md"}, "v0.4.0+build", nil},
		{"subdirectory", []string{"release-notes/sub/v0.4.0.md"}, "", ErrName},
		{"other directory", []string{"docs/release-notes/v0.4.0.md"}, "", ErrName},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := CheckAdded(fsys, tc.added, existingTags)
			if got != tc.want || !errors.Is(err, tc.wantErr) || (tc.wantErr == nil) != (err == nil) {
				t.Fatalf("CheckAdded(%q) = %q, %v; want %q, %v", tc.added, got, err, tc.want, tc.wantErr)
			}
		})
	}
}

func TestCheckAddedWithoutTags(t *testing.T) {
	fsys := notesFS(map[string]string{"release-notes/v0.0.1.md": "first\n"})
	if got, err := CheckAdded(fsys, []string{"release-notes/v0.0.1.md"}, nil); got != "v0.0.1" || err != nil {
		t.Fatalf("CheckAdded with no tags = %q, %v; want v0.0.1", got, err)
	}
}

func TestCurrent(t *testing.T) {
	tags := []string{"v0.3.1", "v0.4.0"}
	for _, tc := range []struct {
		name       string
		files      map[string]string
		want       string
		wantTagged bool
		wantErr    error
	}{
		{"no directory", map[string]string{"README.md": "x"}, "", false, nil},
		{"new release", map[string]string{"release-notes/v0.4.0.md": "a", "release-notes/v0.5.0.md": "b"}, "v0.5.0", false, nil},
		{"already tagged", map[string]string{"release-notes/v0.4.0.md": "a"}, "v0.4.0", true, nil},
		{"two untagged", map[string]string{"release-notes/v0.5.0.md": "a", "release-notes/v0.6.0.md": "b"}, "", false, ErrSeveral},
		{"untagged below a newer one", map[string]string{"release-notes/v0.3.5.md": "a", "release-notes/v0.4.0.md": "b"}, "", false, ErrNotHigher},
		{"untagged below the latest tag", map[string]string{"release-notes/v0.3.5.md": "a"}, "", false, ErrNotHigher},
		{"empty notes", map[string]string{"release-notes/v0.5.0.md": "\n"}, "", false, ErrEmpty},
		{"malformed name", map[string]string{"release-notes/v0.5.0.md": "a", "release-notes/notes.md": "b"}, "", false, ErrName},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tag, tagged, err := Current(notesFS(tc.files), tags)
			if tag != tc.want || tagged != tc.wantTagged || !errors.Is(err, tc.wantErr) || (tc.wantErr == nil) != (err == nil) {
				t.Fatalf("Current = %q, %v, %v; want %q, %v, %v", tag, tagged, err, tc.want, tc.wantTagged, tc.wantErr)
			}
		})
	}
}

func TestNotes(t *testing.T) {
	fsys := notesFS(map[string]string{"release-notes/v0.4.0.md": "notes\n", "release-notes/v0.5.0.md": ""})
	if p, err := Notes(fsys, "v0.4.0"); p != "release-notes/v0.4.0.md" || err != nil {
		t.Errorf("Notes(v0.4.0) = %q, %v", p, err)
	}
	for tag, want := range map[string]error{"v0.5.0": ErrEmpty, "v0.6.0": ErrMissing, "main": ErrName, "../x": ErrName} {
		if _, err := Notes(fsys, tag); !errors.Is(err, want) {
			t.Errorf("Notes(%q) error = %v, want %v", tag, err, want)
		}
	}
}
