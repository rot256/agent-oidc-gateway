package gwclient

import "testing"

func TestHCloudLocalCommand(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want bool
	}{
		{nil, true},
		{[]string{}, true},
		{[]string{"-h"}, true},
		{[]string{"--help"}, true},
		{[]string{"version"}, true},
		{[]string{"help"}, true},
		{[]string{"help", "server"}, true},
		{[]string{"completion", "bash"}, true},
		{[]string{"context", "list"}, true},
		{[]string{"config", "list"}, true},
		{[]string{"--quiet", "version"}, false},
		{[]string{"--version"}, false},
		{[]string{"-h", "server"}, false},
		{[]string{"--help", "server"}, false},
		{[]string{"--help=true"}, false},
		{[]string{"server", "list"}, false},
		{[]string{"server", "list", "--help"}, false},
		{[]string{"server", "ssh", "--help"}, false},
		{[]string{"server", "ssh", "--help", "--help=false", "10"}, false},
		{[]string{"server", "ssh", "10", "-h"}, false},
		{[]string{"server", "create", "--name", "-h", "--image", "debian-12", "--type", "cx23"}, false},
	} {
		if got := HCloudLocalCommand(tc.args); got != tc.want {
			t.Fatalf("HCloudLocalCommand(%q) = %v, want %v", tc.args, got, tc.want)
		}
	}
}
