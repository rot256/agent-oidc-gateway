package gwclient

import (
	"testing"
)

func TestAWSProcessLauncher(t *testing.T) {
	sel := AWSSelection{Target: "read@arn:aws:s3:::example/key=a"}
	want := "/usr/bin/env '/abs/work space/.gw/gens/G/bin/gw-aws-credentials' 'read@arn:aws:s3:::example/key=a'"
	got, err := awsProcessLine("/abs/work space/.gw/gens/G/bin/gw-aws-credentials", sel)
	if err != nil || got != want {
		t.Fatalf("got %q, %v, want %q", got, err, want)
	}
	sel.SourceIP = "2606:4700:4700::1111"
	got, err = awsProcessLine("/abs/work space/.gw/gens/G/bin/gw-aws-credentials", sel)
	if err != nil || got != want+" '2606:4700:4700::1111'" {
		t.Fatalf("got %q, %v", got, err)
	}
	for _, path := range []string{"relative/bin", "/a=b/bin", "/a'b/bin", "/a\nb/bin", "/a\tb/bin", "/a#b/bin", "/a;b/bin", "/a\\b/bin"} {
		if got, err := awsProcessLine(path, sel); err == nil || got != "" {
			t.Errorf("path %q yielded %q, %v", path, got, err)
		}
	}
}

func TestAWSConfigOnlyContainsGatewayProcess(t *testing.T) {
	if got := awsConfigContent(""); got != "[default]\n" {
		t.Fatalf("no selection config: %q", got)
	}
	process := "/usr/bin/env '/fixture/helper' 'team'"
	if got := awsConfigContent(process); got != "[default]\ncredential_process = "+process+"\n" {
		t.Fatalf("config: %q", got)
	}
}
