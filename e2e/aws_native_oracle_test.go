//go:build e2e

package e2e_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/decider"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	stsfake "github.com/rot256/agent-oidc-gateway/internal/testfixture/sts"
)

type awsFixtureTransport func(*http.Request) (*http.Response, error)

func (f awsFixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestAWSNativeOracle runs the actual AWS CLI, bx, HTTP/3 and Baxter. Only STS
// and the final provider round trip are simulated.
func TestAWSNativeOracle(t *testing.T) {
	cli := os.Getenv("GW_AWS_ORACLE")
	if cli == "" && os.Getenv("GW_REQUIRE_AWS_ORACLE") == "" {
		t.Skip("set GW_AWS_ORACLE to the provisioned AWS CLI")
	}
	if !filepath.IsAbs(cli) {
		t.Fatal("the AWS CLI path must be absolute")
	}
	root := t.TempDir()
	gw := buildRunGW(t, root)
	bin, work := filepath.Join(root, "bin"), filepath.Join(root, "work")
	for _, dir := range []string{bin, work} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(cli, filepath.Join(bin, "aws")); err != nil {
		t.Fatal(err)
	}
	t.Run("full", func(t *testing.T) { testAWSFull(t, t.TempDir(), bin, t.TempDir(), gw) })
	const (
		role    = "arn:aws:iam::123456789012:role/baxter"
		region  = "us-west-2"
		bucket  = "example-archives"
		object  = "/" + bucket + "/reports/latest"
		arn     = "arn:aws:s3:::" + bucket
		content = "data\x00from fixture\n"
	)
	ec2 := map[string]string{
		"DescribeAvailabilityZones": "<availabilityZoneInfo/>",
		"DescribeInstances":         "<reservationSet><item><instancesSet><item><instanceId>i-12345678</instanceId></item></instancesSet></item></reservationSet>",
		"DescribeRegions":           "<regionInfo/>",
		"DescribeSecurityGroups":    "<securityGroupInfo/>",
		"DescribeSubnets":           "<subnetSet/>",
		"DescribeVolumes":           "<volumeSet/>",
		"DescribeVpcs":              "<vpcSet/>",
	}
	var mu sync.Mutex
	var policies []string
	var servicePolicy string
	var calls, relays, parts, lookups atomic.Int32
	var uploaded atomic.Int64
	sts := stsfake.NewServer(t, time.Now, func(_ *http.Request, call stsfake.Call) bool {
		if call.Form.Get("Action") != "AssumeRole" || call.Form.Get("RoleArn") != role || !call.SignedBy("fixture-issuer", "") {
			t.Error("wrong role or STS operation")
		}
		mu.Lock()
		policies = append(policies, call.Form.Get("Policy"))
		mu.Unlock()
		return true
	})
	issued := func() int { mu.Lock(); defer mu.Unlock(); return len(policies) }
	provider := awsFixtureTransport(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		if r.Body != nil {
			defer r.Body.Close()
		}
		service, _, _ := strings.Cut(r.URL.Host, ".")
		if r.URL.Scheme != "https" || r.URL.Host != service+"."+region+".amazonaws.com" {
			t.Error("unexpected AWS endpoint")
		}
		signed := stsfake.Call{Authorization: r.Header.Get("Authorization"), SecurityToken: r.Header.Get("X-Amz-Security-Token")}
		found := false
		for i := 1; i <= issued(); i++ {
			key := stsfake.RoleCredentials(i)
			if signed.SignedBy(key.AccessKeyID, key.SessionToken) && strings.Contains(signed.Authorization, "/"+region+"/"+service+"/aws4_request") {
				found = true
				if service == "sqs" || service == "lambda" {
					mu.Lock()
					servicePolicy = policies[i-1]
					mu.Unlock()
				}
				break
			}
		}
		if !found {
			t.Error("AWS did not receive a request signed by the scoped role")
		}
		w := httptest.NewRecorder()
		w.Header().Set("Content-Type", "application/xml")
		switch {
		case service == "sqs" || service == "lambda":
			serviceResponse(t, w, r, service)
		case service == "sts" && r.Method == "POST" && r.URL.Path == "/":
			if err := r.ParseForm(); err != nil || r.PostForm.Get("Action") != "GetCallerIdentity" {
				t.Error("unexpected STS call")
			}
			fmt.Fprintf(w, `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>%s</Arn><UserId>fixture-user</UserId><Account>%s</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`, role, runOracleAccount)
		case service == "ec2" && r.Method == "POST" && r.URL.Path == "/":
			if err := r.ParseForm(); err != nil {
				t.Error(err)
			}
			action := r.PostForm.Get("Action")
			body, ok := ec2[action]
			if !ok || action == "DescribeInstances" && r.PostForm.Get("InstanceId.1") != "i-12345678" {
				t.Error("unexpected EC2 call")
				w.WriteHeader(http.StatusBadRequest)
				break
			}
			fmt.Fprintf(w, `<%[1]sResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">%[2]s</%[1]sResponse>`, action, body)
		case service == "s3" && r.URL.Path == "/" && r.Method == "GET":
			io.WriteString(w, `<ListAllMyBucketsResult><Buckets><Bucket><Name>example-archives</Name><CreationDate>2026-01-03T08:00:00Z</CreationDate></Bucket></Buckets></ListAllMyBucketsResult>`)
		case service == "s3" && r.URL.Path == "/"+bucket && r.Method == "GET" && r.URL.Query().Has("location"):
			io.WriteString(w, `<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/">us-west-2</LocationConstraint>`)
		case service == "s3" && r.URL.Path == object+"-old" && r.Method == "DELETE":
			w.WriteHeader(http.StatusNoContent)
		case service == "s3" && r.URL.Path == object+"-parts":
			query := r.URL.Query()
			switch {
			case r.Method == "POST" && query.Has("uploads"):
				io.WriteString(w, `<InitiateMultipartUploadResult><Bucket>example-archives</Bucket><Key>reports/latest-parts</Key><UploadId>fixture-parts</UploadId></InitiateMultipartUploadResult>`)
			case r.Method == "PUT" && query.Get("uploadId") == "fixture-parts" && query.Has("partNumber"):
				n, err := io.Copy(io.Discard, r.Body)
				if err != nil || n != r.ContentLength {
					t.Error("wrong part length")
				}
				uploaded.Add(n)
				parts.Add(1)
				w.Header().Set("ETag", `"part"`)
			case r.Method == "POST" && query.Get("uploadId") == "fixture-parts":
				if r.Header.Get("X-Amz-Mp-Object-Size") != strconv.Itoa(9<<20) {
					t.Error("wrong completed object size")
				}
				io.Copy(io.Discard, r.Body)
				io.WriteString(w, `<CompleteMultipartUploadResult><Bucket>example-archives</Bucket><Key>reports/latest-parts</Key><ETag>"complete"</ETag></CompleteMultipartUploadResult>`)
			case r.Method == "DELETE" && query.Get("uploadId") == "abandoned":
				w.WriteHeader(http.StatusNoContent)
			default:
				t.Errorf("unexpected multipart %s", r.Method)
				w.WriteHeader(400)
			}
		case service == "s3" && r.URL.Path == "/"+bucket && r.Method == "GET":
			if r.URL.Query().Get("list-type") != "2" {
				t.Error("missing S3 list type")
			}
			io.WriteString(w, `<ListBucketResult><Name>example-archives</Name><Contents><Key>reports/latest</Key><LastModified>2026-01-03T08:00:00Z</LastModified><Size>18</Size></Contents><IsTruncated>false</IsTruncated></ListBucketResult>`)
		case service == "s3" && (r.URL.Path == object || r.URL.Path == "/"+bucket+"/task/a" || r.URL.Path == "/"+bucket+"/task/b") && (r.Method == "HEAD" || r.Method == "GET"):
			w.Header().Set("Content-Length", strconv.Itoa(len(content)))
			w.Header().Set("Last-Modified", "Tue, 15 Dec 2026 10:00:00 GMT")
			w.Header().Set("ETag", `"example"`)
			if r.Method == "GET" {
				io.WriteString(w, content)
			}
		case service == "s3" && r.URL.Path == object && r.Method == "PUT":
			data, err := io.ReadAll(r.Body)
			if err != nil || string(data) != content {
				t.Error("upload bytes changed")
			}
			w.Header().Set("ETag", `"new"`)
		default:
			t.Errorf("unexpected call to %s %s %s", service, r.Method, r.URL.Path)
			w.WriteHeader(400)
		}
		return w.Result(), nil
	})
	const intent = "Read objects task/a and task/b from example-archives in us-west-2."
	var decisions atomic.Int32
	jev := newToolDecider(t, func(state decider.Input) bool {
		decisions.Add(1)
		req := state.Request
		if state.Intent != intent || req.Permission != "aws:s3:GetObject" || req.AWSRegion != region || req.Target != runOracleAccount || req.AgentID == "" {
			t.Errorf("wrong AWS intent or target: %+v", state)
		}
		return req.AWSResource == arn+"/task/a" || req.AWSResource == arn+"/task/b"
	})
	f := newBearerFixtureWithOptions(t, time.Hour, func(cfg *config.Config) {
		cfg.AWS = aws.Config{RoleARN: role, Region: region, STSEndpointURL: sts.URL, AccessKeyID: "fixture-issuer", SecretAccessKey: secret.New("fixture-issuer-secret")}
		cfg.CredentialGroups["native"] = []string{
			"aws:sts:GetCallerIdentity " + region,
			"aws:s3:ListBucket " + region + "@" + arn,
			"aws:s3:ListAllMyBuckets " + region, "aws:s3:GetBucketLocation " + region + "@" + arn,
			"aws:s3:PutObject " + region + "@" + arn + "/reports/latest-parts",
			"aws:s3:AbortMultipartUpload " + region + "@" + arn + "/reports/latest-parts",
			"aws:s3:DeleteObject " + region + "@" + arn + "/reports/latest-old",
			"aws:s3:GetObject " + region + "@" + arn + "/reports/*",
			"aws:s3:PutObject " + region + "@" + arn + "/reports/latest",
		}
		for action := range ec2 {
			cfg.CredentialGroups["native"] = append(cfg.CredentialGroups["native"], "aws:ec2:"+action+" "+region)
		}
		cfg.CredentialGroups["native"] = append(cfg.CredentialGroups["native"], serviceRules(region)...)
		cfg.Access["native"] = &config.AccessEntry{None: true}
		cfg.CredentialGroups["manual"] = []string{"aws:ec2:DescribeInstances us-east-1"}
		cfg.Access["manual"] = &config.AccessEntry{Principals: []string{"user:approver"}}
		cfg.CredentialGroups["reports"] = []string{"aws:s3:GetObject " + region + "@" + arn + "/task/*"}
		cfg.Deciders = map[string]config.DeciderConfig{"fixture": {Kind: config.DeciderKindJev, Endpoint: jev.URL + "/v1/systemone", Model: "jev-latest", APIKey: secret.New("fixture")}}
		cfg.Access["reports"] = &config.AccessEntry{Auto: true, Decider: "fixture"}
	}, []credservice.ManagerOption{credservice.WithAWSProxyTransport(provider), credservice.WithDeciderHTTPClient(jev.Client())}, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/gw/v1/capabilities" {
				lookups.Add(1)
			}
			if strings.HasPrefix(r.URL.Path, aws.ProxyRoute) {
				relays.Add(1)
				if r.ProtoMajor != 3 || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.Header.Get("Authorization") != "" || r.Header.Get("X-Amz-Security-Token") != "" {
					t.Error("AWS forwarding must identify the agent by HTTP/3 mTLS only")
				}
			}
			next.ServeHTTP(w, r)
		})
	})
	env := append(runTestEnv(root, f.gateway), "PATH="+bin+":/usr/bin:/bin", "AWS_REGION="+region, "AWS_DEFAULT_REGION="+region,
		"AWS_MAX_ATTEMPTS=1", "AWS_PAGER=", "AWS_CLI_AUTO_PROMPT=off", "AWS_ENDPOINT_URL_STS=https://127.0.0.1:1",
		"AWS_ACCESS_KEY_ID=ambient", "AWS_SECRET_ACCESS_KEY=ambient", "AWS_SESSION_TOKEN=ambient")
	run := func(args ...string) commandResult {
		t.Helper()
		return runCommand(t, work, env, gw, append([]string{"aws"}, args...)...)
	}
	requireOracleVersion(t, "aws", run("--version"))
	if got := runCommand(t, work, append(slices.Clone(env), "BX_CLIENT_TOKEN="+enrolled.Token), gw, "init"); got.code != 0 {
		t.Fatal("init:", got.err)
	}
	if err := os.WriteFile(filepath.Join(work, "upload"), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	const size = 9 << 20
	large, err := os.Create(filepath.Join(work, "large"))
	if err != nil {
		t.Fatal(err)
	}
	if err := large.Truncate(size); err != nil {
		t.Fatal(err)
	}
	if err := large.Close(); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ name, args, want string }{
		{"identity", "sts get-caller-identity --query Account --output text", runOracleAccount},
		{"instances", "ec2 describe-instances --instance-ids i-12345678", "i-12345678"},
		{"zones", "ec2 describe-availability-zones --zone-names us-west-2a", "AvailabilityZones"},
		{"regions", "ec2 describe-regions --all-regions", "Regions"},
		{"groups", "ec2 describe-security-groups --group-ids sg-12345678", "SecurityGroups"},
		{"subnets", "ec2 describe-subnets --subnet-ids subnet-12345678", "Subnets"},
		{"volumes", "ec2 describe-volumes --volume-ids vol-12345678", "Volumes"},
		{"vpcs", "ec2 describe-vpcs --filters Name=is-default,Values=true", "Vpcs"},
		{"buckets", "s3api list-buckets", bucket},
		{"location", "s3api get-bucket-location --bucket " + bucket, region},
		{"list", "s3api list-objects-v2 --bucket " + bucket, "reports/latest"},
		{"download", "s3 cp s3:/" + object + " download --only-show-errors", ""},
		{"upload", "s3 cp upload s3:/" + object + " --only-show-errors", ""},
		{"multipart", "s3 cp large s3:/" + object + "-parts --only-show-errors", ""},
		{"abort", "s3api abort-multipart-upload --bucket " + bucket + " --key reports/latest-parts --upload-id abandoned", ""},
		{"remove", "s3 rm s3:/" + object + "-old --only-show-errors", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			before := issued()
			got := run(strings.Fields(test.args)...)
			if got.code != 0 || !strings.Contains(got.out, test.want) {
				t.Fatalf("aws %s exited %d: %s", test.name, got.code, got.err)
			}
			if test.name == "multipart" && (parts.Load() < 2 || uploaded.Load() != size) {
				t.Fatalf("received %d parts with %d bytes", parts.Load(), uploaded.Load())
			}
			if test.name == "download" {
				data, err := os.ReadFile(filepath.Join(work, "download"))
				if err != nil || string(data) != content {
					t.Error("download bytes changed")
				}
			}
			if issued() != before+1 {
				t.Errorf("want one new role session, got %d", issued()-before)
			}
		})
	}
	t.Run("services", func(t *testing.T) {
		runServiceExamples(t, work, run, func() string { mu.Lock(); defer mu.Unlock(); s := servicePolicy; servicePolicy = ""; return s })
	})
	t.Run("symlink", func(t *testing.T) {
		wrapper := filepath.Join(root, "wrappers")
		if err := os.Mkdir(wrapper, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(gw, filepath.Join(wrapper, "aws")); err != nil {
			t.Fatal(err)
		}
		pathEnv := append(slices.Clone(env), "PATH="+wrapper+":"+bin+":/usr/bin:/bin")
		for _, test := range []struct{ cmd, want string }{
			{"aws sts get-caller-identity --query Account --output text", runOracleAccount},
			{"aws s3 ls", bucket},
			{"aws s3 ls s3://example-archives/reports/", "latest"},
		} {
			before := relays.Load()
			got := runCommand(t, work, pathEnv, "/bin/sh", "-c", test.cmd)
			if got.code != 0 || !strings.Contains(got.out, test.want) || relays.Load() != before+1 {
				t.Fatalf("%s via PATH: %d %q %q", test.cmd, got.code, got.out, got.err)
			}
		}
	})
	t.Run("run", func(t *testing.T) {
		got := runCommand(t, work, env, gw, "run", "aws", "sts", "get-caller-identity", "--query", "Account", "--output", "text")
		requireCommandResult(t, got, commandResult{out: runOracleAccount + "\n"})
	})
	t.Run("boto3", func(t *testing.T) {
		python := os.Getenv("GW_AWS_PYTHON_ORACLE")
		if python == "" && os.Getenv("GW_REQUIRE_AWS_ORACLE") == "" {
			t.Skip("set GW_AWS_PYTHON_ORACLE")
		}
		if !filepath.IsAbs(python) {
			t.Fatal("set an absolute GW_AWS_PYTHON_ORACLE")
		}
		const program = `import boto3
from botocore.exceptions import ClientError
print(boto3.client("sts").get_caller_identity()["Account"])
assert boto3.client("sqs").get_queue_url(QueueName="jobs")["QueueUrl"]=="https://sqs.us-west-2.amazonaws.com/123456789012/jobs"
function=boto3.client("lambda").get_function(FunctionName="worker")
assert function["Configuration"]["FunctionName"]=="worker"
assert "Environment" not in function["Configuration"] and "Location" not in function["Code"]
s3=boto3.client("s3")
assert s3.get_object(Bucket="example-archives",Key="reports/latest")["Body"].read()==b"data\x00from fixture\n"
try:
    s3.delete_object(Bucket="example-archives",Key="reports/latest")
except ClientError as error:
    assert error.response["ResponseMetadata"]["HTTPStatusCode"] == 403
else:
    raise AssertionError("unexpected delete")
`
		before := calls.Load()
		got := runCommand(t, work, env, gw, "run", python, "-c", program)
		requireCommandResult(t, got, commandResult{out: runOracleAccount + "\n"})
		if calls.Load() != before+4 {
			t.Fatal("SDK calls did not follow the expected policy")
		}
	})
	t.Run("denied", func(t *testing.T) {
		before, upstream := issued(), calls.Load()
		for _, test := range []struct{ args, want string }{
			{"s3 rm s3:/" + object, "Baxter denied"},
			{"s3api head-object --bucket " + bucket + " --key private/file", "Baxter denied"},
			{"sts get-caller-identity --region eu-west-1", "Baxter denied"},
			{"sts get-session-token", "Unsupported AWS operation"},
			{"sqs purge-queue --queue-url " + fixtureQueueURL + "-other", "Baxter denied"},
			{"lambda invoke --function-name worker output-denied.bin", "Baxter denied"},
			{"lambda update-function-configuration --function-name worker --role " + fixtureRole + "-other", "Baxter denied"},
			{"lambda create-event-source-mapping --function-name other --event-source-arn " + fixtureQueue, "Baxter denied"},
			{"ec2 describe-instances --region us-east-1", "bx add 'aws:ec2:DescribeInstances=us-east-1'"},
		} {
			if got := run(strings.Fields(test.args)...); got.code == 0 || !strings.Contains(got.err, test.want) {
				t.Errorf("aws %s exited %d, want %q in stderr, got %q", test.args, got.code, test.want, got.err)
			}
		}
		if calls.Load() != upstream || issued() != before {
			t.Error("denied AWS calls reached STS or a provider")
		}
	})
	if lookups.Load() != 0 {
		t.Fatal("AWS relay consulted capabilities before use")
	}
	t.Run("intent", func(t *testing.T) {
		f.approveAdd(t, runCommand(t, work, env, gw, "intent", intent))
		if got := runCommand(t, work, env, gw, "wait"); got.code != 0 {
			t.Fatal("intent approval:", got.err)
		}
		// The intent command checks whether auto rules apply before submitting.
		expectedLookups := lookups.Load()
		before, upstream := issued(), calls.Load()
		if got := run("--version"); got.code != 0 || decisions.Load() != 0 || issued() != before {
			t.Fatal("local version check requested access")
		}
		// A new object under the same prefix needs its own decision and role.
		for _, step := range []struct {
			key                        string
			allow                      bool
			decisions, sessions, calls int
		}{
			{"a", true, 1, 1, 1},
			{"a", true, 1, 1, 2},
			{"b", true, 2, 2, 3},
			{"c", false, 3, 2, 3},
			{"a", true, 3, 2, 4},
		} {
			got := run("s3api", "head-object", "--bucket", bucket, "--key", "task/"+step.key)
			if (got.code == 0) != step.allow || int(decisions.Load()) != step.decisions || issued()-before != step.sessions || int(calls.Load()-upstream) != step.calls {
				t.Fatalf("step %+v: exit %d, decisions %d, role sessions %d, requests %d: %s", step, got.code, decisions.Load(), issued()-before, calls.Load()-upstream, got.err)
			}
		}
		if lookups.Load() != expectedLookups {
			t.Fatal("AWS relay queried capabilities under the intent")
		}
		mu.Lock()
		defer mu.Unlock()
		for i, key := range []string{"a", "b"} {
			var doc struct {
				Statement []struct{ Effect, NotResource string }
			}
			if err := json.Unmarshal([]byte(policies[before+i]), &doc); err != nil {
				t.Fatal(err)
			}
			found := false
			for _, s := range doc.Statement {
				if s.Effect == "Deny" && s.NotResource == arn+"/task/"+key {
					found = true
				}
			}
			if !found {
				t.Fatalf("role session did not restrict access to task/%s", key)
			}
		}
	})
	if relays.Load() == 0 {
		t.Fatal("no real CLI request reached Baxter")
	}
	mu.Lock()
	defer mu.Unlock()
	for _, p := range policies {
		var doc struct {
			Statement []struct {
				Effect, Action, NotResource string
				NotAction                   []string
			}
		}
		if err := json.Unmarshal([]byte(p), &doc); err != nil || len(doc.Statement) < 4 {
			t.Error("invalid AWS scope policy")
			continue
		}
		var allowed []string
		var except []string
		for _, s := range doc.Statement {
			if s.Effect == "Allow" {
				allowed = append(allowed, s.Action)
			}
			if s.Effect == "Deny" && len(s.NotAction) > 0 {
				except = s.NotAction
			}
		}
		if len(allowed) == 0 || !slices.Equal(allowed, except) || !strings.Contains(p, region) {
			t.Error("AWS role session not limited to the approved action and region")
		}
	}
}

func testAWSFull(t *testing.T, root, bin, work, gw string) {
	const full = "arn:aws:iam::123456789012:role/full"
	const scoped = "arn:aws:iam::123456789012:role/narrow"
	var fullSessions, narrowSessions, decisions, calls atomic.Int32
	sts := stsfake.NewServer(t, time.Now, func(_ *http.Request, c stsfake.Call) bool {
		switch c.Form.Get("RoleArn") {
		case full:
			fullSessions.Add(1)
			if !strings.Contains(c.Form.Get("Policy"), "aws:CurrentTime") {
				t.Error("missing session expiry")
			}
		case scoped:
			narrowSessions.Add(1)
		default:
			t.Error("unexpected role")
		}
		return true
	})
	provider := awsFixtureTransport(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		w := httptest.NewRecorder()
		signing, body := "", ""
		switch r.URL.Host {
		case "dynamodb.us-west-2.amazonaws.com":
			signing = "/us-west-2/dynamodb/"
			if r.Header.Get("X-Amz-Target") != "DynamoDB_20120810.ListTables" {
				t.Error("wrong DynamoDB operation")
			}
			body = `{"TableNames":["test"]}`
		case "iam.amazonaws.com":
			signing = "/us-east-1/iam/"
			if r.FormValue("Action") != "ListRoles" {
				t.Error("wrong IAM operation")
			}
			body = "<ListRolesResponse><ListRolesResult><Roles/></ListRolesResult></ListRolesResponse>"
		case "streams.dynamodb.us-west-2.amazonaws.com":
			signing = "/us-west-2/dynamodb/"
			if r.URL.Path != "/" {
				t.Error("local route escaped to AWS")
			}
			body = `{"Streams":[]}`
		case "sqs.us-west-2.amazonaws.com":
			signing = "/us-west-2/sqs/"
			body = `{"QueueUrls":[]}`
		default:
			t.Errorf("unexpected endpoint %s", r.URL.Host)
		}
		if !strings.Contains(r.Header.Get("Authorization"), signing) {
			t.Error("wrong signing scope")
		}
		_, _ = io.WriteString(w, body)
		return w.Result(), nil
	})
	jev := newToolDecider(t, func(state decider.Input) bool {
		decisions.Add(1)
		return state.Request.Permission == aws.PermFull && state.Request.Target == full && state.Request.Operation == "POST dynamodb.us-west-2.amazonaws.com"
	})
	f := newBearerFixtureWithOptions(t, time.Hour, func(cfg *config.Config) {
		cfg.AWS = aws.Config{RoleARN: scoped, FullRoleARN: full, Region: "us-west-2", STSEndpointURL: sts.URL, AccessKeyID: "fixture-issuer", SecretAccessKey: secret.New("fixture-issuer-secret")}
		cfg.CredentialGroups["reports"] = []string{aws.PermFull}
		cfg.Deciders = map[string]config.DeciderConfig{"fixture": {Kind: config.DeciderKindJev, Endpoint: jev.URL + "/v1/systemone", Model: "jev-latest", APIKey: secret.New("fixture")}}
		cfg.Access["reports"] = &config.AccessEntry{Auto: true, Decider: "fixture"}
		cfg.CredentialGroups["native"] = []string{"aws:sqs:ListQueues us-west-2"}
		cfg.Access["native"] = &config.AccessEntry{None: true}
	}, []credservice.ManagerOption{credservice.WithAWSProxyTransport(provider), credservice.WithDeciderHTTPClient(jev.Client())}, func(next http.Handler) http.Handler { return next })
	env := append(runTestEnv(root, f.gateway), "PATH="+bin+":/usr/bin:/bin", "AWS_DEFAULT_REGION=us-west-2", "AWS_REGION=us-west-2", "AWS_MAX_ATTEMPTS=1", "AWS_PAGER=")
	if got := runCommand(t, work, append(slices.Clone(env), "BX_CLIENT_TOKEN="+enrolled.Token), gw, "init"); got.code != 0 {
		t.Fatal(got.err)
	}
	run := func(args ...string) commandResult { return runCommand(t, work, env, gw, args...) }
	if got := run("aws", "dynamodb", "list-tables"); got.code == 0 || fullSessions.Load() != 0 || calls.Load() != 0 {
		t.Fatal("unapproved access")
	}
	f.approveAdd(t, run("intent", "Use the full AWS role for account-wide maintenance."))
	if got := run("wait"); got.code != 0 {
		t.Fatal(got.err)
	}
	for _, args := range []string{"dynamodb list-tables", "iam list-roles", "dynamodbstreams list-streams", "sqs list-queues"} {
		if got := run(strings.Fields("aws " + args)...); got.code != 0 {
			t.Fatalf("%s: %s", args, got.err)
		}
	}
	if calls.Load() != 4 || decisions.Load() != 1 || fullSessions.Load() != 1 || narrowSessions.Load() != 1 {
		t.Fatalf("calls=%d decisions=%d full=%d scoped=%d", calls.Load(), decisions.Load(), fullSessions.Load(), narrowSessions.Load())
	}
}
