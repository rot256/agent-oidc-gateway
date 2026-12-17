//go:build e2e

package e2e_test

import (
	"archive/zip"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	fixtureQueueURL  = "https://sqs.us-west-2.amazonaws.com/123456789012/jobs"
	fixtureQueue     = "arn:aws:sqs:us-west-2:123456789012:jobs"
	fixtureFunction  = "arn:aws:lambda:us-west-2:123456789012:function:worker"
	fixtureMappingID = "abcdefff-1234-5678-abcd-000000000001"
	fixtureMapping   = "arn:aws:lambda:us-west-2:123456789012:event-source-mapping:" + fixtureMappingID
	fixtureRole      = "arn:aws:iam::123456789012:role/service-role/worker"
)

// Keep the CLI inputs and expected IAM scopes independent of the model generator.
type serviceExample struct{ args, action, resource string }

func serviceExamples() []serviceExample {
	const queue = " --queue-url " + fixtureQueueURL
	const worker = " --function-name worker"
	const mapping = " --uuid " + fixtureMappingID
	return []serviceExample{
		{"sqs list-queues --queue-name-prefix job", "sqs:ListQueues", ""},
		{"sqs create-queue --queue-name jobs --tags team=ops", "sqs:CreateQueue", fixtureQueue},
		{"sqs get-queue-url --queue-name jobs", "sqs:GetQueueUrl", fixtureQueue},
		{"sqs get-queue-attributes" + queue + " --attribute-names All", "sqs:GetQueueAttributes", fixtureQueue},
		{"sqs set-queue-attributes" + queue + " --attributes VisibilityTimeout=15", "sqs:SetQueueAttributes", fixtureQueue},
		{"sqs list-dead-letter-source-queues" + queue, "sqs:ListDeadLetterSourceQueues", fixtureQueue},
		{"sqs list-queue-tags" + queue, "sqs:ListQueueTags", fixtureQueue},
		{"sqs tag-queue" + queue + " --tags team=ops", "sqs:TagQueue", fixtureQueue},
		{"sqs untag-queue" + queue + " --tag-keys team", "sqs:UntagQueue", fixtureQueue},
		{"sqs add-permission" + queue + " --label readers --aws-account-ids 111122223333 --actions ReceiveMessage", "sqs:AddPermission", fixtureQueue},
		{"sqs remove-permission" + queue + " --label readers", "sqs:RemovePermission", fixtureQueue},
		{"sqs send-message" + queue + " --message-body hello", "sqs:SendMessage", fixtureQueue},
		{"sqs send-message-batch" + queue + " --entries Id=1,MessageBody=hello", "sqs:SendMessage", fixtureQueue},
		{"sqs receive-message" + queue + " --wait-time-seconds 1", "sqs:ReceiveMessage", fixtureQueue},
		{"sqs change-message-visibility" + queue + " --receipt-handle one --visibility-timeout 60", "sqs:ChangeMessageVisibility", fixtureQueue},
		{"sqs change-message-visibility-batch" + queue + " --entries Id=1,ReceiptHandle=one,VisibilityTimeout=60", "sqs:ChangeMessageVisibility", fixtureQueue},
		{"sqs delete-message" + queue + " --receipt-handle one", "sqs:DeleteMessage", fixtureQueue},
		{"sqs delete-message-batch" + queue + " --entries Id=1,ReceiptHandle=one", "sqs:DeleteMessage", fixtureQueue},
		{"sqs purge-queue" + queue, "sqs:PurgeQueue", fixtureQueue},
		{"sqs delete-queue" + queue, "sqs:DeleteQueue", fixtureQueue},
		{"lambda list-functions", "lambda:ListFunctions", ""},
		{"lambda create-function" + worker + " --runtime python3.13 --handler index.handler --role " + fixtureRole + " --zip-file fileb://code.zip --tags team=ops", "lambda:CreateFunction", fixtureFunction},
		{"lambda get-function --function-name " + fixtureFunction, "lambda:GetFunction", fixtureFunction},
		{"lambda get-function-configuration" + worker, "lambda:GetFunctionConfiguration", fixtureFunction},
		{"lambda update-function-code" + worker + " --zip-file fileb://code.zip", "lambda:UpdateFunctionCode", fixtureFunction},
		{"lambda update-function-configuration" + worker + " --timeout 20 --role " + fixtureRole, "lambda:UpdateFunctionConfiguration", fixtureFunction},
		{"lambda list-versions-by-function" + worker, "lambda:ListVersionsByFunction", fixtureFunction},
		{"lambda publish-version" + worker + " --description deployed", "lambda:PublishVersion", fixtureFunction},
		{"lambda create-alias" + worker + " --name live --function-version 2", "lambda:CreateAlias", fixtureFunction},
		{"lambda list-aliases" + worker, "lambda:ListAliases", fixtureFunction},
		{"lambda get-alias" + worker + " --name live", "lambda:GetAlias", fixtureFunction},
		{"lambda update-alias" + worker + " --name live --function-version 3", "lambda:UpdateAlias", fixtureFunction},
		{"lambda invoke" + worker + " --qualifier live --payload fileb://upload --log-type Tail output.bin", "lambda:InvokeFunction", fixtureFunction + ":live"},
		{"lambda delete-alias" + worker + " --name live", "lambda:DeleteAlias", fixtureFunction},
		{"lambda list-tags --resource " + fixtureFunction, "lambda:ListTags", fixtureFunction},
		{"lambda tag-resource --resource " + fixtureFunction + " --tags team=ops", "lambda:TagResource", fixtureFunction},
		{"lambda untag-resource --resource " + fixtureFunction + " --tag-keys team", "lambda:UntagResource", fixtureFunction},
		{"lambda list-event-source-mappings" + worker, "lambda:ListEventSourceMappings", ""},
		{"lambda create-event-source-mapping" + worker + " --event-source-arn " + fixtureQueue + " --batch-size 3", "lambda:CreateEventSourceMapping", fixtureQueue + "@" + fixtureFunction},
		{"lambda get-event-source-mapping" + mapping, "lambda:GetEventSourceMapping", fixtureMapping},
		{"lambda update-event-source-mapping" + mapping + worker + " --no-enabled", "lambda:UpdateEventSourceMapping", fixtureMapping + "@" + fixtureFunction},
		{"lambda delete-event-source-mapping" + mapping, "lambda:DeleteEventSourceMapping", fixtureMapping},
		{"lambda delete-function" + worker, "lambda:DeleteFunction", fixtureFunction},
	}
}

func serviceRules(region string) []string {
	rules := []string{"aws:iam:PassRole " + region + "@" + fixtureRole}
	for _, ex := range serviceExamples() {
		r := "aws:" + ex.action + " " + region
		if ex.resource != "" {
			r += "@" + ex.resource
		}
		if !slices.Contains(rules, r) {
			rules = append(rules, r)
		}
	}
	return rules
}

func serviceResponse(t *testing.T, w http.ResponseWriter, r *http.Request, service string) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if service == "sqs" {
		if !strings.HasPrefix(r.Header.Get("X-Amz-Target"), "AmazonSQS.") || r.URL.Path != "/" || r.Header.Get("X-Amzn-Query-Mode") != "true" {
			t.Error("SQS request lost routing headers")
		}
		w.Header().Set("Content-Type", "application/x-amz-json-1.0")
		io.WriteString(w, `{"QueueUrl":"`+fixtureQueueURL+`","QueueUrls":["`+fixtureQueueURL+`"]}`)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/invocations") {
		b, err := io.ReadAll(r.Body)
		if err != nil || string(b) != "data\x00from fixture\n" || r.URL.Query().Get("Qualifier") != "live" || r.Header.Get("X-Amz-Log-Type") != "Tail" {
			t.Error("Lambda invocation changed in transit")
		}
		io.WriteString(w, `{"ok":true}`)
		return
	}
	if r.Method == http.MethodDelete && !strings.Contains(r.URL.Path, "event-source-mappings") {
		w.WriteHeader(204)
		return
	}
	io.WriteString(w, `{"FunctionName":"worker","Configuration":{"FunctionName":"worker","Environment":{"Variables":{"NAME":"hidden"}}},"Code":{"Location":"hidden"},"Environment":{"Variables":{"NAME":"hidden"}}}`)
}

func runServiceExamples(t *testing.T, work string, run func(...string) commandResult, policy func() string) {
	t.Helper()
	file, err := os.Create(filepath.Join(work, "code.zip"))
	if err != nil {
		t.Fatal(err)
	}
	z := zip.NewWriter(file)
	entry, err := z.Create("index.py")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(entry, "def handler(event, context): return event\n"); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	for _, ex := range serviceExamples() {
		args := strings.Fields(ex.args)
		t.Run(args[0]+"/"+args[1], func(t *testing.T) {
			got := run(args...)
			if got.code != 0 {
				t.Fatalf("aws %s exited %d: %s", args[1], got.code, got.err)
			}
			if strings.Contains(got.out, "hidden") {
				t.Error("private Lambda metadata reached CLI")
			}
			if args[1] == "invoke" {
				b, err := os.ReadFile(filepath.Join(work, "output.bin"))
				if err != nil || string(b) != `{"ok":true}` {
					t.Error("invocation result changed")
				}
			}
			var p struct {
				Statement []struct {
					Effect, Action, NotResource string
					NotAction                   []string
				}
			}
			raw := policy()
			if err := json.Unmarshal([]byte(raw), &p); err != nil {
				t.Fatal(err)
			}
			want := []string{ex.action}
			if strings.Contains(ex.args, " --role ") {
				want = append(want, "iam:PassRole")
			}
			if strings.Contains(ex.args, " --tags ") && args[1] == "create-function" {
				want = append(want, "lambda:TagResource")
			}
			if strings.Contains(ex.args, " --tags ") && args[1] == "create-queue" {
				want = append(want, "sqs:TagQueue")
			}
			var actions []string
			for _, s := range p.Statement {
				if s.Effect == "Deny" && len(s.NotAction) > 0 {
					actions = s.NotAction
				}
			}
			if !slices.Equal(actions, want) {
				t.Errorf("scoped actions %v, want %v", actions, want)
			}
			arn, fn, _ := strings.Cut(ex.resource, "@")
			if ex.action != "lambda:CreateEventSourceMapping" && !strings.Contains(raw, arn) || !strings.Contains(raw, fn) {
				t.Error("missing resource or destination condition")
			}
			if slices.Contains(want, "iam:PassRole") && (!strings.Contains(raw, fixtureRole) || !strings.Contains(raw, "iam:PassedToService")) {
				t.Error("missing execution role condition")
			}
		})
	}
}
