package aws

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

const (
	jsonRegion    = "us-west-2"
	jsonAccount   = "123456789012"
	queueURL      = "https://sqs.us-west-2.amazonaws.com/123456789012/jobs"
	queueARN      = "arn:aws:sqs:us-west-2:123456789012:jobs"
	functionARN   = "arn:aws:lambda:us-west-2:123456789012:function:worker"
	executionRole = "arn:aws:iam::123456789012:role/service-role/worker"
	mappingUUID   = "23232323-4567-4567-9876-123456789abc"
	mappingARN    = "arn:aws:lambda:us-west-2:123456789012:event-source-mapping:" + mappingUUID
)

func serviceRequest(method, path, body string) *http.Request {
	if !strings.HasPrefix(path, "/") {
		r := nativeRequest(method, "sqs/"+jsonRegion+"/", body)
		r.Header.Set("X-Amz-Target", "AmazonSQS."+path)
		r.Header.Set("Content-Type", "application/x-amz-json-1.0")
		return r
	}
	r := nativeRequest(method, "lambda/"+jsonRegion+path, body)
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	return r
}

func TestAWSJSONTargets(t *testing.T) {
	cfg := Config{RoleARN: executionRole}
	const fn = "/2015-03-31/functions"
	const events = "/2015-03-31/event-source-mappings"
	const q = `{"QueueUrl":"` + queueURL + `"}`
	const tagged = `{"FunctionName":"worker","Role":"` + executionRole + `","Tags":{"team":"ops"}}`
	for _, tc := range []struct {
		method, path, body, grant, resource, qualifier string
		extra                                          []Scope
	}{
		{"POST", "ListQueues", "{}", "sqs:ListQueues", "", "", nil},
		{"POST", "GetQueueUrl", `{"QueueName":"jobs","QueueOwnerAWSAccountId":"` + jsonAccount + `"}`, "sqs:GetQueueUrl", queueARN, "", nil},
		{"POST", "CreateQueue", `{"QueueName":"jobs","tags":{"team":"ops"}}`, "sqs:CreateQueue", queueARN, "", []Scope{{"aws:sqs:TagQueue", Target{Region: jsonRegion, Resource: queueARN}}}},
		{"POST", "SendMessageBatch", q, "sqs:SendMessage", queueARN, "", nil},
		{"POST", "PurgeQueue", q, "sqs:PurgeQueue", queueARN, "", nil},
		{"GET", fn + "/worker?Qualifier=prod", "", "lambda:GetFunction", functionARN + ":prod", "", nil},
		{"POST", fn + "/worker/invocations?Qualifier=2", "arbitrary-data", "lambda:InvokeFunction", functionARN + ":2", "", nil},
		{"POST", fn, tagged, "lambda:CreateFunction", functionARN, "", []Scope{
			{"aws:iam:PassRole", Target{Region: jsonRegion, Resource: executionRole}},
			{"aws:lambda:TagResource", Target{Region: jsonRegion, Resource: functionARN}},
		}},
		{"PUT", fn + "/worker/configuration", `{"Role":"` + executionRole + `"}`, "lambda:UpdateFunctionConfiguration", functionARN, "", []Scope{{"aws:iam:PassRole", Target{Region: jsonRegion, Resource: executionRole}}}},
		{"POST", events, `{"EventSourceArn":"` + queueARN + `","FunctionName":"worker"}`, "lambda:CreateEventSourceMapping", queueARN, functionARN, nil},
		{"PUT", events + "/" + mappingUUID, `{"FunctionName":"worker"}`, "lambda:UpdateEventSourceMapping", mappingARN, functionARN, nil},
		{"PUT", events + "/" + mappingUUID, `{"Enabled":false}`, "lambda:UpdateEventSourceMapping", mappingARN, "", nil},
		{"GET", "/2017-03-31/tags/" + functionARN, "", "lambda:ListTags", functionARN, "", nil},
	} {
		r := serviceRequest(tc.method, tc.path, tc.body)
		call, err := cfg.ParseCall(r)
		if err != nil {
			t.Errorf("%s %s: %v", tc.method, tc.path, err)
			continue
		}
		want := Scope{"aws:" + tc.grant, Target{jsonRegion, tc.resource, tc.qualifier}}
		if call.Scope != want || !slices.Equal(call.Additional, tc.extra) {
			t.Errorf("%s: got %+v and %+v, want %+v and %+v", tc.path, call.Scope, call.Additional, want, tc.extra)
		}
		if tc.body != "" {
			got, err := io.ReadAll(call.request.Body)
			if err != nil || string(got) != tc.body {
				t.Errorf("%s changed the request body", tc.path)
			}
		}
		if tc.qualifier != "" {
			rule, err := ParseRule(call.Permission, call.Target.String())
			other := call.Target
			other.FunctionARN += "-new"
			if err != nil || !rule.Matches(call.Target) || rule.Matches(other) {
				t.Errorf("%s lost destination scope", tc.path)
			}
		}
	}
}

func TestAWSJSONRejectsAmbiguousScopes(t *testing.T) {
	const fn = "/2015-03-31/functions"
	const events = "/2015-03-31/event-source-mappings"
	cfg := Config{RoleARN: executionRole}
	for _, tc := range []struct{ method, path, body string }{
		{"POST", "SendMessage", `{"QueueUrl":"https://sqs.us-east-1.amazonaws.com/123456789012/jobs"}`},
		{"POST", "SendMessage", `{"QueueUrl":"https://sqs.us-west-2.amazonaws.com/987654321012/jobs"}`},
		{"POST", "GetQueueUrl", `{"QueueName":"jobs","QueueOwnerAWSAccountId":"987654321012"}`},
		{"POST", "DeleteQueue", `{"QueueUrl":"` + queueURL + `","QueueUrl":"` + queueURL + `-2"}`},
		{"POST", "SetQueueAttributes", `{"QueueUrl":"` + queueURL + `","QueueName":"jobs-2"}`},
		{"POST", "CreateQueue", `{"QueueName":"a*"}`},
		{"POST", fn, `{"FunctionName":"worker"}`},
		{"POST", fn, `{"FunctionName":"worker","Role":"arn:aws:iam::111111111111:role/worker"}`},
		{"PUT", fn + "/worker/configuration", `{"role":"` + executionRole + `"}`},
		{"PUT", fn + "/worker/configuration", `{"Role":null}`},
		{"GET", fn + "/worker?Qualifier=1&Qualifier=2", ""},
		{"GET", fn + "/worker:1?Qualifier=2", ""},
		{"GET", fn + "/worker?Other=prod", ""},
		{"GET", fn + "/arn:aws:lambda:us-east-1:123456789012:function:worker", ""},
		{"GET", fn + "/worker", "{}"},
		{"POST", fn + "/worker/policy", "{}"},
		{"POST", events, `{"EventSourceArn":"` + queueARN + `"}`},
		{"POST", events, `{"FunctionName":"worker","EventSourceArn":"arn:aws:sqs:us-west-2:987654321012:jobs"}`},
		{"POST", events, `{"FunctionName":"worker","EventSourceArn":"` + queueARN + `","Tags":{"team":"ops"}}`},
		{"PUT", events + "/" + mappingUUID, `{"FunctionName":""}`},
	} {
		if _, err := cfg.ParseCall(serviceRequest(tc.method, tc.path, tc.body)); err == nil {
			t.Errorf("%s %s accepted %s", tc.method, tc.path, tc.body)
		}
	}
	r := serviceRequest("POST", "ListQueues", "{}")
	r.Header.Add("X-Amz-Target", "AmazonSQS.DeleteQueue")
	if _, err := cfg.ParseCall(r); err == nil {
		t.Error("accepted competing operations")
	}
}

func TestAWSLambdaResponseScope(t *testing.T) {
	const upstream = `{"Configuration":{"FunctionName":"worker","Environment":{"Variables":{"NAME":"hidden"}}},"Code":{"Location":"hidden"},"Environment":{"Variables":{"NAME":"hidden"}},"Functions":[{"FunctionName":"worker","Environment":{"Variables":{"NAME":"hidden"}}}],"Versions":[{"Environment":{"Variables":{"NAME":"hidden"}}}]}`
	w := httptest.NewRecorder()
	resp := &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(upstream))}
	if lambdaMetadata(w, resp) != 200 || strings.Contains(w.Body.String(), "hidden") || !strings.Contains(w.Body.String(), "worker") {
		t.Fatal("function metadata response did not preserve the requested scope")
	}
}
