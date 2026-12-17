package aws

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func nativeRequest(method, path, body string) *http.Request {
	r := httptest.NewRequest(method, "https://baxter.invalid"+ProxyRoute+path, strings.NewReader(body))
	if strings.HasPrefix(body, "Action=") {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	}
	return r
}

func TestNativeAWSScope(t *testing.T) {
	const arn = "arn:aws:s3:::example-bucket"
	const key = arn + "/reports/a+b=@:1"
	const prefix = "s3/us-east-1/example-bucket"
	const path = prefix + "/reports/a%2Bb%3D%40%3A1"
	seen := map[string]bool{}
	for _, tc := range []struct{ method, path, body, permission, resource string }{
		{"POST", "sts/us-east-1/", "Action=GetCallerIdentity&Version=2011-06-15", "aws:sts:GetCallerIdentity", ""},
		{"GET", "s3/us-east-1/", "", "aws:s3:ListAllMyBuckets", ""},
		{"GET", prefix + "?location", "", "aws:s3:GetBucketLocation", arn},
		{"GET", prefix + "?list-type=2&prefix=reports%2F", "", "aws:s3:ListBucket", arn},
		{"HEAD", prefix, "", "aws:s3:ListBucket", arn},
		{"GET", path, "", "aws:s3:GetObject", key},
		{"HEAD", path, "", "aws:s3:GetObject", key},
		{"PUT", path, "data", "aws:s3:PutObject", key},
		{"POST", path + "?uploads", "", "aws:s3:PutObject", key},
		{"PUT", path + "?uploadId=foo&partNumber=3", "part", "aws:s3:PutObject", key},
		{"POST", path + "?uploadId=foo", "<CompleteMultipartUpload/>", "aws:s3:PutObject", key},
		{"DELETE", path + "?uploadId=foo", "", "aws:s3:AbortMultipartUpload", key},
		{"DELETE", path, "", "aws:s3:DeleteObject", key},
	} {
		r := nativeRequest(tc.method, tc.path, tc.body)
		c, err := (Config{}).ParseCall(r)
		if err != nil {
			t.Errorf("%s %s: %v", tc.method, tc.path, err)
			continue
		}
		if c.Permission != tc.permission || c.Target.Region != "us-east-1" || c.Target.Resource != tc.resource {
			t.Errorf("%s %s: got %s %s", tc.method, tc.path, c.Permission, c.Target)
		}
		if tc.resource == key && c.request.URL.EscapedPath() != "/example-bucket/reports/a%2Bb%3D%40%3A1" {
			t.Errorf("path was reinterpreted: %s", c.request.URL.EscapedPath())
		}
		seen[c.Permission] = true
	}
	for _, action := range []string{"DescribeAvailabilityZones", "DescribeInstances", "DescribeRegions", "DescribeSecurityGroups", "DescribeSubnets", "DescribeVolumes", "DescribeVpcs"} {
		perm := "aws:ec2:" + action
		c, err := (Config{}).ParseCall(nativeRequest("POST", "ec2/us-east-1/", "Action="+action+"&Version=2016-11-15&Filter.1.Name=tag%3Aenv&Filter.1.Value.1=qa"))
		if err != nil || c.Permission != perm || c.Target.String() != "us-east-1" {
			t.Errorf("%s: wrong EC2 scope, err=%v", action, err)
			continue
		}
		seen[perm] = true
	}
	for _, perm := range Permissions() {
		if !strings.HasPrefix(perm, "aws:s3:") && !strings.HasPrefix(perm, "aws:ec2:") && !strings.HasPrefix(perm, "aws:sts:") {
			continue // JSON services have a separate request matrix.
		}
		if !seen[perm] {
			t.Errorf("missing request example for %s", perm)
		}
	}
}

func TestNativeAWSUnsupportedRequests(t *testing.T) {
	const path = "s3/us-east-1/example-bucket/reports/data"
	for _, tc := range []struct{ method, path, body, header string }{
		{"GET", path + "?acl", "", ""},
		{"GET", path + "?versionId=v", "", ""},
		{"PUT", path, "data", "X-Amz-Copy-Source"},
		{"PUT", path, "data", "X-Amz-Acl"},
		{"PUT", path, "data", "X-Amz-Tagging"},
		{"GET", path, "", "Authorization"},
		{"GET", path, "", "X-Amz-Security-Token"},
		{"DELETE", path + "?uploadId=a&uploadId=b", "", ""},
		{"GET", path + "/../other", "", ""},
		{"GET", path + "%2A", "", ""},
		{"POST", "sts/us-east-1/", "Action=GetSessionToken&Version=2011-06-15", ""},
		{"POST", "sts/us-east-1/", "Action=GetCallerIdentity&Version=2011-06-15&Action=AssumeRole", ""},
		{"POST", "ec2/us-east-1/", "Action=TerminateInstances&Version=2016-11-15", ""},
		{"POST", "ec2/us-east-1/", "Action=DescribeInstances&Version=2016-11-15&action=DescribeRegions", ""},
		{"GET", "s3/us-east-1.example.org/", "", ""},
		{"GET", "s3/cn-north-1/", "", ""},
		{"GET", "notaws/us-west-2/", "", ""},
	} {
		r := nativeRequest(tc.method, tc.path, tc.body)
		if tc.header != "" {
			r.Header.Add(tc.header, "fixture")
		}
		if _, err := (Config{}).ParseCall(r); err == nil {
			t.Errorf("unexpectedly accepted %s %s %s", tc.method, tc.path, tc.header)
		}
	}
	for _, body := range []string{"", "x"} {
		r := nativeRequest("GET", path, body)
		r.ContentLength = -1
		if _, err := (Config{}).ParseCall(r); (err == nil) != (body == "") {
			t.Errorf("unknown body length, %d bytes: %v", len(body), err)
		}
	}
}

type nativeTransport func(*http.Request) (*http.Response, error)

func (t nativeTransport) RoundTrip(r *http.Request) (*http.Response, error) { return t(r) }

func TestNativeAWSErrorBoundaries(t *testing.T) {
	c, err := (Config{}).ParseCall(nativeRequest("GET", "s3/us-east-1/example-bucket/reports/latest", ""))
	if err != nil {
		t.Fatal(err)
	}
	c.request.Header.Set("Authorization", "synthetic")
	w := httptest.NewRecorder()
	code := c.Forward(context.Background(), w, nativeTransport(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 307, Header: http.Header{"Location": {"https://example.invalid/"}, "X-Amz-Security-Token": {"never-forward"}, "X-Amz-Bucket-Region": {"us-east-2"}},
			Body: io.NopCloser(strings.NewReader("<Error><Code>PermanentRedirect</Code><Message>never-forward</Message></Error>"))}, nil
	}))
	if code != 307 || w.Header().Get("Location") != "" || w.Header().Get("X-Amz-Security-Token") != "" || w.Header().Get("X-Amz-Bucket-Region") != "us-east-2" || strings.Contains(w.Body.String(), "never-forward") || !strings.Contains(w.Body.String(), "PermanentRedirect") {
		t.Error("bad error projection")
	}
}

func TestAWSQueryProviderErrors(t *testing.T) {
	for _, tt := range []struct{ service, query, envelope, code string }{
		{"sts", "Action=GetCallerIdentity&Version=2011-06-15", "<ErrorResponse>%s</ErrorResponse>", "AccessDenied"},
		{"ec2", "Action=DescribeInstances&Version=2016-11-15", "<Response><Errors>%s</Errors></Response>", "UnauthorizedOperation"},
	} {
		c, err := (Config{}).ParseCall(nativeRequest("POST", tt.service+"/us-east-1/", tt.query))
		if err != nil {
			t.Fatal(err)
		}
		c.request.Header.Set("Authorization", "synthetic")
		w := httptest.NewRecorder()
		xml := fmt.Sprintf(tt.envelope, "<Error><Code>"+tt.code+"</Code><Message>provider details</Message></Error>")
		status := c.Forward(t.Context(), w, nativeTransport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 403, Body: io.NopCloser(strings.NewReader(xml))}, nil
		}))
		if status != 403 || !strings.Contains(w.Body.String(), tt.code) || strings.Contains(w.Body.String(), "provider details") {
			t.Errorf("%s returned %d and %s", tt.service, status, w.Body)
		}
	}
}
