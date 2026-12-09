package credservice

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

// TestApprovalTermsVectors pins approvalTerms byte-for-byte. The digest binds
// an approval to the terms a reviewer saw, so any change to the hashed text
// (a target's display form, the field order, the lifetime or refresh encoding)
// silently invalidates every pending approval page. Each preimage is written
// out literally and the want digests are its SHA-256, so a failure shows which
// side moved. Refactors that move target rendering must keep these vectors
// unchanged, or version the digest deliberately and update them in the same
// change.
func TestApprovalTermsVectors(t *testing.T) {
	tests := []struct {
		name      string
		requestID string
		specs     []pairWithSpec
		preimage  string
		want      string
	}{
		{name: "none/1h_refresh", requestID: "req-1", specs: []pairWithSpec{{pair: grants.Pair{Permission: "sign:commit", Target: grants.Target{Kind: grants.TargetNone}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true}}},
			preimage: "\"req-1\"\n\"sign:commit\" \"\" 3600000000000 \"1h\" true\n",
			want:     "3c4d6b8ef6243205129d26a874a5204fbda0929ca76bb633aa774930ca13395e"},
		{name: "repo/1h_refresh", requestID: "req-1", specs: []pairWithSpec{{pair: grants.Pair{Permission: "github:read", Target: grants.Target{Kind: grants.TargetRepo, Owner: "acme", Repo: "app"}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true}}},
			preimage: "\"req-1\"\n\"github:read\" \"acme/app\" 3600000000000 \"1h\" true\n",
			want:     "c35ff87ecbe37a2d1b4b84d58157ac308e67422240c7512b14d3f04c42286ef7"},
		{name: "repo_branch/1h_refresh", requestID: "req-1", specs: []pairWithSpec{{pair: grants.Pair{Permission: "github:contents:write", Target: grants.Target{Kind: grants.TargetRepoBranch, Owner: "acme", Repo: "app", Branch: "feature/x"}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true}}},
			preimage: "\"req-1\"\n\"github:contents:write\" \"acme/app@feature/x\" 3600000000000 \"1h\" true\n"},
		{name: "repo_branch/escaped_quotes", requestID: "req-1", specs: []pairWithSpec{{pair: grants.Pair{Permission: "github:contents:write", Target: grants.Target{Kind: grants.TargetRepoBranch, Owner: "acme", Repo: "app", Branch: `feat/"q"`}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true}}},
			preimage: "\"req-1\"\n\"github:contents:write\" \"acme/app@feat/\\\"q\\\"\" 3600000000000 \"1h\" true\n"},
		{name: "repo_tag/1h_refresh", requestID: "req-1", specs: []pairWithSpec{{pair: grants.Pair{Permission: "github:contents:write", Target: grants.Target{Kind: grants.TargetRepoTag, Owner: "acme", Repo: "app", Tag: "v*", AllowDelete: true, AllowUpdate: true}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true}}},
			preimage: "\"req-1\"\n\"github:contents:write\" \"acme/app@tag:v* delete update\" 3600000000000 \"1h\" true\n"},
		{name: "box/1h_refresh", requestID: "req-1", specs: []pairWithSpec{{pair: grants.Pair{Permission: "ssh:agent", Target: grants.Target{Kind: grants.TargetBox, Box: "box1"}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true}}},
			preimage: "\"req-1\"\n\"ssh:agent\" \"box1\" 3600000000000 \"1h\" true\n",
			want:     "1c1dbb54ab0c4e256cd51f25fc7638eb9538f7cd7cb3f1b212fb05442b1a5caa"},
		{name: "destination_secret/1h_refresh", requestID: "req-1", specs: []pairWithSpec{{pair: grants.Pair{Permission: "token:use", Target: grants.Target{Kind: grants.TargetDestination, Secret: "openai", Destination: "https://api.openai.com"}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true}}},
			preimage: "\"req-1\"\n\"token:use\" \"openai@https://api.openai.com\" 3600000000000 \"1h\" true\n",
			want:     "ef2290f58f08d5cf6d350cccd39fea89b6a29b9efd336def5be5a0f5a074f175"},
		{name: "destination_any/1h_refresh", requestID: "req-1", specs: []pairWithSpec{{pair: grants.Pair{Permission: "token:use", Target: grants.Target{Kind: grants.TargetDestination, Destination: "https://api.openai.com:8443"}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true}}},
			preimage: "\"req-1\"\n\"token:use\" \"https://api.openai.com:8443\" 3600000000000 \"1h\" true\n",
			want:     "56e5b022acbc2687c316039ad90720389ba7257efdd89d115c75aaf42de49881"},
		{name: "aws_template/1h_refresh", requestID: "req-1", specs: []pairWithSpec{{pair: grants.Pair{Permission: "aws:assume", Target: grants.Target{Kind: grants.TargetAWS, AWS: aws.Target{Template: "deploy"}}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true}}},
			preimage: "\"req-1\"\n\"aws:assume\" \"deploy\" 3600000000000 \"1h\" true\n",
			want:     "f844b8d33301f7d8abff8126192f7aaf9c1b3c9f5dbd83c12849363e635c60d6"},
		{name: "aws_resource/1h_refresh", requestID: "req-1", specs: []pairWithSpec{{pair: grants.Pair{Permission: "aws:assume", Target: grants.Target{Kind: grants.TargetAWS, AWS: aws.Target{Template: "deploy", Resource: "arn:aws:s3:::bucket/key"}}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true}}},
			preimage: "\"req-1\"\n\"aws:assume\" \"deploy@arn:aws:s3:::bucket/key\" 3600000000000 \"1h\" true\n",
			want:     "8bea422dedb3ec1fc483d2f63b65bfbdeece229c8c0d2de715d1d93bd56b22af"},
		{name: "cloudflare/1h_refresh", requestID: "req-1", specs: []pairWithSpec{{pair: grants.Pair{Permission: "cloudflare:dns", Target: grants.Target{Kind: grants.TargetCloudflare, Cloudflare: "example.com"}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true}}},
			preimage: "\"req-1\"\n\"cloudflare:dns\" \"example.com\" 3600000000000 \"1h\" true\n",
			want:     "1e56a26d12ae86bc93bc7e83fabcdac5a2743961b849a2e12c932e2480ce531b"},
		{name: "hetzner_project/1h_refresh", requestID: "req-1", specs: []pairWithSpec{{pair: grants.Pair{Permission: "hcloud:read", Target: grants.Target{Kind: grants.TargetHetznerProject, Project: "prod"}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true}}},
			preimage: "\"req-1\"\n\"hcloud:read\" \"prod\" 3600000000000 \"1h\" true\n",
			want:     "a299a544dcc86723f1850df59c505fb7a696a1dc656b3cf706ece3bfe3f7bf6e"},
		{name: "hetzner_label/1h_refresh", requestID: "req-1", specs: []pairWithSpec{{pair: grants.Pair{Permission: "hcloud:write", Target: grants.Target{Kind: grants.TargetHetznerProject, Project: "prod", HasLabel: true, LabelKey: "env", LabelValue: "ci"}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true}}},
			preimage: "\"req-1\"\n\"hcloud:write\" \"prod[env=ci]\" 3600000000000 \"1h\" true\n",
			want:     "2f52ffb97dd36ef1f53535c9bb6aff042812178a8bd2c3fa3fb839d25bdf249d"},
		{name: "hcloud_dns_zone/1h_refresh", requestID: "req-1", specs: []pairWithSpec{{pair: grants.Pair{Permission: "hcloud:dns", Target: grants.Target{Kind: grants.TargetHCloudDNS, Project: "prod", Zone: "example.com"}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true}}},
			preimage: "\"req-1\"\n\"hcloud:dns\" \"prod/example.com\" 3600000000000 \"1h\" true\n",
			want:     "be595f23205edf1c0ff7f95c2ff3d9885a716bb7eafa34100b077fe4b7b21e14"},
		{name: "hcloud_dns_record/1h_refresh", requestID: "req-1", specs: []pairWithSpec{{pair: grants.Pair{Permission: "hcloud:dns", Target: grants.Target{Kind: grants.TargetHCloudDNS, Project: "prod", Zone: "example.com", RecordName: "www"}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true}}},
			preimage: "\"req-1\"\n\"hcloud:dns\" \"prod/example.com/www\" 3600000000000 \"1h\" true\n",
			want:     "121378de0a96b9e50d9eb2d01d4c4da3341e25d9a0c483d2db9bc8acecdd6c49"},
		{name: "repo/1h_norefresh", requestID: "req-1", specs: []pairWithSpec{{pair: grants.Pair{Permission: "github:read", Target: grants.Target{Kind: grants.TargetRepo, Owner: "acme", Repo: "app"}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: false}}},
			preimage: "\"req-1\"\n\"github:read\" \"acme/app\" 3600000000000 \"1h\" false\n",
			want:     "c58305b2052922119a42904ad8d820bed49b80d8f886de71fafe7b4c6a39e2b1"},
		{name: "destination_secret/1h_norefresh", requestID: "req-1", specs: []pairWithSpec{{pair: grants.Pair{Permission: "token:use", Target: grants.Target{Kind: grants.TargetDestination, Secret: "openai", Destination: "https://api.openai.com"}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: false}}},
			preimage: "\"req-1\"\n\"token:use\" \"openai@https://api.openai.com\" 3600000000000 \"1h\" false\n",
			want:     "25b296b48fb0cfadfb96af6e6686159257f0e5060292d6af00c05474ff3e801a"},
		{name: "aws_resource/1h_norefresh", requestID: "req-1", specs: []pairWithSpec{{pair: grants.Pair{Permission: "aws:assume", Target: grants.Target{Kind: grants.TargetAWS, AWS: aws.Target{Template: "deploy", Resource: "arn:aws:s3:::bucket/key"}}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: false}}},
			preimage: "\"req-1\"\n\"aws:assume\" \"deploy@arn:aws:s3:::bucket/key\" 3600000000000 \"1h\" false\n",
			want:     "2c35fec3bd68ba313d48ef1c81188d74c0b189be6e0f8998e482f46b8ffd4933"},
		{name: "hcloud_dns_record/1h_norefresh", requestID: "req-1", specs: []pairWithSpec{{pair: grants.Pair{Permission: "hcloud:dns", Target: grants.Target{Kind: grants.TargetHCloudDNS, Project: "prod", Zone: "example.com", RecordName: "www"}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: false}}},
			preimage: "\"req-1\"\n\"hcloud:dns\" \"prod/example.com/www\" 3600000000000 \"1h\" false\n",
			want:     "f58dfffef4867010daffa0981cb35930d12fe48111bea02081c00dea25dc8bf6"},
		{name: "repo/never", requestID: "req-1", specs: []pairWithSpec{{pair: grants.Pair{Permission: "github:read", Target: grants.Target{Kind: grants.TargetRepo, Owner: "acme", Repo: "app"}}, spec: pairGrantSpec{accessDur: 0, lifetimeLabel: "never", refresh: false}}},
			preimage: "\"req-1\"\n\"github:read\" \"acme/app\" 0 \"never\" false\n",
			want:     "0ae45a26167298c581afced56f8cd0bc0d09390c2caf8687d2a8eb36010cc576"},
		{name: "destination_secret/never", requestID: "req-1", specs: []pairWithSpec{{pair: grants.Pair{Permission: "token:use", Target: grants.Target{Kind: grants.TargetDestination, Secret: "openai", Destination: "https://api.openai.com"}}, spec: pairGrantSpec{accessDur: 0, lifetimeLabel: "never", refresh: false}}},
			preimage: "\"req-1\"\n\"token:use\" \"openai@https://api.openai.com\" 0 \"never\" false\n",
			want:     "da9c8ca576457bfeca6e7f230c374c29ade19b3441588167dd6c96ea55028fc4"},
		{name: "aws_resource/never", requestID: "req-1", specs: []pairWithSpec{{pair: grants.Pair{Permission: "aws:assume", Target: grants.Target{Kind: grants.TargetAWS, AWS: aws.Target{Template: "deploy", Resource: "arn:aws:s3:::bucket/key"}}}, spec: pairGrantSpec{accessDur: 0, lifetimeLabel: "never", refresh: false}}},
			preimage: "\"req-1\"\n\"aws:assume\" \"deploy@arn:aws:s3:::bucket/key\" 0 \"never\" false\n",
			want:     "ea9ffc2f89351c7ae14c18496c4742088bdce7d471f154ab2442b722568773d3"},
		{name: "hcloud_dns_record/never", requestID: "req-1", specs: []pairWithSpec{{pair: grants.Pair{Permission: "hcloud:dns", Target: grants.Target{Kind: grants.TargetHCloudDNS, Project: "prod", Zone: "example.com", RecordName: "www"}}, spec: pairGrantSpec{accessDur: 0, lifetimeLabel: "never", refresh: false}}},
			preimage: "\"req-1\"\n\"hcloud:dns\" \"prod/example.com/www\" 0 \"never\" false\n",
			want:     "62b6825b6e65b66be3430fd9a23cf1970c881e25511797d3ea619f68ba3c7e44"},
		{name: "repo/default_12h", requestID: "req-1", specs: []pairWithSpec{{pair: grants.Pair{Permission: "github:read", Target: grants.Target{Kind: grants.TargetRepo, Owner: "acme", Repo: "app"}}, spec: pairGrantSpec{accessDur: 12 * time.Hour, lifetimeLabel: "default", refresh: true}}},
			preimage: "\"req-1\"\n\"github:read\" \"acme/app\" 43200000000000 \"default\" true\n",
			want:     "faeca01df5455c1242b3c5cc5d6b93bd9600d3ea59392e95b63e388a42c2b609"},
		{name: "destination_secret/default_12h", requestID: "req-1", specs: []pairWithSpec{{pair: grants.Pair{Permission: "token:use", Target: grants.Target{Kind: grants.TargetDestination, Secret: "openai", Destination: "https://api.openai.com"}}, spec: pairGrantSpec{accessDur: 12 * time.Hour, lifetimeLabel: "default", refresh: true}}},
			preimage: "\"req-1\"\n\"token:use\" \"openai@https://api.openai.com\" 43200000000000 \"default\" true\n",
			want:     "7cfe02ffe758601414bb4c5f9d88513c3367b6ff4bdbd1dca690e22890ec18fb"},
		{name: "aws_resource/default_12h", requestID: "req-1", specs: []pairWithSpec{{pair: grants.Pair{Permission: "aws:assume", Target: grants.Target{Kind: grants.TargetAWS, AWS: aws.Target{Template: "deploy", Resource: "arn:aws:s3:::bucket/key"}}}, spec: pairGrantSpec{accessDur: 12 * time.Hour, lifetimeLabel: "default", refresh: true}}},
			preimage: "\"req-1\"\n\"aws:assume\" \"deploy@arn:aws:s3:::bucket/key\" 43200000000000 \"default\" true\n",
			want:     "a446db4705aab10600219c447f7dbc15642bb8939f45ad0b4b5c00b3684c2127"},
		{name: "hcloud_dns_record/default_12h", requestID: "req-1", specs: []pairWithSpec{{pair: grants.Pair{Permission: "hcloud:dns", Target: grants.Target{Kind: grants.TargetHCloudDNS, Project: "prod", Zone: "example.com", RecordName: "www"}}, spec: pairGrantSpec{accessDur: 12 * time.Hour, lifetimeLabel: "default", refresh: true}}},
			preimage: "\"req-1\"\n\"hcloud:dns\" \"prod/example.com/www\" 43200000000000 \"default\" true\n",
			want:     "77e27b275bf98cb16485238876e6f2ee1217ded570174845970e6c543793b19e"},
		{name: "multi/mixed_order_a", requestID: "req-1", specs: []pairWithSpec{{pair: grants.Pair{Permission: "github:read", Target: grants.Target{Kind: grants.TargetRepo, Owner: "acme", Repo: "app"}}, spec: pairGrantSpec{accessDur: 0, lifetimeLabel: "never", refresh: false}}, {pair: grants.Pair{Permission: "token:use", Target: grants.Target{Kind: grants.TargetDestination, Secret: "openai", Destination: "https://api.openai.com"}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true}}, {pair: grants.Pair{Permission: "hcloud:write", Target: grants.Target{Kind: grants.TargetHetznerProject, Project: "prod", HasLabel: true, LabelKey: "env", LabelValue: "ci"}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: false}}},
			preimage: "\"req-1\"\n\"github:read\" \"acme/app\" 0 \"never\" false\n\"token:use\" \"openai@https://api.openai.com\" 3600000000000 \"1h\" true\n\"hcloud:write\" \"prod[env=ci]\" 3600000000000 \"1h\" false\n",
			want:     "69f21f743dd479c4af03f142001ea3698e4e0dfd71768e4e3b18df129a31283b"},
		{name: "multi/mixed_order_b", requestID: "req-1", specs: []pairWithSpec{{pair: grants.Pair{Permission: "hcloud:write", Target: grants.Target{Kind: grants.TargetHetznerProject, Project: "prod", HasLabel: true, LabelKey: "env", LabelValue: "ci"}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: false}}, {pair: grants.Pair{Permission: "github:read", Target: grants.Target{Kind: grants.TargetRepo, Owner: "acme", Repo: "app"}}, spec: pairGrantSpec{accessDur: 0, lifetimeLabel: "never", refresh: false}}, {pair: grants.Pair{Permission: "token:use", Target: grants.Target{Kind: grants.TargetDestination, Secret: "openai", Destination: "https://api.openai.com"}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true}}},
			preimage: "\"req-1\"\n\"hcloud:write\" \"prod[env=ci]\" 3600000000000 \"1h\" false\n\"github:read\" \"acme/app\" 0 \"never\" false\n\"token:use\" \"openai@https://api.openai.com\" 3600000000000 \"1h\" true\n",
			want:     "a13bc2aa100ee7db5a61902613da614c2aa5b844175478757e68db0b8e5d046d"},
		{name: "multi/all_kinds", requestID: "req-all", specs: []pairWithSpec{
			{pair: grants.Pair{Permission: "sign:commit", Target: grants.Target{Kind: grants.TargetNone}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true}},
			{pair: grants.Pair{Permission: "github:contents:read", Target: grants.Target{Kind: grants.TargetRepo, Owner: "acme", Repo: "app"}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true}},
			{pair: grants.Pair{Permission: "github:contents:write", Target: grants.Target{Kind: grants.TargetRepoBranch, Owner: "acme", Repo: "app", Branch: "feature/x"}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true}},
			{pair: grants.Pair{Permission: "github:contents:write", Target: grants.Target{Kind: grants.TargetRepoTag, Owner: "acme", Repo: "app", Tag: "v*", AllowUpdate: true}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true}},
			{pair: grants.Pair{Permission: "ssh:agent", Target: grants.Target{Kind: grants.TargetBox, Box: "box1"}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true}},
			{pair: grants.Pair{Permission: "token:use", Target: grants.Target{Kind: grants.TargetDestination, Secret: "openai", Destination: "https://api.openai.com"}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true}},
			{pair: grants.Pair{Permission: "token:use", Target: grants.Target{Kind: grants.TargetDestination, Destination: "https://api.openai.com:8443"}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true}},
			{pair: grants.Pair{Permission: "aws:assume", Target: grants.Target{Kind: grants.TargetAWS, AWS: aws.Target{Template: "deploy"}}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true}},
			{pair: grants.Pair{Permission: "aws:assume", Target: grants.Target{Kind: grants.TargetAWS, AWS: aws.Target{Template: "deploy", Resource: "arn:aws:s3:::bucket/key"}}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true}},
			{pair: grants.Pair{Permission: "cloudflare:dns", Target: grants.Target{Kind: grants.TargetCloudflare, Cloudflare: "example.com"}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true}},
			{pair: grants.Pair{Permission: "hcloud:read", Target: grants.Target{Kind: grants.TargetHetznerProject, Project: "prod"}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true}},
			{pair: grants.Pair{Permission: "hcloud:write", Target: grants.Target{Kind: grants.TargetHetznerProject, Project: "prod", HasLabel: true, LabelKey: "env", LabelValue: "ci"}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true}},
			{pair: grants.Pair{Permission: "hcloud:dns", Target: grants.Target{Kind: grants.TargetHCloudDNS, Project: "prod", Zone: "example.com"}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true}},
			{pair: grants.Pair{Permission: "hcloud:dns", Target: grants.Target{Kind: grants.TargetHCloudDNS, Project: "prod", Zone: "example.com", RecordName: "www"}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true}},
		},
			preimage: "\"req-all\"\n" +
				"\"sign:commit\" \"\" 3600000000000 \"1h\" true\n" +
				"\"github:contents:read\" \"acme/app\" 3600000000000 \"1h\" true\n" +
				"\"github:contents:write\" \"acme/app@feature/x\" 3600000000000 \"1h\" true\n" +
				"\"github:contents:write\" \"acme/app@tag:v* update\" 3600000000000 \"1h\" true\n" +
				"\"ssh:agent\" \"box1\" 3600000000000 \"1h\" true\n" +
				"\"token:use\" \"openai@https://api.openai.com\" 3600000000000 \"1h\" true\n" +
				"\"token:use\" \"https://api.openai.com:8443\" 3600000000000 \"1h\" true\n" +
				"\"aws:assume\" \"deploy\" 3600000000000 \"1h\" true\n" +
				"\"aws:assume\" \"deploy@arn:aws:s3:::bucket/key\" 3600000000000 \"1h\" true\n" +
				"\"cloudflare:dns\" \"example.com\" 3600000000000 \"1h\" true\n" +
				"\"hcloud:read\" \"prod\" 3600000000000 \"1h\" true\n" +
				"\"hcloud:write\" \"prod[env=ci]\" 3600000000000 \"1h\" true\n" +
				"\"hcloud:dns\" \"prod/example.com\" 3600000000000 \"1h\" true\n" +
				"\"hcloud:dns\" \"prod/example.com/www\" 3600000000000 \"1h\" true\n",
			want: "b11f14a0e0af3009e30d3a13b07489e783f18ec8c6a86cbf4d8bef8efd5163bd"},
		{name: "empty", requestID: "req-1", specs: []pairWithSpec{},
			preimage: "\"req-1\"\n",
			want:     "8f3020e1a55c015c6602fa5c7eefae5367bd1e62ded4138a3e13a753fbe6d2fd"},
		{name: "request_id/other", requestID: "req-2", specs: []pairWithSpec{{pair: grants.Pair{Permission: "github:read", Target: grants.Target{Kind: grants.TargetRepo, Owner: "acme", Repo: "app"}}, spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true}}},
			preimage: "\"req-2\"\n\"github:read\" \"acme/app\" 3600000000000 \"1h\" true\n",
			want:     "b5d131cf2111d904cddf44f8fa87cad11ce326e290fe3303f289c492f1ca6704"},
		// %q escaping: request IDs and targets are quoted, not interpolated raw.
		{name: "quoting", requestID: "a\"b\\c\n",
			specs:    []pairWithSpec{{pair: grants.Pair{Permission: "p q", Target: grants.Target{Kind: grants.TargetBox, Box: "t\"x"}}, spec: pairGrantSpec{lifetimeLabel: "never"}}},
			preimage: "\"a\\\"b\\\\c\\n\"\n\"p q\" \"t\\\"x\" 0 \"never\" false\n",
			want:     "67968fb4e85cee634bce86b0d07b8e2458aafbbc8b56c3e45e62e2bb00266d77"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sum := sha256.Sum256([]byte(tt.preimage))
			wantHex := tt.want
			if wantHex == "" {
				wantHex = hex.EncodeToString(sum[:])
			}
			if got := hex.EncodeToString(sum[:]); got != wantHex {
				t.Fatalf("vector is inconsistent: sha256(preimage) = %s, want %s", got, wantHex)
			}
			if got := approvalTerms(tt.requestID, tt.specs); got != wantHex {
				t.Fatalf("approvalTerms = %s, want %s", got, wantHex)
			}
		})
	}
}

// TestApprovalTermsDistinguishesTerms checks that every field of the terms is
// bound by the digest.
func TestApprovalTermsDistinguishesTerms(t *testing.T) {
	base := pairWithSpec{
		pair: grants.Pair{Permission: "github:read", Target: grants.Target{Kind: grants.TargetRepo, Owner: "acme", Repo: "app"}},
		spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true},
	}
	vary := func(edit func(*pairWithSpec)) string {
		ps := base
		edit(&ps)
		return approvalTerms("req-1", []pairWithSpec{ps})
	}
	ref := approvalTerms("req-1", []pairWithSpec{base})
	for name, got := range map[string]string{
		"permission": vary(func(p *pairWithSpec) { p.pair.Permission = "github:pull-requests:write" }),
		"target":     vary(func(p *pairWithSpec) { p.pair.Target.Repo = "other" }),
		"duration":   vary(func(p *pairWithSpec) { p.spec.accessDur = 2 * time.Hour }),
		"label":      vary(func(p *pairWithSpec) { p.spec.lifetimeLabel = "default" }),
		"refresh":    vary(func(p *pairWithSpec) { p.spec.refresh = false }),
		"request id": approvalTerms("req-2", []pairWithSpec{base}),
	} {
		if got == ref {
			t.Errorf("changing %s does not change the terms digest", name)
		}
	}
	if vary(func(p *pairWithSpec) { p.scope = []grants.Pair{base.pair} }) == ref {
		t.Error("effective scope did not change the terms digest")
	}
	if vary(func(p *pairWithSpec) { p.cloudflareResource = "other-zone-id" }) == ref {
		t.Error("Cloudflare resource did not change the terms digest")
	}
}

// TestApprovalTermsThroughRequestAccess pins the digest end to end: unsorted,
// differently shaped targets for the same permission go through request
// admission, and the approve page must carry the digest of the canonical
// (permission, then target) order. The expected preimage is written out
// literally, independent of approvalTerms.
func TestApprovalTermsThroughRequestAccess(t *testing.T) {
	cfg := testConfig()
	cfg.CredentialGroups["all-github"] = append(cfg.CredentialGroups["all-github"], "github:contents:write acme/*@*")
	mgr, _ := reloadTestCore(t, cfg, WithGitHubRepoResolver(githubrepo.Resolve))
	ctx := t.Context()
	noRefresh := false
	identity := newTestIdentity(t, mgr)
	bareTarget := "acme/zeta@*"
	r, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: identity, Lifetime: "1h", Refresh: &noRefresh, Pairs: []PairInput{
		{Permission: "github:contents:write", Target: "acme/zeta"},
		{Permission: "github:contents:read", Target: "acme/zeta"},
		{Permission: "github:contents:write", Target: "acme/alpha@feature/x"},
		{Permission: "github:contents:read", Target: "acme/alpha"},
	}})
	if err != nil || r.Status != RequestPending {
		t.Fatalf("request: %+v, %v", r, err)
	}
	wantOrder := []string{"github:contents:read acme/alpha", "github:contents:read acme/zeta", "github:contents:write acme/alpha@feature/x", "github:contents:write " + bareTarget}
	if len(r.Pairs) != len(wantOrder) {
		t.Fatalf("pairs = %v, want %v", r.Pairs, wantOrder)
	}
	for i, p := range r.Pairs {
		if p.String() != wantOrder[i] {
			t.Fatalf("pair %d = %q, want %q", i, p.String(), wantOrder[i])
		}
	}
	view, err := mgr.ApprovePageView(ctx, r.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	preimage := fmt.Sprintf("%q\n", r.RequestID) +
		"\"github:contents:read\" \"acme/alpha\" 3600000000000 \"1h\" false\n" +
		"\"github:contents:read\" \"acme/zeta\" 3600000000000 \"1h\" false\n" +
		"\"github:contents:write\" \"acme/alpha@feature/x\" 3600000000000 \"1h\" false\n" +
		fmt.Sprintf("\"github:contents:write\" %q 3600000000000 \"1h\" false\n", bareTarget)
	pairSum := sha256.Sum256([]byte(preimage))
	preimage = fmt.Sprintf("%q %q %q %q %d\n", hex.EncodeToString(pairSum[:]), identity.ID(),
		view.Identity.Client, view.Identity.Name, view.Identity.EnrollmentExpires.UnixNano())
	for i, slug := range []string{"acme/alpha", "acme/zeta", "acme/alpha", "acme/zeta"} {
		id, err := githubrepo.Resolve(ctx, slug)
		if err != nil {
			t.Fatal(err)
		}
		switch i {
		case 2:
			preimage += fmt.Sprintf("%q %d [\"user:approver-1\"] false false true false \"\" \"\" false false\n", slug, id)
		case 3:
			preimage += fmt.Sprintf("%q %d [\"user:approver-1\"] false false true true \"\" \"\" false false\n", slug, id)
		default:
			preimage += fmt.Sprintf("%q %d [\"user:approver-1\"] false false\n", slug, id)
		}
	}
	sum := sha256.Sum256([]byte(preimage))
	if want := hex.EncodeToString(sum[:]); view.Terms != want {
		t.Fatalf("approve page terms = %s, want %s", view.Terms, want)
	}
}

func TestReviewRechecksLiveExtension(t *testing.T) {
	m := newConcManager(t, concConfig(t))
	_, identity := enrollTestPeer(t, m)
	ctx := t.Context()
	refresh := false
	submit := func(lifetime string) *RequestAccessResult {
		t.Helper()
		req, err := m.RequestAccess(ctx, RequestAccessInput{Identity: identity, Lifetime: lifetime, Refresh: &refresh,
			Pairs: []PairInput{{Permission: "github:contents:read", Target: concRepo}}})
		if err != nil || req.Status != RequestPending {
			t.Fatalf("submit %s: %+v, %v", lifetime, req, err)
		}
		return req
	}
	pending := submit("2h")
	checkReview := func(wantExtension bool, wantGrants int) *ApprovePageView {
		t.Helper()
		view, err := m.ReviewRequest(ctx, pending.RequestID, concApprover, nil)
		if err != nil || len(view.PairViews) != 1 || view.PairViews[0].Extension != wantExtension || view.ActiveGrants != wantGrants {
			t.Fatalf("review extension=%v grants=%d: %+v, %v", wantExtension, wantGrants, view, err)
		}
		return view
	}
	original := checkReview(false, 0)
	newlyLive := approveRequest(t, m, submit("1h").RequestID)
	extended := checkReview(true, 1)
	if original.Terms == extended.Terms {
		t.Fatal("new overlap did not change the review terms")
	}
	if _, err := m.ApproveRequest(viewApproveCtx(ctx, original), pending.RequestID, concApprover, nil); !errors.Is(err, ErrApprovalTermsChanged) {
		t.Fatalf("stale new-grant decision: %v", err)
	}
	if err := m.RevokeGrant(ctx, pending.SessionID, newlyLive.GrantID, concApprover, nil); err != nil {
		t.Fatal(err)
	}
	fresh := checkReview(false, 0)
	if _, err := m.ApproveRequest(viewApproveCtx(ctx, extended), pending.RequestID, concApprover, nil); !errors.Is(err, ErrApprovalTermsChanged) {
		t.Fatalf("stale extension after revoke: %v", err)
	}
	if _, err := m.ApproveRequest(viewApproveCtx(ctx, fresh), pending.RequestID, concApprover, nil); err != nil {
		t.Fatalf("fresh review failed: %v", err)
	}
	checkReview(false, 1)
}

func TestReviewDigestTracksPolicyAndEnrollmentExpiry(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*config.Config)
	}{
		{"approval principals", func(cfg *config.Config) {
			cfg.Access = maps.Clone(cfg.Access)
			cfg.Access["all-github"] = &config.AccessEntry{Principals: []string{"user:" + concApprover, "user:additional"}}
		}},
		{"enrollment expiry", func(cfg *config.Config) {
			identity := *cfg.AgentIdentity
			identity.MaxIdentityAge = config.Duration(5 * 24 * time.Hour)
			cfg.AgentIdentity = &identity
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newConcManager(t, concConfig(t))
			_, identity := enrollTestPeer(t, m)
			ctx := t.Context()
			req, err := m.RequestAccess(ctx, RequestAccessInput{Identity: identity, Pairs: []PairInput{{Permission: "github:read", Target: concRepo}}})
			if err != nil {
				t.Fatal(err)
			}
			old, err := m.ReviewRequest(ctx, req.RequestID, concApprover, nil)
			if err != nil {
				t.Fatal(err)
			}
			next := *m.Config()
			tc.edit(&next)
			if err := m.applyConfig(m.core, &next, nil); err != nil {
				t.Fatal(err)
			}
			if _, err := m.ApproveRequest(viewApproveCtx(ctx, old), req.RequestID, concApprover, nil); !errors.Is(err, ErrApprovalTermsChanged) {
				t.Fatalf("old form remained valid after %s changed: %v", tc.name, err)
			}
			approveRequest(t, m, req.RequestID)
		})
	}
}
