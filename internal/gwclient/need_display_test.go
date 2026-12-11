package gwclient

import (
	"net/http"
	"strings"
	"testing"
)

func parseForbidden(body string) *RemoteAPIError {
	return parseRemoteAPIError(&http.Response{StatusCode: http.StatusForbidden, Header: make(http.Header)}, []byte(body))
}

// gw prints no gw add command for a pair the gateway marks refused: it says
// to ask the human and names the allowed alternative's command. A raw
// secret's command carries the redemption budget its rules require.
func TestMissingGrantFollowsPolicyAdvice(t *testing.T) {
	for _, tc := range []struct {
		name, need, want string
	}{
		{
			name: "refused",
			need: `{"permission":"github:pull-requests:write","target":"o/r","refused":true}`,
			want: `gateway policy does not allow github:pull-requests:write=o/r: ask the human`,
		},
		{
			name: "alternative",
			need: `{"permission":"github:contents:write","target":"o/r@main","refused":true,` +
				`"alternative":{"permission":"github:contents:write","target":"o/r@agent/a/*"}}`,
			want: `gateway policy does not allow github:contents:write=o/r@main: ask the human, ` +
				`or use github:contents:write=o/r@agent/a/* instead (run: gw add 'github:contents:write=o/r@agent/a/*')`,
		},
		{
			// An alternative standing access covers needs no gw add.
			name: "standing_alternative",
			need: `{"permission":"github:contents:write","target":"o/r@main","refused":true,` +
				`"alternative":{"permission":"github:contents:write","target":"o/r@agent/a/*","standing":true}}`,
			want: `gateway policy does not allow github:contents:write=o/r@main: ask the human, ` +
				`or use github:contents:write=o/r@agent/a/* instead (standing access: no gw add needed)`,
		},
		{
			name: "raw_budget",
			need: `{"permission":"token:raw","target":"deploy","max_redemptions":1}`,
			want: `run: gw add 'token:raw=deploy' --max-redemptions 1`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := parseForbidden(`{"error":{"code":"grant_missing","message":"x","need":[` + tc.need + `]}}`)
			for _, got := range []string{FormatClientError(err), FormatGitHubAPIError(err)} {
				if !strings.HasSuffix(got, "; "+tc.want) {
					t.Fatalf("printed %q, want suffix %q", got, tc.want)
				}
				if strings.Count(got, "gw add") != strings.Count(tc.want, "gw add") {
					t.Fatalf("printed %q: a gw add command for a refused pair", got)
				}
			}
		})
	}
}
