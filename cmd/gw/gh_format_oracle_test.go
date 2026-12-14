package main

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

// The --jq and --template differential corpus: every case runs through
// gh 2.107.0 and through gw gh against the same fake GitHub, and stdout,
// stderr and the exit status must be byte-identical. A case is one line
// in a table below; ghFormatCorpusCases expands the tables over the
// contexts (command and --json field set) and data variants.

// ghFormatContext is a command and its JSON field set, the arguments that
// come before --jq or --template.
type ghFormatContext struct {
	name string
	args []string
}

func ghFormatContexts() []ghFormatContext {
	all := func(fields []string) string { return strings.Join(fields, ",") }
	return []ghFormatContext{
		{"pr_list", []string{"pr", "list", "-R", "Acme/widgets", "--state", "all", "--json", all(prListJSONFields)}},
		{"pr_view", []string{"pr", "view", "42", "-R", "Acme/widgets", "--json", all(prViewJSONFields)}},
		{"issue_list", []string{"issue", "list", "-R", "Acme/widgets", "--state", "all", "--json", all(issueViewJSONFields)}},
		{"issue_view", []string{"issue", "view", "7", "-R", "Acme/widgets", "--json", all(issueViewJSONFields)}},
		{"run_list", []string{"run", "list", "-R", "Acme/widgets", "--json", all(runListJSONFields)}},
		{"run_view", []string{"run", "view", "100", "-R", "Acme/widgets", "--json", all(runViewJSONFields)}},
		{"repo_view", []string{"repo", "view", "Acme/widgets", "--json", all(repoViewJSONFields)}},
		{"project_list", []string{"project", "list", "--owner", "Acme", "--closed", "--format", "json"}},
		{"project_view", []string{"project", "view", "1", "--owner", "Acme", "--format", "json"}},
		{"project_field_list", []string{"project", "field-list", "1", "--owner", "Acme", "--format", "json"}},
		{"project_item_list", []string{"project", "item-list", "1", "--owner", "Acme", "--format", "json"}},
	}
}

// ghFormatEnvValue is in both environments, for jq's env and $ENV.
const ghFormatEnvValue = "GW_FMT_TEST=value with spaces, ünïcode and \"quotes\""

// ghJQGeneric runs on every context: jq features, edge cases and errors
// that do not depend on the fields.
var ghJQGeneric = []string{
	// identity and structure
	".", "keys", "keys_unsorted", "length", "type", "[paths] | length", "[paths(type == \"string\")] | length",
	"[leaf_paths] | length", "tojson", "@json", "@text", "tostream", "[tostream] | length", "fromjson? // \"not json\"",
	"[.. | numbers]", "[.. | strings] | length", "[.. | booleans]", "[.. | nulls] | length", "[.. | arrays | length]",
	"[.. | objects | keys | length]", "[.. | scalars] | length", "[.. | iterables] | length",
	"if type == \"array\" then .[0] else . end", "if type == \"array\" then .[-1] else keys[0] end",
	"if type == \"array\" then .[1:3] else to_entries[:2] end", ".[]?", "[.[]?] | length", ".[0]?", ".foo?",
	"walk(if type == \"string\" then ascii_downcase else . end)", "walk(if type == \"object\" then del(.id) else . end)",
	"walk(if type == \"number\" then . * 2 else . end)", "del(..|.id?)", "[..|.login? // empty]", "[..|.name? // empty] | unique",
	"[.. | select(type == \"string\") | length] | max", "[.. | select(type == \"string\") | length] | add",
	"[.. | select(type == \"string\" and test(\"^[A-Z]\"))] | length", "[.. | strings | select(startswith(\"http\"))]",
	"[.. | strings | select(contains(\"\\n\"))] | length", "[.. | strings | explode | length] | add",
	"[.. | strings | @base64] | length", "[.. | strings | @base64d?] | length", "[.. | strings | @uri] | .[0:3]",
	"[.. | strings | @html] | .[0:3]", "[.. | strings | @sh] | .[0:3]", "[.. | scalars | tostring] | .[0:5]",
	"[.. | strings | @csv?] | length", "[[.. | scalars] | .[0:4] | @csv]", "[[.. | scalars] | .[0:4] | @tsv]",
	"[.. | strings | ascii_upcase] | .[0:3]", "[.. | strings | ltrimstr(\"h\") | rtrimstr(\"s\")] | .[0:3]",
	"[.. | strings | split(\"/\")] | .[0:2]", "[.. | strings | splits(\" \")] | length", "[.. | strings | sub(\"[aeiou]\"; \"_\")] | .[0:3]",
	"[.. | strings | gsub(\"[aeiou]\"; \"_\"; \"g\")] | .[0:3]", "[.. | strings | capture(\"(?<first>.)\")] | .[0:2]",
	"[.. | strings | scan(\"[0-9]+\")] | length", "[.. | strings | ascii] ? // \"ascii needs a number\"",
	"[.. | numbers | floor, ceil, sqrt] | length", "[.. | numbers | tostring | tonumber] | add", "[.. | numbers] | sort | unique",
	"[.. | numbers] | min, max", "[.. | numbers] | add / (length | if . == 0 then 1 else . end)", "[limit(3; .. | scalars)]",
	"first(.. | strings)", "[first(.. | strings), last(.. | numbers)]?", "until(. == 0; . - 1)? // \"until\"",
	"[range(0; 5)]", "[range(0; 10; 3)]", "[limit(3; repeat(1))]", "reduce (.. | numbers) as $n (0; . + $n)",
	"foreach (.. | numbers) as $n (0; . + $n; [$n, .]) | select(.[0] > 0)", "[.. | numbers] as [$a, $b] | {a: $a, b: $b}",
	". as $all | [paths] | map($all | getpath(.) | type) | unique", "[getpath([\"title\"], [\"number\"])]",
	"setpath([\"injected\"]; 1)? // \"setpath on an array\"", "delpaths([[0]])? // delpaths([[\"id\"]])", "to_entries? // \"not an object\"",
	"with_entries(.value |= type)? // \"not an object\"", "has(\"title\")? // has(0)", "in({})? // \"in\"", "map(type)? // \"map\"",
	"map_values(type)", "any", "all", "[.. | select(. == null)] | length", "isvalid(.[0])? // \"isvalid\"",
	"env.GW_FMT_TEST", "$ENV.GW_FMT_TEST", "env.GW_FMT_MISSING", "\"\\(type) with \\(length) entries\"", "@text \"\\(length)\"",
	"@json \"value: \\(.[0]? // .)\"", "@base64 \"\\(type)\"", "@sh \"echo \\(type)\"", "@uri \"q=\\(type)\"", "@html \"<\\(type)>\"",
	"now | type", "\"2024-02-01T00:00:00Z\" | fromdateiso8601", "1706745600 | todate", "1706745600 | strftime(\"%Y-%m-%d %H:%M\")",
	"\"2024-02-01T00:00:00Z\" | strptime(\"%Y-%m-%dT%H:%M:%SZ\") | mktime", "1706745600 | gmtime | todate",
	"\"10\" | tonumber", "3.75 | floor", "1, 2.5, 1e100, -0, 1.123456789", "[1, 2.25, 3.333] | map(tostring)", "0.1 + 0.2",
	"infinite, -infinite | tostring", "nan | isnan", "[nan] | sort", "\"\\u00e9\\u0301\" | length", "\"日本語テキスト\" | explode | implode",
	"\"\\ud83d\\ude00 emoji\" | utf8bytelength", "\"tab\\there\"", "\"line1\\nline2\"", "\"ctl \\u0007 \\u001b[31m\"",
	"\"<b>&amp;</b>\"", "{\"html\": \"<b>&</b>\"}", "[\"a\", null, 1, true, {\"k\": [1]}]", "null", "true", "false", "empty", "\"\"",
	"{}", "[]", "{\"nested\": {\"deep\": {\"deeper\": [1, [2, [3]]]}}}", "[\"x\" * 3]?", "\"abc\" * 3", "{} * {}", "[1,2] - [2]",
	"{a: 1} + {b: 2}", "{a: {b: 1}} * {a: {c: 2}}", "[splits(\"a\")]?", "ltrimstr(1)", "tostring | length > 0",
	"[.[]?] | group_by(type) | map(length)", "[.[]?] | unique_by(type) | length", "[.. | strings] | sort_by(length) | .[0:2]",
	"[.. | strings] | min_by(length)", "[.. | strings] | max_by(length) | length", "[.. | strings] | join(\" \") | length",
	"[.. | strings] | index(\"x\")?", "[.. | strings] | flatten | length", "[[1, [2]], [3]] | flatten(1)", "[3, 1, 2] | sort | reverse",
	"[1, 2, 3] | indices(2)", "\"a,b,c\" | indices(\",\")", "[1, 2, 3] | inside([1, 2, 3, 4])", "[1, 2] | contains([1])",
	"\"foobar\" | test(\"BAR\"; \"i\")", "\"foo bar\" | [match(\"o+\"; \"g\") | .offset]", "\"x\" | ascii_downcase | ascii_upcase",
	"[1, 2, 3] | combinations?", "[[1, 2], [3, 4]] | [combinations]", "[1, [2]] | getpath([1, 0])", "{} | .a.b.c = 1",
	"{} | .a += 1", "[1, 2, 3] | .[1:] = [\"x\"]", "[1, 2, 3] | del(.[0, 2])", "{a: 1} | to_entries | from_entries",
	"[{name: \"a\", value: 1}] | from_entries", "{a: 1, b: 2} | with_entries(select(.value > 1))", "{a: 1} | paths",
	"input_line_number?", "$__loc__", "splits(\"x\")? // \"splits\"", "ltrimstr(\"x\") | type", "getpath([\"a\", \"b\"])",
	"try error(\"boom\") catch .", "try error({code: 1}) catch .code", ".[]? as $x | $x | type", "label $out | 1, break $out, 2",
	"def double: . * 2; [1, 2] | map(double)", "def f(g): [g, g]; f(1)", "def fac: if . <= 1 then 1 else . * (. - 1 | fac) end; 10 | fac",
	"[limit(5; recurse(if . < 3 then . + 1 else empty end))]", "0 | [recurse(if . < 3 then . + 1 else empty end)]",
	"{\"a\": [1, {\"b\": 2}]} | [paths(..)]", "[splits(\", \")]? // []", "@base32 \"\\(type)\"", "\"MFRGG===\" | @base32d",
	"tojson | fromjson | type", "{} | has(\"a\")", "[] | first?", "[] | last", "[] | add", "{} | add", "null | length",
	"\"abc\" | .[1:2]", "\"abc\" | .[-1:]", "[1, 2] | .[2]", "{} | .a.b", "[] | .[0].x", "ascii(65)? // [65] | implode",
	"getpath([0, \"title\"])? // getpath([\"title\"])", "tojson | length > 2", "[splits(\"\")]? | length",
	"halt_error(0)?", "\"halt\" | halt_error", "{\"msg\": \"halt\"} | halt_error", "null | halt_error",
	// error cases: syntax, unknown functions and variables, runtime and type errors
	".[", ".foo(", "|", ".a |", "{", "[1, 2", "\"unterminated", "if . then 1", "reduce . as $x", ".a ||| .b", "@nosuchformat",
	"nosuchfn", "nosuchfn(1)", "$undefined", "def f: 1; f(2)", "import \"m\" as m; .", "include \"m\"; .", "input", "inputs",
	"1 / 0", "{} | .[0]", "[] | .a", "\"abc\" | .[0]", "{} + []", "[] - {}", "null | keys", "1 | keys", "\"a\" | tonumber",
	"\"abc\" | test(\"(\")", "\"abc\" | fromjson", "error", "error(null)", "error(\"custom error\")", "error({\"a\": 1})",
	"[.[]?] | .[\"key\"]", "limit(-1; 1, 2)", ". as [$a, $b] | $a", "\"x\" | ascii_downcase | explode | implode | tonumber",
	"[1] | implode | type", "\"x\" | ltrimstr", "splits", "{(1): 2}", "{a: 1} | .a.b", "\"2024\" | fromdate", "\"x\" | strptime(1)",
	"[] | min_by(.x) | .x.y", "@base64d", "1 | @base64d", "tostream | fromstream(.)", "getpath(1)", "setpath([]; 1) | .a",
	"\"\\(1, 2)\"", "[1, 2] | join(1)", "[{}] | join(\",\")", "[[1]] | join(\",\")", "ltrimstr(\"x\"; 1)",
	". as {a: $x} ?// [$x] | $x", "$__prog_args",
	// multi-line expressions (line and column in parse errors)
	"map(.)\n| length", ".\n| .[\n", "# comment\n.", ".a\n|\n|\n.b", "map(select((.labels | length) > 0))    # must have labels\n| .[:3]",
	// whitespace and empty
	" . ", "\t.\n", "   ",
}

// ghJQByContext is per context: the fields of that command.
var ghJQByContext = map[string][]string{
	"pr_list": {
		".[].title", ".[].author.login", "[.[].author.login] | unique", ".[] | select(.isDraft) | .number", "map({n: .number, t: .title})",
		".[] | [.number, .title, .author.login] | @tsv", ".[] | [.number, .title, .state] | @csv", ".[0].labels | map(.name) | join(\",\")",
		"sort_by(.number) | reverse | .[].number", "group_by(.state) | map({(.[0].state): length}) | add", "[.[] | .comments | length]",
		"limit(2; .[])", "first(.[]) | .number", ".[] | .createdAt | fromdateiso8601", "map(.additions) | add", "max_by(.number).number",
		"any(.[]; .isDraft)", "all(.[]; .state == \"OPEN\")", "[.[] | .headRefName | test(\"fix\")]", ".[] | \"#\\(.number) \\(.title) (\\(.author.login))\"",
		".[0].reviews[]?.author.login", ".[0].statusCheckRollup", ".[0].files[]?.path", ".[0].commits | length", ".[].mergeable",
		"[.[] | select(.labels | length > 0) | .number]", "map(select((.labels | length) > 0)) | map(.labels = (.labels | map(.name))) | .[:3]",
		".[] | .number + 1", ".[] | .title + 1", ".[0].nope.deeper", ".[0].labels[0].name | ascii_upcase", ".[].baseRefName | ltrimstr(\"ma\")",
	},
	"pr_view": {
		".title", ".number", ".author", ".author.login", ".labels | map(.name)", ".reviews | map(.state) | unique", ".statusCheckRollup | length",
		".statusCheckRollup[] | [.name // .context, .conclusion // .state] | @tsv", "{number, title, state}", ".body | split(\"\\n\") | length",
		".assignees | map(.login) | join(\", \")", ".comments[].body", ".comments | length", ".files | map(.path)?", ".headRepositoryOwner.login",
		".mergeStateStatus | ascii_downcase", ".reviewRequests", ".projectItems", ".reactionGroups | map(.content)", ".milestone.title // \"none\"",
		".closedAt // \"open\"", ".mergedAt | if . then fromdateiso8601 else 0 end", ".number | tostring | length", ".title | @sh",
		".autoMergeRequest", ".potentialMergeCommit.oid", ".additions - .deletions", ".isDraft | not", ".title | .[0:5]", ".number[0]",
	},
	"issue_list": {
		".[].title", "map(select(.state == \"OPEN\")) | length", ".[] | [.number, .title, (.labels | map(.name) | join(\";\"))] | @tsv",
		"map(.labels = (.labels | map(.name)))", "sort_by(.updatedAt) | .[0].number", ".[] | {number, closed}", "[.[].milestone.title] | unique",
		"map(select((.labels | length) > 0)) | map(.labels = (.labels | map(.name))) | .[:3]", ".[].author.login", ".[] | .comments | length",
	},
	"issue_view": {
		".title", ".body", ".labels[].name", ".assignees", ".comments | map(.author.login)", ".milestone", ".projectItems | map(.title)",
		".reactionGroups", "{title, state, closed}", ".url | split(\"/\") | last", ".createdAt | strptime(\"%Y-%m-%dT%H:%M:%SZ\") | mktime",
	},
	"run_list": {
		".[].databaseId", ".[] | [.databaseId, .status, .conclusion] | @tsv", "map(select(.conclusion == \"failure\")) | .[].url",
		"group_by(.workflowName) | map({(.[0].workflowName): length}) | add", ".[0] | to_entries | map(.key)", "map(.number) | max",
		".[] | select(.headBranch | startswith(\"agent\")) | .displayTitle", "[.[].event] | unique",
	},
	"run_view": {
		".jobs | map(.name)", ".jobs[] | [.name, .conclusion] | @tsv", ".jobs[].steps[]? | .name", ".jobs | map(.steps | length)",
		"{databaseId, status, conclusion}", ".jobs[0].databaseId", ".jobs[] | select(.conclusion == \"failure\") | .url",
	},
	"repo_view": {
		".name", ".owner.login", ".defaultBranchRef.name", ".nameWithOwner | split(\"/\")", "{isPrivate, visibility, isArchived}",
		".description | length", ".stargazerCount + .forkCount", ".homepageUrl // \"no homepage\"", ".sshUrl", ".url | @uri",
	},
	"project_list": {
		".projects[].title", ".totalCount", ".projects | map({number, title, closed})", ".projects[] | [.number, .title] | @tsv",
		".projects | map(select(.closed | not)) | length", ".projects[0].owner",
	},
	"project_view": {
		".title", ".fields", ".fields.totalCount", ".items.totalCount", ".readme | length", ".public", "{number, url, shortDescription}",
	},
	"project_field_list": {
		".fields[].name", ".fields[] | select(.options) | .options[].name", ".fields | map(.type) | unique", ".totalCount",
	},
	"project_item_list": {
		".items[] | [.id, .content.type // \"-\", .status // \"-\"] | @tsv", ".items[].content.title", ".items | map(.title)", ".totalCount",
		".items[] | select(.labels) | .labels", ".items | map(keys) | add | unique",
	},
}

// ghTemplateGeneric runs on every context: Go template features, every
// gh helper function, and errors.
var ghTemplateGeneric = []string{
	"{{.}}", "{{printf \"%v\" .}}", "{{printf \"%q\" .}}", "{{printf \"%T\" .}}", "{{len .}}", "{{json .}}",
	"{{range $i, $e := .}}{{$i}};{{end}}", "{{range $k, $v := .}}{{$k}}={{printf \"%T\" $v}}\n{{end}}", "{{range .}}{{.}}{{break}}{{end}}",
	"{{range .}}x{{else}}empty{{end}}", "{{with .}}non-empty{{else}}empty{{end}}", "{{if .}}truthy{{else}}falsy{{end}}",
	"{{$x := len .}}{{$x}} {{$x = 2}}{{$x}}", "{{- \" trimmed \" -}}\n", "{{/* a comment */}}after", "a{{\"\\n\"}}b",
	"{{define \"t\"}}[{{.}}]{{end}}{{template \"t\" len .}}", "{{block \"b\" .}}{{len .}}{{end}}", "{{html \"<b>&</b>\"}}", "{{js \"a'b\"}}",
	"{{urlquery \"a b&c\"}}", "{{print 1 2 \"x\" \"y\"}}", "{{println \"line\"}}", "{{slice \"abcdef\" 1 3}}", "{{index \"abc\" 1}}",
	"{{eq 1 1}} {{ne 1 2}} {{lt 1 2}} {{le 2 2}} {{gt 3 2}} {{ge 3 3}}", "{{and 1 0}} {{or 0 2}} {{not true}}", "{{eq \"a\" \"a\" \"b\"}}",
	// gh helpers
	"{{tablerow \"A\" \"BB\" \"CCC\"}}{{tablerow \"dddd\" \"e\" \"f\"}}", "{{tablerow \"x\" 1 2.5 true nil}}", "{{tablerow \"a\"}}{{tablerender}}{{tablerow \"bb\" \"c\"}}",
	"{{tablerow \"multi\\nline\" \"cell\"}}", "{{tablerow \"ünïcödé\" \"日本語\" \"x\"}}", "{{tablerow \"" + strings.Repeat("long ", 40) + "\" \"end\"}}",
	"{{tablerender}}", "{{tablerow}}", "{{timeago \"2024-02-01T00:00:00Z\"}}", "{{timeago \"2020-01-01T00:00:00Z\"}}", "{{timefmt \"2006-01-02 Mon\" \"2024-02-01T10:11:12Z\"}}",
	"{{timefmt \"Jan 2, 2006 at 3:04pm (MST)\" \"2024-02-01T10:11:12+02:00\"}}", "{{truncate 5 \"abcdefghij\"}}", "{{truncate 3 \"ab\"}}",
	"{{truncate 4 \"日本語テキスト\"}}", "{{truncate 0 \"abc\"}}", "{{truncate 5 nil}}", "{{hyperlink \"https://example.com/x\" \"text\"}}",
	"{{hyperlink \"https://example.com/x\" \"\"}}", "{{color \"red\" \"red text\"}}", "{{color \"green+bu\" \"styled\"}}", "{{color \"nosuchcolor\" \"x\"}}",
	"{{\"piped\" | color \"blue\"}}", "{{autocolor \"green\" \"auto\"}}", "{{autocolor \"red+b:white\" 42}}", "{{color \"yellow\" 1.5}}",
	"{{join \", \" (pluck \"x\" (list))}}", "{{contains \"ell\" \"hello\"}} {{hasPrefix \"he\" \"hello\"}} {{hasSuffix \"lo\" \"hello\"}}",
	"{{regexMatch \"^h.*o$\" \"hello\"}} {{regexMatch \"(\" \"x\"}}", "{{replace \"l\" \"L\" \"hello\"}}",
	// errors
	"{{.nope", "{{nosuchfunc}}", "{{end}}", "{{range}}", "{{template \"missing\"}}", "{{index . 99999}}", "{{index 1 1}}", "{{slice . 9 1}}",
	"{{call .}}", "{{len 1}}", "{{tablerow .}}", "{{timeago 1}}", "{{timeago \"not a time\"}}", "{{timefmt \"2006\" \"bad\"}}", "{{timefmt 1 2}}",
	"{{truncate 5 1}}", "{{truncate \"x\" \"y\"}}", "{{pluck \"x\" .}}", "{{join \",\" .}}", "{{color \"red\"}}", "{{color \"red\" .}}",
	"{{hyperlink 1 2}}", "{{printf}}", "{{.a.b.c}}", "{{$undefined}}", "{{range . }}{{.nope.deeper}}{{end}}", "{{eq . 1}}", "{{lt \"a\" 1}}",
	"before{{index . 99999}}after", "{{tablerow \"ok\"}}{{index . 99999}}",
	// gh's documented examples
	"{{range .}}{{hyperlink .url .title}}{{\"\\n\"}}{{end}}",
}

// ghTemplateByContext is per context: gh's documented examples and field
// templates.
var ghTemplateByContext = map[string][]string{
	"pr_list": {
		"{{range .}}{{tablerow (printf \"#%v\" .number | autocolor \"green\") .title .headRefName (timeago .updatedAt)}}{{end}}",
		"{{range .}}{{.number}} {{.title}}{{\"\\n\"}}{{end}}", "{{range .}}{{tablerow .number .author.login (pluck \"name\" .labels | join \", \")}}{{end}}",
		"{{range .}}{{if .isDraft}}draft {{end}}{{.number}}\n{{end}}", "{{range .}}{{truncate 10 .title}}|{{end}}", "{{(index . 0).title}}",
		"{{range .}}{{timefmt \"2006-01-02\" .createdAt}} {{.state | color \"magenta\"}}\n{{end}}", "{{range .}}{{len .comments}} {{len .reviews}}\n{{end}}",
		"{{range .}}{{range .labels}}{{.name}}:{{.color}} {{end}}\n{{end}}", "{{range .}}{{.mergedAt}}|{{.closedAt}}|{{.milestone}}\n{{end}}",
	},
	"pr_view": {
		"{{printf \"#%v\" .number}} {{.title}}\n\n{{.body}}\n\n{{tablerow \"ASSIGNEE\" \"NAME\"}}{{range .assignees}}{{tablerow .login .name}}{{end}}{{tablerender}}\n{{tablerow \"REVIEWER\" \"STATE\" \"COMMENT\"}}{{range .reviews}}{{tablerow .author.login .state .body}}{{end}}\n",
		"{{.title}} by {{.author.login}}", "{{range .statusCheckRollup}}{{tablerow .name .status .conclusion}}{{end}}", "{{.body}}",
		"{{join \", \" (pluck \"login\" .assignees)}}", "{{range .comments}}{{.author.login}}: {{truncate 20 .body}}\n{{end}}", "{{.milestone.title}}",
		"{{if .mergedAt}}merged {{timeago .mergedAt}}{{else}}not merged{{end}}", "{{.headRepositoryOwner.login}}/{{.headRepository.name}}",
	},
	"issue_list": {
		"{{range .}}{{tablerow (printf \"#%v\" .number | autocolor \"green\") .title (pluck \"name\" .labels | join \", \" | color \"yellow\")}}{{end}}",
		"{{range .}}{{hyperlink .url (printf \"#%v\" .number)}} {{.title}}\n{{end}}", "{{range .}}{{.author.login}}\n{{end}}",
	},
	"issue_view": {
		"{{.number}}: {{.title}}\n{{.body}}", "{{range .labels}}{{.name | color \"cyan\"}} {{end}}", "{{range .comments}}{{tablerow .author.login (timeago .createdAt)}}{{end}}",
	},
	"run_list": {
		"{{range .}}{{tablerow .databaseId .workflowName .status .conclusion (timeago .createdAt)}}{{end}}",
		"{{range .}}{{if eq .conclusion \"failure\"}}{{.url}}\n{{end}}{{end}}",
	},
	"run_view": {
		"{{.workflowName}} {{.status}}\n{{range .jobs}}{{tablerow .name .conclusion}}{{range .steps}}{{tablerow \"\" .name .conclusion}}{{end}}{{end}}",
	},
	"repo_view": {
		"{{.nameWithOwner}} ({{.visibility}}) default {{.defaultBranchRef.name}}", "{{.owner.login}} {{.stargazerCount}} {{.forkCount}}",
	},
	"project_list": {
		"{{range .projects}}{{tablerow .number .title .closed}}{{end}}", "{{.totalCount}}",
	},
	"project_item_list": {
		"{{range .items}}{{tablerow .id .title .status}}{{end}}", "{{range .items}}{{.content.type}}\n{{end}}",
	},
	"project_field_list": {
		"{{range .fields}}{{.name}} ({{.type}})\n{{end}}",
	},
	"project_view": {
		"{{.title}}: {{.items.totalCount}} items, {{.fields.totalCount}} fields\n",
	},
}

// ghFormatTTYJQ and ghFormatTTYTemplates also run on a color terminal
// (indented, colored jq output; colored helpers; the terminal width).
var ghFormatTTYJQ = []string{".", ".[0]?", "keys", "[.. | scalars] | .[0:5]", "{a: 1, b: [true, null, \"x\"]}", "\"raw string\"", "1, 2.5",
	"null", "[]", "{}", ".nope.deeper", "error(\"tty error\")", ".[", "env.GW_FMT_TEST"}
var ghFormatTTYTemplates = []string{"{{tablerow \"A\" \"B\"}}{{tablerow \"ccc\" \"dddd\"}}", "{{autocolor \"green\" \"auto\"}}",
	"{{color \"red\" \"red\"}}", "{{hyperlink \"https://example.com\" \"link\"}}", "{{tablerow \"" + strings.Repeat("wide ", 30) + "\" \"x\"}}",
	"{{truncate 8 \"truncate me please\"}}", "{{len .}}", "{{.nope"}

// ghFormatData is a fixture state the corpus also runs against.
type ghFormatData struct {
	name                        string
	prMode, issueMode, runsMode string
	customBody                  string
	contexts                    []string // which contexts run; nil means pr_view and issue_view
}

func ghFormatDataVariants() []ghFormatData {
	return []ghFormatData{
		// nulls, empty strings and empty arrays
		{name: "empty", prMode: "empty", issueMode: "empty"},
		// no results
		{name: "list_empty", prMode: "list_empty", issueMode: "list_empty", runsMode: "empty", contexts: []string{"pr_list", "issue_list", "run_list"}},
		// control characters in every text field (gh rewrites them as go-gh's API transport does)
		{name: "scrub", prMode: "scrub", issueMode: "scrub"},
		{name: "unicode", customBody: "ünïcödé — 日本語 — emoji 😀👍🏽 — combining e\u0301 — RTL \u202eabc\u202c — zero\u200bwidth — <b>&amp;</b> \"quoted\" \\back\\slash\ttab\nnewline\r\nCRLF"},
		{name: "long", customBody: strings.Repeat("A long body line with words. ", 2000) + "\n" + strings.Repeat("x", 60000)},
	}
}

type ghFormatCase struct {
	data  string
	ctx   ghFormatContext
	flag  string // "--jq" or "--template"
	expr  string
	tty   bool
	label string
}

// ghFormatCorpusCases expands the tables.
func ghFormatCorpusCases() []ghFormatCase {
	var cases []ghFormatCase
	add := func(data string, ctx ghFormatContext, flag, expr string, tty bool, label string) {
		cases = append(cases, ghFormatCase{data: data, ctx: ctx, flag: flag, expr: expr, tty: tty, label: label})
	}
	ctxs := ghFormatContexts()
	byName := map[string]ghFormatContext{}
	for _, c := range ctxs {
		byName[c.name] = c
	}
	for _, c := range ctxs {
		for i, e := range ghJQGeneric {
			add("populated", c, "--jq", e, false, fmt.Sprintf("jq_generic_%03d", i))
		}
		for i, e := range ghJQByContext[c.name] {
			add("populated", c, "--jq", e, false, fmt.Sprintf("jq_ctx_%03d", i))
		}
		for i, e := range ghTemplateGeneric {
			add("populated", c, "--template", e, false, fmt.Sprintf("tmpl_generic_%03d", i))
		}
		for i, e := range ghTemplateByContext[c.name] {
			add("populated", c, "--template", e, false, fmt.Sprintf("tmpl_ctx_%03d", i))
		}
	}
	// Every field gw gh serves, alone, through jq and a template.
	for _, c := range ctxs {
		fieldsAt := slices.Index(c.args, "--json")
		if fieldsAt < 0 {
			continue
		}
		for _, f := range strings.Split(c.args[fieldsAt+1], ",") {
			one := ghFormatContext{name: c.name + "_" + f, args: append(slices.Clone(c.args[:fieldsAt+1]), f)}
			add("populated", one, "--jq", ".", false, "field_jq")
			add("populated", one, "--template", "{{range $k, $v := .}}{{$k}}={{$v}};{{end}}", false, "field_tmpl")
		}
	}
	// Data variants.
	for _, d := range ghFormatDataVariants() {
		names := d.contexts
		if names == nil {
			names = []string{"pr_view", "issue_view"}
		}
		for _, n := range names {
			c := byName[n]
			for i, e := range ghJQGeneric {
				add(d.name, c, "--jq", e, false, fmt.Sprintf("jq_generic_%03d", i))
			}
			for i, e := range ghJQByContext[n] {
				add(d.name, c, "--jq", e, false, fmt.Sprintf("jq_ctx_%03d", i))
			}
			for i, e := range ghTemplateGeneric {
				add(d.name, c, "--template", e, false, fmt.Sprintf("tmpl_generic_%03d", i))
			}
			for i, e := range ghTemplateByContext[n] {
				add(d.name, c, "--template", e, false, fmt.Sprintf("tmpl_ctx_%03d", i))
			}
		}
	}
	// Terminal.
	for _, n := range []string{"pr_list", "pr_view", "run_list", "repo_view", "project_item_list"} {
		c := byName[n]
		for i, e := range ghFormatTTYJQ {
			add("populated", c, "--jq", e, true, fmt.Sprintf("tty_jq_%03d", i))
		}
		for i, e := range ghFormatTTYTemplates {
			add("populated", c, "--template", e, true, fmt.Sprintf("tty_tmpl_%03d", i))
		}
	}
	return cases
}

// ghFirstDiff describes where gw and oracle first differ.
func ghFirstDiff(gw, oracle []byte) string {
	if bytes.Equal(gw, oracle) {
		return "equal"
	}
	i := 0
	for i < len(gw) && i < len(oracle) && gw[i] == oracle[i] {
		i++
	}
	from := max(0, i-60)
	return fmt.Sprintf("differ at byte %d of gw %d / oracle %d:\n    gw     ...%q\n    oracle ...%q",
		i, len(gw), len(oracle), gw[from:min(len(gw), i+80)], oracle[from:min(len(oracle), i+80)])
}

// TestGHFormatCorpusSize keeps the corpus from shrinking by accident.
func TestGHFormatCorpusSize(t *testing.T) {
	if n := len(ghFormatCorpusCases()); n < 3000 {
		t.Fatalf("corpus has %d cases, want at least 3000", n)
	}
}

// TestGHFormatOracle runs the --jq and --template corpus through gh 2.107.0
// and gw gh and requires byte-identical stdout, stderr and exit status.
func TestGHFormatOracle(t *testing.T) {
	e := newGHProjectEnv(t,
		"github:read=Acme/widgets", "github:pull-requests:read=Acme/widgets", "github:issues:read=Acme/widgets",
		"github:actions:read=Acme/widgets", "github:contents:read=Acme/widgets",
		"github:projects:read=Acme/1", "github:projects:read=Acme/2", "github:projects:read=Acme/3", "github:projects:read=Acme/99")
	st := e.h.upstream.state
	cases := ghFormatCorpusCases()
	groups := map[string][]ghFormatCase{}
	var order []string
	// The project contexts run with the fake's project model on; the
	// others with it off, as in their own oracle tests (the project model
	// answers issue and pull request projectItems for gh's queries only).
	for _, c := range cases {
		key := c.data
		if strings.HasPrefix(c.ctx.name, "project_") {
			key += "_projects"
		}
		if _, ok := groups[key]; !ok {
			order = append(order, key)
		}
		groups[key] = append(groups[key], c)
	}
	variants := map[string]ghFormatData{"populated": {name: "populated"}}
	for _, d := range ghFormatDataVariants() {
		variants[d.name] = d
	}
	var compared atomic.Int64
	for _, name := range order {
		d := variants[strings.TrimSuffix(name, "_projects")]
		t.Run(name, func(t *testing.T) {
			st.mu.Lock()
			st.projects = nil
			if strings.HasSuffix(name, "_projects") {
				st.projects = e.fixture
			}
			st.prMode, st.issueMode, st.runsMode = "populated", "populated", "populated"
			if d.prMode != "" {
				st.prMode = d.prMode
			}
			if d.issueMode != "" {
				st.issueMode = d.issueMode
			}
			if d.runsMode != "" {
				st.runsMode = d.runsMode
			}
			st.customBodyActive, st.customBody = d.customBody != "", d.customBody
			st.checksMode, st.repoMode, st.multiPage = "", "", false
			st.mu.Unlock()
			for _, c := range groups[name] {
				t.Run(c.ctx.name+"/"+c.label, func(t *testing.T) {
					t.Parallel()
					args := append(slices.Clone(c.ctx.args), c.flag, c.expr)
					env := []string{ghFormatEnvValue}
					var oCode, gCode int
					var oOut, oErr, gOut, gErr []byte
					if c.tty {
						env = append(env, "TERM=xterm-256color")
						oCode, oOut, oErr = ghProjectPTY(t, e.dir, e.oracleEnv(env...), e.oracle, args...)
						gCode, gOut, gErr = ghProjectPTY(t, e.dir, e.gwEnv(env...), e.gw, append([]string{"gh"}, args...)...)
					} else {
						o := runCapturedSubprocess(t, e.dir, e.oracleEnv(env...), nil, e.oracle, args...)
						g := runCapturedSubprocess(t, e.dir, e.gwEnv(env...), nil, e.gw, append([]string{"gh"}, args...)...)
						oCode, oOut, oErr = o.code, o.stdout, o.stderr
						gCode, gOut, gErr = g.code, g.stdout, g.stderr
					}
					// go-gh's table printer panics on rows of different
					// lengths, in gh as in gw gh: the panic message must
					// match, the goroutine trace (paths, addresses) cannot.
					if bytes.HasPrefix(oErr, []byte("panic: ")) {
						oErr, _, _ = bytes.Cut(oErr, []byte("\n"))
						gErr, _, _ = bytes.Cut(gErr, []byte("\n"))
					}
					if gCode != oCode || !bytes.Equal(gOut, oOut) || !bytes.Equal(gErr, oErr) {
						t.Fatalf("%s %q differs: exit gw=%d oracle=%d\n  stdout: %s\n  stderr: %s",
							c.flag, c.expr, gCode, oCode, ghFirstDiff(gOut, oOut), ghFirstDiff(gErr, oErr))
					}
					compared.Add(1)
				})
			}
		})
	}
	requireTripwireUntouched(t, e.poisonMark)
	t.Logf("compared %d of %d corpus cases with gh 2.107.0", compared.Load(), len(cases))
}
