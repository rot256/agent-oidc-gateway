# Gateway log

`gw logs` prints the gateway's log of the last 24 hours. It needs a
`gateway:logs` grant. The gateway's policy decides whether a person
must approve it or it is approved at once:

```sh
gw add gateway:logs
gw wait
gw logs
gw logs | grep <log id>
```

There is no standing access to the log, not even to your own entries:
even where no approval is needed, `gw logs` works only after
`gw add gateway:logs`.
The grant shows every entry: all agents and all repositories, including
the ref names GitHub reports for other agents' pushes.

`gw logs` takes no arguments. It prints one JSON object per line, oldest
first, exactly as the gateway wrote it. Each line has `time`, `level` and
`msg` fields and the event's own fields, such as `principal_id` and
`client` for the agent involved, and `log_id` where a refusal message
named a log id. Filter the output yourself, with `grep` or `jq`.

The gateway keeps the log in memory only, so after a gateway restart
`gw logs` starts empty. It keeps at most 32 MiB of log lines. When the
last 24 hours exceed that, it drops the oldest lines first, and `gw logs`
says so on stderr after printing the rest.

Some lines are not kept for `gw logs`, though the gateway still writes
them to its own output: lines caused by connections that did not
authenticate (requests without a client certificate, bootstrap token or
bearer, SSH connections without a valid certificate, failed sign-ins to
the approval pages, HTTP server errors) and TLS handshake errors. Anyone
who can reach the gateway can cause those, and they would otherwise push
out the entries you are looking for.

Each read is itself logged, as a `gateway_logs_read` entry naming the
reader and its grant.

Without the grant, `gw logs` fails with `grant_missing` and prints the
`gw add` command to run.

## HTTP

`GET /gw/v1/logs` with the workspace's client certificate returns the lines
as `application/x-ndjson`. The response carries `X-Gw-Logs-Truncated: true`
when the oldest lines of the window were dropped. Without a live
`gateway:logs` grant it returns HTTP 403 `grant_missing` with
`need: [{"permission": "gateway:logs", "target": ""}]`. If the grant ends
while the response is being sent, the gateway stops sending, and the
response ends short of its `Content-Length`. Sending may take up to ten
minutes. Each identity can have one read in progress: a second read
while the first is still being sent returns HTTP 429 `limit_reached`.
