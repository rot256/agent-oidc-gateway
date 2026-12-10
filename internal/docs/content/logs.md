# Gateway log

`gw logs` prints the gateway's log of the last 24 hours. It needs a
`gateway:logs` grant, which always needs a person's approval:

```sh
gw add gateway:logs
gw wait
gw logs
gw logs | grep <log id>
```

There is no standing access to the log, not even to your own entries.
The grant shows every entry: all agents and all repositories.

`gw logs` takes no arguments. It prints one JSON object per line, oldest
first, exactly as the gateway wrote it. Each line has `time`, `level` and
`msg` fields and the event's own fields, such as `principal_id` and
`client` for the agent involved, and `log_id` where a refusal message
named a log id. Filter the output yourself, with `grep` or `jq`.

The gateway keeps at most 32 MiB of log lines. When the last 24 hours
exceed that, it drops the oldest lines first, and `gw logs` says so on
stderr after printing the rest.

Each read is itself logged, as a `gateway_logs_read` entry naming the
reader and its grant.

Without the grant, `gw logs` fails with `grant_missing` and prints the
`gw add` command to run.

## HTTP

`GET /gw/v1/logs` with the workspace's client certificate returns the lines
as `application/x-ndjson`. The response carries `X-Gw-Logs-Truncated: true`
when the oldest lines of the window were dropped. Without a live
`gateway:logs` grant it returns HTTP 403 `grant_missing` with
`need: [{"permission": "gateway:logs", "target": ""}]`.
