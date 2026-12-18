# Access through `bx`

You hold no credentials. At the start of a task, run `bx intent` with a short
description of the task. A human approves it, and each later request for access
is checked against what it says, so a request it does not clearly cover is
refused.

Write one sentence on what the task is, then one bullet for each thing you
will need to do. Start each bullet with a verb and name the exact thing it acts
on. Include the reading. If the user set a limit, add it as a last line.

```sh
bx intent "Fix the flaky TestRelayCompletionGrid test in acme/widgets.
- Read acme/widgets, its pull requests and its CI runs
- Push to branch agent/<your name>/fix-relay-grid in acme/widgets
- Open a pull request from that branch into main
- Reply to review comments on that pull request
No merge."
```
