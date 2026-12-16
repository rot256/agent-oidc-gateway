# Testing the AWS proxy

The tests run without an AWS account. They use local fixtures for STS
and the final service response.

## Request mapping and signing

```sh
go test -race ./internal/aws/... ./internal/config ./internal/credservice
```

The request tests map native EC2, S3 and STS traffic to actions, regions
and exact resources. The signing tests exercise session reuse, concurrent
renewal, cancellation, and grants shorter than the STS session. The
authorization tests cover approval, role changes and agent isolation. They
also revoke access during role issuance and while S3 is processing a read.

## Session policy

```sh
npm ci --ignore-scripts --prefix internal/aws/testdata/iam-offline
go test -race -tags=awsoffline -count=1 -run '^TestAWSOffline' ./internal/aws
```

The IAM simulator applies the generated session policy to a role with
broader S3 access. It checks the expected read, a different object,
a write, a different region and the expiration boundary. The simulator
cannot verify a deployed role's trust policy or AWS service behavior.

## Native tools

Use the repository's pinned tools on Linux.

```sh
python3 scripts/provision-oracle-tools.py \
  --manifest scripts/oracle-tools.json --dest "$PWD/.oracle-tools"
python3 -m venv .oracle-python
.oracle-python/bin/python -m pip install \
  --require-hashes --only-binary=:all: -r scripts/aws-oracle-requirements.txt
export GW_AWS_ORACLE="$PWD/.oracle-tools/bin/aws"
export GW_AWS_PYTHON_ORACLE="$PWD/.oracle-python/bin/python"
export GW_REQUIRE_AWS_ORACLE=1
go test -race -tags=e2e -count=1 -run '^TestAWS' ./cmd/bx ./e2e
```

`TestAWSNativeOracle` runs the real AWS CLI through `bx aws`, the `aws`
symlink and `bx run`, plus boto3 through `bx run`. The requests cross
the loopback relay and Baxter's mutually authenticated HTTP/3 endpoint.
The CLI cases cover every supported action across EC2, S3 and STS, including
a multipart upload. The fixture checks the role session, destination,
operation and payload. The CLI must display Baxter's reason or the exact
permission to request for a refused operation. Those requests must stop
before reaching STS or the service.

Use a subtest filter to run just one scenario, for example
`go test -v -tags=e2e -count=1 -run '^TestAWSNativeOracle$/^denied$' ./e2e`.
