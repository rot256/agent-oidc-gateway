# AWS

Use the installed AWS CLI with a region selected in the command or environment.

```sh
bx aws --region us-east-1 ec2 describe-instances
bx aws --region us-east-1 s3 cp s3://example-bucket/config/app.json -
```

A symlink named `aws` pointing to `bx` earlier on `PATH` also handles plain
`aws`. Keep the real AWS CLI installed later on `PATH`.

Baxter decides access when a request arrives. A single command may require
several actions. For example, downloading an object can check its metadata
before reading its contents. Both calls use the same object read permission.
Copying that file back needs a separate write permission.

With standing access or an approved intent, start with the command. If the
operator must approve a grant, use the pair in the error and follow the
[request flow](/gw/v1/docs/requests). For example,

```sh
bx add aws:s3:GetObject=us-east-1@arn:aws:s3:::example-bucket/config/app.json
```

## Supported requests

The target is the signing region, such as `us-east-1`. Append an exact ARN
for a bucket (`us-east-1@arn:aws:s3:::example-bucket`) or object
(`us-east-1@arn:aws:s3:::example-bucket/config/app.json`). Use the bucket's
own region. Only the operator's rules can contain wildcards.

| Permission | Target | What it covers |
| --- | --- | --- |
| `aws:sts:GetCallerIdentity` | Region | Identify the role session |
| `aws:ec2:DescribeAvailabilityZones` | Region | Availability zones |
| `aws:ec2:DescribeInstances` | Region | Instance descriptions |
| `aws:ec2:DescribeRegions` | Region | AWS regions visible to the account |
| `aws:ec2:DescribeSecurityGroups` | Region | Security groups |
| `aws:ec2:DescribeSubnets` | Region | Subnets |
| `aws:ec2:DescribeVolumes` | Region | EBS volumes |
| `aws:ec2:DescribeVpcs` | Region | VPCs |
| `aws:s3:ListAllMyBuckets` | Region | List buckets |
| `aws:s3:GetBucketLocation` | Bucket | Look up a bucket’s region |
| `aws:s3:ListBucket` | Bucket | List objects or check a bucket |
| `aws:s3:GetObject` | Object | Download or check an object |
| `aws:s3:PutObject` | Object | Create or replace an object, including multipart uploads |
| `aws:s3:AbortMultipartUpload` | Object | Cancel a multipart upload |
| `aws:s3:DeleteObject` | Object | Delete an object |

An EC2 filter only limits that query's result. The permission covers the
action throughout the region. Likewise, listing a prefix requires permission
to list the bucket. `bx caps --full` shows which actions your client can use.

### SQS

```sh
bx aws --region us-west-2 sqs get-queue-url --queue-name jobs
bx aws --region us-west-2 sqs send-message \
  --queue-url https://sqs.us-west-2.amazonaws.com/123456789012/jobs \
  --message-body hello
```

`aws:sqs:ListQueues` covers the region. All other queue actions use an
exact queue ARN, for example
`aws:sqs:SendMessage=us-west-2@arn:aws:sqs:us-west-2:123456789012:jobs`.
Use the regional HTTPS queue URL in the configured account. Message
batches use the same permission as a single send, delete or visibility
change. Reading messages, purging the queue and deleting it have separate
permissions. Creating a tagged queue also requires `aws:sqs:TagQueue`.

### Lambda

```sh
bx aws --region us-west-2 lambda get-function --function-name worker
bx aws --region us-west-2 lambda invoke --function-name worker \
  --qualifier live result.json
```

Use the function ARN with its qualifier when present, for example
`aws:lambda:InvokeFunction=us-west-2@arn:aws:lambda:us-west-2:123456789012:function:worker:live`.
Function metadata omits environment variables and signed code download URLs.
Invocation results contain the function's own output.

Baxter checks deployment, configuration, aliases, versions, tags and event
source mappings separately. Creating a function or changing its role also
requires `aws:iam:PassRole` for exactly that role, restricted to Lambda.
Creating a tagged function also requires `aws:lambda:TagResource`.

To create an event source mapping, specify `REGION@SOURCE-ARN@FUNCTION-ARN`.
The source can be an SQS queue, a Kinesis stream or a DynamoDB stream in
the same account and region. Existing mappings use the mapping ARN. An
update that specifies a function also names that destination after a second
`@`.

### Full role access

An operator can enable `aws:full` for operations beyond the scoped catalog.
This permission takes no target. It covers the whole dedicated role, including
any credential issuance allowed by IAM. Baxter keeps the signing session on
the server and reuses it for this agent's grant. A scoped call uses its own
role when authorized. A scoped refusal can use existing full access or
standing access. It never triggers a broader intent decision or retries
an AWS denial with a different role.

The full role supports standard SigV4 requests to commercial AWS endpoints
in the pinned SDK catalog. Custom hosts, endpoint discovery, SigV4a,
and event streams are outside this support. Requests other than streamed
S3 uploads are limited to 70 MiB. Service-specific responses and headers
may require additional support.

### Scoped limits

Baxter supports commercial AWS regions, EC2 and STS Query API requests,
path-style S3 requests, SQS JSON and Lambda REST requests. Targets are limited to 512 bytes. Object keys
can contain ASCII letters, digits and `_+=,.@:/-`, with no `.` or `..`
path segments. Unsupported services, operations, paths and options fail.
The CLI wrapper rejects overrides for the endpoint, profile, signing and
TLS verification.

## SDKs

```sh
AWS_DEFAULT_REGION=us-east-1 bx run python report.py
```

The [program launcher](/gw/v1/docs/run) sets the same private HTTPS endpoint
and trust bundle used by the CLI. The program must use `AWS_ENDPOINT_URL`,
`AWS_CA_BUNDLE` and the supplied environment identity. A program that closes
the inherited CA descriptor or replaces those settings may fail. Scripts
using boto3 can call the supported operations directly.

## What reaches AWS

The CLI or SDK connects to a temporary loopback endpoint. Its local session
value authenticates only to that invocation of `bx`. The client removes local
authentication before forwarding the request over mutual TLS to Baxter.
Baxter determines the action and resource, checks access, signs the request
with the selected role session and streams the response back. AWS credentials
stay on the server. Ending the grant stops further requests under it.
