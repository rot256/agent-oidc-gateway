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

Baxter supports commercial AWS regions, EC2 and STS Query API requests
and path-style S3 requests. Targets are limited to 512 bytes. Object keys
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
with a scoped role session and streams the response back. AWS credentials
stay on the server. Ending the grant stops further requests under it.
