# AWS

Run the installed AWS CLI through Baxter. If the `aws` symlink to `bx` comes
first on `PATH`, plain `aws` does the same thing.

```sh
bx aws --region us-east-1 s3 cp s3://example-bucket/config/app.json -
```

Baxter checks each API call. One command can make several calls. Under an
approved intent, run the command and let Baxter ask for each permission it
needs. If human approval is required, use the exact pair in the error and
follow the [approval flow](requests.md). Check `bx caps --full` for the
permissions available to your client.

```sh
bx add aws:s3:GetObject=us-east-1@arn:aws:s3:::example-bucket/config/app.json   # standing
```

## Supported permissions

Use the region alone for regional operations. For an S3 bucket or object,
use `REGION@ARN` with the exact bucket or object ARN. A filter on an EC2
query or a prefix on an S3 listing narrows the returned data. The grant
still covers that action across the region or bucket.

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

## Queues and functions

Use the native SQS and Lambda commands. `bx caps --full` lists the configured
actions. Queue and function operations use an exact ARN in the configured
account. A qualified function includes its alias or version in the ARN.

```sh
bx aws --region us-west-2 sqs get-queue-url --queue-name jobs
bx aws --region us-west-2 lambda get-function --function-name worker
```

SQS batch operations use the single-message IAM action. Passing a Lambda
execution role needs separate `aws:iam:PassRole` access on the exact role.
To create a mapping, name both the source and the destination with
`REGION@SOURCE-ARN@FUNCTION-ARN`. See `bx docs aws`.

## Scripts

An SDK calls AWS directly, so the CLI symlink has no effect on it. Run the
script with `AWS_DEFAULT_REGION=us-east-1 bx run python report.py`. The
SDK must honor `AWS_ENDPOINT_URL` and `AWS_CA_BUNDLE`. Keep the endpoint,
CA and identity settings supplied by `bx`. The values in the child process
work only with its private relay. AWS credentials stay on Baxter.

Unsupported operations and options fail. See `bx docs aws` for limits.
