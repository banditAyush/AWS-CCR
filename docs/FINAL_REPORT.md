# Final report

The aws-ccr tool is complete for the current catalog: every one of the 174 active checks in `data/checks_catalog.csv` has a registered, tested, read-only implementation. Nothing is deferred (`docs/DEFERRED.md` is empty). All gates pass: `ruff check`, `ruff format --check`, `mypy` (strict), 828 tests (`pytest -n auto`), `awsccr validate --strict`, `awsccr gen-policy --check`, and the strict catalog coverage test.

A full run against the owner's test account (one region, standing read-only authorization) completes all 174 checks in about 20 seconds with no errors: 26 VULNERABLE, 9 NOT_VULNERABLE, 10 MANUAL_REVIEW, 129 NOT_APPLICABLE (most services have no resources there).

## What was built

| Area | What it does |
|---|---|
| Catalog (`scripts/build_catalog.py`) | Parses the tracker's Test Cases sheet into 174 stable check IDs across 43 services, with ratings, remarks, overlap owners and the DO NOT REPORT flag. `docs/CATALOG_REVIEW.md` lists what was inferred. |
| Core (`src/awsccr/core/`) | Sessions (profile or assume-role with ExternalId/MFA), region resolution, read-only call/paginate wrappers that refuse mutating and data-reading APIs, cached collectors, self-registering checks, a parallel runner, and status aggregation that never reads a failure as clean. |
| Output (`src/awsccr/reporting/`) | `output/<client>/<timestamp>/<service>/<check>/` with all/vulnerable resources as JSON and CSV, plus `summary.json`, `summary.csv` and `operations.json`. Secrets are redacted; CSV cells are guarded against formula injection. |
| Excel report (`awsccr report-excel`) | Fills Status and Affected Resources on a copy of the master tracker; the master is never written. |
| IAM policy (`awsccr gen-policy`) | Builds `iam-policy/readonly-audit-policy.json` (166 read-only actions, 5,078 of 6,144 characters) from the code's own API calls; fails on any non-read-only action. |
| Checks | 174 checks in 43 service packages, with 13 shared owner modules for overlapping checks. |

### Checks per service

| Service | Prefix | Checks | Partial | Reuses (check → owner) |
|---|---|---|---|---|
| EC2 | EC2 | 11 | 1 | EC2-09→EC2-08 |
| IAM | IAM | 17 | 1 | IAM-17→CT-04 |
| S3 | S3 | 9 |  |  |
| RDS | RDS | 14 | 2 | RDS-02→EC2-08 |
| AWS Lambda | LAMBDA | 8 | 3 | LAMBDA-02→IAM-05 |
| EKS | EKS | 6 |  | EKS-02→EC2-08, EKS-05→IAM-05 |
| VPC | VPC | 7 |  |  |
| CloudFormation | CFN | 2 |  | CFN-01→IAM-05 |
| API Gateway | APIGW | 6 | 1 | APIGW-01→WAF-01 |
| CloudTrail | CT | 10 |  | CT-06→S3-06, CT-09→S3-01 |
| CloudWatch | CW | 4 |  |  |
| AWS Cert Manager | ACM | 2 |  |  |
| Elastic Beanstalk | EB | 2 |  | EB-01→ELB-01 |
| CloudFront | CF | 7 | 1 | CF-02→WAF-01 |
| AWS Config | CONFIG | 2 |  |  |
| Route 53 | R53 | 4 |  |  |
| AWS KMS | KMS | 2 |  |  |
| SNS | SNS | 3 |  |  |
| SQS | SQS | 2 |  |  |
| ELB | ELB | 3 |  | ELB-02→EC2-08 |
| ELBv2 only | ELBV2 | 2 |  |  |
| SES | SES | 3 |  |  |
| Secrets Manager | SM | 2 |  |  |
| Security Hub | SECHUB | 1 |  |  |
| DynamoDB | DDB | 3 |  | DDB-02→RDS-09 |
| ECR | ECR | 3 |  |  |
| Redshift | REDSHIFT | 7 |  | REDSHIFT-03→EC2-08 |
| Glue | GLUE | 2 |  |  |
| AWS SSM | SSM | 1 |  |  |
| EFS | EFS | 2 |  | EFS-02→RDS-09 |
| AWS Inspector | INSPECTOR | 2 |  |  |
| AWS GuardDuty | GUARDDUTY | 1 |  |  |
| Network Firewall | NFW | 2 |  |  |
| SageMaker | SAGEMAKER | 3 |  |  |
| EMR | EMR | 2 |  | EMR-01→REDSHIFT-02 |
| ASG | ASG | 1 | 1 | ASG-01→EC2-05 |
| Workspaces | WORKSPACES | 1 |  |  |
| Kinesis | KINESIS | 1 |  |  |
| WAF | WAF | 2 |  |  |
| AppFlow | APPFLOW | 1 |  |  |
| Backup | BACKUP | 3 |  |  |
| Amazon MQ | MQ | 4 |  |  |
| Amazon Neptune | NEPTUNE | 4 |  |  |

Partial checks evaluate what the API exposes, attach evidence, and report MANUAL_REVIEW when nothing is vulnerable.

## Decisions

All 53 decisions are in [`docs/DECISIONS.md`](DECISIONS.md) (D-001 to D-053), each with its context, the choice made and how to change it. Where the tracker was ambiguous, the more conservative reading was taken (flag more, never less). The ones most worth reviewing:

- **D-009, D-010**: catalog readings of the tracker (CT-05 do-not-report scope; the strong password policy remark).
- **D-012**: report values go on the test-case row, even where S. No. sits on another row.
- **D-040, D-041, D-048, D-049 to D-052**: "not using CMK" is a finding wherever the tracker rates it (SSE-S3 and AWS managed keys count).
- **D-044**: per-trail CloudTrail checks run once per account instead of per region; proposed catalog scope change.
- **D-045**: `services/lambda_/` (keyword slug); Lambda runtime deprecation dates are a hand-maintained table.
- **D-051**: DDB-02 requires both PITR and a backup; SSM-01 flags every non-SecureString parameter.
- **D-053**: the Inspector status read added as a read-only exception; integration of the parallel work.

## Deferred checks

None. Every catalog ID is implemented.

## Known limitations

- **Real-account coverage.** The owner's test account had resources for EC2, IAM, VPC and account-level settings only, and the deliberately vulnerable testbed (EC2/IAM) was destroyed after Phase 5. All other services are verified by moto or fixture tests plus a live run that confirmed the API calls succeed with no errors. A testbed for S3, RDS, Lambda and the other services would let their detection logic be confirmed live.
- **moto gaps** were filled with fixture data and are listed per service in the decisions (for example ListProtectedResources, DescribeClusterVersions, ListFunctionUrlConfigs, Security Hub standards, SES v2 DKIM states, and Inspector).
- **Hand-maintained data**: Lambda runtime deprecation dates (`services/lambda_/runtimes.py`) must be checked against the AWS runtimes page before each client run.
- **Not covered**: Redshift Serverless, EKS Fargate profiles, WAF on AppSync/Cognito/App Runner/Verified Access, WAF Classic, and security-group rules that reference managed prefix lists (treated as not open).
- **Manual review will be common for**: R53-03 (records pointing to endpoints that cannot be verified), the Lambda resource-policy checks, RDS-07 for Oracle/Db2, CF-07, APIGW-04 and ASG-01.
- **IAM policy permissions to confirm on real resources**: Elastic Beanstalk DescribeEnvironmentResources and its supporting reads (D-053). The policy is at 83% of the managed-policy size limit; the generator warns if it is exceeded and would need splitting.
- **Excel**: openpyxl drops non-visual workbook parts (SharePoint metadata, printer settings); verified that the report opens normally in Excel.
- **Housekeeping**: a `ccr-test-vpc` from the testbed still exists in the test account.

## Running a review end to end

```bash
# one-time setup
python3.12 -m venv .venv && .venv/bin/pip install -e ".[dev]"
cp config/settings.example.yaml config/settings.yaml   # targets, regions; gitignored

# give the client's audit role iam-policy/readonly-audit-policy.json, then:
.venv/bin/awsccr whoami --profile <profile>             # confirm the account first
.venv/bin/awsccr run --client <client> --profile <profile> --regions <r1,r2|all>
.venv/bin/awsccr report-excel --run output/<client>/<timestamp>
```

`config/checks.yaml` holds thresholds (key ages, admin ports, runtime window, backup retention), severity overrides and disabled checks. Output stays in `output/` (gitignored). Add a service with `docs/ADDING_A_SERVICE.md`, then `awsccr gen-policy` and `awsccr validate --strict`.

## Remaining tasks for the user

1. Review `docs/DECISIONS.md` in one pass, especially the items listed under Decisions above.
2. Review `docs/CATALOG_REVIEW.md` (how the tracker was parsed, and the 21 controls whose S. No. is on another row).
3. Add CIS references from the official CIS PDF (`cis_reference` is empty in the catalog).
4. Confirm the TBD severities (46 checks carry `rating_options`; set choices in `config/checks.yaml` `severity_overrides` or per finding).
5. Decide on the D-044 proposal (mark the per-trail CloudTrail checks global in the catalog).
6. Verify the Lambda runtime dates and the Beanstalk permissions before the first client run.
7. Delete the leftover `ccr-test-vpc` in the test account.
