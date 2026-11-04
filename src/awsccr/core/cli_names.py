"""AWS CLI naming shared by generated repro commands and the call log (D-060, D-095)."""

from __future__ import annotations

# API service names the AWS CLI spells differently.
CLI_SERVICE = {"s3": "s3api", "config": "configservice", "codedeploy": "deploy"}
# Services whose CLI commands take no --region.
GLOBAL_CLI = {"iam", "cloudfront", "route53", "organizations", "sts", "waf"}
