"""IAM privilege-escalation and least-privilege analysis (D-081): a run-level report.

A post-process step, not a catalog check. It reads the cached
``GetAccountAuthorizationDetails`` result (``IamCollector.authorization_details``)
and never calls AWS. For every user (including group-inherited policies) and
every non-service-linked role it computes the effective allowed actions and
reports:

* ``full_admin`` - AdministratorAccess or an Allow of ``*`` on ``*``;
* ``privilege_escalation`` - the well-known escalation paths (``PRIVESC_RULES``);
* ``data_exfiltration``, ``resource_exposure``, ``credentials_exposure`` -
  sensitive actions granted on all resources;
* ``infrastructure_modification`` - service-level wildcards (``ec2:*``) or
  ``NotAction`` allows on all resources.

Conservative interpretation (flag more, never less): Conditions never stop a
grant (the finding is marked ``conditional``), Allow+NotAction allows every
action not listed, and a Deny cancels a grant only when it has no Condition and
covers the action on ``*``. Permission boundaries, SCPs, resource policies and
session policies are not evaluated (listed under ``limitations``).

Written as ``iam_analysis.json`` / ``iam_analysis.csv`` next to ``summary.json``.
The pure API (``analyse``, ``role_capabilities``, ``principal``) is reused by the
attack-path work.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.postprocess import PostContext, step
from awsccr.services.iam.collector import IamCollector
from awsccr.shared import attack_catalog
from awsccr.shared.iam_policy import (
    ADMIN_POLICY_SUFFIX,
    AuthorizationDetails,
    PolicySource,
    _matches,
    admin_sources,
    as_list,
    is_service_linked,
    normalize_document,
    permissive_findings,
    statements,
)

if TYPE_CHECKING:
    from awsccr.core.runner import RunResult

ARTIFACT = "iam_analysis"
MEMO_KEY = "auth_details"  # IamCollector.authorization_details
SOURCE = "iam_authorization_details"
NOT_USED = "collector not used in this run"
NOT_FETCHED = "data not fetched by the checks that ran"
REGION = "global"

FULL_ADMIN = "full_admin"
PRIVESC = "privilege_escalation"
DATA_EXFIL = "data_exfiltration"
RESOURCE_EXPOSURE = "resource_exposure"
INFRA_MOD = "infrastructure_modification"
CREDENTIALS = "credentials_exposure"
DEFENSE_EVASION = "defense_evasion"  # who can blind you (D-092)
CATEGORIES = (
    FULL_ADMIN, PRIVESC, DATA_EXFIL, RESOURCE_EXPOSURE, INFRA_MOD, CREDENTIALS, DEFENSE_EVASION,
)  # fmt: skip

PASS_ROLE = "iam:PassRole"  # noqa: S105 (an IAM action name, not a password)
RHINO = "https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/"
CLOUDSPLAINING = "https://github.com/salesforce/cloudsplaining"
PATHFINDING = "https://pathfinding.cloud/"
HACKTRICKS = "https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/index.html"
STRATUS = "https://stratus-red-team.cloud/attack-techniques/AWS/"
SIGMA_AWS = "https://github.com/SigmaHQ/sigma/tree/master/rules/cloud/aws"
ELASTIC = "https://github.com/elastic/detection-rules"

LIMITATIONS = (
    "Permission boundaries, service control policies, resource control policies, session "
    "policies and resource-based policies are not evaluated: effective access may be lower "
    "(or, through resource policies, higher) than reported.",
    "Conditions are ignored when deciding whether an action is allowed; findings whose every "
    "grant carries a Condition are marked conditional=true for the reviewer.",
    "A Deny cancels a grant only when it has no Condition, uses Resource '*' and covers the "
    "action; scoped or conditional Denies are ignored (flag more, never less).",
    "Allow statements with NotAction are treated as allowing every action not listed; "
    "NotResource is treated as all resources.",
    "Full-admin status follows IAM-06 (AdministratorAccess or Allow '*' on '*') and is not "
    "reduced by Denies.",
    "Escalation rules check that the principal holds the required actions; they do not prove "
    "that a suitable target (privileged role to pass, function to update, instance to "
    "command) exists.",
    "Managed policies whose document was not returned cannot be evaluated; they are listed "
    "per principal under unevaluated_policies.",
    "severity_hint is advisory only; it is not a catalog rating.",
    "Role chains (D-091) follow trust policies and identity policies of the scanned account "
    "only: other accounts' policies, federated identities and service principals are assumed "
    "to allow the first hop; chains longer than the depth limit are not searched.",
)


@dataclass(frozen=True)
class Rule:
    """A named pattern: every group must have at least one allowed action."""

    category: str
    name: str
    groups: tuple[tuple[str, ...], ...]
    description: str
    reference: str
    severity: str  # severity_hint when every action is granted on all resources
    scoped_severity: str = "Medium"  # severity_hint when any action is resource-scoped

    @property
    def actions(self) -> tuple[str, ...]:
        return tuple(a for g in self.groups for a in g)

    @property
    def uses_pass_role(self) -> bool:
        return any(PASS_ROLE in g for g in self.groups)


def _one(*actions: str) -> tuple[tuple[str, ...], ...]:
    return tuple((a,) for a in actions)


# Rhino Security Labs / PMapper escalation paths. Reviewable data, one row per path.
PRIVESC_RULES: tuple[Rule, ...] = (
    Rule(PRIVESC, "create_policy_version", _one("iam:CreatePolicyVersion"),
         "Create a new default version of a managed policy attached to the principal "
         "with any permissions.", RHINO, "High"),
    Rule(PRIVESC, "set_default_policy_version", _one("iam:SetDefaultPolicyVersion"),
         "Switch a managed policy to an older, more permissive version.", RHINO, "High"),
    Rule(PRIVESC, "create_access_key", _one("iam:CreateAccessKey"),
         "Create access keys for another (more privileged) user.", RHINO, "High"),
    Rule(PRIVESC, "create_login_profile", _one("iam:CreateLoginProfile"),
         "Set a console password on a user that has none and sign in as them.", RHINO, "High"),
    Rule(PRIVESC, "update_login_profile", _one("iam:UpdateLoginProfile"),
         "Change another user's console password.", RHINO, "High"),
    Rule(PRIVESC, "attach_user_policy", _one("iam:AttachUserPolicy"),
         "Attach any managed policy (e.g. AdministratorAccess) to a user.", RHINO, "High"),
    Rule(PRIVESC, "attach_group_policy", _one("iam:AttachGroupPolicy"),
         "Attach any managed policy to a group the principal is in.", RHINO, "High"),
    Rule(PRIVESC, "attach_role_policy", _one("iam:AttachRolePolicy"),
         "Attach any managed policy to a role the principal is or can assume.", RHINO, "High"),
    Rule(PRIVESC, "put_user_policy", _one("iam:PutUserPolicy"),
         "Write an arbitrary inline policy on a user.", RHINO, "High"),
    Rule(PRIVESC, "put_group_policy", _one("iam:PutGroupPolicy"),
         "Write an arbitrary inline policy on a group.", RHINO, "High"),
    Rule(PRIVESC, "put_role_policy", _one("iam:PutRolePolicy"),
         "Write an arbitrary inline policy on a role.", RHINO, "High"),
    Rule(PRIVESC, "add_user_to_group", _one("iam:AddUserToGroup"),
         "Add a user to a more privileged group.", RHINO, "High"),
    Rule(PRIVESC, "update_assume_role_policy", _one("iam:UpdateAssumeRolePolicy", "sts:AssumeRole"),
         "Rewrite a privileged role's trust policy, then assume it.", RHINO, "High"),
    Rule(PRIVESC, "passrole_lambda",
         (("iam:PassRole",), ("lambda:CreateFunction",),
          ("lambda:InvokeFunction", "lambda:CreateEventSourceMapping")),
         "Create a Lambda function with a privileged role and run it.", RHINO, "High"),
    Rule(PRIVESC, "passrole_ec2", _one("iam:PassRole", "ec2:RunInstances"),
         "Launch an instance with a privileged instance profile and read its credentials.",
         RHINO, "High"),
    Rule(PRIVESC, "passrole_cloudformation", _one("iam:PassRole", "cloudformation:CreateStack"),
         "Create a stack whose service role provisions anything.", RHINO, "High"),
    Rule(PRIVESC, "passrole_glue_dev_endpoint", _one("iam:PassRole", "glue:CreateDevEndpoint"),
         "Create a Glue dev endpoint with a privileged role and SSH into it.", RHINO, "High"),
    Rule(PRIVESC, "glue_update_dev_endpoint", _one("glue:UpdateDevEndpoint"),
         "Add an SSH key to an existing Glue dev endpoint and use its role.", RHINO, "High"),
    Rule(PRIVESC, "passrole_datapipeline",
         _one("iam:PassRole", "datapipeline:CreatePipeline", "datapipeline:PutPipelineDefinition"),
         "Create a Data Pipeline that runs commands with a privileged role.", RHINO, "High"),
    Rule(PRIVESC, "lambda_update_function_code", _one("lambda:UpdateFunctionCode"),
         "Replace the code of an existing function that runs with a privileged role.",
         RHINO, "High"),
    Rule(PRIVESC, "passrole_sagemaker_notebook",
         _one("iam:PassRole", "sagemaker:CreateNotebookInstance",
              "sagemaker:CreatePresignedNotebookInstanceUrl"),
         "Create a SageMaker notebook with a privileged role and open it.", RHINO, "High"),
    Rule(PRIVESC, "passrole_ecs",
         (("iam:PassRole",), ("ecs:RegisterTaskDefinition",),
          ("ecs:RunTask", "ecs:StartTask", "ecs:CreateService")),
         "Register a task definition with a privileged task role and run it.",
         "https://github.com/nccgroup/PMapper", "High"),
    Rule(PRIVESC, "ssm_send_command", _one("ssm:SendCommand"),
         "Run commands on managed instances and use their instance-profile credentials.",
         "https://github.com/nccgroup/PMapper", "High"),
    Rule(PRIVESC, "ssm_start_session", _one("ssm:StartSession"),
         "Open a shell on managed instances and use their instance-profile credentials.",
         "https://github.com/nccgroup/PMapper", "High"),
    Rule(PRIVESC, "passrole_codebuild",
         (("iam:PassRole",), ("codebuild:CreateProject",),
          ("codebuild:StartBuild", "codebuild:StartBuildBatch")),
         "Create a CodeBuild project with a privileged service role and run a build.",
         "https://github.com/nccgroup/PMapper", "High"),
    # ---- attack catalog batch 1 (D-089); technique IDs come from data/attack_catalog.yaml
    Rule(PRIVESC, "service_specific_credential",
         (("iam:CreateServiceSpecificCredential", "iam:ResetServiceSpecificCredential"),),
         "Create or reset service-specific credentials (CodeCommit, Keyspaces, Bedrock API "
         "keys) for another user and act as them in that service.", PATHFINDING, "Medium"),
    Rule(PRIVESC, "upload_ssh_public_key", _one("iam:UploadSSHPublicKey"),
         "Upload an SSH key for another user and use their CodeCommit access.",
         PATHFINDING, "Medium"),
    Rule(PRIVESC, "passrole_launch_template",
         (("iam:PassRole",),
          ("autoscaling:CreateAutoScalingGroup", "autoscaling:UpdateAutoScalingGroup",
           "autoscaling:CreateLaunchConfiguration", "ec2:CreateLaunchTemplateVersion",
           "ec2:RequestSpotInstances", "ec2:RequestSpotFleet", "ec2:CreateFleet")),
         "Launch instances with a privileged instance profile through a launch template, "
         "Auto Scaling group or Spot request instead of RunInstances.", PATHFINDING, "High"),
    Rule(PRIVESC, "lambda_role_swap", _one("iam:PassRole", "lambda:UpdateFunctionConfiguration"),
         "Swap an existing function's execution role for a privileged one.", PATHFINDING, "High"),
    Rule(PRIVESC, "lambda_event_source_hijack",
         (("lambda:CreateEventSourceMapping", "lambda:UpdateEventSourceMapping"),),
         "Point a queue or stream at a function (or redirect an existing trigger) to run it "
         "with its role or divert its data.", HACKTRICKS, "Medium"),
    Rule(PRIVESC, "codebuild_start_build_override",
         (("codebuild:StartBuild", "codebuild:StartBuildBatch", "codebuild:UpdateProject"),),
         "Start a build of an existing project with a buildspec or environment override (or "
         "change the project) and run code as its service role, no PassRole needed.",
         PATHFINDING, "Medium"),
    Rule(PRIVESC, "cloudformation_update_stack",
         (("cloudformation:UpdateStack", "cloudformation:CreateChangeSet",
           "cloudformation:UpdateStackSet", "cloudformation:UpdateStackInstances"),),
         "Update an existing stack (or change set, StackSet) so its service role provisions "
         "anything, no PassRole needed.", PATHFINDING, "High"),
    Rule(PRIVESC, "passrole_sagemaker_jobs",
         (("iam:PassRole",),
          ("sagemaker:CreateTrainingJob", "sagemaker:CreateProcessingJob",
           "sagemaker:CreateHyperParameterTuningJob", "sagemaker:CreateTransformJob")),
         "Run a SageMaker training or processing job with a privileged role.",
         PATHFINDING, "High"),
    Rule(PRIVESC, "passrole_glue_job",
         (("iam:PassRole",), ("glue:CreateJob", "glue:UpdateJob", "glue:CreateSession")),
         "Create or update a Glue job (or interactive session) with a privileged role.",
         PATHFINDING, "High"),
    Rule(PRIVESC, "passrole_step_functions",
         (("iam:PassRole",), ("states:CreateStateMachine", "states:UpdateStateMachine")),
         "Create or update a Step Functions state machine whose role calls any AWS API.",
         PATHFINDING, "High"),
    Rule(PRIVESC, "passrole_scheduler",
         (("iam:PassRole",),
          ("scheduler:CreateSchedule", "scheduler:UpdateSchedule", "pipes:CreatePipe",
           "pipes:UpdatePipe", "events:PutTargets")),
         "Create an EventBridge schedule, pipe or rule target that runs with a privileged role "
         "(also a persistence mechanism).", PATHFINDING, "High"),
    Rule(PRIVESC, "passrole_codepipeline",
         (("iam:PassRole",), ("codepipeline:CreatePipeline", "codepipeline:UpdatePipeline")),
         "Create or change a pipeline whose role deploys or runs anything.", PATHFINDING, "High"),
    Rule(PRIVESC, "passrole_ssm_automation", _one("iam:PassRole", "ssm:StartAutomationExecution"),
         "Run an SSM Automation runbook with a privileged assume role.", PATHFINDING, "High"),
    Rule(PRIVESC, "passrole_other_compute",
         (("iam:PassRole",),
          ("apprunner:CreateService", "apprunner:UpdateService", "batch:RegisterJobDefinition",
           "elasticmapreduce:RunJobFlow", "emr-serverless:CreateApplication",
           "imagebuilder:CreateImagePipeline", "gamelift:CreateFleet",
           "bedrock-agentcore:CreateCodeInterpreter", "bedrock:CreateAgent",
           "datasync:CreateTask", "kinesisanalytics:CreateApplication")),
         "Pass a privileged role to a less common compute service and run code with it.",
         PATHFINDING, "High"),
    Rule(PRIVESC, "codedeploy_deployment",
         (("codedeploy:CreateDeployment", "codedeploy:UpdateDeploymentGroup"),),
         "Deploy code to every instance of an existing deployment group and use their "
         "instance-profile credentials.", HACKTRICKS, "Medium"),
    Rule(PRIVESC, "ecs_execute_command", _one("ecs:ExecuteCommand"),
         "Open a shell in a running ECS task and use its task role.", PATHFINDING, "High"),
    Rule(PRIVESC, "ec2_instance_connect",
         (("ec2-instance-connect:SendSSHPublicKey",
           "ec2-instance-connect:SendSerialConsoleSSHPublicKey"),),
         "Push a temporary SSH key to an instance (or its serial console), log in and use its "
         "instance-profile credentials.", PATHFINDING, "High"),
    Rule(PRIVESC, "instance_profile_swap",
         (("iam:PassRole",),
          ("ec2:AssociateIamInstanceProfile", "ec2:ReplaceIamInstanceProfileAssociation",
           "iam:AddRoleToInstanceProfile")),
         "Attach a privileged role to an instance the principal already controls.",
         "https://github.com/RhinoSecurityLabs/cloudgoat", "High"),
    Rule(PRIVESC, "permissions_boundary_removal",
         (("iam:DeleteUserPermissionsBoundary", "iam:DeleteRolePermissionsBoundary",
           "iam:PutUserPermissionsBoundary", "iam:PutRolePermissionsBoundary"),),
         "Remove or replace the permissions boundary that limits a principal.",
         PATHFINDING, "High"),
    # ---- pentest checklist gaps (D-093)
    Rule(PRIVESC, "ec2_user_data_modify",
         (("ec2:ModifyInstanceAttribute",), ("ec2:StopInstances", "ec2:StartInstances")),
         "Replace an instance's user data and restart it to run commands as root with its "
         "instance-profile credentials.", HACKTRICKS, "High"),
    Rule(PRIVESC, "lambda_config_injection", _one("lambda:UpdateFunctionConfiguration"),
         "Add a layer or an AWS_LAMBDA_EXEC_WRAPPER environment override to an existing "
         "function and run code as its role, no PassRole needed.", HACKTRICKS, "High"),
    Rule(PRIVESC, "lambda_layer_publish",
         (("lambda:PublishLayerVersion", "lambda:AddLayerVersionPermission"),),
         "Publish (or share) a layer version that functions load, to backdoor them.",
         HACKTRICKS, "Medium"),
    Rule(PRIVESC, "apigateway_policy_change",
         (("apigateway:UpdateRestApiPolicy", "apigateway:PATCH", "apigateway:PUT"),),
         "Change an API's resource policy, authorizers or integrations to open or redirect it.",
         HACKTRICKS, "Medium"),
    Rule(PRIVESC, "route53_record_change",
         (("route53:ChangeResourceRecordSets", "route53:AssociateVPCWithHostedZone",
           "route53:CreateVPCAssociationAuthorization"),),
         "Change DNS records (including private hosted zones) or attach a zone to a VPC to "
         "redirect or intercept traffic.", HACKTRICKS, "High"),
    Rule(PRIVESC, "ecr_image_push", (("ecr:PutImage", "ecr:CompleteLayerUpload"),),
         "Push a backdoored image (or retag one) that workloads pull and run.",
         HACKTRICKS, "Medium"),
    Rule(PRIVESC, "update_access_key", _one("iam:UpdateAccessKey"),
         "Re-enable a disabled access key of another user and use it.", RHINO, "High"),
    Rule(PRIVESC, "s3_acl_change", (("s3:PutBucketAcl", "s3:PutObjectAcl"),),
         "Rewrite bucket or object ACLs to grant access to the principal or the public.",
         HACKTRICKS, "Medium"),
    Rule(PRIVESC, "cognito_set_identity_pool_roles",
         _one("iam:PassRole", "cognito-identity:SetIdentityPoolRoles"),
         "Set a privileged role as an identity pool's (unauthenticated) role and obtain its "
         "credentials through Cognito.", PATHFINDING, "High"),
    Rule(PRIVESC, "kms_policy_rewrite", (("kms:PutKeyPolicy", "kms:CreateGrant"),),
         "Rewrite a key policy or create a grant to use (or lock out) a KMS key.",
         HACKTRICKS, "Medium"),
)  # fmt: skip

# Per-rule findings outside privilege escalation (attack catalog batch 1, D-089).
ATTACK_RULES: tuple[Rule, ...] = (
    Rule(CREDENTIALS, "ec2_windows_password", _one("ec2:GetPasswordData"),
         "Retrieve the encrypted Administrator password of Windows instances.",
         "https://stratus-red-team.cloud/attack-techniques/AWS/aws.credential-access.ec2-get-password-data/",
         "Medium"),
    Rule(CREDENTIALS, "credential_vending",
         (("sts:GetFederationToken", "redshift:GetClusterCredentials",
           "redshift-serverless:GetCredentials", "rds-db:Connect",
           "lightsail:GetInstanceAccessDetails", "cognito-identity:GetCredentialsForIdentity",
           "sso:GetRoleCredentials", "eks:GetToken"),),
         "Obtain credentials from a non-IAM credential-vending API.", HACKTRICKS, "Low"),
    Rule(DATA_EXFIL, "ec2_instance_export", _one("ec2:CreateInstanceExportTask"),
         "Export a whole instance (its disks) to an S3 bucket.",
         "https://github.com/elastic/detection-rules", "Medium"),
    Rule(CREDENTIALS, "cloudshell_access",
         (("cloudshell:CreateEnvironment", "cloudshell:CreateSession",
           "cloudshell:StartEnvironment", "cloudshell:PutCredentials"),),
         "Use CloudShell: a browser shell that runs with the principal's credentials from an "
         "AWS address (bypasses source-IP conditions) with a persistent home directory.",
         SIGMA_AWS, "Low"),
    # ---- who can blind you (D-092): any one action is enough. Full admins are already
    # summarised by full_admin and never get these findings.
    Rule(DEFENSE_EVASION, "cloudtrail_tamper",
         (("cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "cloudtrail:UpdateTrail",
           "cloudtrail:PutEventSelectors", "cloudtrail:PutInsightSelectors",
           "cloudtrail:DeleteEventDataStore", "cloudtrail:UpdateEventDataStore"),),
         "Stop, delete or narrow CloudTrail logging (trail, event selectors or event data "
         "store) so later actions leave no audit record.",
         STRATUS + "aws.defense-evasion.cloudtrail-stop/", "High"),
    Rule(DEFENSE_EVASION, "guardduty_tamper",
         (("guardduty:DeleteDetector", "guardduty:UpdateDetector",
           "guardduty:DisassociateFromAdministratorAccount",
           "guardduty:DisassociateFromMasterAccount", "guardduty:CreateIPSet",
           "guardduty:UpdateIPSet", "guardduty:CreateFilter", "guardduty:UpdateFilter",
           "guardduty:DeletePublishingDestination", "guardduty:UpdateMalwareScanSettings"),),
         "Disable GuardDuty, detach it from the administrator account, trust attacker IPs or "
         "auto-archive findings.", SIGMA_AWS, "High"),
    Rule(DEFENSE_EVASION, "config_tamper",
         (("config:StopConfigurationRecorder", "config:DeleteConfigurationRecorder",
           "config:DeleteDeliveryChannel", "config:DeleteConfigRule",
           "config:PutConfigurationRecorder"),),
         "Stop or narrow AWS Config recording, or delete its rules, so configuration changes "
         "are not tracked.", SIGMA_AWS, "Medium"),
    Rule(DEFENSE_EVASION, "securityhub_tamper",
         (("securityhub:DisableSecurityHub", "securityhub:BatchDisableStandards",
           "securityhub:DisableImportFindingsForProduct", "securityhub:BatchUpdateFindings",
           "securityhub:DeleteInsight"),),
         "Disable Security Hub or its standards, stop importing findings, or suppress "
         "findings.", SIGMA_AWS, "Medium"),
    Rule(DEFENSE_EVASION, "network_log_tamper",
         (("ec2:DeleteFlowLogs", "route53resolver:DeleteResolverQueryLogConfig",
           "route53resolver:DisassociateResolverQueryLogConfig"),),
         "Delete VPC flow logs or Route 53 Resolver query logging to hide network activity.",
         STRATUS + "aws.defense-evasion.vpc-remove-flow-logs/", "Medium"),
    Rule(DEFENSE_EVASION, "alarm_log_tamper",
         (("logs:DeleteLogGroup", "logs:DeleteLogStream", "logs:PutRetentionPolicy",
           "logs:DeleteMetricFilter", "logs:DeleteSubscriptionFilter",
           "cloudwatch:DeleteAlarms", "cloudwatch:DisableAlarmActions", "events:DeleteRule",
           "events:DisableRule"),),
         "Delete or shorten logs, or remove the metric filters, alarms and EventBridge rules "
         "that would raise an alert.", ELASTIC, "Medium"),
    Rule(DEFENSE_EVASION, "detection_service_tamper",
         (("access-analyzer:DeleteAnalyzer", "detective:DeleteGraph", "inspector2:Disable",
           "macie2:DisableMacie", "wafv2:DeleteLoggingConfiguration",
           "bedrock:DeleteModelInvocationLoggingConfiguration",
           "ec2:DisableEbsEncryptionByDefault"),),
         "Turn off another detection or protection service (Access Analyzer, Detective, "
         "Inspector, Macie, WAF logging, Bedrock invocation logging, EBS default encryption).",
         SIGMA_AWS, "Medium"),
    Rule(DEFENSE_EVASION, "leave_organization", _one("organizations:LeaveOrganization"),
         "Remove the account from its AWS Organization, escaping SCPs, organization trails "
         "and delegated security services.",
         STRATUS + "aws.defense-evasion.organizations-leave/", "High"),
)  # fmt: skip

# Sensitive actions granted on all resources (Cloudsplaining-style). One finding per
# principal per category, listing every matched action.
ACTION_RULES: tuple[Rule, ...] = (
    Rule(DATA_EXFIL, "data_exfiltration_on_all_resources",
         ((
             "s3:GetObject", "ssm:GetParameter", "ssm:GetParameters",
             "ssm:GetParametersByPath", "secretsmanager:GetSecretValue", "kms:Decrypt",
             "dynamodb:Scan", "dynamodb:GetItem", "dynamodb:Query",
             "dynamodb:BatchGetItem", "rds:CopyDBSnapshot", "rds:ModifyDBSnapshotAttribute",
             "rds:CopyDBClusterSnapshot", "rds:ModifyDBClusterSnapshotAttribute",
             "ec2:GetPasswordData", "lambda:GetFunction",
         ),),
         "Read data or secrets on every resource of the service.", CLOUDSPLAINING, "Medium"),
    Rule(RESOURCE_EXPOSURE, "resource_policy_change_on_all_resources",
         ((
             "s3:PutBucketPolicy", "s3:PutBucketAcl", "s3:PutObjectAcl",
             "s3:DeletePublicAccessBlock", "s3:PutBucketPublicAccessBlock",
             "iam:UpdateAssumeRolePolicy", "kms:PutKeyPolicy", "kms:CreateGrant",
             "lambda:AddPermission", "lambda:CreateFunctionUrlConfig", "sns:AddPermission",
             "sns:SetTopicAttributes", "sqs:AddPermission", "sqs:SetQueueAttributes",
             "secretsmanager:PutResourcePolicy", "ecr:SetRepositoryPolicy",
             "ec2:ModifySnapshotAttribute", "ec2:ModifyImageAttribute",
             "rds:ModifyDBSnapshotAttribute", "glacier:SetVaultAccessPolicy",
         ),),
         "Change resource policies or sharing on every resource of the service, which can "
         "make data public or cross-account.", CLOUDSPLAINING, "Medium"),
    Rule(CREDENTIALS, "credentials_exposure_on_all_resources",
         ((
             "iam:CreateAccessKey", "iam:UpdateAccessKey", "iam:CreateServiceSpecificCredential",
             "iam:UploadSSHPublicKey", "sts:GetFederationToken", "ecr:GetAuthorizationToken",
             "redshift:GetClusterCredentials", "rds-db:Connect",
         ),),
         "Create or obtain credentials for every principal or resource of the service.",
         CLOUDSPLAINING, "Low"),
)  # fmt: skip

INFRA_RULE = Rule(
    INFRA_MOD,
    "service_wildcard_on_all_resources",
    (),
    "Allow 'service:*' (or NotAction) on all resources: every current and future action of "
    "the service, including destructive and permission-changing ones.",
    CLOUDSPLAINING,
    "Medium",
)
FULL_ADMIN_RULE = Rule(
    FULL_ADMIN,
    "full_admin",
    (),
    "AdministratorAccess or an Allow of '*' on '*': every action on every resource.",
    "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html",
    "High",
)
# Service wildcards that also allow privilege changes rate one level higher.
SENSITIVE_WILDCARD_SERVICES = {"iam", "sts", "organizations", "kms", "secretsmanager"}

# Catalog checks a finding relates to (all verified in data/checks_catalog.csv).
USER_CHECKS: dict[str, tuple[str, ...]] = {FULL_ADMIN: ("IAM-05", "IAM-06")}
USER_DEFAULT_CHECKS: tuple[str, ...] = ("IAM-05",)
ROLE_CHECKS: dict[str, tuple[str, ...]] = {FULL_ADMIN: ("IAM-06",)}
TRUST_CHECKS = {
    "lambda.amazonaws.com": "LAMBDA-02",
    "cloudformation.amazonaws.com": "CFN-01",
}
ARN_PARTS = re.compile(r"^arn:[^:]*:([^:]*):[^:]*:[^:]*:(.*)$")
TYPE_WILDCARD = re.compile(r"^[A-Za-z0-9_-]+[/:]\*$")


# ------------------------------------------------------------------ evaluation


def broad_resource(resource: str) -> bool:
    """True for ``*`` and ARNs that name every resource of a type (``role/*``)."""
    if resource == "*":
        return True
    m = ARN_PARTS.match(resource)
    if not m:
        return False
    service, rest = m.groups()
    if rest in {"*", "*/*"}:
        return True
    return service != "s3" and bool(TYPE_WILDCARD.match(rest))


@dataclass(frozen=True)
class Statement:
    source: PolicySource
    effect: str
    patterns: tuple[str, ...]
    not_action: bool
    resources: tuple[str, ...]
    not_resource: bool
    conditional: bool

    @classmethod
    def parse(cls, source: PolicySource, raw: dict[str, Any]) -> Statement:
        not_action = "NotAction" in raw
        not_resource = "NotResource" in raw
        return cls(
            source,
            str(raw.get("Effect", "")),
            tuple(str(a) for a in as_list(raw.get("NotAction" if not_action else "Action"))),
            not_action,
            tuple(str(r) for r in as_list(raw.get("NotResource" if not_resource else "Resource"))),
            not_resource,
            bool(raw.get("Condition")),
        )

    def covers(self, action: str) -> bool:
        hit = any(_matches(p, action) for p in self.patterns)
        return not hit if self.not_action else hit

    def matches_resource(self, resource: str) -> bool:
        """True if the statement applies to ``resource`` (wildcards as in IAM, NotResource)."""
        hit = any(_matches(r, resource) for r in self.resources)
        return not hit if self.not_resource else hit

    @property
    def all_resources(self) -> bool:
        return self.not_resource or any(broad_resource(r) for r in self.resources)

    @property
    def denies_everywhere(self) -> bool:
        """A Deny clear enough to cancel grants: no Condition, Resource ``*``."""
        return (
            self.effect == "Deny"
            and not self.conditional
            and not self.not_resource
            and "*" in self.resources
        )


@dataclass(frozen=True)
class Grant:
    """How one action is allowed to a principal."""

    action: str
    statements: tuple[Statement, ...]

    @property
    def unscoped(self) -> bool:
        return any(s.all_resources for s in self.statements)

    @property
    def conditional(self) -> bool:
        return all(s.conditional for s in self.statements)

    @property
    def scoped_resources(self) -> list[str]:
        return sorted({r for s in self.statements if not s.all_resources for r in s.resources})


@dataclass
class Finding:
    principal_type: str  # user | role
    principal_name: str
    principal_id: str
    principal_arn: str
    account_id: str
    rule: Rule
    grants: list[Grant]
    related_check_ids: list[str]
    matched_actions: list[str] = field(default_factory=list)
    admin_sources: list[PolicySource] = field(default_factory=list)
    admin_conditional: bool = False

    @property
    def category(self) -> str:
        return self.rule.category

    @property
    def sources(self) -> list[PolicySource]:
        if self.admin_sources:
            return list(self.admin_sources)
        seen: dict[tuple[str, str, str | None, str | None], PolicySource] = {}
        for g in self.grants:
            for s in g.statements:
                src = s.source
                seen.setdefault((src.kind, src.name, src.arn, src.via_group), src)
        return list(seen.values())

    @property
    def unscoped(self) -> bool:
        return all(g.unscoped for g in self.grants)

    @property
    def conditional(self) -> bool:
        return self.admin_conditional or any(g.conditional for g in self.grants)

    def pass_role(self) -> Grant | None:
        return next((g for g in self.grants if g.action == PASS_ROLE), None)

    @property
    def severity_hint(self) -> str:
        if self.rule.category == PRIVESC and self.rule.uses_pass_role:
            pr = self.pass_role()
            return self.rule.severity if pr and pr.unscoped else self.rule.scoped_severity
        return self.rule.severity if self.unscoped else self.rule.scoped_severity

    def as_resource(self) -> dict[str, Any]:
        pr = self.pass_role()
        policies = [
            {
                "policy_name": s.name,
                "policy_arn": s.arn or "",
                "policy_kind": s.kind,
                "via_group": s.via_group or "",
            }
            for s in self.sources
        ]
        labels = sorted({s.label() for s in self.sources})
        scoped = sorted({r for g in self.grants for r in g.scoped_resources})
        return {
            "resource_type": f"iam-{self.principal_type}",
            "resource_name": self.principal_name,
            "resource_id": self.principal_id,
            "resource_arn": self.principal_arn,
            "account_id": self.account_id,
            "region": REGION,
            "category": self.category,
            "rule": self.rule.name,
            "rule_description": self.rule.description,
            "matched_actions": self.matched_actions,
            "matched_actions_text": ", ".join(self.matched_actions),
            "granting_policies": policies,
            "granting_policies_text": "; ".join(labels),
            "resource_scope": "*" if self.unscoped else "scoped",
            "scoped_resources": scoped,
            "passrole_scope": ("*" if pr.unscoped else "scoped") if pr else "",
            "conditional": self.conditional,
            "severity_hint": self.severity_hint,
            "related_check_ids": self.related_check_ids,
            "related_checks": ", ".join(self.related_check_ids),
            "reference": self.rule.reference,
            "attack_catalog_ids": attack_catalog.ids_for(f"iam:{self.rule.name}"),
        }


@dataclass
class PrincipalAnalysis:
    principal_type: str
    name: str
    principal_id: str
    arn: str
    account_id: str
    is_admin: bool
    findings: list[Finding] = field(default_factory=list)
    unevaluated_policies: list[str] = field(default_factory=list)
    trusted_services: list[str] = field(default_factory=list)
    trusted_aws_principals: list[str] = field(default_factory=list)

    @property
    def categories(self) -> set[str]:
        return {f.category for f in self.findings}

    @property
    def privesc_rules(self) -> list[str]:
        return sorted(f.rule.name for f in self.findings if f.category == PRIVESC)

    def as_dict(self) -> dict[str, Any]:
        counts = Counter(f.category for f in self.findings)
        out: dict[str, Any] = {
            "principal_type": self.principal_type,
            "principal_name": self.name,
            "principal_id": self.principal_id,
            "principal_arn": self.arn,
            "account_id": self.account_id,
            "is_admin": self.is_admin,
            "categories": sorted(self.categories),
            "finding_counts": dict(sorted(counts.items())),
            "privesc_rules": self.privesc_rules,
            "passrole_unscoped": any(
                (pr := f.pass_role()) is not None and pr.unscoped for f in self.findings
            ),
            "unevaluated_policies": self.unevaluated_policies,
        }
        if self.principal_type == "role":
            out["trusted_services"] = self.trusted_services
            out["trusted_aws_principals"] = self.trusted_aws_principals
        return out


@dataclass
class IamAnalysis:
    principals: dict[str, PrincipalAnalysis] = field(default_factory=dict)  # arn -> analysis
    service_linked_skipped: int = 0

    @property
    def findings(self) -> list[Finding]:
        return [f for p in self.principals.values() for f in p.findings]

    @property
    def admins(self) -> list[PrincipalAnalysis]:
        return [p for p in self.principals.values() if p.is_admin]

    def merge(self, other: IamAnalysis) -> None:
        self.principals.update(other.principals)
        self.service_linked_skipped += other.service_linked_skipped


class Evaluator:
    """Effective allowed actions for one principal's policies."""

    def __init__(self, sources: Iterable[PolicySource]) -> None:
        self.statements = [
            Statement.parse(src, raw) for src in sources for raw in statements(src.document)
        ]
        self._allows = [s for s in self.statements if s.effect == "Allow"]
        self._denies = [s for s in self.statements if s.denies_everywhere]

    def denied(self, action: str) -> bool:
        """True if an unconditional Deny on ``*`` covers the action (cancels every grant)."""
        return any(d.covers(action) for d in self._denies)

    def grant(self, action: str) -> Grant | None:
        if self.denied(action):
            return None
        hits = tuple(s for s in self._allows if s.covers(action))
        return Grant(action, hits) if hits else None

    def allows(self, action: str, resource: str) -> Grant | None:
        """How ``action`` is allowed on one resource ARN (role chains, D-091), or ``None``.

        Same conservative semantics as ``grant``: Conditions do not stop the grant (the
        result is ``conditional``) and only an unconditional Deny on ``*`` cancels it.
        """
        if self.denied(action):
            return None
        hits = tuple(s for s in self._allows if s.covers(action) and s.matches_resource(resource))
        return Grant(action, hits) if hits else None

    def rule_grants(self, rule: Rule) -> list[Grant] | None:
        """One grant per action the rule needs, or ``None`` if a group is not met."""
        out: list[Grant] = []
        for group in rule.groups:
            found = [g for a in group if (g := self.grant(a))]
            if not found:
                return None
            out.extend(found)
        return out

    def service_wildcards(self) -> list[Grant]:
        """Allows of ``service:*`` or NotAction on all resources (not cancelled by a Deny)."""
        out: dict[str, list[Statement]] = {}
        for s in self._allows:
            if not s.all_resources:
                continue
            if s.not_action:
                key = "NotAction: " + ", ".join(s.patterns)
                out.setdefault(key, []).append(s)
                continue
            for p in s.patterns:
                if p.endswith(":*") and p not in {"*:*"}:
                    if any(d.covers(p) for d in self._denies):
                        continue
                    out.setdefault(p.lower(), []).append(s)
        return [Grant(k, tuple(v)) for k, v in sorted(out.items())]


def _trust(role: dict[str, Any]) -> tuple[list[str], list[str]]:
    services: set[str] = set()
    aws: set[str] = set()
    for stmt in statements(normalize_document(role.get("AssumeRolePolicyDocument") or {})):
        if stmt.get("Effect") != "Allow":
            continue
        principal = stmt.get("Principal")
        if principal == "*":
            aws.add("*")
            continue
        if not isinstance(principal, dict):
            continue
        services.update(str(s) for s in as_list(principal.get("Service")))
        aws.update(str(a) for a in as_list(principal.get("AWS")))
        aws.update(f"federated:{f}" for f in as_list(principal.get("Federated")))
    return sorted(services), sorted(aws)


def _related(principal_type: str, category: str, trusted: Iterable[str]) -> list[str]:
    if principal_type == "user":
        base = USER_CHECKS.get(category, USER_DEFAULT_CHECKS)
    else:
        base = ROLE_CHECKS.get(category, ())
    extra = {TRUST_CHECKS[s] for s in trusted if s in TRUST_CHECKS}
    return sorted(set(base) | extra)


def analyse_principal(
    principal_type: str,
    ident: dict[str, Any],
    sources: list[PolicySource],
    details: AuthorizationDetails,
    account_id: str = "",
) -> PrincipalAnalysis:
    name_key, id_key = (
        ("UserName", "UserId") if principal_type == "user" else ("RoleName", "RoleId")
    )
    name = str(ident.get(name_key) or "")
    services, aws = _trust(ident) if principal_type == "role" else ([], [])
    admin = admin_sources(sources)
    result = PrincipalAnalysis(
        principal_type,
        name,
        str(ident.get(id_key) or name),
        str(ident.get("Arn") or ""),
        account_id,
        bool(admin),
        unevaluated_policies=details.missing_documents(sources),
        trusted_services=services,
        trusted_aws_principals=aws,
    )

    def add(rule: Rule, grants: list[Grant], actions: list[str]) -> Finding:
        finding = Finding(
            principal_type,
            name,
            result.principal_id,
            result.arn,
            account_id,
            rule,
            grants,
            _related(principal_type, rule.category, services),
            actions,
        )
        result.findings.append(finding)
        return finding

    if admin:
        # One full_admin finding replaces every other category (noise).
        finding = add(FULL_ADMIN_RULE, [], ["*"])
        finding.admin_sources = admin
        finding.admin_conditional = all(_admin_conditional(s) for s in admin)
        return result

    ev = Evaluator(sources)
    for rule in PRIVESC_RULES + ATTACK_RULES:
        grants = ev.rule_grants(rule)
        if grants:
            add(rule, grants, [g.action for g in grants])
    for rule in ACTION_RULES:
        grants = [g for a in rule.actions if (g := ev.grant(a)) and g.unscoped]
        if grants:
            add(rule, grants, [g.action for g in grants])
    wild = ev.service_wildcards()
    if wild:
        sensitive = any(
            g.action.startswith("NotAction")
            or g.action.split(":", 1)[0] in SENSITIVE_WILDCARD_SERVICES
            for g in wild
        )
        rule = INFRA_RULE if sensitive else _low(INFRA_RULE)
        add(rule, wild, [g.action for g in wild])
    return result


def _admin_conditional(source: PolicySource) -> bool:
    """True if every admin grant in the policy carries a Condition."""
    if source.arn and source.arn.endswith(ADMIN_POLICY_SUFFIX):
        return False
    found = [f for f in permissive_findings(source.document) if f.kind == "full_admin"]
    return bool(found) and all(f.has_condition for f in found)


def _low(rule: Rule) -> Rule:
    return Rule(
        rule.category, rule.name, rule.groups, rule.description, rule.reference, "Low", "Low"
    )


def analyse(details: AuthorizationDetails, account_id: str = "") -> IamAnalysis:
    """Analyse every user (with group policies) and non-service-linked role. Pure."""
    out = IamAnalysis()
    for user in details.users:
        p = analyse_principal(
            "user", user, details.user_policies(user, include_groups=True), details, account_id
        )
        out.principals[p.arn or f"user:{p.name}"] = p
    for role in details.roles:
        if is_service_linked(role):
            out.service_linked_skipped += 1
            continue
        p = analyse_principal("role", role, details.role_policies(role), details, account_id)
        out.principals[p.arn or f"role:{p.name}"] = p
    return out


def principal(analysis: IamAnalysis, arn: str) -> PrincipalAnalysis | None:
    return analysis.principals.get(arn)


def role_capabilities(analysis: IamAnalysis, role_arn: str) -> set[str]:
    """Finding categories of a principal (``{"full_admin"}`` for admins); empty if unknown."""
    p = analysis.principals.get(role_arn)
    return p.categories if p else set()


def can_escalate(analysis: IamAnalysis, arn: str) -> bool:
    """True if the principal is an admin or matches any privilege-escalation rule."""
    return bool(role_capabilities(analysis, arn) & {FULL_ADMIN, PRIVESC})


# ------------------------------------------------------------------ the step


@dataclass
class Report:
    analysis: IamAnalysis = field(default_factory=IamAnalysis)
    accounts_analysed: list[str] = field(default_factory=list)
    not_collected: list[dict[str, Any]] = field(default_factory=list)
    errors: list[dict[str, Any]] = field(default_factory=list)
    role_chains: list[dict[str, Any]] = field(default_factory=list)

    def document(self) -> dict[str, Any]:
        findings = sorted(
            self.analysis.findings,
            key=lambda f: (
                f.account_id,
                f.principal_arn,
                CATEGORIES.index(f.category),
                f.rule.name,
            ),
        )
        counts = Counter(f.category for f in findings)
        principals = sorted(self.analysis.principals.values(), key=lambda p: (p.account_id, p.arn))
        return {
            "generated_from": "cached collector data",
            "limitations": list(LIMITATIONS),
            "severity_hint_note": "severity_hint is advisory for the reviewer; it is not a "
            "catalog rating and is never written to the tracker.",
            "resources": [f.as_resource() for f in findings],
            "principals": [p.as_dict() for p in principals],
            "admins": [
                {
                    "principal_type": p.principal_type,
                    "principal_name": p.name,
                    "principal_arn": p.arn,
                    "account_id": p.account_id,
                }
                for p in principals
                if p.is_admin
            ],
            "rules": [
                {
                    "category": r.category,
                    "rule": r.name,
                    "actions": [list(g) for g in r.groups],
                    "rule_description": r.description,
                    "reference": r.reference,
                }
                for r in (FULL_ADMIN_RULE, *PRIVESC_RULES, *ATTACK_RULES, *ACTION_RULES, INFRA_RULE)
            ],
            "accounts_analysed": self.accounts_analysed,
            "service_linked_roles_skipped": self.analysis.service_linked_skipped,
            "not_collected": self.not_collected,
            "errors": self.errors,
            "counts": {c: counts[c] for c in CATEGORIES if counts[c]},
            "role_chains": sorted(
                self.role_chains,
                key=lambda c: (c["account_id"], c["start"], c["length"], c["target"]),
            ),
        }


def auth_collector(ctx: PostContext, account_name: str, home: str) -> IamCollector | None:
    """The account's IAM collector holding authorization details (home region first)."""
    cols = [c for c in ctx.collectors.cached(IamCollector) if c.session.name == account_name]
    cols.sort(key=lambda c: (c.peek(MEMO_KEY) is None, c.region != home))
    return cols[0] if cols else None


def build(run: RunResult, ctx: PostContext) -> dict[str, Any]:
    from awsccr.shared import role_graph  # role_graph imports this module

    report = Report()
    home = run.info.global_home_region
    for raw in run.info.accounts:
        name = str(raw.get("name") or "")
        account_id = str(raw.get("account_id") or "")
        col = auth_collector(ctx, name, home)
        cached = col.peek(MEMO_KEY) if col else None
        if cached is None:
            report.not_collected.append(
                {
                    "source": SOURCE,
                    "account_id": account_id,
                    "region": REGION,
                    "reason": NOT_FETCHED if col else NOT_USED,
                }
            )
            continue
        ok, value = cached
        if not ok:
            exc = value if isinstance(value, AwsCallError) else None
            report.errors.append(
                {
                    "source": SOURCE,
                    "account_id": account_id,
                    "region": REGION,
                    "error_type": exc.error_type if exc else type(value).__name__,
                    "operation": f"{exc.service}:{exc.operation}" if exc else "",
                }
            )
            continue
        account = analyse(value, account_id)
        labels = role_graph.names(account)
        report.role_chains += [
            c.as_dict(labels) for c in role_graph.chains(value, account, account_id)
        ]
        report.analysis.merge(account)
        report.accounts_analysed.append(account_id)
    doc = report.document()
    doc["role_chain_max_depth"] = role_graph.MAX_DEPTH
    return doc


@step(70)
def iam_analysis(run: RunResult, ctx: PostContext) -> None:
    doc = build(run, ctx)
    run.artifacts[ARTIFACT] = doc
    run.summary_extras[ARTIFACT] = {
        "principals_analysed": len(doc["principals"]),
        "findings_by_category": doc["counts"],
        "admins": len(doc["admins"]),
        "not_collected": len(doc["not_collected"]),
        "errors": len(doc["errors"]),
        "role_chains": len(doc["role_chains"]),
    }
