# Progress

## Phases

| Phase | Status |
|---|---|
| 1 Scaffold and catalog | done |
| 2 Core framework | done |
| 3 EC2 | done |
| 4 IAM | done |
| 5 Real-account trial run (stop and ask) | done |
| 6 Excel reporter and IAM policy generator | done |
| 7 Remaining services | done |

## Checks

| check_id | module | status | tests | notes |
|---|---|---|---|---|
| EC2-01 | ebs_snapshot_publicly_accessible | done | moto |  |
| EC2-02 | ebs_volume_not_encrypted_default_ebs_encryption_is_disabled | done | moto |  |
| EC2-03 | ami_publicly_accessible | done | moto |  |
| EC2-04 | imdsv2_not_enabled | done | moto |  |
| EC2-05 | sensitive_data_in_instance_user_data | done | moto | partial; shared/user_data_secrets.py |
| EC2-06 | unused_ec2_key_pairs | done | moto |  |
| EC2-07 | default_unchanged_sec_group_in_use_with_ec2_instance | done | moto |  |
| EC2-08 | security_groups_with_unrestricted_access_to_common_admin_ports | done | moto | overlap owner; shared/security_groups.py |
| EC2-09 | security_group_allows_unrestricted_access_to_service_ports | done | moto | owner EC2-08 |
| EC2-10 | instance_termination_protection_disabled | done | moto |  |
| EC2-11 | unverified_ami_in_use | done | moto |  |
| IAM-01 | root_account_usage_within_last_90_days | done | moto/fixtures |  |
| IAM-02 | root_account_hardware_mfa_absent | done | moto/fixtures |  |
| IAM-03 | root_account_access_keys_present | done | moto/fixtures |  |
| IAM-04 | console_user_mfa_absent | done | moto/fixtures |  |
| IAM-05 | overly_permissive_iam_policies_for_iam_user | done | moto/fixtures | overlap owner; shared/iam_policy.py |
| IAM-06 | multiple_iam_identities_with_admin_privileges | done | moto/fixtures |  |
| IAM-07 | weak_password_policy_configured | done | moto/fixtures |  |
| IAM-08 | iam_access_keys_not_rotated | done | moto/fixtures |  |
| IAM-09 | account_with_unused_credentials_enabled | done | moto/fixtures |  |
| IAM-10 | cross_account_role_setup_without_externalid_or_mfa | done | moto/fixtures | partial |
| IAM-11 | iam_access_analyzer_disabled | done | moto/fixtures | regional |
| IAM-12 | iam_ssh_public_keys_not_rotated | done | moto/fixtures |  |
| IAM-13 | unused_access_keys_enabled | done | moto/fixtures |  |
| IAM-14 | unused_iam_groups | done | moto/fixtures |  |
| IAM-15 | iam_identities_with_inline_policies | done | moto/fixtures |  |
| IAM-16 | permissions_not_assigned_through_groups | done | moto/fixtures |  |
| IAM-17 | cloudtrail_logging_is_disabled | done | moto/fixtures | regional; owner CT-04; shared/cloudtrail.py |
| S3-01 | s3_bucket_public_access | done | moto | overlap owner (CT-09); shared/s3.py |
| S3-02 | s3_authenticated_users_bucket_access_enabled | done | moto |  |
| S3-03 | s3_bucket_server_access_logging_disabled | done | moto |  |
| S3-04 | s3_bucket_versioning_disabled | done | moto |  |
| S3-05 | s3_bucket_public_full_control_access | done | moto |  |
| S3-06 | mfa_delete_not_enabled | done | moto/stub | overlap owner (CT-06); moto cannot enable MFA Delete |
| S3-07 | bucket_encryption | done | moto |  |
| S3-08 | secure_transport_disabled | done | moto |  |
| S3-09 | object_lock_disabled | done | moto |  |
| RDS-01 | rds_instance_publicly_accessible | done | moto |  |
| RDS-02 | rds_sg_allowing_unrestricted_access | done | moto | owner EC2-08; shared/sg_resource_check.py |
| RDS-03 | rds_snapshots_publicly_accessible | done | moto |  |
| RDS-04 | rds_snapshot_encryption_disabled | done | moto |  |
| RDS-05 | aurora_cluster_deletion_protection_disabled | done | moto |  |
| RDS-06 | rds_instance_deletion_protection_disabled | done | moto |  |
| RDS-07 | transport_encryption_disabled | done | moto | partial |
| RDS-08 | rds_auto_minor_version_upgrade_disabled | done | moto |  |
| RDS-09 | backups_disabled | done | moto | overlap owner (EFS-02, DDB-02); shared/backups.py |
| RDS-10 | rds_instance_encryption | done | moto | partial |
| RDS-11 | rds_instance_in_public_subnet | done | moto | shared/network.py |
| RDS-12 | iam_database_authentication_disabled | done | moto |  |
| RDS-13 | rds_log_exports_disabled | done | moto |  |
| RDS-14 | rds_instances_are_using_default_ports | done | moto |  |
| VPC-01 | custom_nacl_allows_all_inbound_outbound_traffic | done | moto |  |
| VPC-02 | vpc_flow_logs_disabled | done | moto |  |
| VPC-03 | vpc_peering_config_over_permissive | done | moto |  |
| VPC-04 | ineffective_deny_rules_in_custom_nacl | done | moto |  |
| VPC-05 | unrestricted_inbound_traffic_for_ssh_rdp_in_nacl | done | moto |  |
| VPC-06 | vpc_endpoint_exposed | done | moto |  |
| VPC-07 | default_nacls_in_use_as_it_is | done | moto |  |
| CT-01 | log_file_validation_disabled | done | moto | global per trail (D-044) |
| CT-02 | global_services_logging_disabled | done | moto |  |
| CT-03 | global_services_logging_duplicated | done | moto |  |
| CT-04 | trail_disabled | done | moto | overlap owner (IAM-17); shared/cloudtrail.py |
| CT-05 | trail_not_integrated_with_cloudwatch | done | moto | report=false |
| CT-06 | cloudtrail_bucket_mfa_delete_disabled | done | moto | owner S3-06 |
| CT-07 | cloudtrail_logs_encryption | done | moto |  |
| CT-08 | data_events_logging_disabled | done | moto |  |
| CT-09 | cloudtrail_bucket_publicly_accessible | done | moto | owner S3-01 |
| CT-10 | management_event_logging_disabled | done | moto |  |
| LAMBDA-01 | function_url_in_use | done | moto |  |
| LAMBDA-02 | function_with_admin_privileges | done | moto | partial; owner IAM-05, shared/iam_role_check.py |
| LAMBDA-03 | code_signing_not_enabled | done | moto |  |
| LAMBDA-04 | environment_variable_encryption_in_transit_disabled | done | moto |  |
| LAMBDA-05 | environment_variable_encryption_at_rest | done | moto |  |
| LAMBDA-06 | lambda_function_unrestricted_access_exposed | done | moto | partial |
| LAMBDA-07 | lambda_cross_account_access | done | moto | partial |
| LAMBDA-08 | lambda_function_using_outdated_runtime | done | moto | dates in runtimes.py |
| EKS-01 | cluster_api_endpoint_publicly_accessible | done | moto |  |
| EKS-02 | eks_security_group_overly_permissive | done | moto | owner EC2-08 |
| EKS-03 | outdated_kubernetes_version_in_use | done | moto |  |
| EKS-04 | k8s_cluster_logging_disabled | done | moto |  |
| EKS-05 | node_group_iam_policies_too_permissive | done | moto | owner IAM-05 |
| EKS-06 | eks_secrets_not_encrypted_using_cmks | done | moto |  |
| ELB-01 | elb_access_logging_disabled | done | moto | overlap owner (EB-01); shared/elb_logging.py |
| ELB-02 | review_elb_security_groups_for_unrestricted_access | done | moto | owner EC2-08 |
| ELB-03 | app_load_balancer_using_insecure_ssl_protocols | done | moto |  |
| ELBV2-01 | elb_deletion_protection_disabled | done | moto |  |
| ELBV2-02 | drop_invalid_header_fields_disabled_for_albs | done | moto |  |
| WAF-01 | waf_is_not_in_use | done | moto/stub | overlap owner (APIGW-01, CF-02); shared/waf.py; global pass |
| WAF-02 | logging_is_not_enabled_for_amazon_waf_web_access_control_lists | done | moto/stub | global pass |
| CF-01 | insecure_origin_ssl_protocols_in_use | done | moto/fixtures |  |
| CF-02 | distribution_not_integrated_with_waf | done | moto/fixtures | owner WAF-01 |
| CF-03 | cloudfront_logging_disabled | done | moto/fixtures |  |
| CF-04 | cloudfront_security_policy_using_insecure_ssl_tls | done | moto/fixtures |  |
| CF-05 | cloudfront_viewer_security_policy_allows_http | done | moto/fixtures |  |
| CF-06 | s3_origin_oai_oac_disabled | done | moto/fixtures |  |
| CF-07 | field_level_encryption_disabled | done | moto/fixtures | partial |
| KMS-01 | key_rotation_disabled | done | moto/fixtures |  |
| KMS-02 | cmk_exposed | done | moto/fixtures |  |
| APIGW-01 | aws_waf_not_in_use | done | moto/fixtures | owner WAF-01 |
| APIGW-02 | cloudwatch_logging_disabled | done | moto/fixtures |  |
| APIGW-03 | api_cache_encryption_disabled | done | moto/fixtures |  |
| APIGW-04 | api_gateway_access_unrestricted | done | moto/fixtures | partial |
| APIGW-05 | api_gateway_access_logging_disabled_v2 | done | moto/fixtures |  |
| APIGW-06 | api_gateway_ssl_client_certs_expired | done | moto/fixtures |  |
| CFN-01 | stack_iam_role_overly_permissive | done | moto/fixtures | owner IAM-05; lead |
| CFN-02 | termination_protection_not_enabled | done | moto/fixtures | lead |
| CW-01 | alarm_without_action_present | done | moto/fixtures | subagent A |
| CW-02 | no_cloudtrail_config_changes_alarm_present | done | moto/fixtures | subagent A |
| CW-03 | no_sign_in_failures_alarm | done | moto/fixtures | subagent A |
| CW-04 | cloudwatch_event_bus_exposed | done | moto/fixtures | subagent A |
| ACM-01 | expired_certificate_present | done | moto/fixtures | subagent A |
| ACM-02 | transparency_logging_disabled | done | moto/fixtures | subagent A |
| EB-01 | access_logging_disabled_for_beanstalk_alb | done | moto/fixtures | owner ELB-01; subagent A |
| EB-02 | https_not_enforced_for_beanstalk_load_balancers | done | moto/fixtures | subagent A |
| CONFIG-01 | config_not_enabled | done | moto/fixtures | subagent A |
| CONFIG-02 | global_resources_not_enabled | done | moto/fixtures | subagent A |
| R53-01 | dns_query_logging_is_disabled | done | moto/fixtures | subagent A |
| R53-02 | dnssec_signing_disabled | done | moto/fixtures | subagent A |
| R53-03 | dangling_dns_records_present | done | moto/fixtures | subagent A |
| R53-04 | spf_not_in_use | done | moto/fixtures | subagent A |
| SNS-01 | sns_topic_encryption | done | moto/fixtures | subagent A |
| SNS-02 | sns_topic_publicly_accessible_for_publishing_subscription | done | moto/fixtures | subagent A |
| SNS-03 | sns_topic_exposed | done | moto/fixtures | subagent A |
| SQS-01 | sqs_queue_encryption | done | moto/fixtures | subagent B |
| SQS-02 | sqs_queue_exposed | done | moto/fixtures | subagent B |
| SES-01 | dkim_disabled | done | moto/fixtures | subagent B |
| SES-02 | exposed_ses_identities | done | moto/fixtures | subagent B |
| SES-03 | ses_identity_unverified | done | moto/fixtures | subagent B |
| SM-01 | secrets_not_encrypted_using_cmk | done | moto/fixtures | subagent B |
| SM-02 | secret_rotation_not_enabled | done | moto/fixtures | subagent B |
| SECHUB-01 | security_hub_disabled | done | moto/fixtures | subagent B |
| DDB-01 | table_encryption_not_using_cmks | done | moto/fixtures | subagent B |
| DDB-02 | backup_and_restore_not_enabled | done | moto/fixtures | owner RDS-09; subagent B |
| DDB-03 | table_deletion_protection_disabled | done | moto/fixtures | subagent B |
| ECR-01 | ecr_repository_exposed | done | moto/fixtures | subagent B |
| ECR-02 | scan_on_push_disabled_for_images | done | moto/fixtures | subagent B |
| ECR-03 | ecr_repo_not_encrypted_using_cmk | done | moto/fixtures | subagent B |
| REDSHIFT-01 | cluster_database_encryption | done | moto/fixtures | lead |
| REDSHIFT-02 | cluster_publicly_accessible | done | moto/fixtures | lead |
| REDSHIFT-03 | attached_security_group_allows_unrestricted_traffic | done | moto/fixtures | owner EC2-08; lead |
| REDSHIFT-04 | parameter_groups_not_enforcing_ssl | done | moto/fixtures | lead |
| REDSHIFT-05 | user_activity_logging_disabled | done | moto/fixtures | lead |
| REDSHIFT-06 | audit_logging_disabled | done | moto/fixtures | lead |
| REDSHIFT-07 | version_upgrade_disabled | done | moto/fixtures | lead |
| GLUE-01 | data_catalog_encryption | done | moto/fixtures | subagent B |
| GLUE-02 | security_configuration_not_defined | done | moto/fixtures | subagent B |
| SSM-01 | parameter_encryption | done | moto/fixtures | subagent B |
| EFS-01 | file_system_encryption | done | moto/fixtures | subagent C |
| EFS-02 | backup_disabled | done | moto/fixtures | owner RDS-09; subagent C |
| INSPECTOR-01 | aws_inspector_not_in_use | done | moto/fixtures | subagent C |
| INSPECTOR-02 | inspector_exclusions | done | moto/fixtures | subagent C |
| GUARDDUTY-01 | guardduty_not_enabled | done | moto/fixtures | subagent C |
| NFW-01 | network_firewall_not_enabled | done | moto/fixtures | subagent C |
| NFW-02 | deletion_protection_not_enabled | done | moto/fixtures | subagent C |
| SAGEMAKER-01 | notebook_data_encryption | done | moto/fixtures | subagent C |
| SAGEMAKER-02 | root_access_enabled_for_sagemaker_instances | done | moto/fixtures | subagent C |
| SAGEMAKER-03 | sagemaker_instance_public_internet_acces | done | moto/fixtures | subagent C |
| EMR-01 | cluster_publicly_accessible | done | moto/fixtures | owner REDSHIFT-02; lead |
| EMR-02 | emr_cluster_encryption | done | moto/fixtures | lead |
| ASG-01 | secrets_present_in_launch_template_user_data | done | moto/fixtures | partial; owner EC2-05; lead |
| WORKSPACES-01 | workspaces_storage_encryption | done | moto/fixtures | subagent C |
| KINESIS-01 | firehose_delivery_stream_server_side_encryption | done | moto/fixtures | subagent C |
| APPFLOW-01 | flow_data_not_encrypted_using_cmk | done | moto/fixtures | subagent C |
| BACKUP-01 | no_backup_vault_access_policy_configured | done | moto/fixtures | subagent C |
| BACKUP-02 | backup_vaults_not_encrypted_using_cmks | done | moto/fixtures | subagent C |
| BACKUP-03 | no_alerts_for_failed_backup_jobs | done | moto/fixtures | subagent C |
| MQ-01 | version_upgrade_disabled | done | moto/fixtures | lead |
| MQ-02 | outdated_broker_engine_version_in_use | done | moto/fixtures | lead |
| MQ-03 | mq_log_exports_disabled | done | moto/fixtures | lead |
| MQ-04 | broker_publicly_accessible | done | moto/fixtures | lead |
| NEPTUNE-01 | iam_authentication_disabled | done | moto/fixtures | lead |
| NEPTUNE-02 | version_upgrade_disabled | done | moto/fixtures | lead |
| NEPTUNE-03 | insufficient_backup_retention_period | done | moto/fixtures | lead |
| NEPTUNE-04 | database_encryption | done | moto/fixtures | lead |
| ACM-03 | aws_acm_certificates_renewal_30_days_before_expiration | done | fixtures + moto | lead (D-071) |
| WAF-03 | wafv2_is_not_in_use | done | fixtures (moto has no WAF Classic) | lead (D-072) |
| ECS-01 | amazon_ecs_task_log_driver_not_in_use | done | moto/fixtures | lead (D-073) |
| ECS-02 | check_for_amazon_ecs_service_placement_strategy | done | moto/fixtures | lead (D-073) |
| ECS-03 | check_for_ecs_container_instance_agent_version | done | moto/fixtures | lead (D-073) |
| ECS-04 | check_for_fargate_platform_version | done | moto/fixtures | lead (D-073) |
| ECS-05 | enable_cloudwatch_container_insights | done | moto/fixtures | lead (D-073) |
| ECS-06 | ecs_services_should_not_have_public_ip_addresses_assigned_to_them_automatically | done | moto/fixtures | lead (D-073) |
| ECS-07 | ecs_task_definitions_should_not_share_the_host_s_process_namespace | done | moto/fixtures | lead (D-073) |
| ECS-08 | ecs_containers_should_run_as_non_privileged | done | moto/fixtures | lead (D-073) |
| ECS-09 | ecs_task_definitions_should_configure_containers_to_be_limited_to_read_only_access_to_root_filesystems | done | moto/fixtures | lead (D-073) |
| ECS-10 | secrets_should_not_be_passed_as_container_environment_variables | done | moto/fixtures | lead (D-073) |
| ECS-11 | ecs_task_definitions_should_not_use_host_network_mode | done | moto/fixtures | lead (D-073) |
| ECS-12 | ecs_task_definitions_should_configure_non_root_users_in_linux_container_definitions | done | moto/fixtures | lead (D-073) |
| ECS-13 | ecs_task_definitions_should_configure_non_administrator_users_in_windows_container_definitions | done | moto/fixtures | lead (D-073) |

## Last session summary

- Phases 1-6 done. Phase 7: every catalog check is implemented (189 registered, 0 missing, 0 deferred).
- 2026-10-30: updated tracker integrated (ACM-03, WAF-03, ECS-01..13; D-071 to D-073). No existing ID changed.
- The last 29 services were built in parallel (lead plus three subagents, user decision) and integrated by the lead: D-049 to D-053.
- Real-account runs: profile `ayush-personal`, region `ap-south-1`, standing read-only authorization. The testbed is destroyed (`ccr-test-vpc` remains in the account).
- Run the full suite in parallel: `.venv/bin/pytest -q -n auto`.

## Engagement kit (post-runbook; plan approved by the user)

| Phase | What | State |
|---|---|---|
| A-C | Engagement folders, masking, local web UI (dashboard, branding) | done (D-054 to D-057) |
| E1 | `ccr` agent commands on masked data | done (D-058) |
| E2 | Agent output schemas, validate-work, render-report | done (D-059) |
| E3 | Generated read-only reproduction commands | done (D-060) |
| E4 | Claude Code role specs, rendering, guardrails | done (D-061) |
| E4b | Pluggable model backends (`awsccr ai run`) | done (D-062) |
| E5 | AI review page in the UI (backend picker, approvals, findings preview, export) | done (D-063) |
| E6 | Dry run on `~/engagements/trial-preview` | done by the user; follow-ups D-064 to D-066 |
| F | `docs/ENGAGEMENT_GUIDE.md`, `docs/COMMANDS.md`, README | done (D-070) |
| D | Docker image (last) | pending |

## Feature batch (2026-10-30, plan approved; parallel subagents)

| Package | What | State |
|---|---|---|
| 0 | Post-process seams (D-074) | done |
| A | Retest / scan diff (D-075) | done |
| B | Optional client context resolves TBD severity (D-076) | done |
| C | Accepted-risk mutelist (D-077) | done |
| D | AWS Organizations multi-account (D-078; UI in G) | done |
| E | Internet exposure inventory (D-079) | done |
| G | Web UI for A-E (D-080) | done |
| 7 | IAM privilege-escalation analysis (D-081) | done |
| 8 | Attack paths / toxic combinations (D-082) | done |
| 12 | HTML executive report (D-083) | done |
| L | Command log, AWS call log, saved web job logs (D-084) | done |
| P | Faster IAM collection, live scan progress (D-085) | done |
| I | Inventory tab, per-service resources + CSV (D-087; roadmap 16 in the UI) | done |
| A1 | Attack catalog step 1: 222 sourced techniques/chains from 30 sources (2 research rounds) + coverage report (D-088) | done, awaiting user review; round-2 sources not reached listed in D-088 |
| D1 | Attack signals (trust & config) (D-090) | done |
| C1 | Multi-hop role chains (D-091) | done |
| B1 | Defense evasion rules + detection posture (D-092) | done |
| CL | Pentest checklist coverage (D-093) | done |
| DL | Download everything zip, readable IST run labels, faster masking verify (D-094) | done, awaiting user check in the UI |
| PT | Per-request API call log with exact params, host, request ID, CLI (purple team, D-095) | done; real read-only S3+IAM scan on `ayush-personal` ap-south-1 (2026-11-04): 35 requests, one per resource, all with account, caller ARN and request ID, no credentials |
| GUI | AI review end to end from the page: per-check redo, finding and backends editors, re-run merged into a full run, Claude Code agent team card (D-096) | done; live guardrail probe passed, full agentic trial waiting on the masking decision |
| ZW | Download everything zip extracts on Windows: short paths in the zip, check folders named by check ID, `lists/scan_index.csv` (D-097, D-104) | done, committed; ruff, mypy and `tests/web/test_bundle.py` pass, real zip checked; Windows check by the user |
| F | Secrets checks (Lambda env, CFN params/outputs, Glue args, CodeBuild) | waiting on the user's tracker rows |

## Next action

2026-11-17: the 5 failing D-105 secrets sweep tests are fixed (test bugs only, no product code changed): the CloudFormation test stack now passes a value for its no-default parameter, which CloudFormation requires, and the page tests decode the URL-encoded redirect message. All 15 secrets tests pass.

2026-11-17: D-098 (UI redesign) and D-099 to D-103 (AI review per scan, masking and agent-log changes, boto3 CRT) are committed as two commits. Full pytest: 1454 passed, 5 failed, all 5 in the D-105 secrets sweep tests (`tests/test_secrets_sweep.py`, `tests/web/test_secrets_page.py`), which fail the same way on the committed D-105 code alone (moto CreateStack: Missing parameter NoDefault). Next: fix those tests.

2026-11-17: D-105/D-106 secrets sweep (manual raw extract of Lambda env vars and CloudFormation parameters/outputs/templates into the quarantined `secrets/` folder; Results → Secrets sweep and `awsccr secrets-sweep`) is built, uncommitted. Ruff, format and mypy pass. Next: run the new tests (`tests/test_secrets_sweep.py`, `tests/web/test_secrets_page.py`) with the user's OK, then the user tries it on a real account. More sources (CodeBuild, Elastic Beanstalk, SSM, Glue, ...) can be added to `secrets_sweep.SOURCES`.

2026-11-17: D-097 and D-104 (zip check folders are the check ID only, e.g. `scan/ec2/EC2-01/`) are committed together. Ruff, format, mypy and `tests/web/test_bundle.py` pass; a real bundle has a longest scan path of 172 from a Downloads folder. Next: the user extracts a fresh zip on Windows. The other uncommitted work (D-098 to D-103) is still uncommitted.

2026-11-06: D-100 (one AI review per scan, page rebuilt) is built, uncommitted. Ruff passes, mypy shows only the 3 older test-file errors, and the page was checked in a browser on a fake engagement. D-101 (AWS path words are not client values) is built on the user's decision. D-102 (logs warn, common words, Export anyway) is built on the user's decision. Next: the user restarts `awsccr serve` and retests.

2026-11-06: D-099 (AI review page stale after a job) is built, uncommitted, browser-checked on a masked copy. Next: the user restarts `awsccr serve` and retests.

2026-11-06: D-098 UI redesign is built, uncommitted (alongside the uncommitted D-097). Functional surface compared on 20 pages and flows driven in a browser against moto. Next: the user reviews the look, approves the test run, then a local commit.

2026-11-06: D-097 built, uncommitted; bundle tests pass, full suite not run. Next: the user tries a fresh zip on Windows, then a local commit.

2026-11-06: D-096 is committed. Live guardrail probe passed on the copy `~/engagements/eng-gui-probe` (see D-096). **Waiting on the user:** the masking proposal in D-096 (`aws` as a real value fails every finding on `trial-preview`), then the full agentic trial on that copy. Open for review: engagement folder names reach Anthropic unmasked. One full `pytest -n 2` run spun at 100% CPU on both workers for 20 minutes and was killed; the re-run passed in 7 minutes, cause unknown (that run crossed local midnight). If it recurs, use `-o faulthandler_timeout=100`.

2026-11-04: D-094 (Download everything zip, IST run labels, masking verify speed-up) and D-095 (per-request call log) are built, 1,357 tests pass, uncommitted until the user approves. Next: user checks the UI (restart `awsccr serve`), optionally matches request IDs in CloudTrail event history, then a local commit.

Feature batch: A-E, G, 7, 8, 12 the audit logs and the IAM speed-up are done (D-074 to D-088). Attack catalog step 1 is ready for review: `data/attack_catalog.yaml` and `docs/ATTACK_COVERAGE.md`; next the user picks the first build batch (rule_only gaps first, then the optional read-only attack pass). Next:
1. Stop and ask: real read-only trial of the batch on profile `ayush-personal`, `ap-south-1` (diff of two scans, context, mutelist, exposure), and UI check on localhost. Organizations needs a management/delegated-admin profile named by the user.
2. Package F (secrets checks) once the user adds tracker rows (Lambda env vars, CFN params/outputs, Glue job args, optional CodeBuild); then `build_catalog.py`, `new_check.py`, implement with `core/redact.scan_mapping`.
3. Resource limits: at most one subagent at a time, `pytest -n 2` max (user, 2026-11-02).

Earlier: Phase D (container), when the user asks. Decide first: whether the image includes the AWS CLI (evidence capture needs it), and keep Claude Code on the host working in the mounted engagement folder. Open from E6 (user, optional): redraft IAM-04 and NFW-01 in `trial-preview`, then capture evidence again and export. Possible follow-up: make `awsccr run --engagement` mask automatically, like the UI (D-070).
