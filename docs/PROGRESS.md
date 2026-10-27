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
| 7 Remaining services | in progress |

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

## Last session summary

- Phases 1-6 done. Phase 7 in progress, sequential for the large services; subagents (3-4 at a time) allowed for the 28 small services at the end (user decision).
- Phase 7 order: S3, RDS, VPC, CloudTrail, Lambda, EKS, ELB, ELBv2, WAF (moved up: owns APIGW-01 and CF-02), CloudFront, KMS, API Gateway, then the rest in catalog order (Redshift before EMR).
- S3 done (D-039, D-040); user approved continuing after the S3 check-in. RDS done (D-041, D-042). User approved running VPC through API Gateway without check-ins. VPC done (D-043). CloudTrail done (D-044). Lambda and EKS done (D-045). ELB and ELBv2 done (D-046). WAF done (D-047). CloudFront, KMS and API Gateway done (D-048): the sequential batch the user approved is complete; check in with the user before the remaining 28 services.
- Real-account runs: profile `ayush-personal`, region `ap-south-1`, standing read-only authorization. The testbed is destroyed, so most new checks return NOT_APPLICABLE there.
- Run the full suite in parallel: `.venv/bin/pytest -q -n auto` (serial runs exceed 10 minutes).

## Next action

Report the batch to the user. Remaining: 28 services / 66 checks in catalog order (CW, ACM, EB, CONFIG, R53, SNS, SQS, SES, SM, SECHUB, DDB, ECR, REDSHIFT (before EMR), GLUE, SSM, EFS, INSPECTOR, GUARDDUTY, NFW, SAGEMAKER, EMR, ASG, WORKSPACES, KINESIS, APPFLOW, BACKUP, MQ, NEPTUNE, CFN). User allowed subagents 3-4 at a time for these.
