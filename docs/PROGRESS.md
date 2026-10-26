# Progress

## Phases

| Phase | Status |
|---|---|
| 1 Scaffold and catalog | done |
| 2 Core framework | done |
| 3 EC2 | done |
| 4 IAM | todo |
| 5 Real-account trial run (stop and ask) | todo |
| 6 Excel reporter and IAM policy generator | todo |
| 7 Remaining services | todo |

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

## Last session summary

- Phases 1 (5587aef) and 2 (c641845) done.
- Phase 3 done: `services/ec2/collector.py`, 11 checks, `shared/security_groups.py`, `shared/user_data_secrets.py`, `CheckContext.add_evidence/arn/partition`.
- 132 tests passing (vulnerable / not vulnerable / no resources / AccessDenied for every check). Decisions D-026..D-029.

## Next action

Phase 4: IAM. Create `services/iam/collector.py` (credential report, account summary, users/groups/roles/policies), `shared/iam_policy.py`, `shared/cloudtrail.py`, then IAM-01..IAM-17 with tests.
