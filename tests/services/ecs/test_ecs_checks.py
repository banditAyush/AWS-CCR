"""ECS-01..ECS-13. Task definitions and clusters use moto; services and container
instances use collector fixtures (moto needs real subnets and has no agent versions)."""

from __future__ import annotations

from typing import Any

import boto3
import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.ecs.checks.amazon_ecs_task_log_driver_not_in_use import (
    AmazonEcsTaskLogDriverNotInUse as LogDriver,
)
from awsccr.services.ecs.checks.check_for_amazon_ecs_service_placement_strategy import (
    CheckForAmazonEcsServicePlacementStrategy as Placement,
)
from awsccr.services.ecs.checks.check_for_ecs_container_instance_agent_version import (
    CheckForEcsContainerInstanceAgentVersion as Agent,
)
from awsccr.services.ecs.checks.check_for_fargate_platform_version import (
    CheckForFargatePlatformVersion as Platform,
)
from awsccr.services.ecs.checks.ecs_containers_should_run_as_non_privileged import (
    EcsContainersShouldRunAsNonPrivileged as Privileged,
)
from awsccr.services.ecs.checks.ecs_services_should_not_have_public_ip_addresses_assigned_to_them_automatically import (  # noqa: E501
    EcsServicesShouldNotHavePublicIpAddressesAssignedToThemAutomatically as PublicIp,
)
from awsccr.services.ecs.checks.ecs_task_definitions_should_configure_containers_to_be_limited_to_read_only_access_to_root_filesystems import (  # noqa: E501
    EcsTaskDefinitionsShouldConfigureContainersToBeLimitedToReadOnlyAccessToRootFilesystems as ReadOnly,  # noqa: E501
)
from awsccr.services.ecs.checks.ecs_task_definitions_should_configure_non_administrator_users_in_windows_container_definitions import (  # noqa: E501
    EcsTaskDefinitionsShouldConfigureNonAdministratorUsersInWindowsContainerDefinitions as WinUser,
)
from awsccr.services.ecs.checks.ecs_task_definitions_should_configure_non_root_users_in_linux_container_definitions import (  # noqa: E501
    EcsTaskDefinitionsShouldConfigureNonRootUsersInLinuxContainerDefinitions as LinuxUser,
)
from awsccr.services.ecs.checks.ecs_task_definitions_should_not_share_the_host_s_process_namespace import (  # noqa: E501
    EcsTaskDefinitionsShouldNotShareTheHostSProcessNamespace as PidMode,
)
from awsccr.services.ecs.checks.ecs_task_definitions_should_not_use_host_network_mode import (
    EcsTaskDefinitionsShouldNotUseHostNetworkMode as HostNetwork,
)
from awsccr.services.ecs.checks.enable_cloudwatch_container_insights import (
    EnableCloudwatchContainerInsights as Insights,
)
from awsccr.services.ecs.checks.secrets_should_not_be_passed_as_container_environment_variables import (  # noqa: E501
    SecretsShouldNotBePassedAsContainerEnvironmentVariables as EnvSecrets,
)
from awsccr.services.ecs.collector import EcsCollector
from tests.helpers import deny, run_check

REGION = "us-east-1"
SECRET = "hunter2-not-a-real-password"  # pragma: allowlist secret
TD_CHECKS = [LogDriver, PidMode, Privileged, ReadOnly, EnvSecrets, HostNetwork, LinuxUser, WinUser]
SERVICE_CHECKS = [Placement, Platform, PublicIp]
ALL_CHECKS = [*TD_CHECKS, *SERVICE_CHECKS, Agent, Insights]


@pytest.fixture
def ecs(aws: None) -> Any:
    return boto3.client("ecs", region_name=REGION)


def register(ecs: Any, family: str, windows: bool = False, **container: Any) -> str:
    td_kw = {k: container.pop(k) for k in ("networkMode", "pidMode") if k in container}
    if windows:
        td_kw["runtimePlatform"] = {"operatingSystemFamily": "WINDOWS_SERVER_2022_CORE"}
    arn: str = ecs.register_task_definition(
        family=family,
        containerDefinitions=[{"name": "app", "image": "img", "memory": 128, **container}],
        **td_kw,
    )["taskDefinition"]["taskDefinitionArn"]
    return arn


def names(result: Any) -> dict[str, Any]:
    return {r.name: r for r in result.resources}


GOOD = {
    "logConfiguration": {"logDriver": "awslogs"},
    "readonlyRootFilesystem": True,
    "user": "1000",
    "privileged": False,
}


@pytest.mark.parametrize(
    ("check", "bad"),
    [
        (LogDriver, {"logConfiguration": None}),
        (PidMode, {"pidMode": "host"}),
        (Privileged, {"privileged": True}),
        (ReadOnly, {"readonlyRootFilesystem": False}),
        (EnvSecrets, {"environment": [{"name": "DB_PASSWORD", "value": SECRET}]}),
        (HostNetwork, {"networkMode": "host"}),
        (LinuxUser, {"user": "root"}),
    ],
)
def test_task_definition_rules(session: AccountSession, ecs: Any, check: type, bad: Any) -> None:
    register(ecs, "good", **GOOD)
    container = {k: v for k, v in {**GOOD, **bad}.items() if v is not None}
    register(ecs, "bad", **container)
    result, status = run_check(check(), session, REGION)
    assert status is Status.VULNERABLE
    res = names(result)
    assert res["good:1"].compliant and not res["bad:1"].compliant
    assert res["bad:1"].resource_type == "ecs-task-definition"


@pytest.mark.parametrize("check", TD_CHECKS[:-1])
def test_task_definition_clean(session: AccountSession, ecs: Any, check: type) -> None:
    register(ecs, "good", **GOOD)
    _, status = run_check(check(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_only_latest_revision_evaluated(session: AccountSession, ecs: Any) -> None:
    register(ecs, "app", privileged=True)
    register(ecs, "app", privileged=False)
    result, status = run_check(Privileged(), session, REGION)
    assert status is Status.NOT_VULNERABLE
    assert list(names(result)) == ["app:2"]


def test_revision_in_use_by_service_also_evaluated(
    session: AccountSession, ecs: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    old = register(ecs, "app", privileged=True)
    register(ecs, "app", privileged=False)
    monkeypatch.setattr(EcsCollector, "cluster_arns", lambda self: ["arn:c/main"])
    monkeypatch.setattr(EcsCollector, "services", lambda self, c: [{"taskDefinition": old}])
    result, status = run_check(Privileged(), session, REGION)
    assert status is Status.VULNERABLE
    assert not names(result)["app:1"].compliant and names(result)["app:2"].compliant


def test_missing_readonly_and_user_fail(session: AccountSession, ecs: Any) -> None:
    register(ecs, "bare")
    result, _ = run_check(ReadOnly(), session, REGION)
    assert "not set" in names(result)["bare:1"].details["failing"]["app"]
    result, _ = run_check(LinuxUser(), session, REGION)
    assert not names(result)["bare:1"].compliant
    result, _ = run_check(LinuxUser(), session, REGION)
    register(ecs, "uid0", user="0:0")
    result, _ = run_check(LinuxUser(), session, REGION)
    assert not names(result)["uid0:1"].compliant


def test_env_secrets_are_masked(session: AccountSession, ecs: Any) -> None:
    register(
        ecs,
        "leaky",
        environment=[{"name": "DB_PASSWORD", "value": SECRET}, {"name": "MODE", "value": "prod"}],
        secrets=[
            {"name": "API_KEY", "valueFrom": "arn:aws:ssm:us-east-1:123456789012:parameter/k"}
        ],
    )
    result, status = run_check(EnvSecrets(), session, REGION)
    assert status is Status.VULNERABLE
    res = names(result)["leaky:1"]
    assert "DB_PASSWORD" in res.reason
    assert SECRET not in repr(res.as_dict()) and SECRET not in repr(result.notes)
    assert [f["location"] for f in res.details["findings"]] == ["container app key DB_PASSWORD"]


def test_windows_user_check(session: AccountSession, ecs: Any) -> None:
    register(ecs, "linux", user="root")
    register(ecs, "win-admin", windows=True, user="ContainerAdministrator")
    register(ecs, "win-default", windows=True)
    register(ecs, "win-ok", windows=True, user="ContainerUser")
    result, status = run_check(WinUser(), session, REGION)
    assert status is Status.VULNERABLE
    res = names(result)
    assert "linux:1" not in res
    assert not res["win-admin:1"].compliant and not res["win-default:1"].compliant
    assert res["win-ok:1"].compliant
    result, _ = run_check(LinuxUser(), session, REGION)
    assert set(names(result)) == {"linux:1"}


def test_windows_check_without_windows_definitions(session: AccountSession, ecs: Any) -> None:
    register(ecs, "linux", **GOOD)
    _, status = run_check(WinUser(), session, REGION)
    assert status is Status.NOT_APPLICABLE


# ----------------------------------------------------------------- services


def svc(name: str, **kw: Any) -> dict[str, Any]:
    return {
        "serviceArn": f"arn:svc/{name}",
        "serviceName": name,
        "clusterArn": "arn:aws:ecs:us-east-1:123456789012:cluster/main",
        "schedulingStrategy": "REPLICA",
        **kw,
    }


def with_services(monkeypatch: pytest.MonkeyPatch, services: list[dict[str, Any]]) -> None:
    monkeypatch.setattr(EcsCollector, "cluster_arns", lambda self: ["arn:c/main"])
    monkeypatch.setattr(EcsCollector, "services", lambda self, c: services)


def awsvpc(assign: str) -> dict[str, Any]:
    return {"awsvpcConfiguration": {"subnets": ["subnet-1"], "assignPublicIp": assign}}


def test_public_ip(session: AccountSession, aws: None, monkeypatch: pytest.MonkeyPatch) -> None:
    with_services(
        monkeypatch,
        [
            svc("pub", networkConfiguration=awsvpc("ENABLED")),
            svc("priv", networkConfiguration=awsvpc("DISABLED")),
            svc("bridge"),
        ],
    )
    result, status = run_check(PublicIp(), session, REGION)
    assert status is Status.VULNERABLE
    res = names(result)
    assert not res["main/pub"].compliant
    assert res["main/priv"].compliant and res["main/bridge"].compliant
    with_services(monkeypatch, [svc("priv", networkConfiguration=awsvpc("DISABLED"))])
    _, status = run_check(PublicIp(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_placement_strategy(
    session: AccountSession, aws: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    spread = [{"type": "spread", "field": "attribute:ecs.availability-zone"}]
    with_services(
        monkeypatch,
        [
            svc("ec2-none", launchType="EC2"),
            svc("ec2-spread", launchType="EC2", placementStrategy=spread),
            svc("fargate", launchType="FARGATE"),
            svc("spot", capacityProviderStrategy=[{"capacityProvider": "FARGATE_SPOT"}]),
            svc("daemon", launchType="EC2", schedulingStrategy="DAEMON"),
            svc("asg-cp", capacityProviderStrategy=[{"capacityProvider": "my-asg"}]),
        ],
    )
    result, status = run_check(Placement(), session, REGION)
    assert status is Status.VULNERABLE
    res = names(result)
    assert set(res) == {"main/ec2-none", "main/ec2-spread", "main/asg-cp"}
    assert not res["main/ec2-none"].compliant and res["main/ec2-spread"].compliant
    with_services(monkeypatch, [svc("fargate", launchType="FARGATE")])
    result, status = run_check(Placement(), session, REGION)
    assert status is Status.NOT_APPLICABLE and result.notes


def test_fargate_platform_version(
    session: AccountSession, aws: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    with_services(
        monkeypatch,
        [
            svc("old", launchType="FARGATE", platformVersion="1.3.0"),
            svc("latest", launchType="FARGATE", platformVersion="LATEST"),
            svc("unset", launchType="FARGATE"),
            svc("pinned-ok", launchType="FARGATE", platformVersion="1.4.0"),
            svc(
                "win",
                launchType="FARGATE",
                platformVersion="1.0.0",
                platformFamily="WINDOWS_SERVER_2019_CORE",
            ),
            svc("ec2", launchType="EC2"),
        ],
    )
    result, status = run_check(Platform(), session, REGION)
    assert status is Status.VULNERABLE
    res = names(result)
    assert "main/ec2" not in res
    assert not res["main/old"].compliant and "1.3.0" in res["main/old"].reason
    assert all(res[f"main/{n}"].compliant for n in ("latest", "unset", "pinned-ok", "win"))


def test_services_denied_for_one_cluster_is_error(
    session: AccountSession, aws: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(EcsCollector, "cluster_arns", lambda self: ["arn:c/main"])
    deny(monkeypatch, EcsCollector, "services", "ecs")
    _, status = run_check(PublicIp(), session, REGION)
    assert status is Status.ERROR


# ----------------------------------------------------------------- clusters / instances


def test_container_insights(session: AccountSession, ecs: Any) -> None:
    ecs.create_cluster(
        clusterName="on", settings=[{"name": "containerInsights", "value": "enabled"}]
    )
    ecs.create_cluster(
        clusterName="off", settings=[{"name": "containerInsights", "value": "disabled"}]
    )
    result, status = run_check(Insights(), session, REGION)
    assert status is Status.VULNERABLE
    res = names(result)
    assert res["on"].compliant and not res["off"].compliant
    ecs.delete_cluster(cluster="off")
    _, status = run_check(Insights(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def instance(ec2_id: str, version: str | None) -> dict[str, Any]:
    info = {"agentVersion": version} if version else {}
    return {
        "containerInstanceArn": f"arn:ci/{ec2_id}",
        "ec2InstanceId": ec2_id,
        "versionInfo": info,
    }


def test_agent_version(session: AccountSession, aws: None, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(EcsCollector, "cluster_arns", lambda self: ["arn:c/main"])
    fleet = [instance("i-old", "1.50.2"), instance("i-new", "1.95.0"), instance("i-unknown", None)]
    monkeypatch.setattr(EcsCollector, "container_instances", lambda self, c: fleet)
    result, status = run_check(Agent(), session, REGION)
    assert status is Status.VULNERABLE
    res = names(result)
    assert not res["main/i-old"].compliant and res["main/i-new"].compliant
    assert not res["main/i-unknown"].compliant
    monkeypatch.setattr(EcsCollector, "container_instances", lambda self, c: fleet[1:2])
    _, status = run_check(Agent(), session, REGION)
    assert status is Status.NOT_VULNERABLE
    deny(monkeypatch, EcsCollector, "container_instances", "ecs")
    _, status = run_check(Agent(), session, REGION)
    assert status is Status.ERROR


# ----------------------------------------------------------------- shared cases


@pytest.mark.parametrize("check", ALL_CHECKS)
def test_no_resources(session: AccountSession, ecs: Any, check: type) -> None:
    _, status = run_check(check(), session, REGION)
    assert status is Status.NOT_APPLICABLE


@pytest.mark.parametrize("check", ALL_CHECKS)
def test_access_denied(
    session: AccountSession, ecs: Any, check: type, monkeypatch: pytest.MonkeyPatch
) -> None:
    for method in ("cluster_arns", "clusters", "latest_task_definition_arns"):
        deny(monkeypatch, EcsCollector, method, "ecs")
    _, status = run_check(check(), session, REGION)
    assert status is Status.ERROR
