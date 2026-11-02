"""EC2 API access. All boto3 calls for EC2 checks live here."""

from __future__ import annotations

from typing import Any

from awsccr.core.collector import Collector

INACTIVE_STATES = frozenset({"terminated", "shutting-down"})
# describe_images accepts many IDs per filter; keep requests small.
IMAGE_FILTER_CHUNK = 100


class Ec2Collector(Collector):
    service = "ec2"

    # ----------------------------------------------------------- instances

    def instances(self) -> list[dict[str, Any]]:
        """All instances in the region, every state."""

        def fetch() -> list[dict[str, Any]]:
            reservations = self.paginate("describe_instances", "Reservations")
            return [i for r in reservations for i in r.get("Instances", [])]

        return self.memo("instances", fetch)

    def active_instances(self) -> list[dict[str, Any]]:
        """Instances that are not terminated or shutting down."""
        return [
            i for i in self.instances() if i.get("State", {}).get("Name") not in INACTIVE_STATES
        ]

    def instance_attribute(self, instance_id: str, attribute: str) -> dict[str, Any]:
        return self.memo(
            ("instance_attribute", instance_id, attribute),
            lambda: self.call(
                "describe_instance_attribute", InstanceId=instance_id, Attribute=attribute
            ),
        )

    def instance_metadata_defaults(self) -> dict[str, Any]:
        return self.memo(
            "imds_defaults",
            lambda: self.call("get_instance_metadata_defaults").get("AccountLevel", {}),
        )

    # ------------------------------------------------------------- storage

    def volumes(self) -> list[dict[str, Any]]:
        return self.memo("volumes", lambda: self.paginate("describe_volumes", "Volumes"))

    def ebs_encryption_by_default(self) -> bool:
        return self.memo(
            "ebs_default",
            lambda: bool(self.call("get_ebs_encryption_by_default")["EbsEncryptionByDefault"]),
        )

    def snapshots(self) -> list[dict[str, Any]]:
        """Snapshots owned by this account (owner re-checked client-side)."""
        return self.memo(
            "snapshots",
            lambda: [
                s
                for s in self.paginate("describe_snapshots", "Snapshots", OwnerIds=["self"])
                if s.get("OwnerId") in (None, self.account_id)
            ],
        )

    def snapshot_create_volume_permissions(self, snapshot_id: str) -> list[dict[str, Any]]:
        return self.memo(
            ("snapshot_perms", snapshot_id),
            lambda: self.call(
                "describe_snapshot_attribute",
                SnapshotId=snapshot_id,
                Attribute="createVolumePermission",
            ).get("CreateVolumePermissions", []),
        )

    def snapshot_block_public_access_state(self) -> str:
        return self.memo(
            "snapshot_bpa",
            lambda: str(self.call("get_snapshot_block_public_access_state").get("State")),
        )

    # -------------------------------------------------------------- images

    def own_images(self) -> list[dict[str, Any]]:
        """AMIs owned by this account (owner re-checked client-side)."""
        return self.memo(
            "own_images",
            lambda: [
                i
                for i in self.paginate(
                    "describe_images",
                    "Images",
                    Owners=["self"],
                    IncludeDeprecated=True,
                    IncludeDisabled=True,
                )
                if i.get("OwnerId") in (None, self.account_id)
            ],
        )

    def images_by_id(self, image_ids: list[str]) -> dict[str, dict[str, Any]]:
        """Look up images by ID. Missing images are absent from the result.

        Uses an ``image-id`` filter rather than ``ImageIds`` so one missing or
        deregistered AMI does not fail the whole request.
        """
        ids = sorted(set(image_ids))

        def fetch() -> dict[str, dict[str, Any]]:
            found: dict[str, dict[str, Any]] = {}
            for start in range(0, len(ids), IMAGE_FILTER_CHUNK):
                chunk = ids[start : start + IMAGE_FILTER_CHUNK]
                for image in self.paginate(
                    "describe_images",
                    "Images",
                    Filters=[{"Name": "image-id", "Values": chunk}],
                    IncludeDeprecated=True,
                    IncludeDisabled=True,
                ):
                    found[image["ImageId"]] = image
            return found

        return self.memo(("images_by_id", tuple(ids)), fetch)

    def image_block_public_access_state(self) -> str:
        return self.memo(
            "image_bpa",
            lambda: str(
                self.call("get_image_block_public_access_state").get("ImageBlockPublicAccessState")
            ),
        )

    # ------------------------------------------------------------- network

    def security_groups(self) -> list[dict[str, Any]]:
        return self.memo(
            "security_groups", lambda: self.paginate("describe_security_groups", "SecurityGroups")
        )

    def network_interfaces(self) -> list[dict[str, Any]]:
        return self.memo(
            "network_interfaces",
            lambda: self.paginate("describe_network_interfaces", "NetworkInterfaces"),
        )

    def addresses(self) -> list[dict[str, Any]]:
        """Elastic IPs, attached or not (read by the exposure inventory, D-079)."""
        return self.memo("addresses", lambda: self.call("describe_addresses").get("Addresses", []))

    def route_tables(self) -> list[dict[str, Any]]:
        return self.memo(
            "route_tables", lambda: self.paginate("describe_route_tables", "RouteTables")
        )

    # ------------------------------------------------------------ key pairs

    def key_pairs(self) -> list[dict[str, Any]]:
        return self.memo("key_pairs", lambda: self.call("describe_key_pairs").get("KeyPairs", []))
