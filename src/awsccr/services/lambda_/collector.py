"""Lambda API access (regional).

ListFunctions returns environment variable values; checks may test them in
memory (LAMBDA-04) but never copy values into results. GetFunction is on the
data-access denylist (it returns a code download URL).
"""

from __future__ import annotations

from typing import Any

from awsccr.core.aws_helpers import NotFound
from awsccr.core.collector import Collector


class LambdaCollector(Collector):
    service = "lambda"

    def functions(self) -> list[dict[str, Any]]:
        return self.memo("functions", lambda: self.paginate("list_functions", "Functions"))

    def url_configs(self, name: str) -> list[dict[str, Any]]:
        return self.memo(
            ("urls", name),
            lambda: self.paginate(
                "list_function_url_configs", "FunctionUrlConfigs", FunctionName=name
            ),
        )

    def code_signing_config(self, name: str) -> str | None:
        return self.memo(
            ("csc", name),
            lambda: (
                self.call("get_function_code_signing_config", FunctionName=name).get(
                    "CodeSigningConfigArn"
                )
                or None
            ),
        )

    def policy(self, name: str) -> str | None:
        """Resource-based policy JSON, or None when the function has none."""

        def fetch() -> str | None:
            try:
                return str(self.call("get_policy", FunctionName=name).get("Policy") or "")
            except NotFound:
                return None

        return self.memo(("policy", name), fetch)
