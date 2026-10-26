"""Discovers checks under ``awsccr.services.<service>.checks`` and validates them."""

from __future__ import annotations

import importlib
import inspect
import pkgutil
from dataclasses import dataclass
from types import ModuleType

from awsccr.core.base_check import Check
from awsccr.core.catalog import Catalog, CatalogEntry

SERVICES_PACKAGE = "awsccr.services"


class RegistryError(Exception):
    pass


@dataclass(frozen=True)
class RegisteredCheck:
    check: Check
    entry: CatalogEntry
    module: str


def _check_modules(package: str) -> list[ModuleType]:
    root = importlib.import_module(package)
    modules: list[ModuleType] = []
    for svc in pkgutil.iter_modules(root.__path__):
        if not svc.ispkg:
            continue
        checks_pkg = f"{package}.{svc.name}.checks"
        try:
            pkg = importlib.import_module(checks_pkg)
        except ModuleNotFoundError as exc:
            if exc.name == checks_pkg:
                continue
            raise
        for mod in pkgutil.iter_modules(pkg.__path__):
            if not mod.ispkg and not mod.name.startswith("_"):
                modules.append(importlib.import_module(f"{checks_pkg}.{mod.name}"))
    return modules


def _classes_in(module: ModuleType) -> list[type[Check]]:
    return [
        obj
        for _, obj in inspect.getmembers(module, inspect.isclass)
        if issubclass(obj, Check)
        and obj is not Check
        and obj.__module__ == module.__name__
        and not inspect.isabstract(obj)
    ]


def discover(catalog: Catalog, package: str = SERVICES_PACKAGE) -> list[RegisteredCheck]:
    """Import every check module and validate it against the catalog.

    Errors on: duplicate IDs, IDs not in the catalog (or retired), a module
    file name that differs from the catalog ``module_name``, a service folder
    that differs from the catalog service slug, or a module with no check or
    several checks.
    """
    problems: list[str] = []
    found: dict[str, RegisteredCheck] = {}
    for module in _check_modules(package):
        classes = _classes_in(module)
        if len(classes) != 1:
            problems.append(f"{module.__name__}: expected exactly one Check, found {len(classes)}")
            continue
        cls = classes[0]
        check_id = getattr(cls, "id", None)
        if not check_id:
            problems.append(f"{module.__name__}.{cls.__name__}: missing id")
            continue
        if check_id not in catalog:
            problems.append(f"{module.__name__}: id {check_id} is not in the catalog")
            continue
        entry = catalog.get(check_id)
        if entry.retired:
            problems.append(f"{module.__name__}: id {check_id} is retired")
            continue
        parts = module.__name__.split(".")
        service_folder, module_name = parts[-3], parts[-1]
        if module_name != entry.module_name:
            problems.append(
                f"{module.__name__}: module name should be {entry.module_name!r} for {check_id}"
            )
        if service_folder != entry.service_slug:
            problems.append(
                f"{module.__name__}: service folder should be {entry.service_slug!r} for {check_id}"
            )
        if check_id in found:
            problems.append(
                f"duplicate id {check_id}: {found[check_id].module} and {module.__name__}"
            )
            continue
        found[check_id] = RegisteredCheck(check=cls(), entry=entry, module=module.__name__)
    if problems:
        raise RegistryError("; ".join(problems))
    order = {e.check_id: i for i, e in enumerate(catalog.all())}
    return sorted(found.values(), key=lambda r: order[r.entry.check_id])
