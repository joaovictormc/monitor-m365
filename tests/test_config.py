"""Validação do .env da instalação (um cliente por instalação)."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.core.config import Settings
from tests.conftest import GROUP_A, LAB_STAFF_GROUP


def _settings(**overrides: str) -> Settings:
    return Settings(**overrides)  # type: ignore[arg-type]


def test_ids_are_normalized_to_lowercase(settings: Settings) -> None:
    upper = _settings(TENANT_ID=settings.tenant_id.upper(), MANAGER_GROUP_ID=f" {GROUP_A.upper()} ")
    assert upper.tenant_id == settings.tenant_id and upper.manager_group_id == GROUP_A


@pytest.mark.parametrize("field", ["TENANT_ID", "CLIENT_ID", "MANAGER_GROUP_ID", "LAB_STAFF_GROUP_ID"])
def test_invalid_guid_is_rejected(field: str) -> None:
    with pytest.raises(ValidationError):
        _settings(**{field: "barboza"})


def test_manager_and_staff_groups_must_differ() -> None:
    with pytest.raises(ValidationError, match="grupos diferentes"):
        _settings(MANAGER_GROUP_ID=LAB_STAFF_GROUP)
