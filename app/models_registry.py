"""Importa todos os modelos para que Base.metadata fique completo (Alembic e testes)."""

from app.core import models as core_models  # noqa: F401
from app.core.db import Base
from app.modules.advisor import models as advisor_models  # noqa: F401
from app.modules.audit import models as audit_models  # noqa: F401
from app.modules.health import models as health_models  # noqa: F401
from app.modules.security import models as security_models  # noqa: F401
from app.modules.permissions import models as permissions_models  # noqa: F401
from app.modules.usage import models as usage_models  # noqa: F401

metadata = Base.metadata
