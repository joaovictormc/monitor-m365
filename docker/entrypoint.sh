#!/bin/sh
# Aplica as migrações antes de iniciar o app.
set -e
echo "Aplicando migrações do banco..."
alembic upgrade head
exec "$@"
