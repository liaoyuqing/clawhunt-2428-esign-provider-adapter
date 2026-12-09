"""Alembic environment: the connection URL comes from DATABASE_URL."""
from __future__ import annotations

import os
import sys
from logging.config import fileConfig

from alembic import context
from sqlalchemy import create_engine
from sqlalchemy.pool import NullPool

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from esign_adapter.db import Base  # noqa: E402

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def _is_ours(table_name: object) -> bool:
    """Autogenerate and migration comparison stay inside the esign_* tables."""
    return str(table_name).startswith("esign_")


INCLUDE_HOOK = {
    "include_name": lambda name, type_, parent_names: (
        type_ != "table" or _is_ours(name)),
    "include_object": lambda obj, name, type_, reflected, compare_to: (
        type_ != "table" or _is_ours(name)),
}


def database_url() -> str:
    """DATABASE_URL always wins; the ini value is only a local fallback."""
    value = os.environ.get("DATABASE_URL", "").strip()
    return value or config.get_main_option("sqlalchemy.url")


def run_migrations_offline() -> None:
    context.configure(url=database_url(),
                      target_metadata=target_metadata, literal_binds=True,
                      dialect_opts={"paramstyle": "named"},
                      compare_type=True, **INCLUDE_HOOK)
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    connectable = create_engine(database_url(), poolclass=NullPool)
    with connectable.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata,
                          compare_type=True, **INCLUDE_HOOK)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
