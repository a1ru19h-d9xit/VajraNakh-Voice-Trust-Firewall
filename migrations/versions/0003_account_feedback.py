"""Add optional account metadata and post-call feedback.

Revision ID: 0003_account_feedback
Revises: 0002_security_center
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0003_account_feedback"
down_revision = "0002_security_center"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "account_metadata",
        sa.Column("user_id", sa.String(36), primary_key=True),
        sa.Column("birth_date", sa.String(10), nullable=True),
        sa.Column("avatar_data_url", sa.Text(), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "call_feedback",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("user_id", sa.String(36), nullable=False),
        sa.Column("session_id", sa.String(40), nullable=False),
        sa.Column("outcome", sa.String(32), nullable=False),
        sa.Column("rating", sa.Integer(), nullable=True),
        sa.Column("comment", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("user_id", "session_id", name="uq_call_feedback_user_session"),
    )
    op.create_index("ix_call_feedback_user_id", "call_feedback", ["user_id"])
    op.create_index("ix_call_feedback_session_id", "call_feedback", ["session_id"])


def downgrade() -> None:
    op.drop_index("ix_call_feedback_session_id", table_name="call_feedback")
    op.drop_index("ix_call_feedback_user_id", table_name="call_feedback")
    op.drop_table("call_feedback")
    op.drop_table("account_metadata")
