"""lab findings and their history (dashboard, T8.3)

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-03 12:20:00
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0003'
down_revision = '0002'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('lab_findings',
    sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
    sa.Column('lab_id', sa.String(length=32), nullable=False),
    sa.Column('owner', sa.String(length=64), nullable=False),
    sa.Column('finding_id', sa.String(length=40), nullable=False),
    sa.Column('source', sa.String(length=16), nullable=False),
    sa.Column('scan_id', sa.String(length=32), nullable=True),
    sa.Column('title', sa.String(length=300), nullable=False),
    sa.Column('address', sa.String(length=255), nullable=False),
    sa.Column('port', sa.Integer(), nullable=True),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('severity', sa.String(length=16), nullable=False),
    sa.Column('cvss', sa.Float(), nullable=False),
    sa.Column('risk_score', sa.Float(), nullable=True),
    sa.Column('remediation_status', sa.String(length=16), nullable=False),
    sa.Column('signed_off_by', sa.String(length=64), nullable=True),
    sa.Column('signed_off_at', sa.Float(), nullable=True),
    sa.Column('created_at', sa.Float(), nullable=False),
    sa.Column('updated_at', sa.Float(), nullable=False),
    sa.Column('data', sa.JSON(), nullable=False),
    sa.Column('evidence', sa.JSON(), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('lab_id', 'owner', 'finding_id')
    )
    with op.batch_alter_table('lab_findings', schema=None) as batch_op:
        batch_op.create_index('ix_lab_findings_lab_severity', ['lab_id', 'severity'], unique=False)
        batch_op.create_index(batch_op.f('ix_lab_findings_lab_id'), ['lab_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_lab_findings_owner'), ['owner'], unique=False)
        batch_op.create_index(batch_op.f('ix_lab_findings_status'), ['status'], unique=False)

    op.create_table('finding_events',
    sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
    sa.Column('lab_finding_id', sa.Integer(), nullable=False),
    sa.Column('ts', sa.Float(), nullable=False),
    sa.Column('actor', sa.String(length=64), nullable=False),
    sa.Column('kind', sa.String(length=32), nullable=False),
    sa.Column('data', sa.JSON(), nullable=False),
    sa.ForeignKeyConstraint(['lab_finding_id'], ['lab_findings.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('finding_events', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_finding_events_lab_finding_id'), ['lab_finding_id'], unique=False)


def downgrade() -> None:
    with op.batch_alter_table('finding_events', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_finding_events_lab_finding_id'))
    op.drop_table('finding_events')
    with op.batch_alter_table('lab_findings', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_lab_findings_status'))
        batch_op.drop_index(batch_op.f('ix_lab_findings_owner'))
        batch_op.drop_index(batch_op.f('ix_lab_findings_lab_id'))
        batch_op.drop_index('ix_lab_findings_lab_severity')
    op.drop_table('lab_findings')
