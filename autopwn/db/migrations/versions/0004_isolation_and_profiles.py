"""per-student isolation, lab staff, admin role, profiles

- users: email, student number, group, preferences (profile, T-profile)
- lab_staff: owner / supervisor / viewer per lab (co-supervisors have the role "supervisor"); the first supervisor
  becomes admin and each lab's creator its owner
- findings: keyed by (scope_key, id), so two students' identical findings
  never overwrite each other; finding_sources follows
- evidence.scope_key, scans.owner_id, lab_findings.owner_id,
  approvals.requested_by_id: ownership by user id
- events.audience / user_id: who may see each live event
- scans.lab_id: ON DELETE CASCADE

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-05 10:00:00
"""
from __future__ import annotations

import time

import sqlalchemy as sa
from alembic import op

revision = '0004'
down_revision = '0003'
branch_labels = None
depends_on = None

NC = {"fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s"}


def _pg() -> bool:
    return op.get_bind().dialect.name == "postgresql"


def _fk_name(table: str, referred: str) -> str | None:
    for fk in sa.inspect(op.get_bind()).get_foreign_keys(table):
        if fk["referred_table"] == referred:
            return fk.get("name")
    return None


def upgrade() -> None:
    bind = op.get_bind()

    # ── users: profile and preferences ────────────────────────────────
    with op.batch_alter_table('users', schema=None) as b:
        b.add_column(sa.Column('email', sa.String(length=254), nullable=False, server_default=''))
        b.add_column(sa.Column('student_number', sa.String(length=64), nullable=False, server_default=''))
        b.add_column(sa.Column('group_name', sa.String(length=120), nullable=False, server_default=''))
        b.add_column(sa.Column('preferences', sa.JSON(), nullable=False, server_default=sa.text("'{}'")))

    # ── lab staff ─────────────────────────────────────────────────────
    op.create_table('lab_staff',
    sa.Column('lab_id', sa.String(length=32), nullable=False),
    sa.Column('user_id', sa.String(length=32), nullable=False),
    sa.Column('role', sa.String(length=16), nullable=False),
    sa.Column('added_by', sa.String(length=64), nullable=False),
    sa.Column('added_at', sa.Float(), nullable=False),
    sa.ForeignKeyConstraint(['lab_id'], ['labs.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('lab_id', 'user_id')
    )
    with op.batch_alter_table('lab_staff', schema=None) as b:
        b.create_index(b.f('ix_lab_staff_user_id'), ['user_id'], unique=False)

    # ── ownership by user id ──────────────────────────────────────────
    with op.batch_alter_table('scans', schema=None, naming_convention=NC) as b:
        b.add_column(sa.Column('owner_id', sa.String(length=32), nullable=True))
        b.create_index(b.f('ix_scans_owner_id'), ['owner_id'], unique=False)
        b.drop_constraint(_fk_name('scans', 'labs') or 'fk_scans_lab_id_labs', type_='foreignkey')
        b.create_foreign_key('fk_scans_lab_id_labs', 'labs', ['lab_id'], ['id'], ondelete='CASCADE')
    with op.batch_alter_table('lab_findings', schema=None) as b:
        b.add_column(sa.Column('owner_id', sa.String(length=32), nullable=True))
        b.create_index(b.f('ix_lab_findings_owner_id'), ['owner_id'], unique=False)
    with op.batch_alter_table('approvals', schema=None) as b:
        b.add_column(sa.Column('requested_by_id', sa.String(length=32), nullable=True))
        b.create_index(b.f('ix_approvals_requested_by_id'), ['requested_by_id'], unique=False)
    with op.batch_alter_table('evidence', schema=None) as b:
        b.add_column(sa.Column('scope_key', sa.String(length=32), nullable=True))
        b.create_index(b.f('ix_evidence_scope_key'), ['scope_key'], unique=False)
    with op.batch_alter_table('events', schema=None) as b:
        b.add_column(sa.Column('audience', sa.String(length=8), nullable=False, server_default='staff'))
        b.add_column(sa.Column('user_id', sa.String(length=32), nullable=True))

    uid = "(SELECT users.id FROM users WHERE users.username = {})"
    bind.exec_driver_sql("UPDATE scans SET owner_id = " + uid.format("scans.created_by"))
    bind.exec_driver_sql("UPDATE lab_findings SET owner_id = " + uid.format("lab_findings.owner"))
    bind.exec_driver_sql("UPDATE approvals SET requested_by_id = " + uid.format("approvals.requested_by"))
    bind.exec_driver_sql("UPDATE evidence SET scope_key = (SELECT scans.scope_key FROM scans "
                         "WHERE scans.id = evidence.scan_id)")

    # ── findings keyed by (scope, id) ─────────────────────────────────
    sources = bind.execute(sa.text(
        "SELECT fs.finding_id, fs.raw_finding_id, fs.scanner, f.scope_key FROM finding_sources fs "
        "JOIN findings f ON f.id = fs.finding_id")).all()
    op.drop_table('finding_sources')
    if _pg():
        pk = sa.inspect(bind).get_pk_constraint('findings').get('name') or 'findings_pkey'
        op.drop_constraint(pk, 'findings', type_='primary')
        op.create_primary_key('findings_pkey', 'findings', ['scope_key', 'id'])
    else:
        key = [sa.Column('scope_key', sa.String(length=32), primary_key=True, nullable=False),
               sa.Column('id', sa.String(length=40), primary_key=True, nullable=False)]
        with op.batch_alter_table('findings', schema=None, recreate='always', reflect_args=key):
            pass
    op.create_table('finding_sources',
    sa.Column('scope_key', sa.String(length=32), nullable=False),
    sa.Column('finding_id', sa.String(length=40), nullable=False),
    sa.Column('raw_finding_id', sa.Integer(), nullable=False),
    sa.Column('scanner', sa.String(length=32), nullable=False),
    sa.ForeignKeyConstraint(['raw_finding_id'], ['raw_findings.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['scope_key', 'finding_id'], ['findings.scope_key', 'findings.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('scope_key', 'finding_id', 'raw_finding_id')
    )
    if sources:
        table = sa.table('finding_sources', sa.column('scope_key'), sa.column('finding_id'),
                         sa.column('raw_finding_id'), sa.column('scanner'))
        op.bulk_insert(table, [{"scope_key": r[3], "finding_id": r[0], "raw_finding_id": r[1], "scanner": r[2]}
                               for r in sources])

    # ── roles: the first supervisor administers; each lab's creator owns it ──
    users = sa.table('users', sa.column('id'), sa.column('username'), sa.column('role'), sa.column('created_at'))
    first = bind.execute(sa.select(users.c.id).where(users.c.role == 'supervisor')
                         .order_by(users.c.created_at, users.c.username).limit(1)).scalar()
    if first is not None:
        bind.execute(users.update().where(users.c.id == first).values(role='admin'))
    labs = sa.table('labs', sa.column('id'), sa.column('created_by'))
    staff = sa.table('lab_staff', sa.column('lab_id'), sa.column('user_id'), sa.column('role'),
                     sa.column('added_by'), sa.column('added_at'))
    now = time.time()
    rows = bind.execute(sa.select(labs.c.id, users.c.id).select_from(
        labs.join(users, users.c.username == labs.c.created_by))
        .where(users.c.role.in_(['supervisor', 'admin']))).all()
    if rows:
        op.bulk_insert(staff, [{"lab_id": lab, "user_id": user, "role": "owner", "added_by": "migration",
                                "added_at": now} for lab, user in rows])


def downgrade() -> None:
    bind = op.get_bind()
    bind.exec_driver_sql("UPDATE users SET role = 'supervisor' WHERE role = 'admin'")
    # findings keep their (scope_key, id) key: two scopes may now hold the same id
    with op.batch_alter_table('events', schema=None) as b:
        b.drop_column('user_id')
        b.drop_column('audience')
    with op.batch_alter_table('evidence', schema=None) as b:
        b.drop_index(b.f('ix_evidence_scope_key'))
        b.drop_column('scope_key')
    with op.batch_alter_table('approvals', schema=None) as b:
        b.drop_index(b.f('ix_approvals_requested_by_id'))
        b.drop_column('requested_by_id')
    with op.batch_alter_table('lab_findings', schema=None) as b:
        b.drop_index(b.f('ix_lab_findings_owner_id'))
        b.drop_column('owner_id')
    with op.batch_alter_table('scans', schema=None, naming_convention=NC) as b:
        b.drop_index(b.f('ix_scans_owner_id'))
        b.drop_column('owner_id')
    with op.batch_alter_table('lab_staff', schema=None) as b:
        b.drop_index(b.f('ix_lab_staff_user_id'))
    op.drop_table('lab_staff')
    with op.batch_alter_table('users', schema=None) as b:
        b.drop_column('preferences')
        b.drop_column('group_name')
        b.drop_column('student_number')
        b.drop_column('email')
