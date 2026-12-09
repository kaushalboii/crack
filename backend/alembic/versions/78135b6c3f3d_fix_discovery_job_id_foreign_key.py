"""Fix discovery_job_id foreign key

Revision ID: 78135b6c3f3d
Revises: f5bfdb5a5b94
Create Date: 2026-12-04 10:05:11.733881

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '78135b6c3f3d'
down_revision: Union[str, Sequence[str], None] = 'f5bfdb5a5b94'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass