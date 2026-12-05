import psycopg2
from .config import Config

def get_conn():
    return psycopg2.connect(**Config.DB_CONFIG)


def ensure_schema_migrations():
    """Run lightweight migrations for existing databases."""
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            # Add details JSONB column if it doesn't exist yet.
            cur.execute("""
                SELECT column_name
                FROM information_schema.columns
                WHERE table_name = 'findings' AND column_name = 'details'
            """)
            if not cur.fetchone():
                cur.execute("ALTER TABLE findings ADD COLUMN details JSONB")
        conn.commit()
    except Exception:
        conn.rollback()
    finally:
        conn.close()