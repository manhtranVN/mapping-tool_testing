import threading

from flask import Blueprint, jsonify, request
from psycopg2.extras import RealDictCursor
from ..db import get_conn

bp = Blueprint("profiles", __name__)

_schema_lock = threading.Lock()
_schema_ready = False


def _json_error(message, status=400):
    return jsonify({"error": message}), status


def ensure_profile_schema(conn):
    global _schema_ready

    if _schema_ready:
        return

    with _schema_lock:
        if _schema_ready:
            return

        _ensure_profile_schema(conn)
        _schema_ready = True


def _ensure_profile_schema(conn):
    with conn.cursor() as cur:
        cur.execute("SELECT pg_advisory_xact_lock(%s)", (42004200,))
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_profiles (
              id SERIAL PRIMARY KEY,
              name VARCHAR(255) NOT NULL,
              description TEXT,
              created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        cur.execute("ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS profile_id INT")
        cur.execute(
            "ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP"
        )
        cur.execute(
            """
            INSERT INTO scan_profiles (name, description)
            SELECT %s, %s
            WHERE EXISTS (
              SELECT 1
              FROM scan_runs
              WHERE profile_id IS NULL
            )
            RETURNING id
            """,
            ("Imported scan profile", "Created automatically for reports imported before scan profiles existed."),
        )
        row = cur.fetchone()
        if row:
            cur.execute("UPDATE scan_runs SET profile_id = %s WHERE profile_id IS NULL", (row[0],))

        cur.execute(
            """
            DO $$
            BEGIN
              IF NOT EXISTS (
                SELECT 1
                FROM pg_constraint
                WHERE conname = 'scan_runs_profile_id_fkey'
              ) THEN
                ALTER TABLE scan_runs
                ADD CONSTRAINT scan_runs_profile_id_fkey
                FOREIGN KEY (profile_id) REFERENCES scan_profiles(id) ON DELETE CASCADE;
              END IF;
            END $$;
            """
        )
        cur.execute("ALTER TABLE scan_runs ALTER COLUMN profile_id SET NOT NULL")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_scan_runs_profile_id ON scan_runs(profile_id)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_scan_runs_created_at ON scan_runs(created_at)")
        cur.execute(
            "CREATE INDEX IF NOT EXISTS idx_findings_check_id ON findings ((LOWER(compliance_refs->>'check_id')))"
        )
        cur.execute("ALTER TABLE threats DROP COLUMN IF EXISTS code")
    conn.commit()


@bp.get("/scan-profiles")
def list_scan_profiles():
    sql = """
    SELECT
      sp.id,
      sp.name,
      sp.description,
      sp.created_at,
      COUNT(DISTINCT sr.id) AS scan_count,
      COUNT(DISTINCT f.id) AS finding_count,
      MAX(sr.created_at) AS last_uploaded_at
    FROM scan_profiles sp
    LEFT JOIN scan_runs sr ON sr.profile_id = sp.id
    LEFT JOIN findings f ON f.scan_id = sr.id
    GROUP BY sp.id, sp.name, sp.description, sp.created_at
    ORDER BY sp.created_at DESC, sp.id DESC
    """
    conn = get_conn()
    try:
        ensure_profile_schema(conn)
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(sql)
            rows = cur.fetchall()
        return jsonify({"data": rows})
    finally:
        conn.close()


@bp.post("/scan-profiles")
def create_scan_profile():
    payload = request.get_json(silent=True) or {}
    name = (payload.get("name") or "").strip()
    description = (payload.get("description") or "").strip() or None

    if not name:
        return _json_error("name is required")

    conn = get_conn()
    try:
        ensure_profile_schema(conn)
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                """
                INSERT INTO scan_profiles (name, description)
                VALUES (%s, %s)
                RETURNING id, name, description, created_at
                """,
                (name, description),
            )
            row = cur.fetchone()
        conn.commit()
        return jsonify({"data": row}), 201
    except Exception as exc:
        conn.rollback()
        return _json_error(str(exc), 500)
    finally:
        conn.close()


@bp.get("/scan-profiles/<int:profile_id>")
def get_scan_profile(profile_id):
    sql = """
    SELECT
      sp.id,
      sp.name,
      sp.description,
      sp.created_at,
      COUNT(DISTINCT sr.id) AS scan_count,
      COUNT(DISTINCT f.id) AS finding_count,
      MAX(sr.created_at) AS last_uploaded_at
    FROM scan_profiles sp
    LEFT JOIN scan_runs sr ON sr.profile_id = sp.id
    LEFT JOIN findings f ON f.scan_id = sr.id
    WHERE sp.id = %s
    GROUP BY sp.id, sp.name, sp.description, sp.created_at
    """
    conn = get_conn()
    try:
        ensure_profile_schema(conn)
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(sql, (profile_id,))
            row = cur.fetchone()
        if not row:
            return _json_error("scan profile not found", 404)
        return jsonify({"data": row})
    finally:
        conn.close()


@bp.delete("/scan-profiles/<int:profile_id>")
def delete_scan_profile(profile_id):
    conn = get_conn()
    try:
        ensure_profile_schema(conn)
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                "DELETE FROM scan_profiles WHERE id = %s RETURNING id",
                (profile_id,),
            )
            row = cur.fetchone()
        conn.commit()
        if not row:
            return _json_error("scan profile not found", 404)
        return jsonify({"deleted": row["id"]})
    except Exception as exc:
        conn.rollback()
        return _json_error(str(exc), 500)
    finally:
        conn.close()


@bp.get("/scan-profiles/<int:profile_id>/scans")
def list_profile_scans(profile_id):
    sql = """
    SELECT
      sr.id,
      sr.profile_id,
      sr.tool,
      sr.scan_name,
      sr.source_files,
      sr.status,
      sr.created_at,
      COUNT(f.id) AS finding_count,
      COUNT(DISTINCT NULLIF(LOWER(f.compliance_refs->>'check_id'), '')) AS unique_check_count
    FROM scan_runs sr
    LEFT JOIN findings f ON f.scan_id = sr.id
    WHERE sr.profile_id = %s
    GROUP BY sr.id, sr.profile_id, sr.tool, sr.scan_name, sr.source_files, sr.status, sr.created_at
    ORDER BY sr.created_at DESC, sr.id DESC
    """
    conn = get_conn()
    try:
        ensure_profile_schema(conn)
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(sql, (profile_id,))
            rows = cur.fetchall()
        return jsonify({"data": rows})
    finally:
        conn.close()


@bp.delete("/scan-runs/<int:scan_id>")
def delete_scan_run(scan_id):
    conn = get_conn()
    try:
        ensure_profile_schema(conn)
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("DELETE FROM scan_runs WHERE id = %s RETURNING id", (scan_id,))
            row = cur.fetchone()
        conn.commit()
        if not row:
            return _json_error("scan not found", 404)
        return jsonify({"deleted": row["id"]})
    except Exception as exc:
        conn.rollback()
        return _json_error(str(exc), 500)
    finally:
        conn.close()


@bp.post("/scan-runs/bulk-delete")
def bulk_delete_scan_runs():
    payload = request.get_json(silent=True) or {}
    ids = payload.get("ids") or []
    ids = [int(x) for x in ids if str(x).isdigit()]
    if not ids:
        return _json_error("ids are required")

    conn = get_conn()
    try:
        ensure_profile_schema(conn)
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("DELETE FROM scan_runs WHERE id = ANY(%s) RETURNING id", (ids,))
            rows = cur.fetchall()
        conn.commit()
        return jsonify({"deleted": [row["id"] for row in rows]})
    except Exception as exc:
        conn.rollback()
        return _json_error(str(exc), 500)
    finally:
        conn.close()


@bp.post("/scan-profiles/<int:profile_id>/deduplicate")
def deduplicate_profile_findings(profile_id):
    sql = """
    WITH ranked AS (
      SELECT
        f.id,
        ROW_NUMBER() OVER (
          PARTITION BY LOWER(NULLIF(f.compliance_refs->>'check_id', ''))
          ORDER BY f.id ASC
        ) AS row_number
      FROM findings f
      JOIN scan_runs sr ON sr.id = f.scan_id
      WHERE sr.profile_id = %s
        AND NULLIF(f.compliance_refs->>'check_id', '') IS NOT NULL
    ),
    deleted AS (
      DELETE FROM findings f
      USING ranked r
      WHERE f.id = r.id AND r.row_number > 1
      RETURNING f.id
    )
    SELECT COUNT(*) AS deleted_count FROM deleted
    """
    conn = get_conn()
    try:
        ensure_profile_schema(conn)
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT id FROM scan_profiles WHERE id = %s", (profile_id,))
            if not cur.fetchone():
                return _json_error("scan profile not found", 404)

            cur.execute(sql, (profile_id,))
            row = cur.fetchone()
        conn.commit()
        return jsonify({
            "message": "deduplication completed",
            "profile_id": profile_id,
            "deleted_count": row["deleted_count"],
        })
    except Exception as exc:
        conn.rollback()
        return _json_error(str(exc), 500)
    finally:
        conn.close()
