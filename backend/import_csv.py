import csv
import json
import os
import psycopg2

OTHERS_THREAT_ID = 12
MAPPING_DATA_DIR = os.path.join(os.path.dirname(__file__), "mapping_data")


# ƯU TIÊN ép IPv4 localhost của Docker port mapping
DB_CONFIG = {
    "host": "127.0.0.1",
    "port": 55432,
    "user": "postgres",
    "password": "postgres",
    "dbname": "vuln_mapper",
}
def norm(v):
    if v is None:
        return None
    v = v.strip()
    return None if v == "" or v.upper() == "N/A" else v

def split_multi(v):
    v = norm(v)
    if not v:
        return []
    return [x.strip() for x in v.split(",") if x.strip()]


def pick(row, *keys):
    lowered = {str(k).lower(): v for k, v in row.items()}
    for key in keys:
        value = row.get(key)
        if norm(value):
            return norm(value)
        value = lowered.get(str(key).lower())
        if norm(value):
            return norm(value)
    return None

def must_connect_and_verify():
    conn = psycopg2.connect(**DB_CONFIG)
    with conn.cursor() as cur:
        cur.execute("SELECT current_database(), current_user, inet_server_addr(), inet_server_port();")
        db, user, addr, port = cur.fetchone()
        print(f"[DB] connected db={db}, user={user}, server={addr}:{port}")

        cur.execute("SELECT to_regclass('public.scan_runs');")
        r = cur.fetchone()[0]
        if r is None:
            raise RuntimeError("Table public.scan_runs NOT FOUND in this DB connection.")
    return conn

def get_or_create_control(cur, framework, control_code):
    cur.execute(
        "SELECT id FROM controls WHERE framework=%s AND control_code=%s LIMIT 1",
        (framework, control_code),
    )
    row = cur.fetchone()
    if row:
        return row[0]
    cur.execute(
        "INSERT INTO controls (framework, control_code, title) VALUES (%s,%s,%s) RETURNING id",
        (framework, control_code, None),
    )
    return cur.fetchone()[0]

def create_scan_profile(cur, name):
    cur.execute(
        """
        INSERT INTO scan_profiles (name, description)
        VALUES (%s, %s)
        RETURNING id
        """,
        (name, "Seed import from mapping CSV files"),
    )
    return cur.fetchone()[0]


def create_scan_run(cur, profile_id, tool, source_file):
    cur.execute(
        """
        INSERT INTO scan_runs (profile_id, tool, scan_name, source_files, status)
        VALUES (%s, %s, %s, %s, %s)
        RETURNING id
        """,
        (profile_id, tool, f"{tool.upper()} import", source_file, "done"),
    )
    return cur.fetchone()[0]


def ensure_others_threat(cur):
    cur.execute(
        """
        INSERT INTO threats (id, name)
        VALUES (%s, %s)
        ON CONFLICT (id) DO NOTHING
        """,
        (OTHERS_THREAT_ID, "Others"),
    )

def import_one(cur, profile_id, file_path, tool):
    desc_col = "Prowler Description" if tool == "prowler" else "Scoutsuite Description"
    run_id = create_scan_run(cur, profile_id, tool, file_path)
    ensure_others_threat(cur)

    with open(file_path, "r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            check_id = pick(row, "Ground Truth", "CheckID", "Check ID", "CHECK_ID", "check_id")
            description = (
                pick(row, desc_col, "Description", "CheckTitle", "Check Title", "Title", "CHECK_TITLE")
                or check_id
                or "No description"
            )
            service = pick(row, "Service", "service")
            if not service and check_id:
                service = check_id.split(".")[0].split("_")[0].split("-")[0]
            compliance_refs = {
                "source": tool,
                "check_id": check_id,
                "title": pick(row, "CheckTitle", "Check Title", "Title", "CHECK_TITLE") or description,
                "threat_mapping_source": "csv",
                "cis_benchmark": pick(row, "CIS AWS 6.0", "AWS CIS Benchmark", "CIS Benchmark", "CIS"),
                "cis_control": pick(row, "CIS Control", "CIS Controls"),
            }

            cur.execute(
                """
                INSERT INTO findings (description, severity, service, region, compliance_refs, scan_id)
                VALUES (%s, %s, %s, %s, %s::jsonb, %s)
                RETURNING id
                """,
                (description, None, service, None, json.dumps(compliance_refs), run_id),
            )
            finding_id = cur.fetchone()[0]

            threat_ids = []
            for t in split_multi(pick(row, "CSA Top Cloud Threats", "CSA Top 11 Threats", "Threats")):
                if t.isdigit():
                    threat_ids.append(int(t))
            if not threat_ids:
                threat_ids = [OTHERS_THREAT_ID]
            for threat_id in threat_ids:
                cur.execute(
                    """
                    INSERT INTO finding_threats_map (finding_id, threat_id)
                    VALUES (%s, %s)
                    ON CONFLICT (finding_id, threat_id) DO NOTHING
                    """,
                    (finding_id, threat_id),
                )

            for code in split_multi(pick(row, "CCMv4 Control ID", "CCM Control", "CCMv4")):
                control_id = get_or_create_control(cur, "CCM", code)
                cur.execute(
                    """
                    INSERT INTO finding_controls_map (finding_id, control_id)
                    VALUES (%s, %s)
                    ON CONFLICT (finding_id, control_id) DO NOTHING
                    """,
                    (finding_id, control_id),
                )

    print(f"[OK] imported {tool}: run_id={run_id}")

def main():
    print("[INFO] DB_CONFIG =", DB_CONFIG)
    conn = must_connect_and_verify()
    try:
        with conn.cursor() as cur:
            profile_id = create_scan_profile(cur, "Seed scan profile")
            import_one(cur, profile_id, os.path.join(MAPPING_DATA_DIR, "prowler_output.csv"), "prowler")
            import_one(cur, profile_id, os.path.join(MAPPING_DATA_DIR, "scoutsuite_output.csv"), "scoutsuite")
        conn.commit()
        print("[OK] done")
    except Exception as e:
        conn.rollback()
        print("[ERROR] rollback:", e)
        raise
    finally:
        conn.close()

if __name__ == "__main__":
    main()
