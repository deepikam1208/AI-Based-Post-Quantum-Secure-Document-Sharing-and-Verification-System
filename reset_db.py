import os, sys, sqlite3

# Path to the SQLite DB used by the app
BASE_DIR = os.path.dirname(__file__)
DB_PATH = os.path.join(BASE_DIR, 'storage', 'system_metadata.db')

def drop_all_tables(conn):
    cursor = conn.cursor()
    # Exclude internal sqlite_sequence table
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name!='sqlite_sequence'")
    tables = [row[0] for row in cursor.fetchall()]
    for tbl in tables:
        cursor.execute(f"DROP TABLE IF EXISTS {tbl}")
    conn.commit()
    print(f"Dropped tables: {', '.join(tables)}")

if os.path.exists(DB_PATH):
    conn = sqlite3.connect(DB_PATH)
    drop_all_tables(conn)
    conn.close()
else:
    print("No DB file found; will be created anew.")

# Re‑initialise the schema and seed users
import db_storage

db_storage.init_db()
print("Database re‑initialized and default users seeded.")