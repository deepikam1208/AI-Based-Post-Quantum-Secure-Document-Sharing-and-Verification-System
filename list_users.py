import sqlite3, os, json, sys

db_path = os.path.join(os.path.dirname(__file__), 'storage', 'system_metadata.db')
conn = sqlite3.connect(db_path)
cur = conn.cursor()
cur.execute('SELECT username, password_hash FROM users')
rows = cur.fetchall()
for username, pwd_hash in rows:
    print(username, pwd_hash)
conn.close()
