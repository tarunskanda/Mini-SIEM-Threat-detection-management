import sqlite3, os
db = 'database/siem.db'
print('DB exists:', os.path.exists(db))
conn = sqlite3.connect(db)
tables = conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
print('Tables created:', [t[0] for t in tables])
for table in tables:
    cols = conn.execute(f"PRAGMA table_info({table[0]})").fetchall()
    print(f"\n  {table[0]} columns:")
    for col in cols:
        print(f"    {col[1]} ({col[2]})")
conn.close()
print("\nDONE - Phase 1 database verification complete!")
