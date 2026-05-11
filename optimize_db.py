import sqlite3
import os

db_path = '/root/ComForums/instance/database.db'
if os.path.exists(db_path):
    conn = sqlite3.connect(db_path)
    c = conn.cursor()
    c.execute('CREATE INDEX IF NOT EXISTS idx_thread_forum ON thread(forum_id)')
    c.execute('CREATE INDEX IF NOT EXISTS idx_post_thread ON post(thread_id)')
    c.execute('CREATE INDEX IF NOT EXISTS idx_chat_timestamp ON chat_message(timestamp)')
    conn.commit()
    conn.close()
    print("Database indexed successfully.")
else:
    print("Database not found.")
