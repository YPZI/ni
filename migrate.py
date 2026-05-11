import sqlite3
import os

db_path = "instance/database.db"
if not os.path.exists(db_path):
    db_path = "database.db"

print(f"Using database: {db_path}")
c = sqlite3.connect(db_path)

# Create purchase table
c.execute("""
    CREATE TABLE IF NOT EXISTS purchase (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        buyer_id INTEGER,
        listing_id INTEGER,
        price FLOAT,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(buyer_id) REFERENCES user(id),
        FOREIGN KEY(listing_id) REFERENCES marketplace_listing(id)
    )
""")
print("OK: purchase table ready")

# Create withdrawal table
c.execute("""
    CREATE TABLE IF NOT EXISTS withdrawal (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        amount FLOAT,
        crypto VARCHAR(20),
        address VARCHAR(255),
        status VARCHAR(20) DEFAULT 'PENDING',
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES user(id)
    )
""")
print("OK: withdrawal table ready")

# Add product_data column if missing
try:
    c.execute("ALTER TABLE marketplace_listing ADD COLUMN product_data TEXT")
    print("OK: product_data column added")
except Exception as e:
    print(f"SKIP: {e}")

# Drop the ad table if it exists
try:
    c.execute("DROP TABLE IF EXISTS ad")
    print("OK: ad table dropped")
except Exception as e:
    print(f"SKIP: {e}")

# Add hidden_dms column to user if missing
try:
    c.execute("ALTER TABLE user ADD COLUMN hidden_dms TEXT DEFAULT ''")
    print("OK: hidden_dms column added")
except Exception as e:
    print(f"SKIP: {e}")

c.commit()
c.close()
print("Migration complete!")
