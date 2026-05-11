#!/bin/bash
# Fix the database and code bugs

cd /root/ComForums

# Find the database
DB_PATH=""
if [ -f "instance/database.db" ]; then
    DB_PATH="instance/database.db"
elif [ -f "database.db" ]; then
    DB_PATH="database.db"
fi

if [ -n "$DB_PATH" ]; then
    echo "Found database at: $DB_PATH"
    sqlite3 "$DB_PATH" "ALTER TABLE marketplace_listing ADD COLUMN product_data TEXT;" 2>/dev/null && echo "OK: Added product_data column" || echo "SKIP: product_data column already exists"
    sqlite3 "$DB_PATH" "CREATE TABLE IF NOT EXISTS purchase (id INTEGER PRIMARY KEY, buyer_id INTEGER, listing_id INTEGER, price FLOAT, timestamp DATETIME DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(buyer_id) REFERENCES user(id), FOREIGN KEY(listing_id) REFERENCES marketplace_listing(id));" && echo "OK: purchase table ready"
    sqlite3 "$DB_PATH" "CREATE TABLE IF NOT EXISTS withdrawal (id INTEGER PRIMARY KEY, user_id INTEGER, amount FLOAT, crypto VARCHAR(20), address VARCHAR(255), status VARCHAR(20) DEFAULT 'PENDING', timestamp DATETIME DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(user_id) REFERENCES user(id));" && echo "OK: withdrawal table ready"
else
    echo "ERROR: database.db not found. Searching..."
    find / -name "database.db" 2>/dev/null
fi

echo ""
echo "Restarting services..."
systemctl restart comforums
sleep 3
systemctl status comforums --no-pager | tail -5
echo ""
echo "Done. Site should be fixed."
