# ComCentral Deployment Script
$serverIp = "45.142.141.45"
$user = "root"
$remotePath = "/root/ComForums"

echo "========================================"
echo "   COMCENTRAL AUTO-DEPLOY (FAST ASF)    "
echo "========================================"
echo ""

$keyPath = "C:\Users\seths\.ssh\id_ed25519_njalla"

echo "[1/3] Uploading core files..."
# Upload files
scp -i $keyPath frontend.py "${user}@${serverIp}:${remotePath}/frontend.py"
scp -i $keyPath comforums.service "${user}@${serverIp}:${remotePath}/comforums.service"
scp -i $keyPath comforums.nginx.prod "${user}@${serverIp}:${remotePath}/comforums.nginx.prod"

echo "[2/3] Syncing templates..."
# Upload templates directory recursively
scp -i $keyPath -r templates "${user}@${serverIp}:${remotePath}/"

echo "[3/3] Restarting services on VPS..."
# Connect via SSH and run commands
ssh -i $keyPath "${user}@${serverIp}" "
    systemctl daemon-reload && \
    systemctl restart comforums && \
    systemctl restart nginx && \
    echo 'DEPLOYMENT SUCCESSFUL. SITE IS LIVE.'
"

echo ""
echo "Done."
pause
