@echo off
title ComCentral Deployer
echo ========================================
echo    COMCENTRAL AUTO-DEPLOY (FAST ASF)
echo ========================================
echo.

set SERVER_IP=45.142.141.45
set USER=root
set REMOTE_PATH=/root/ComForums

set KEY_PATH=C:\Users\seths\.ssh\id_ed25519_njalla

echo [1/3] Uploading core files...
scp -i "%KEY_PATH%" frontend.py %USER%@%SERVER_IP%:%REMOTE_PATH%/frontend.py
scp -i "%KEY_PATH%" comforums.service %USER%@%SERVER_IP%:%REMOTE_PATH%/comforums.service
scp -i "%KEY_PATH%" comforums.nginx.prod %USER%@%SERVER_IP%:%REMOTE_PATH%/comforums.nginx.prod

echo [2/3] Syncing templates...
scp -i "%KEY_PATH%" -r templates %USER%@%SERVER_IP%:%REMOTE_PATH%/

echo [3/3] Restarting services on VPS...
ssh -i "%KEY_PATH%" %USER%@%SERVER_IP% "systemctl daemon-reload && systemctl restart comforums && systemctl restart nginx && echo DEPLOYMENT SUCCESSFUL."

echo.
echo Done.
pause
