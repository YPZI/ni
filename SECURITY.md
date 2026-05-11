# Security Notes

## Nginx CVE Requirements

This project should run on a patched Nginx version.

- `CVE-2021-23017` (resolver): use `1.20.1+` or `1.21.0+`
- `CVE-2022-41742` (`ngx_http_mp4_module`): use `1.22.1+` or `1.23.3+`

Verify on server:

- `nginx -v`
- `nginx -V`

If you do not need MP4 streaming, disable the MP4 module in your build/package profile.

## App Security Hardening

The app now enforces:

- Input sanitization for user-generated text
- Safer profile URL validation
- Safer login redirect handling (open-redirect protection)
- Security response headers (CSP, X-Frame-Options, nosniff, etc.)
- Banned user lockout for HTTP routes and Socket.IO
- Admin ban/unban controls with chat/DM removal on ban

## Deployment Checklist

1. Upgrade Nginx to a patched version.
2. Set a strong `SECRET_KEY` in environment variables.
3. Set `SOCKET_CORS_ORIGINS` to your exact domain(s), comma-separated.
4. If used, set `WITHDRAWAL_WEBHOOK_URL` in environment variables (do not hardcode webhooks).
5. Keep TLS enabled on your reverse proxy.
6. Restart app and Nginx after deploy.
