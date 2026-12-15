# 1.30 = current stable branch (security-supported). "-slim" ships only the
# modules we actually use — no mp4/dav/ssi/mail — shrinking the attack surface.
FROM nginx:1.30-alpine-slim

COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY src /usr/share/nginx/html

EXPOSE 80
