# AutoPwn cyber range v0 — one small image, five deliberately weak services.
# Alpine 3.12 (EOL) on purpose: its packages are old versions with known CVEs.
# FOR AN ISOLATED LAB NETWORK ONLY. Never publish these ports.
FROM alpine:3.12
RUN apk add --no-cache nginx vsftpd openssh-server redis mariadb mariadb-client \
 && mkdir -p /run/nginx /var/ftp/pub /run/mysqld \
 && ssh-keygen -A \
 && echo "root:lab-only-password" | chpasswd
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY html/ /srv/www/
COPY vsftpd.conf /etc/vsftpd/vsftpd.conf
COPY sshd_config /etc/ssh/sshd_config
COPY db-start.sh c2-start.sh beacon.sh /usr/local/bin/
COPY c2-nginx.conf /etc/nginx/c2.conf
RUN echo "public lab file" > /var/ftp/pub/readme.txt \
 && chmod +x /usr/local/bin/db-start.sh /usr/local/bin/c2-start.sh /usr/local/bin/beacon.sh
