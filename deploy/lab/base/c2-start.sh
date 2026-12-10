#!/bin/sh
mkdir -p /var/log/c2
echo "ts,src_ip,dst_ip,dst_port,host" > /var/log/c2/flows.csv
exec nginx -c /etc/nginx/c2.conf -g "daemon off;"
