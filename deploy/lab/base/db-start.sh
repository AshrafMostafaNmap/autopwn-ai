#!/bin/sh
# MariaDB with an empty root password, listening on the lab network
set -e
mkdir -p /run/mysqld && chown mysql:mysql /run/mysqld
if [ ! -d /var/lib/mysql/mysql ]; then
  mysql_install_db --user=mysql --datadir=/var/lib/mysql >/dev/null
fi
exec mysqld --user=mysql --skip-networking=0 --port=3306 --bind-address=0.0.0.0 --skip-name-resolve
