#!/bin/sh
# Segment offloading makes captured packets larger than real ones.
ethtool -K eth0 tso off gso off gro off tx off >/dev/null 2>&1
echo "labuser:${LAB_PASSWORD:?}" | chpasswd
service apache2 start
exec /usr/sbin/sshd -D -e
