#!/bin/sh
# Ordinary use of the victim: page downloads and short SSH sessions.
i=0
while true; do
    i=$((i + 1))
    case $((i % 3)) in
        0) curl -s -o /dev/null http://victim/small.txt ;;
        1) curl -s -o /dev/null http://victim/medium.txt ;;
        2) curl -s -o /dev/null http://victim/ http://victim/large.txt ;;
    esac
    if [ $((i % 6)) -eq 0 ]; then
        SSHPASS="$LAB_PASSWORD" sshpass -e ssh -o StrictHostKeyChecking=no \
            -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
            labuser@victim "ls -l /etc; sleep $((i % 5))" >/dev/null
    fi
    sleep "0.$((i % 9 + 1))"
done
