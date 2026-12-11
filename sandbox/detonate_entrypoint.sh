#!/bin/sh
# Runs the given command under strace inside the isolated container and leaves the raw trace in /out/trace.log.
# Isolation (--network=none --cap-drop=ALL --read-only --pids-limit=64 --memory=128m
# --security-opt=no-new-privileges:true) is applied by the host command from `aegis detonation-cmd`.
set -u
umask 077
if [ "$#" -lt 1 ]; then
    echo "usage: detonate_entrypoint.sh <command> [args...]" >&2
    exit 64
fi
exec strace -f -qq -ttt -e trace=execve,openat,connect,sendto -o /out/trace.log -- "$@"
