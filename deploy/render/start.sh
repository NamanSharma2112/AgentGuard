#!/bin/sh
# Runs the API (which applies migrations) and the worker; if either exits,
# the container exits and the host restarts it.
set -e
api & api_pid=$!
sleep 5
worker & worker_pid=$!
trap 'kill $api_pid $worker_pid 2>/dev/null' TERM INT
while kill -0 $api_pid 2>/dev/null && kill -0 $worker_pid 2>/dev/null; do sleep 2; done
kill $api_pid $worker_pid 2>/dev/null || true
exit 1
