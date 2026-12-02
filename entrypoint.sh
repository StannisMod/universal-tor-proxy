#!/bin/sh
set -e
mkdir -p "$DATA_DIR/tor"
exec python3 /opt/controller/main.py
