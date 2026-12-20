#!/bin/sh
python3 /peer.py &
exec nginx -g 'daemon off;'
