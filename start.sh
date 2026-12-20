#!/bin/sh
# Drexton Forge — Account Door: Render start wrapper (deploy plumbing only;
# the application itself runs unmodified as `node server.js`).
#
# On FIRST boot only (no database on the persistent disk yet), the seeded
# database rides in as the INITIAL_DATA_B64 environment variable and is
# written to $DATA_FILE on the disk. Every later boot finds the file and
# leaves it untouched — the disk copy is the living database from then on.
if [ ! -f "$DATA_FILE" ] && [ -n "$INITIAL_DATA_B64" ]; then
  printf %s "$INITIAL_DATA_B64" | base64 -d > "$DATA_FILE"
  echo "Seeded initial database -> $DATA_FILE"
fi
exec node server.js
