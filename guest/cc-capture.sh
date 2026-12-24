#!/bin/bash
for a in "$@"; do case "$a" in *.ll) cp "$a" "$BLOOD_IR_DIR/$(basename "$a")";; esac; done
echo "$@" >> "$BLOOD_IR_DIR/args"
exec /usr/bin/clang-20 "$@"
