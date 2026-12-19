#!/bin/sh
# Return the display and keyboard to runit before the desktop session starts.
if command -v plymouth >/dev/null 2>&1 && plymouth --ping >/dev/null 2>&1; then
    plymouth quit >/dev/null 2>&1 || :
fi
