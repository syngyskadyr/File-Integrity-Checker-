#!/bin/bash

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

case "$1" in
    init)
        if [ -z "$2" ]; then
            echo "Error: No directory specified for init." >&2
            echo "Usage: $0 init [directory]" >&2
            exit 2
        fi

        if [ ! -e "$2" ]; then
            echo "Error: Path '$2' does not exist." >&2
            exit 2
        fi

        python3 "$SCRIPT_DIR/hashing.py" init "$2"
        exit $?
        ;;
    check)
        if [ -z "$2" ]; then
            echo "Error: No path specified for check." >&2
            echo "Usage: $0 check [path]" >&2
            exit 2
        fi

        if [ ! -e "$2" ]; then
            echo "Error: Path '$2' does not exist." >&2
            exit 2
        fi

        python3 "$SCRIPT_DIR/hashing.py" check "$2"
        exit $?
        ;;
    logs)
        echo "logs: not implemented yet" >&2
        exit 2
        ;;
    update)
        if [ -z "$2" ]; then
            echo "Error: No path specified for update." >&2
            echo "Usage: $0 update [path]" >&2
            exit 2
        fi

        if [ ! -e "$2" ]; then
            echo "Error: Path '$2' does not exist." >&2
            exit 2
        fi

        python3 "$SCRIPT_DIR/hashing.py" update "$2"
        exit $?
        ;;
    *)
        echo "Usage: $0 {init|check|update|logs} [path]"
        exit 2
        ;;
esac