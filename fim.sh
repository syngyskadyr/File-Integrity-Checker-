#!/bin/bash
case "$1" in
    init)
        echo "init selected"
        ;;
    check)
        echo "check selected"
        ;;
    logs)
        echo "logs selected"
        ;;
    *)
        echo "Usage: $0 {init|check|logs} [directory]"
        exit 1
        ;;
esac
