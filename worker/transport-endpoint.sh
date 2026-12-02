#!/bin/sh
set -eu

case "${SSH_ORIGINAL_COMMAND-}" in
    probe-v1)
        printf '%s\n' 'INTEGRA_TRANSPORT_READY_V1'
        ;;
    protocol-v1)
        exec /usr/bin/timeout --signal=KILL 5s /usr/bin/env -i /usr/bin/python3 -I /opt/integra-worker/bin/transport-protocol.py --sealed-lab
        ;;
    *)
        printf '%s\n' 'TRANSPORT_COMMAND_DENIED' >&2
        exit 64
        ;;
esac
