#!/bin/bash
# Run a PoC against the FlexRIC testbed
# Usage: run_test.sh <poc_binary> [need_agent: 0|1]
POC_BIN="${1:-/tmp/flexric_poc/poc_absent_ie}"
NEED_AGENT="${2:-0}"
FLEXRIC_DIR="/home/jacob/src/flexric"
RIC_BIN="$FLEXRIC_DIR/build/examples/ric/nearRT-RIC"
AGENT_BIN="$FLEXRIC_DIR/build/examples/emulator/agent/emu_agent_gnb"

cd "$FLEXRIC_DIR"

# Start RIC
$RIC_BIN > /tmp/ric_out.log 2>&1 &
RIC_PID=$!
sleep 3

if ! kill -0 $RIC_PID 2>/dev/null; then
    echo "FAIL: RIC not running"
    cat /tmp/ric_out.log 2>/dev/null
    exit 1
fi
echo "RIC running (PID=$RIC_PID)"

# Start agent if needed
AGENT_PID=""
if [ "$NEED_AGENT" = "1" ]; then
    $AGENT_BIN > /tmp/agent_out.log 2>&1 &
    AGENT_PID=$!
    sleep 3
    if ! kill -0 $AGENT_PID 2>/dev/null; then
        echo "WARN: Agent not running"
    else
        echo "Agent running (PID=$AGENT_PID)"
    fi
fi

# Run PoC
echo "=== PoC output ==="
timeout 15 "$POC_BIN" 2>&1
POC_RC=$?
echo "=== PoC exit code: $POC_RC ==="

sleep 2

# Check RIC
if kill -0 $RIC_PID 2>/dev/null; then
    echo "RIC_STATUS=alive"
    kill $RIC_PID 2>/dev/null
    wait $RIC_PID 2>/dev/null || true
    RIC_RC=0
else
    wait $RIC_PID 2>/dev/null
    RIC_RC=$?
    echo "RIC_STATUS=crashed"
    echo "RIC_EXIT=$RIC_RC"
fi

# Check agent
if [ -n "$AGENT_PID" ]; then
    if kill -0 $AGENT_PID 2>/dev/null; then
        echo "AGENT_STATUS=alive"
        kill $AGENT_PID 2>/dev/null
        wait $AGENT_PID 2>/dev/null || true
    else
        wait $AGENT_PID 2>/dev/null
        AGENT_RC=$?
        echo "AGENT_STATUS=crashed"
        echo "AGENT_EXIT=$AGENT_RC"
    fi
fi

echo "=== RIC logs ==="
cat /tmp/ric_out.log 2>/dev/null | tail -30
echo "=== Agent logs ==="
cat /tmp/agent_out.log 2>/dev/null | tail -20
echo "=== DONE ==="
