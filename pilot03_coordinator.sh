
#!/bin/sh

set -eu

HR=192.168.10.10
FIN=192.168.20.10
KEY=/root/.ssh/ndt_pilot

RUN_ID=pilot03
LEAD=60

remote() {
    ssh -o BatchMode=yes \
        -o ConnectTimeout=5 \
        -o StrictHostKeyChecking=yes \
        -i "$KEY" "root@$1" "$2"
}

uptime_now() {
    awk '{print $1}' /proc/uptime
}

measure() {
    HOST="$1"
    BEFORE=$(uptime_now)

    REMOTE=$(remote "$HOST" \
        "awk '{print \$1}' /proc/uptime")

    AFTER=$(uptime_now)

    awk -v a="$BEFORE" \
        -v b="$AFTER" \
        -v r="$REMOTE" \
        'BEGIN {
            printf "%.3f %.3f\n", r-(a+b)/2, b-a
        }'
}

echo "=== COORDINATOR PRECHECK ==="

remote "$HR" \
    'test -x /root/ndt/pilot_hr_replay.sh &&
     test ! -e /root/ndt/results/pilot_pilot03'

remote "$FIN" \
    'test -x /root/ndt/pilot_fin_replay.sh &&
     test ! -e /root/ndt/results/pilot_pilot03'

echo "Replay scripts: PASS"
echo "Unique run ID: PASS"

HR_SAMPLE=$(measure "$HR")
FIN_SAMPLE=$(measure "$FIN")

HR_OFFSET=$(echo "$HR_SAMPLE" | awk '{print $1}')
FIN_OFFSET=$(echo "$FIN_SAMPLE" | awk '{print $1}')

HR_RTT=$(echo "$HR_SAMPLE" | awk '{print $2}')
FIN_RTT=$(echo "$FIN_SAMPLE" | awk '{print $2}')

echo "HR offset: $HR_OFFSET s"
echo "FIN offset: $FIN_OFFSET s"
echo "HR SSH RTT: $HR_RTT s"
echo "FIN SSH RTT: $FIN_RTT s"

NOW=$(uptime_now)

T0=$(awk -v n="$NOW" -v l="$LEAD" \
    'BEGIN {printf "%.0f", n+l}')

HR_START=$(awk -v t="$T0" -v o="$HR_OFFSET" \
    'BEGIN {printf "%.0f", t+o}')

FIN_START=$(awk -v t="$T0" -v o="$FIN_OFFSET" \
    'BEGIN {printf "%.0f", t+o}')

echo "=== COMMON START PLAN ==="
echo "DMZ start: $T0"
echo "HR start: $HR_START"
echo "FIN start: $FIN_START"
echo "Lead time: $LEAD seconds"

if [ "${1:-}" != "--execute" ]; then
    echo "DRY RUN PASS"
    echo "Replay executed: NO"
    exit 0
fi

echo "=== STARTING PILOT 03 ==="

remote "$HR" \
    "/root/ndt/pilot_hr_replay.sh --execute $HR_START $RUN_ID" \
    > /root/ndt/pilot03_hr.log 2>&1 &

HR_PID=$!

remote "$FIN" \
    "/root/ndt/pilot_fin_replay.sh --execute $FIN_START $RUN_ID" \
    > /root/ndt/pilot03_fin.log 2>&1 &

FIN_PID=$!

echo "HR SSH PID: $HR_PID"
echo "FIN SSH PID: $FIN_PID"

HR_RC=0
FIN_RC=0

wait "$HR_PID" || HR_RC=$?
wait "$FIN_PID" || FIN_RC=$?

echo "HR exit code: $HR_RC"
echo "FIN exit code: $FIN_RC"

if [ "$HR_RC" -eq 0 ] && [ "$FIN_RC" -eq 0 ]; then
    echo "PILOT 03 EXECUTION PASS"
else
    echo "PILOT 03 EXECUTION FAIL"
    exit 1
fi

