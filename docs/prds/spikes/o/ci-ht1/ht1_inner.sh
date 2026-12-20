#!/bin/sh
# In-container driver for the ht1 root-tracer experiment. Run as: sh /inputs/ht1_inner.sh ARM  (ARM=pure|cp312)
# It must be PID 1 of a private PID namespace (like the production entry), so `kill -KILL -1` spares it.
# stdout carries only the production framing (OC-COVERAGE-XML + report). Metadata goes to stderr in sections.
ARM=$1
LOG=/measure/measurement.log
JOB_LOG=/measure/job.log
now() { date +%s.%N; }
ph() { printf '%s\t%s\n' "$1" "$(now)" >> /measure/phases.tsv; }
section() {
    printf '===HT1-BEGIN:%s===\n' "$1" >&2
    [ -f "$2" ] && cat "$2" >&2
    printf '===HT1-END:%s===\n' "$1" >&2
}
emit_meta() {
    section phases /measure/phases.tsv
    section jobs /measure/jobs.tsv
    section tracer /measure/tracer.txt
    grep -E '^(Ran [0-9]+ test|OK|FAILED \(|ERROR: |FAIL: )|CoverageWarning|no-ctracer|skipped=' "$LOG" > /measure/unit_summary.txt 2>/dev/null
    section unit_summary /measure/unit_summary.txt
}
fail() {
    printf 'ht1 step failed: %s (rc=%s)\n' "$1" "$2" > /measure/failure.txt
    tail -c 65536 "$LOG" >> /measure/failure.txt 2>/dev/null
    emit_meta
    section failure_tail /measure/failure.txt
    exit 1
}
mkdir /measure/home /src/work || fail mkdir $?
: > /measure/jobs.tsv
: > "$LOG"
ph start
tar -C /work --exclude=./.git -cf /measure/tree.tar . || fail tar_create $?
tar -C /src/work -xf /measure/tree.tar || fail tar_extract $?
rm /measure/tree.tar || fail tar_rm $?
chmod -R a-w /src/work || fail chmod $?
cd /src/work || fail cd $?
ph copy_tree
python -Im venv /measure/venv >> "$LOG" 2>&1 || fail venv $?
ph venv
/measure/venv/bin/python -Im pip --isolated --disable-pip-version-check install \
    --no-index --no-deps --no-cache-dir --require-hashes -r /inputs/requirements.txt >> "$LOG" 2>&1 || fail pip_install $?
ph pip_install
{
    /measure/venv/bin/python -c 'import coverage, coverage.tracer as t; print(coverage.__version__, t.CTracer)' 2>&1
    echo "tracer_import_rc=$?"
    /measure/venv/bin/python -IB -c 'import coverage; c=coverage.Coverage(); c.start(); c.stop(); print("active_tracer", c._collector.tracer_name())' 2>&1
    echo "active_tracer_rc=$?"
} > /measure/tracer.txt
if [ "$ARM" = cp312 ]; then
    if ! grep -qx 'active_tracer CTracer' /measure/tracer.txt || ! grep -qx 'tracer_import_rc=0' /measure/tracer.txt; then
        fail tracer_expected_ctracer 9
    fi
else
    if ! grep -qx 'active_tracer PyTracer' /measure/tracer.txt || grep -qx 'tracer_import_rc=0' /measure/tracer.txt; then
        fail tracer_expected_pytracer 9
    fi
fi
ph tracer_check
while IFS="$(printf '\t')" read -r s t p; do
    t0=$(now)
    : > "$JOB_LOG"
    timeout -k 20 900 /measure/venv/bin/python -IB /inputs/measure.py run --append \
        -m unittest discover -s "$s" -t "$t" --pattern="$p" < /dev/null > "$JOB_LOG" 2>&1
    rc=$?
    cat "$JOB_LOG" >> "$LOG"
    ran=0
    skip=0
    while IFS= read -r line; do
        case "$line" in
            "Ran "[0-9]*" test"*)
                rest=${line#Ran }
                num=${rest%% *}
                [ -n "$num" ] && ran=$((ran + num))
                ;;
            *"skipped="*)
                rest=${line#*skipped=}
                num=${rest%%[!0-9]*}
                [ -n "$num" ] && skip=$((skip + num))
                ;;
        esac
    done < "$JOB_LOG"
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$s" "$p" "$rc" "$t0" "$(now)" "$ran" "$skip" >> /measure/jobs.tsv
    [ "$rc" = 0 ] || fail "job $p" "$rc"
done < /inputs/jobs.0
rm -f "$JOB_LOG"
ph tests
echo "inner_pid=$$" >> /measure/tracer.txt
if [ "$$" = 1 ]; then kill -KILL -1 2> /dev/null || :; fi
/measure/venv/bin/python -IB /inputs/measure.py xml -o /measure/coverage.xml >> "$LOG" 2>&1 || fail xml $?
ph xml
emit_meta
printf 'OC-COVERAGE-XML\n'
cat /measure/coverage.xml
