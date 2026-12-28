#!/usr/bin/bash
# Synthetic manager receipts for launcher tests. This fixture never calls systemctl.
set -eu
unescape_unit_env() {
  local raw=$1 out="" ch i
  for (( i = 0; i < ${#raw}; i++ )); do
    ch=${raw:i:1}
    if [[ $ch == '\' && $(( i + 1 )) -lt ${#raw} ]]; then
      (( i += 1 ))
      out+=${raw:i:1}
    else
      out+=$ch
    fi
  done
  printf '%s' "${out//%%/%}"
}

format_shlex_arg() {
  local val=$1
  if [[ $val == *[[:space:]\"\'\\]* ]]; then
    val=${val//\\/\\\\}
    printf '"%s"' "${val//\"/\\\"}"
  else
    printf '%s' "$val"
  fi
}

escape_dquoted() {
  local val=$1
  val=${val//\\/\\\\}
  printf '%s' "${val//\"/\\\"}"
}

scope=system
command=${1:-}
if [[ ${1:-} == --user ]]; then
  scope=user
  command=${2:-}
fi
unit=${!#}
units=$HOME/.config/systemd/user
stage=${XDG_DATA_HOME:-$HOME/.local/share}/oc-sandbox/bridge-stage
load=not-found
if [[ -f $units/$unit || " ${STUB_BRIDGE_LOADED:-} " == *" $unit "* ]]; then load=loaded; fi

case $command in
  enable)
    [[ -z ${STUB_BRIDGE_ENABLE_FAIL:-} ]]
    ;;
  stop)
    [[ -z ${STUB_BRIDGE_STAYS_ACTIVE:-} ]]
    ;;
  is-active)
    quiet=0
    for arg in "$@"; do
      if [[ $arg == -q || $arg == --quiet ]]; then quiet=1; fi
    done
    if [[ $scope == user && " ${STUB_BRIDGE_ACTIVE_UNITS:-} " == *" $unit "* ]]; then
      (( quiet )) || printf 'active\n'
      exit 0
    fi
    (( quiet )) || printf 'inactive\n'
    exit 3
    ;;
  is-enabled)
    if [[ $unit == "${STUB_BRIDGE_STILL_ENABLED:-}" ]]; then
      printf '%s\n' "${STUB_BRIDGE_ENABLEMENT:-enabled}"
      exit 0
    fi
    if [[ $load == loaded ]]; then printf 'disabled\n'; exit 1; fi
    printf 'not-found\n'
    exit 4
    ;;
  show)
    [[ -z ${STUB_BRIDGE_MANAGER_FAIL:-} ]] || exit 1
    if [[ $unit == --property=UnitPath ]]; then
      printf 'UnitPath=%s\n' "$units ${STUB_BRIDGE_GLOBAL_UNITS:-$units}"
      exit 0
    fi
    fragment= dropin= triggers= active=inactive job= wanted= upheld=
    if [[ $load == loaded ]]; then
      fragment="$units/$unit"
      if [[ $unit == "${STUB_BRIDGE_WRONG_FRAGMENT:-}" ]]; then fragment="/foreign/$unit"; fi
      if [[ $unit == "${STUB_BRIDGE_DROPIN:-}" ]]; then dropin=/foreign/override.conf; fi
      if [[ $unit == *.timer || $unit == *.path ]]; then triggers=oc-bridge.service; fi
    fi
    if [[ -n ${STUB_BRIDGE_STAYS_ACTIVE:-} ]]; then active=active; fi
    if [[ $unit == "${STUB_BRIDGE_ACTIVE_TIMER:-}" ]] &&
       ! grep -Fqx "systemctl --user stop $unit" "${OC_TEST_BRIDGE_LOG:-/dev/null}"; then active=active; fi
    if [[ $unit == "${STUB_BRIDGE_PENDING:-}" ]]; then job=9; fi
    if [[ $unit == "${STUB_BRIDGE_DEPENDENCY:-}" ]]; then wanted=default.target; fi
    if [[ $unit == "${STUB_BRIDGE_UPHOLD_AFTER_DISABLE:-}" ]] &&
       grep -Eq '^systemctl --user disable (--quiet )?oc-bridge\.timer$' "${OC_TEST_BRIDGE_LOG:-/dev/null}"; then
      upheld=fixture.target
    fi
    if [[ ${3:-} == --property=LoadState ]]; then
      printf 'LoadState=%s\nActiveState=%s\nJob=%s\n' "$load" "$active" "$job"
      exit 0
    fi
    printf 'Id=%s\nLoadState=%s\nActiveState=%s\nJob=%s\nFragmentPath=%s\nDropInPaths=%s\n' \
      "$unit" "$load" "$active" "$job" "$fragment" "$dropin"
    printf 'Triggers=%s\nTriggeredBy=\nWantedBy=%s\nRequiredBy=\nUpheldBy=%s\n' "$triggers" "$wanted" "$upheld"
    if [[ $unit == oc-bridge.service && $load == loaded ]]; then
      runner=$HOME/.local/bin/oc-bridge
      sb=$HOME/opencode-sandbox
      if [[ -f $units/$unit ]]; then
        while IFS= read -r line || [[ -n $line ]]; do
          case $line in
            'Environment="OC_SB='*'"')
              val=${line#'Environment="OC_SB='}
              sb=$(unescape_unit_env "${val%\"}") ;;
            'Environment="OC_BRIDGE_STAGE='*'"')
              val=${line#'Environment="OC_BRIDGE_STAGE='}
              stage=$(unescape_unit_env "${val%\"}") ;;
            'ExecStart='*)
              val=${line#'ExecStart='}
              if [[ $val == '%h/'* ]]; then
                runner="$HOME/${val#'%h/'}"
              elif [[ $val == '%h' ]]; then
                runner=$HOME
              else
                runner=$val
              fi ;;
          esac
        done < "$units/$unit"
      fi
      if [[ -n ${STUB_BRIDGE_RUNNER:-} ]]; then runner=$STUB_BRIDGE_RUNNER; fi
      runner_q=$(format_shlex_arg "$runner")
      printf 'Type=oneshot\nExecStart={ path=%s ; argv[]=%s ; ignore_errors=no ; pid=0 }\n' "$runner_q" "$runner_q"
      printf 'ExecStartPre=%s\nExecStartPost=\nExecStop=%s\nExecStopPost=\nExecReload=\nExecCondition=\n' \
        "${STUB_BRIDGE_PRE_HOOK:-}" "${STUB_BRIDGE_STOP_HOOK:-}"
      printf 'Environment=OC_SB="%s" OC_BRIDGE_STAGE="%s"\n' \
        "$(escape_dquoted "$sb")" "$(escape_dquoted "${STUB_BRIDGE_STAGE:-$stage}")"
      printf 'EnvironmentFiles=\nPassEnvironment=\nUnsetEnvironment=\n'
    fi
    ;;
esac
