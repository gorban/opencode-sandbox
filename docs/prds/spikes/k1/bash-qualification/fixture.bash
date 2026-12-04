#!/usr/bin/bash -p
trap 'printf "exit:%s\n" "$?"' EXIT
choice=$1
printf 'privileged:%s\n' "${-//[^p]/}"
if [[ $choice == yes ]]; then printf 'branch:yes\n'; else printf 'branch:no\n'; fi
