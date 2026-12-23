#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Usage: vm/ssh.sh <cmd...> — run a command as root in the running VM.
source "$(dirname "$0")/common.sh"
# shellcheck disable=SC2046
exec ssh $(ssh_args) root@127.0.0.1 "$@"
