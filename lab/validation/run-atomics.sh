#!/usr/bin/env bash
# TechDetechtives lab runner on Linux: runs run-atomics.ps1 with PowerShell 7 (pwsh).
# Copyright (c) 2026 TechDetechtives. MIT licence (see LICENSE).
#
# Same arguments as run-atomics.ps1, for example:
#   lab/validation/run-atomics.sh                                 dry run
#   sudo lab/validation/run-atomics.sh -Execute -AllowHost 'lnx-victim*' -Value 'host=10.10.20.20'
# Lab machines only. PowerShell 7: https://learn.microsoft.com/powershell/scripting/install/installing-powershell-on-linux

set -euo pipefail
command -v pwsh >/dev/null 2>&1 || { echo "pwsh (PowerShell 7) is not installed" >&2; exit 2; }
exec pwsh -NoLogo -NoProfile -File "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/run-atomics.ps1" "$@"
