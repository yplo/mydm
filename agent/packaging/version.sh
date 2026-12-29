# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Sourced by the packaging scripts with SRC set to the repository. Sets and exports
# MDM_AGENT_VERSION, which the programs are built with and show: as given, otherwise the commit's
# date (scripts/server-version.sh without the hash, which only the server shows), otherwise (no
# git) Cargo.toml's version. VERSION, the same, is the package's and the file name's.
if [ -z "${MDM_AGENT_VERSION:-}" ] && [ -e "$SRC/.git" ] && command -v git >/dev/null; then
  MDM_AGENT_VERSION=$(cd "$SRC" && sh scripts/server-version.sh 2>/dev/null) || MDM_AGENT_VERSION=
  MDM_AGENT_VERSION=${MDM_AGENT_VERSION%%+*}
fi
[ -n "${MDM_AGENT_VERSION:-}" ] || MDM_AGENT_VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' "$SRC/server/Cargo.toml" | head -1)
export MDM_AGENT_VERSION
VERSION=$MDM_AGENT_VERSION
