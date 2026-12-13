#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Prints the version a server image built from this checkout reports (build arg MDM_AGENT_VERSION
# of deploy/Containerfile; needs git):
#
#   26.12.2              a release: the commit (or the CI run) carries the tag v26.12.2
#   26.12.12+g81f4f63    any other build: the commit's date in Singapore time, as releases are
#                        named, and the commit
#
# Versions are compared without the part after "+" (mdm_core::release::parse_version), so a build
# of main is offered releases made after its commit and never an older one. The release tags are
# not used as a base because GitLab has none and GitHub main doesn't descend from all of them.
set -eu
g() { git -c safe.directory='*' "$@"; }
tag=${CI_COMMIT_TAG:-}
case "${GITHUB_REF:-}" in refs/tags/v*) tag=${GITHUB_REF#refs/tags/} ;; esac
[ -n "$tag" ] || tag=$(g describe --tags --exact-match --match 'v[0-9]*.[0-9]*.[0-9]*' 2>/dev/null) || tag=
if [ -n "$tag" ]; then
    printf '%s\n' "${tag#v}"
else
    # Release versions have no leading zeros: 26.01.05 -> 26.1.5.
    TZ=UTC-8 g log -1 --abbrev=7 --date=format-local:%y.%m.%d --format='%cd+g%h' | sed 's/\.0/./g'
fi
