#!/usr/bin/env bash
# Copyright 2026 PingCAP, Inc.
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=versions.env
source "$script_dir/versions.env"

if ! command -v tiup >/dev/null 2>&1; then
	echo "TiUP is required to preinstall integration components" >&2
	exit 1
fi

# A fresh runner gives both playground processes one shared TIUP_HOME. Install
# every component in separate foreground invocations so signed manifests and
# the component cache are complete before those processes can read them in
# parallel. `tiup install` is idempotent for an already installed version.
components=(playground pd tikv tidb ctl)
versions=("v${TIUP_VERSION}" "$TIDB_VERSION" "$TIDB_VERSION" "$TIDB_VERSION" "$TIDB_VERSION")
entries=(tiup-playground pd-server tikv-server tidb-server ctl)
sha256s=(
	"$TIUP_PLAYGROUND_LINUX_AMD64_SHA256"
	"$TIUP_PD_LINUX_AMD64_SHA256"
	"$TIUP_TIKV_LINUX_AMD64_SHA256"
	"$TIUP_TIDB_LINUX_AMD64_SHA256"
	"$TIUP_CTL_LINUX_AMD64_SHA256"
)

bootstrap_offline_linux_amd64_mirror() {
	if [[ $(uname -s) != Linux || $(uname -m) != x86_64 ]]; then
		return 1
	fi
	local tiup_root=${TIUP_HOME:-${HOME}/.tiup}
	local mirror_dir="$tiup_root/offline-mirror"
	local stage_dir
	stage_dir=$(mktemp -d "${TMPDIR:-/tmp}/tiup-offline-stage.XXXXXX")
	trap 'rm -rf "$stage_dir"' RETURN

	echo "Live TiUP TUF manifest fetch failed; building SHA256-pinned offline mirror at $mirror_dir" >&2
	rm -rf "$mirror_dir"
	mkdir -p "$tiup_root/keys"
	tiup mirror init "$mirror_dir"
	tiup mirror set "$mirror_dir"
	local index_key
	index_key=$(compgen -G "$mirror_dir/keys/*-index.json" | head -n 1)
	if [[ -z $index_key ]]; then
		echo "offline TiUP mirror index key missing under $mirror_dir/keys" >&2
		return 1
	fi
	cp "$index_key" "$tiup_root/keys/private.json"
	(
		cd "$stage_dir"
		tiup mirror genkey -n pingcap --save
		tiup mirror grant pingcap
	)

	local mirror_base=${TIUP_ARCHIVE_BASE_URL:-https://tiup-mirrors.pingcap.com}
	local i comp ver entry expected archive
	for i in "${!components[@]}"; do
		comp=${components[$i]}
		ver=${versions[$i]}
		entry=${entries[$i]}
		expected=${sha256s[$i]}
		archive="$stage_dir/${comp}-${ver}-linux-amd64.tar.gz"
		curl --fail --location --retry 3 --proto '=https' --tlsv1.2 \
			--output "$archive" \
			"${mirror_base%/}/${comp}-${ver}-linux-amd64.tar.gz"
		echo "${expected}  ${archive}" | sha256sum -c -
		tiup mirror publish "$comp" "$ver" "$archive" "$entry" \
			--os linux --arch amd64 --desc "$comp"
	done
}

install_failed=0
for index in "${!components[@]}"; do
	if ! tiup install "${components[$index]}:${versions[$index]}"; then
		install_failed=1
		break
	fi
done
if ((install_failed != 0)); then
	bootstrap_offline_linux_amd64_mirror
	for index in "${!components[@]}"; do
		tiup install "${components[$index]}:${versions[$index]}"
	done
fi
# Do not rely only on install's exit status: fail closed unless the shared
# profile reports every exact frozen version as installed.
for index in "${!components[@]}"; do
	component=${components[$index]}
	version=${versions[$index]}
	installed=$(tiup list "$component" --installed)
	if ! awk -v version="$version" \
		'$1 == version && $2 == "YES" { found = 1 } END { exit(found ? 0 : 1) }' \
		<<<"$installed"; then
		echo "TiUP component $component:$version is not installed after prewarm" >&2
		printf '%s\n' "$installed" >&2
		exit 1
	fi
done
