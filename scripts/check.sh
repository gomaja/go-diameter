#!/usr/bin/env bash
# Copyright 2013-2015 go-diameter authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
#
# check.sh runs, on this machine, every check that gates a change. CI runs
# only what cannot run here: the tests on macOS.
#
#   scripts/check.sh            every check
#   scripts/check.sh vet lint   the named checks
#   scripts/check.sh modules    nested modules against local and published root
#                               (uses installed Go unless GO_STABLE is set)
#
# Checks, in order: format test modules race vet lint vuln windows secrets codeql.
#
# Requirements:
#   - Linux with the sctp kernel module loaded. The tests, which open SCTP
#     sockets, run in Docker containers of the official golang images, each
#     in its own network namespace; nothing opens SCTP sockets on the host.
#   - Docker, and network access for the images, the Go toolchains and the
#     vulnerability database.
#   - The CodeQL CLI on PATH or in $(go env GOPATH)/bin. Staticcheck,
#     golangci-lint, govulncheck and gitleaks run with go run at the versions
#     pinned below.
#   - WSL with interop enabled, for the Windows tests.
#
# Environment:
#   GO_STABLE, GO_OLDSTABLE  toolchains to test with (default: the two
#                            supported releases go.dev lists)
#   BASE                     ref for the whitespace check (default origin/main)
#   SKIP                     comma-separated checks to skip; they are reported
set -uo pipefail

checks=(format test modules race vet lint vuln windows secrets codeql)

# Pinned tools. go run builds each with the stable toolchain, so the
# analysers read whatever that toolchain compiles; a binary built with an
# older Go cannot load a newer standard library. Staticcheck 2026.2.1 cannot
# read Go 1.27.2 export data; this go-tools commit can.
staticcheck=honnef.co/go/tools/cmd/staticcheck@452d5bb86b45416c35891262f6a11dbd6a970117
golangci_lint=github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.14.0
govulncheck=golang.org/x/vuln/cmd/govulncheck@v1.9.0
gitleaks=github.com/zricethezav/gitleaks/v8@v8.30.1

root=$(git rev-parse --show-toplevel) || exit 1
cd "$root" || exit 1
PATH="$PATH:$(go env GOPATH)/bin"
export PATH

selected=("$@")
if [ ${#selected[@]} -eq 0 ]; then
	selected=("${checks[@]}")
fi
for c in "${selected[@]}"; do
	if [[ " ${checks[*]} " != *" $c "* ]]; then
		echo "unknown check $c; checks: ${checks[*]}" >&2
		exit 2
	fi
done

if [[ ${selected[*]} == modules ]]; then
	# A standalone compatibility check needs only one toolchain.
	GO_STABLE=${GO_STABLE:-$(go env GOVERSION)}
	GO_OLDSTABLE=$GO_STABLE
elif [ -z "${GO_STABLE:-}" ] || [ -z "${GO_OLDSTABLE:-}" ]; then
	# go.dev lists the supported releases, newest first, once per file.
	mapfile -t releases < <(curl -fsSL 'https://go.dev/dl/?mode=json' |
		grep -oE '"version": *"go[0-9.]+"' | grep -oE 'go[0-9.]+' | awk '!seen[$0]++')
	GO_STABLE=${GO_STABLE:-${releases[0]:-}}
	GO_OLDSTABLE=${GO_OLDSTABLE:-${releases[1]:-}}
fi
if [ -z "$GO_STABLE" ] || [ -z "$GO_OLDSTABLE" ]; then
	echo "cannot read the supported Go releases from go.dev; set GO_STABLE and GO_OLDSTABLE" >&2
	exit 1
fi
export GOTOOLCHAIN=$GO_STABLE

work=$(mktemp -d "${TMPDIR:-/tmp}/go-diameter-check.XXXXXX") || exit 1
trap 'rm -rf "$work/codeql-db"' EXIT

modules=(. oteldiam dnsdiam)

need() {
	command -v "$1" >/dev/null && return 0
	echo "$1 not found: $2" >&2
	return 1
}

sctp_loaded() {
	[ -e /proc/net/sctp/snmp ] && return 0
	echo "the sctp kernel module is not loaded: sudo modprobe sctp" >&2
	return 1
}

# Each module gets its own network namespace and shares the host's caches.
# Run as the invoking user so the container never leaves root-owned files.
module_container() {
	local version=${1#go} m=$2
	shift 2
	need docker "install Docker" || return 1
	docker run --rm --user "$(id -u):$(id -g)" \
		-e HOME=/tmp -e GOTOOLCHAIN=local -e GOFLAGS=-buildvcs=false \
		-e GOCACHE=/gocache -e GOMODCACHE=/gomodcache \
		-v "$root:/src" -w "/src/$m" \
		-v "$(go env GOCACHE):/gocache" -v "$(go env GOMODCACHE):/gomodcache" \
		"golang:$version-bookworm" "$@"
}

in_container() {
	local version=$1 m
	shift
	for m in "${modules[@]}"; do
		module_container "$version" "$m" "$@" || return 1
	done
}

# in_modules runs a command in each module of the repository.
in_modules() {
	local m
	for m in "${modules[@]}"; do
		(cd "$m" && "$@") || return 1
	done
}

check_format() {
	local unformatted base file status
	# Tracked files and new ones not yet added, so the check holds before a
	# commit too.
	unformatted=$(git ls-files -z --cached --others --exclude-standard '*.go' |
		while IFS= read -r -d '' file; do
			if [ -f "$file" ]; then
				printf '%s\0' "$file"
			fi
		done | xargs -0 -r "$(go env GOROOT)/bin/gofmt" -l) || return 1
	if [ -n "$unformatted" ]; then
		printf 'not gofmt-formatted:\n%s\n' "$unformatted"
		return 1
	fi
	# Check tracked changes since BASE, then each untracked file. Read-only
	# diffs cover new files without writing an index or repository objects.
	base=$(git merge-base "${BASE:-origin/main}" HEAD) || return 1
	git diff --check "$base" || return 1
	git ls-files -z --others --exclude-standard |
		while IFS= read -r -d '' file; do
			# Exact moves preserve existing dictionary bytes, including historical
			# whitespace. Check changed/new XML normally, without changing the index.
			if [[ "$file" == diam/dict/*.xml ]] &&
				git show "$base:diam/dict/bundled/${file##*/}" > "$work/original-dictionary" 2>/dev/null &&
				cmp -s "$work/original-dictionary" "$file"; then
				continue
			fi
			git diff --no-index --check -- /dev/null "$file"
			status=$?
			# A no-index diff returns 1 for different content even when clean.
			[ "$status" -le 1 ] || return 1
		done
}

check_test() {
	local file v
	for file in scripts/sctp-wire/*_test.py; do
		echo "== $file"
		python3 -B "$file" || return 1
	done
	sctp_loaded || return 1
	for v in "$GO_STABLE" "$GO_OLDSTABLE"; do
		echo "== $v"
		in_container "$v" go test ./... -count=1 -timeout 900s || return 1
	done
}

# Use an alternate modfile so the pin check never edits the checkout. The
# replacement normally suppresses the root checksum, so fetch it separately.
check_module_modes() (
	export GOWORK=off
	local m=$1 temp=$2 dep=github.com/gomaja/go-diameter status=0
	local mod="$temp/$m.mod"
	echo "== $m (workspace)"
	# The local root can have newer dependencies than the declared pin.
	# Let workspace version selection resolve them without editing either module.
	local workspace
	workspace=$(mktemp -d "$temp/$m.workspace.XXXXXX") || return 1
	(cd "$workspace" && go work init "$OLDPWD/.." "$OLDPWD") || return 1
	GOWORK="$workspace/go.work" go build -mod=readonly ./... &&
		GOWORK="$workspace/go.work" go test -mod=readonly ./... || status=1

	echo "== $m (declared pin)"
	cp go.mod "$mod" && cp go.sum "$temp/$m.sum" || return 1
	go mod edit -dropreplace="$dep" "$mod" || return 1
	go mod download -modfile="$mod" "$dep" || return 1
	go build -modfile="$mod" -mod=readonly ./... &&
		go test -modfile="$mod" -mod=readonly ./... || status=1
	return "$status"
)

check_modules() {
	local m status=0
	for m in "${modules[@]:1}"; do
		# dnsdiam includes Linux-only SCTP integration tests.
		if [[ $OSTYPE == linux* ]]; then
			module_container "$GO_STABLE" "$m" bash -c \
				"$(declare -f check_module_modes); check_module_modes \"\$1\" /tmp" bash "$m" || status=1
		else
			(cd "$m" && check_module_modes "$m" "$work") || status=1
		fi
	done
	return "$status"
}

check_race() {
	sctp_loaded || return 1
	in_container "$GO_STABLE" go test ./... -race -count=1 -timeout 900s
}

check_vet() {
	in_modules go vet ./... || return 1
	local t
	for t in linux/386 linux/arm linux/s390x linux/mips darwin/amd64 darwin/arm64 windows/amd64; do
		echo "== $t"
		GOOS=${t%/*} GOARCH=${t#*/} CGO_ENABLED=0 go vet ./... || return 1
	done
}

check_lint() {
	# Every golangci-lint on the host locks one file in the temp directory.
	# Wait for it while another checkout or project is linting, rather than
	# failing after five seconds without linting anything.
	in_modules go run "$staticcheck" ./... && in_modules go run "$golangci_lint" run --allow-serial-runners ./...
}

check_vuln() {
	# Symbol mode checks reachable production and test calls. Package mode checks
	# every production and test import, even without a reachable call. Both are strict.
	in_modules go run "$govulncheck" -scan symbol -test ./... || return 1
	in_modules go run "$govulncheck" -scan package -test ./... || return 1
	# Permanent rule: do not use golang.org/x/crypto/openpgp or its subpackages.
	# GO-2026-5932 has no fix in that deprecated package:
	# https://pkg.go.dev/vuln/GO-2026-5932
	# Only this module-level finding is permitted, with evidence on every run
	# that it is unreachable, unimported and absent from test dependencies too.
	# Imports in all module Go files are checked regardless of platform or tags,
	# including tests; testdata/vendor and separate nested modules are excluded.
	# Versionless local SBOM entries require matching go list module metadata.
	# A new finding, a forbidden import, malformed JSON or a tool failure fails.
	local m directory json deps inventory
	for m in "${modules[@]}"; do
		directory=$m
		# Module mode accepts no patterns; start root scans in a Go directory.
		[ "$m" != . ] || directory=diam
		json=$work/vuln-${m//./root}.json
		deps=$work/vuln-${m//./root}.deps
		if ! go run "$govulncheck" -C "$directory" -scan module -test -json > "$json"; then
			echo "module vulnerability scan failed: $m" >&2
			return 1
		fi
		if ! (cd "$m" && go list -deps -test ./...) > "$deps"; then
			echo "test-inclusive dependency scan failed: $m" >&2
			return 1
		fi
		inventory=$work/vuln-${m//./root}.modules
		if ! (cd "$m" && go list -m -json all) > "$inventory"; then
			echo "module metadata scan failed: $m" >&2
			return 1
		fi
		echo "== module vulnerability gate: $m (symbol and package scans passed)"
		go run ./scripts/vulngate "$json" "$deps" "$m" "$inventory" || return 1
	done
}

check_windows() {
	if ! grep -qs '^enabled' /proc/sys/fs/binfmt_misc/WSLInterop; then
		echo "the Windows tests need WSL with interop enabled" >&2
		return 1
	fi
	local temp
	temp=$(cmd.exe /c 'echo %TEMP%' 2>/dev/null | tr -d '\r') || return 1
	temp=$(wslpath "$temp")/go-diameter-check || return 1
	mkdir -p "$temp" || return 1
	# A test binary on the Linux file system takes about a minute to start
	# on Windows; one on the Windows file system starts at once.
	GOOS=windows GOARCH=amd64 GOTMPDIR=$temp go test ./... -short -count=1
}

check_secrets() {
	go run "$gitleaks" git --redact --exit-code 1 --no-banner .
}

check_codeql() {
	need codeql "install a CodeQL bundle from https://github.com/github/codeql-action/releases" || return 1
	local db=$work/codeql-db results=$work/codeql.csv
	codeql database create "$db" --language=go --source-root . --overwrite --quiet || return 1
	codeql database analyze "$db" \
		codeql/go-queries:codeql-suites/go-security-extended.qls \
		codeql/go-queries:codeql-suites/go-security-and-quality.qls \
		--format=csv --output="$results" --quiet || return 1
	if [ -s "$results" ]; then
		echo "CodeQL results:"
		cat "$results"
		return 1
	fi
}

summary=()
failed=0
for c in "${selected[@]}"; do
	if [[ ",${SKIP:-}," == *",$c,"* ]]; then
		summary+=("SKIP  $c")
		continue
	fi
	echo "==> $c"
	start=$SECONDS
	"check_$c" 2>&1 | tee "$work/$c.log"
	if [ "${PIPESTATUS[0]}" -eq 0 ]; then
		summary+=("PASS  $c  $((SECONDS - start))s")
	else
		summary+=("FAIL  $c  $((SECONDS - start))s  $work/$c.log")
		failed=1
	fi
done

echo
if [[ $GO_STABLE == "$GO_OLDSTABLE" ]]; then
	echo "Go $GO_STABLE"
else
	echo "Go $GO_STABLE and $GO_OLDSTABLE"
fi
printf '%s\n' "${summary[@]}"
if [ "$failed" -ne 0 ]; then
	exit 1
fi
rm -rf "$work"
