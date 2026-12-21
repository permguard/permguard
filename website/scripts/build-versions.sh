#!/usr/bin/env bash
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0
#
# Builds the whole versioned documentation site into one directory.
#
# GitHub Pages replaces the entire site on every deploy, so every deploy rebuilds every version:
#
#   latest         from the checked-out `main`, at the site root
#   MAJOR.MINOR    from the newest `vMAJOR.MINOR.PATCH` tag of that line, at `<root>/MAJOR.MINOR/`
#
# A patch tag therefore replaces its line (`v0.4.2` supersedes `v0.4.1` under `0.4/`). Tags that are
# not exactly `vMAJOR.MINOR.PATCH`, every line before 0.4 (the documentation starts at 0.4, and the
# 0.1 line's pages are not published), and tags from before the site existed are left out. Every
# version is built with the same list of versions, so every version's menu offers them all. The
# addresses of the lines no longer published lead to `latest`, so an old link never ends nowhere.
#
# Usage: build-versions.sh <output-dir> <root-base-path> <root-url>
#   root-base-path  the path Pages serves the site under, such as `/permguard` (empty at a domain root)
#   root-url        the absolute URL of that root, such as `https://docs.permguard.com/permguard`

set -euo pipefail

out="$(mkdir -p "$1" && cd "$1" && pwd)"
root_base="${2%/}"
root_url="${3%/}"

repo="$(git rev-parse --show-toplevel)"
cd "${repo}"

# The first `0.MINOR` line the documentation publishes; the lines before it are retired.
FIRST_MINOR=4
# The lines published before and retired since: their addresses lead to `latest`.
RETIRED_LINES=(0.1)

# The newest tag of every published MAJOR.MINOR line. `sort -V` orders patch releases, so the last
# tag seen for a line wins.
declare -A newest=()
while IFS= read -r tag; do
    [[ "${tag}" =~ ^v([0-9]+)\.([0-9]+)\.([0-9]+)$ ]] || continue
    line="${BASH_REMATCH[1]}.${BASH_REMATCH[2]}"
    # The documentation starts at 0.4: the lines before it are not published.
    (( BASH_REMATCH[1] == 0 && BASH_REMATCH[2] < FIRST_MINOR )) && continue
    git cat-file -e "${tag}:website/package.json" 2>/dev/null || continue
    newest["${line}"]="${tag}"
done < <(git tag --list 'v*' | sort -V)

lines=()
if ((${#newest[@]})); then
    mapfile -t lines < <(printf '%s\n' "${!newest[@]}" | sort -rV)
fi
versions_json="$(printf '%s\n' "${lines[@]}" | jq -R . | jq -cs 'map(select(length > 0))')"
echo "published versions: ${versions_json}"

build() {
    local site_dir="$1" version="$2" base_path="$3" target="$4"
    (
        cd "${site_dir}"
        npm ci --no-audit --no-fund
        DOCS_VERSION="${version}" \
            DOCS_VERSIONS="${versions_json}" \
            DOCS_ROOT_URL="${root_url}" \
            VITEPRESS_BASE="${base_path}" \
            npm run docs:build
    )
    mkdir -p "${target}"
    cp -R "${site_dir}/.vitepress/dist/." "${target}/"
    # Historical tags predate the alias script. Apply the current deployer's compatibility step
    # after every copy so both `/page` and `/page/` resolve for latest and versioned docs alike.
    node "${repo}/website/scripts/add-trailing-slash-aliases.mjs" "${target}"
}

build "${repo}/website" latest "${root_base}/" "${out}"

worktrees="$(mktemp -d)"
trap 'git -C "${repo}" worktree prune; rm -rf "${worktrees}"' EXIT
for line in "${lines[@]}"; do
    tag="${newest[${line}]}"
    echo "building ${line} from ${tag}"
    git worktree add --detach "${worktrees}/${line}" "${tag}" >/dev/null
    build "${worktrees}/${line}/website" "${line}" "${root_base}/${line}/" "${out}/${line}"
    git worktree remove --force "${worktrees}/${line}"
done

printf '%s\n' "${versions_json}" > "${out}/versions.json"

# A retired line's address leads to the same page of `latest`: `/0.1/` by a page of its own, and
# any deeper `/0.1/how-it-works/…` by the site's one 404 page, the only one GitHub Pages serves,
# which sends a retired line's path to `latest` before showing anything.
retired_pattern="$(IFS='|'; echo "${RETIRED_LINES[*]//./\\\\.}")"
for retired in "${RETIRED_LINES[@]}"; do
    mkdir -p "${out}/${retired}"
    cat > "${out}/${retired}/index.html" <<HTML
<!doctype html><meta charset="utf-8"><title>Permguard documentation</title>
<meta http-equiv="refresh" content="0; url=${root_base}/">
<link rel="canonical" href="${root_url}/">
HTML
done
if [[ -f "${out}/404.html" ]]; then
    redirect="<script>(function(){var m=location.pathname.match(new RegExp('^${root_base}/(?:${retired_pattern})/(.*)\$'));if(m)location.replace('${root_base}/'+m[1]);})();</script>"
    node -e 'const fs=require("fs");const [file,tag]=process.argv.slice(1);const html=fs.readFileSync(file,"utf8");fs.writeFileSync(file,html.replace("<head>","<head>"+tag));' "${out}/404.html" "${redirect}"
fi
