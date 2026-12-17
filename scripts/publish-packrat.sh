#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
credentials_file="${HOME}/.config/packrat/credentials.env"

if [[ -z "${PACKRAT_API_KEY:-}" && -f "${credentials_file}" ]]; then
    set -a
    # shellcheck disable=SC1090
    . "${credentials_file}"
    set +a
fi

temp_npmrc=""
cleanup() {
    if [[ -n "${temp_npmrc}" && -f "${temp_npmrc}" ]]; then
        rm -f "${temp_npmrc}"
    fi
}
trap cleanup EXIT

export_args=()
if [[ -n "${PACKRAT_API_KEY:-}" ]]; then
    temp_npmrc="$(mktemp)"
    chmod 600 "${temp_npmrc}"
    cat > "${temp_npmrc}" <<EOF
@quantgebra:registry=https://packrat.quantelligent.ai/npm/main/
//packrat.quantelligent.ai/npm/main/:_authToken=${PACKRAT_API_KEY}
always-auth=true
EOF
    export NPM_CONFIG_USERCONFIG="${temp_npmrc}"
fi

pnpm --dir "${repo_root}" --filter @quantgebra/barnowl-auth publish --no-git-checks "${export_args[@]+"${export_args[@]}"}"
pnpm --dir "${repo_root}" --filter @quantgebra/barnowl-http publish --no-git-checks "${export_args[@]+"${export_args[@]}"}"
pnpm --dir "${repo_root}" --filter @quantgebra/barnowl-rbac publish --no-git-checks "${export_args[@]+"${export_args[@]}"}"
