# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

_cfbk_emu_complete() {
    local commands='gui attach start serve list create clone rename delete export import profile status connect disconnect restart stop cycle cancel-cycle restore claim yield take-control resume prompt touch deny button panel wake press approve select enter-pin doctor capabilities inspect events step record stop-recording build cache prepare snapshot show-report show-trace codegen compare reproduce follow'
    if (( COMP_CWORD == 1 )); then
        mapfile -t COMPREPLY < <(compgen -W "$commands" -- "${COMP_WORDS[1]}")
    elif [[ ${COMP_WORDS[COMP_CWORD-1]} == --backend ]]; then
        mapfile -t COMPREPLY < <(compgen -W 'native picoem' -- "${COMP_WORDS[COMP_CWORD]}")
    fi
}
complete -o default -F _cfbk_emu_complete cfbk-emu
