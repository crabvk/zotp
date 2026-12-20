# Bash completions for zotp

_zotp_completions() {
    local cur cmd
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"

    if [[ $COMP_CWORD -eq 1 ]]; then
        local opt
        for opt in code list add remove export --help --version; do
            if [[ "$opt" == "$cur"* ]]; then
                COMPREPLY+=("$opt")
            fi
        done
        return
    fi

    cmd="${COMP_WORDS[1]}"
    case "$cmd" in
        list)
            if [[ $COMP_CWORD -eq 2 ]]; then
                local opt
                for opt in --names --help; do
                    if [[ "$opt" == "$cur"* ]]; then
                        COMPREPLY+=("$opt")
                    fi
                done
            fi
            ;;
        code|remove|export)
            # Reconstruct the remaining text from COMP_LINE after the last occurrence
            # of COMP_WORDS[0] + whitespace + subcommand so paths containing 'code' or
            # earlier commands on the line (e.g. `export FOO=1; zotp export ...`) work,
            # and COMP_WORDBREAKS characters like ':' and '@' don't break completion.
            local before_cursor="${COMP_LINE:0:COMP_POINT}"
            local prog="${COMP_WORDS[0]}"
            local after_prog="${before_cursor##*"$prog"}"
            after_prog="${after_prog#"${after_prog%%[![:space:]]*}"}"
            if [[ "$after_prog" != "$cmd"[[:space:]]* ]]; then
                return
            fi
            local rest="${after_prog#"$cmd"}"
            rest="${rest#"${rest%%[![:space:]]*}"}"

            local has_copy=0
            if [[ "$cmd" == "code" ]]; then
                if [[ "$rest" == -c[[:space:]]* ]]; then
                    has_copy=1
                    rest="${rest#-c}"
                    rest="${rest#"${rest%%[![:space:]]*}"}"
                elif [[ "$rest" == --copy[[:space:]]* ]]; then
                    has_copy=1
                    rest="${rest#--copy}"
                    rest="${rest#"${rest%%[![:space:]]*}"}"
                fi
                if (( ! has_copy )) && [[ "$cur" == -* ]]; then
                    local opt
                    for opt in -c --copy; do
                        if [[ "$opt" == "$cur"* ]]; then
                            COMPREPLY+=("$opt")
                        fi
                    done
                    return
                fi
            fi

            local quote=""
            local needle=""
            if [[ "$rest" == \"* || "$rest" == \'* ]]; then
                quote="${rest:0:1}"
                local inside="${rest:1}"
                # If the quote is already closed before whitespace, we are past the query arg.
                if [[ "$inside" == *"$quote"[[:space:]]* ]]; then
                    return
                fi
                needle="$inside"
            else
                # Unescaped whitespace inside `rest` means we are past the query argument.
                local check="${rest//\\ /}"
                if [[ "$check" == *[[:space:]]* ]]; then
                    return
                fi
                needle="${rest//\\/}"
            fi

            local trim_prefix=""
            if [[ -z "$quote" ]] && (( ${#rest} > ${#cur} )); then
                trim_prefix="${rest:0:${#rest}-${#cur}}"
            fi

            local needle_lc="${needle,,}"
            local name escaped
            while IFS= read -r name; do
                [[ -z "$name" ]] && continue
                if [[ "${name,,}" == "$needle_lc"* ]]; then
                    if [[ "$quote" == '"' ]]; then
                        escaped="${name//\\/\\\\}"
                        escaped="${escaped//\"/\\\"}"
                        escaped="${escaped//\$/\\\$}"
                        escaped="${escaped//\`/\\\`}"
                        COMPREPLY+=("\"${escaped}\"")
                    elif [[ "$quote" == "'" ]]; then
                        escaped="${name//\'/\'\\\'\'}"
                        COMPREPLY+=("'${escaped}'")
                    else
                        printf -v escaped '%q' "$name"
                        if [[ -n "$trim_prefix" && "${escaped,,}" == "${trim_prefix,,}"* ]]; then
                            COMPREPLY+=("${escaped:${#trim_prefix}}")
                        else
                            COMPREPLY+=("$escaped")
                        fi
                    fi
                fi
            done < <(zotp list --names 2>/dev/null)
            ;;
    esac
}

complete -F _zotp_completions zotp
