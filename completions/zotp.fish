# Fish completions for zotp

complete -c zotp -f

set -l __zotp_subcommands code list add remove export

complete -c zotp -n "not __fish_seen_subcommand_from $__zotp_subcommands" -s h -l help -d "Show help message"
complete -c zotp -n "not __fish_seen_subcommand_from $__zotp_subcommands" -l version -d "Show version"

complete -c zotp -n "not __fish_seen_subcommand_from $__zotp_subcommands" -a code -d "Print bare current TOTP code"
complete -c zotp -n "not __fish_seen_subcommand_from $__zotp_subcommands" -a list -d "List configured accounts"
complete -c zotp -n "not __fish_seen_subcommand_from $__zotp_subcommands" -a add -d "Add a new account"
complete -c zotp -n "not __fish_seen_subcommand_from $__zotp_subcommands" -a remove -d "Remove a matching account"
complete -c zotp -n "not __fish_seen_subcommand_from $__zotp_subcommands" -a export -d "Print otpauth:// URI(s)"

complete -c zotp -n "__fish_seen_subcommand_from list; and __fish_is_nth_token 2" -l names -d "Print bare account labels only"
complete -c zotp -n "__fish_seen_subcommand_from code; and not __fish_contains_opt -s c copy" -s c -l copy -d "Copy code to clipboard"
complete -c zotp -n "__fish_seen_subcommand_from code; and begin; __fish_is_nth_token 2; or begin; __fish_contains_opt -s c copy; and __fish_is_nth_token 3; end; end" -a "(zotp list --names 2>/dev/null)"
complete -c zotp -n "__fish_seen_subcommand_from remove export; and __fish_is_nth_token 2" -a "(zotp list --names 2>/dev/null)"
