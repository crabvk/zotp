# PowerShell completions for zotp

Register-ArgumentCompleter -Native -CommandName zotp -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)

    $elements = @($commandAst.CommandElements)

    # Determine which argument index the cursor is currently completing using $cursorPosition.
    $argIndex = 0
    for ($i = 0; $i -lt $elements.Count; $i++) {
        $ext = $elements[$i].Extent
        if ($cursorPosition -ge $ext.StartOffset -and $cursorPosition -le $ext.EndOffset) {
            $argIndex = $i
            break
        }
        if ($ext.EndOffset -lt $cursorPosition) {
            $argIndex = $i + 1
        }
    }

    if ($argIndex -eq 1) {
        $items = @(
            @{ Name = 'code';      Tip = 'Print bare current TOTP code for a matching account' }
            @{ Name = 'list';      Tip = 'List configured accounts' }
            @{ Name = 'add';       Tip = 'Add a new account' }
            @{ Name = 'remove';    Tip = 'Remove a matching account' }
            @{ Name = 'export';    Tip = 'Print otpauth:// URI(s)' }
            @{ Name = '--help';    Tip = 'Show help message' }
            @{ Name = '--version'; Tip = 'Show version' }
        )
        $items | Where-Object { $_.Name -like "$wordToComplete*" } | ForEach-Object {
            [System.Management.Automation.CompletionResult]::new($_.Name, $_.Name, 'ParameterValue', $_.Tip)
        }
        return
    }

    if ($elements.Count -lt 2) { return }
    $sub = $elements[1].Extent.Text

    if ($argIndex -eq 2 -and $sub -eq 'list') {
        if ('--names' -like "$wordToComplete*") {
            [System.Management.Automation.CompletionResult]::new('--names', '--names', 'ParameterName', 'Print bare account labels only')
        }
        return
    }

    $wantAccounts = $false
    if ($sub -eq 'code') {
        $hasCopy = $false
        $hasWait = $false
        $hasQuery = $false
        for ($i = 2; $i -lt $elements.Count; $i++) {
            if ($i -eq $argIndex) { continue }
            $txt = $elements[$i].Extent.Text
            if ($txt -in @('-c', '--copy')) { $hasCopy = $true }
            elseif ($txt -cmatch '^(-w\d*|--wait(=\d*)?)$') { $hasWait = $true }
            elseif ($i -lt $argIndex) { $hasQuery = $true }
        }
        if ($wordToComplete -like '-*') {
            $flags = @()
            if (-not $hasCopy) {
                $flags += @{ Name = '-c'; Tip = 'Copy code to clipboard' }, @{ Name = '--copy'; Tip = 'Copy code to clipboard' }
            }
            if (-not $hasWait) {
                $flags += @{ Name = '-w'; Tip = 'Wait for the next code if under SECS left (default 2)' }, @{ Name = '--wait'; Tip = 'Wait for the next code if under SECS left (default 2)' }
            }
            foreach ($flag in $flags) {
                if ($flag.Name -like "$wordToComplete*") {
                    [System.Management.Automation.CompletionResult]::new($flag.Name, $flag.Name, 'ParameterName', $flag.Tip)
                }
            }
            return
        }
        $wantAccounts = -not $hasQuery
    } elseif ($sub -in @('remove', 'export')) {
        $wantAccounts = ($argIndex -eq 2)
    }

    if ($wantAccounts) {
        $needle = $wordToComplete.Trim("'", '"')
        $accounts = & zotp list --names 2>$null
        foreach ($acc in $accounts) {
            if ($acc.IndexOf($needle, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
                $quoted = if ($acc -match '^@|[^\w.:@/+=-]') {
                    "'" + [System.Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($acc) + "'"
                } else {
                    $acc
                }
                [System.Management.Automation.CompletionResult]::new($quoted, $acc, 'ParameterValue', $acc)
            }
        }
    }
}
