# Prints what PowerShell's own parser makes of each command in a JSON list: the commands it finds (CommandAst), with
# each one's name and the text of its elements. Used by tests/test_release_044.py to compare Verfy's reader with it.
param([string]$InputPath)
$sources = Get-Content -LiteralPath $InputPath -Raw -Encoding UTF8 | ConvertFrom-Json
$results = foreach ($src in $sources) {
    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput([string]$src, [ref]$tokens, [ref]$errors)
    $found = $ast.FindAll({ param($a) $a -is [System.Management.Automation.Language.CommandAst] }, $true)
    $commands = foreach ($c in $found) {
        [pscustomobject]@{
            name     = $c.GetCommandName()
            elements = @($c.CommandElements | Select-Object -Skip 1 | ForEach-Object { $_.Extent.Text })
            start    = $c.Extent.StartOffset
        }
    }
    [pscustomobject]@{ commands = @($commands | Sort-Object start); errors = @($errors).Count }
}
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
ConvertTo-Json -InputObject @($results) -Depth 6 -Compress
