[CmdletBinding()]
param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ScriptArgs
)

& "$PSScriptRoot\.venv\Scripts\netspecter.exe" @ScriptArgs
