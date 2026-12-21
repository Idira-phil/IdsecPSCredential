#Requires -Version 5.1
<#
.SYNOPSIS
    Retrieves a Privilege Cloud credential via Get-IdsecPSCredential and stores it
    in a [PSCredential] object without displaying the password.
#>

[CmdletBinding()]
param(
    [string] $ProfileName      = 'idsec',
    [string] $TenantSubdomain,
    [string] $IspUsername,
    [string] $MfaMethod        = 'otp',
    [Parameter(Mandatory)] [string] $SafeName,
    [Parameter(Mandatory)] [string] $AccountName,
    [string] $TargetHost,
    [string] $Reason           = 'Automated secure credential retrieval'
)

$ErrorActionPreference = 'Stop'

# Dot-source the function file (adjust path if located elsewhere)
. "$PSScriptRoot\Get-IdsecPSCredential.ps1"

$params = @{
    SafeName    = $SafeName
    AccountName = $AccountName
    MfaMethod   = $MfaMethod
    Reason      = $Reason
}
if ($ProfileName)     { $params.ProfileName     = $ProfileName }
if ($TenantSubdomain) { $params.TenantSubdomain = $TenantSubdomain }
if ($IspUsername)     { $params.IspUsername     = $IspUsername }
if ($TargetHost)      { $params.TargetHost      = $TargetHost }

try {
    # Retrieve and store directly in a [PSCredential] object
    [System.Management.Automation.PSCredential] $cred = Get-IdsecPSCredential @params

    # Verify the object is populated without exposing the password
    if ($cred -is [System.Management.Automation.PSCredential] -and
        -not [string]::IsNullOrWhiteSpace($cred.UserName) -and
        $null -ne $cred.Password -and
        $cred.Password.Length -gt 0) {

        Write-Host "Success: Credential retrieved and stored securely in the PSCredential object (`$cred)." -ForegroundColor Green
    }
    else {
        throw "Credential retrieval completed, but the PSCredential object is empty or invalid."
    }
}
finally {
    # Ensure cached tokens are cleared (note: clears cache for all profiles)
    try { & idsec cache clear --silent --agent 2>&1 | Out-Null } catch { }
}
