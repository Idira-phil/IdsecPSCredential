function Get-IdsecPSCredential {
    <#
    .SYNOPSIS
        Authenticates to CyberArk ISPSS via the idsec CLI and returns a [PSCredential]
        for a Privilege Cloud account.

    .DESCRIPTION
        Designed to be wrapped by other automation scripts. Handles profile selection or
        temporary profile creation, authenticates to ISPSS, retrieves the target account's
        secret from Privilege Cloud, and outputs a standard PowerShell [PSCredential] object.
        Automatically logs out of idsec and removes temporary profiles in a finally block.

    .OUTPUTS
        System.Management.Automation.PSCredential

    .EXAMPLE
        # Interactive ISPSS login, then use the returned credential in Invoke-Command
        $cred = Get-IdsecPSCredential -SafeName 'Win-Server-Admins' -AccountName 'svc_deploy' -TargetHost 'app01.contoso.com'
        Invoke-Command -ComputerName 'app01.contoso.com' -Credential $cred -ScriptBlock { hostname }

    .EXAMPLE
        # Fully automated wrapper using a pre-collected ISPSS credential
        $ispCred = Get-Credential -UserName 'api_user@contoso.cyberark.cloud' -Message 'ISPSS Login'
        $targetCred = Get-IdsecPSCredential -TenantSubdomain 'contoso' -IspCredential $ispCred -SafeName 'Prod-DB' -AccountName 'sa_admin'
    #>
    [CmdletBinding()]
    [OutputType([System.Management.Automation.PSCredential])]
    param(
        # Name of an existing idsec profile (defaults to "idsec" in the CLI if omitted).
        [string] $ProfileName,

        # Optional ISPSS tenant subdomain and MFA method (pf, sms, email, otp).
        [string] $TenantSubdomain,
        [ValidateSet('', 'pf', 'sms', 'email', 'otp')]
        [string] $MfaMethod = 'pf',

        # Optional ISPSS username or full PSCredential to avoid interactive prompts in automation.
        [string] $IspUsername,
        [System.Management.Automation.PSCredential] $IspCredential,

        # Target account to pull from Privilege Cloud
        [Parameter(Mandatory)]
        [string] $SafeName,

        [Parameter(Mandatory)]
        [string] $AccountName,

        [string] $Reason = 'Automated credential retrieval via PowerShell',

        # Optional target machine name recorded in CyberArk audit logs (--machine)
        [string] $TargetHost,

        # Keep the idsec CLI session logged in after returning the credential
        [switch] $SkipLogout
    )

    $ErrorActionPreference = 'Stop'
    $script:ProfileArgs = @()

    function Invoke-IdsecInternal {
        param(
            [Parameter(Mandatory)][string[]] $Arguments,
            [switch] $JsonFormat,
            [switch] $AllowOutput
        )

        $extraArgs = @()
        $extraArgs += $script:ProfileArgs
        if ($JsonFormat)  { $extraArgs += @('--format', 'json') }
        if ($AllowOutput) { $extraArgs += '--allow-output' }
        $extraArgs += '--agent'

        $allArgs = $Arguments + $extraArgs

        # Mask --isp-secret value before writing verbose output
        $safeLogArgs = for ($i = 0; $i -lt $allArgs.Count; $i++) {
            if ($i -gt 0 -and $allArgs[$i - 1] -eq '--isp-secret') { '***REDACTED***' }
            else { $allArgs[$i] }
        }
        Write-Verbose "Executing: idsec $($safeLogArgs -join ' ')"

        $prevPref = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $raw = & idsec @allArgs 2>&1
            $exitCode = $LASTEXITCODE
        }
        finally {
            $ErrorActionPreference = $prevPref
        }

        $lines = foreach ($item in $raw) {
            if ($item -is [System.Management.Automation.ErrorRecord]) {
                $item.Exception.Message
            }
            else {
                [string]$item
            }
        }
        $text = ($lines -join [Environment]::NewLine).Trim()

        if ($exitCode -ne 0) {
            throw "idsec failed (exit $exitCode): $text"
        }
        if ([string]::IsNullOrWhiteSpace($text)) { return $null }

        try   { return ($text | ConvertFrom-Json) }
        catch { return $text }
    }

    function Test-IdsecProfileInternal {
        param([string] $Name)
        $prevPref = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $checkArgs = @('profiles', 'show', '--agent')
            if ($Name) { $checkArgs += @('--profile-name', $Name) }
            & idsec @checkArgs 2>&1 | Out-Null
            return ($LASTEXITCODE -eq 0)
        }
        catch { return $false }
        finally { $ErrorActionPreference = $prevPref }
    }

    $useProfile = $null
    $deleteTempProfile = $false

    try {
        # -------------------------------------------------------------------
        # 1. SELECT OR CREATE PROFILE
        # -------------------------------------------------------------------
        if ($ProfileName -and (Test-IdsecProfileInternal -Name $ProfileName)) {
            $useProfile = $ProfileName
            Write-Verbose "Using existing idsec profile '$useProfile'."
        }
        elseif (-not $ProfileName -and (Test-IdsecProfileInternal)) {
            $useProfile = 'idsec'
            Write-Verbose "Using default idsec profile '$useProfile'."
        }
        else {
            if ($ProfileName) {
                Write-Verbose "Profile '$ProfileName' not found; configuring non-interactively."
                $newProfileName = $ProfileName
            }
            else {
                $newProfileName = "temp-$([guid]::NewGuid().ToString('N').Substring(0, 8))"
                $deleteTempProfile = $true
                Write-Verbose "No profile found; creating temporary profile '$newProfileName'."
            }

            $subdomain = if ($TenantSubdomain) {
                $TenantSubdomain
            }
            else {
                Read-Host "Tenant subdomain (e.g. 'contoso' for contoso.cyberark.cloud)"
            }

            $cfgUser = if ($IspCredential) {
                $IspCredential.UserName
            }
            elseif ($IspUsername) {
                $IspUsername
            }
            else {
                Read-Host "ISPSS Username (e.g. user@company.cyberark.cloud)"
            }

            $configureArgs = @(
                'configure',
                '--profile-name',                  $newProfileName,
                '--work-with-isp',
                '--isp-identity-tenant-subdomain', $subdomain,
                '--isp-username',                  $cfgUser,
                '--silent'
            )
            if ($MfaMethod) {
                $configureArgs += @('--isp-identity-mfa-method', $MfaMethod)
            }

            & idsec @configureArgs | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "idsec configure failed (exit $LASTEXITCODE)."
            }
            $useProfile = $newProfileName
        }

        $script:ProfileArgs = @('--profile-name', $useProfile)

        # -------------------------------------------------------------------
        # 2. AUTHENTICATE TO ISPSS
        # -------------------------------------------------------------------
        if ($IspCredential) {
            $loginUsername = $IspCredential.UserName
            $plainIspPass  = $IspCredential.GetNetworkCredential().Password
        }
        else {
            $loginUsername = if ($IspUsername) { $IspUsername } else { Read-Host "ISPSS Username" }
            $secIspPass    = Read-Host "ISPSS Password for '$loginUsername'" -AsSecureString
            $bstr          = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secIspPass)
            try {
                $plainIspPass = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
            }
            finally {
                [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
            }
        }

        $loginArgs = @(
            'login',
            '--isp-username', $loginUsername,
            '--isp-secret',   $plainIspPass
        )

        if ($MfaMethod -eq 'pf') {
            Write-Verbose "Waiting for MFA push approval..."
        }

        try {
            Invoke-IdsecInternal -Arguments $loginArgs -AllowOutput | Out-Null
        }
        finally {
            $plainIspPass = $null
        }
        Write-Verbose "Authenticated to ISPSS as '$loginUsername'."

        # -------------------------------------------------------------------
        # 3. RESOLVE ACCOUNT ID IN PRIVILEGE CLOUD
        # -------------------------------------------------------------------
        Write-Verbose "Resolving account '$AccountName' in safe '$SafeName'..."
        $acctResp = Invoke-IdsecInternal -Arguments @(
            'exec', 'pcloud', 'accounts', 'get-by-name',
            '--safe-name',    $SafeName,
            '--account-name', $AccountName
        ) -JsonFormat

        $account = if ($null -ne $acctResp.data) { $acctResp.data } else { $acctResp }
        if ($account -is [System.Array]) { $account = $account | Select-Object -First 1 }

        $accountId = if ($account.id) { $account.id } else { $account.account_id }
        $userName  = if ($account.userName) { $account.userName } else { $account.user_name }

        if ([string]::IsNullOrWhiteSpace($accountId)) {
            throw "No account matching '$AccountName' found in safe '$SafeName'."
        }

        $props = if ($account.platformAccountProperties) {
            $account.platformAccountProperties
        }
        else {
            $account.platform_account_properties
        }

        if ($props.LogonDomain) {
            $userName = "$($props.LogonDomain)\$userName"
        }
        elseif ($userName -notmatch '[\\@]') {
            $userName = ".\$userName"
        }

        # -------------------------------------------------------------------
        # 4. RETRIEVE PASSWORD & RETURN PSCREDENTIAL
        # -------------------------------------------------------------------
        Write-Verbose "Retrieving password for account ID '$accountId'..."
        $getCredArgs = @(
            'exec', 'pcloud', 'accounts', 'get-credentials',
            '--account-id', $accountId,
            '--reason',     $Reason
        )
        if ($TargetHost) {
            $getCredArgs += @('--machine', $TargetHost)
        }

        $pwResp = Invoke-IdsecInternal -Arguments $getCredArgs -JsonFormat
        $pwData = if ($null -ne $pwResp.data) { $pwResp.data } else { $pwResp }

        $plainPassword = if ($pwData.password)   { $pwData.password }
                         elseif ($pwData.secret) { $pwData.secret }
                         else                    { [string]$pwData }

        if ([string]::IsNullOrEmpty($plainPassword)) {
            throw "Retrieved password for '$AccountName' was empty."
        }

        $securePassword = ConvertTo-SecureString -String $plainPassword -AsPlainText -Force
        $plainPassword  = $null
        $pwResp         = $null
        $pwData         = $null

        # Emit the PSCredential object to the pipeline
        return [System.Management.Automation.PSCredential]::new($userName, $securePassword)
    }
    finally {
        if (-not $SkipLogout) {
            try { Invoke-IdsecInternal -Arguments @('logout') | Out-Null } catch { }
        }
        if ($deleteTempProfile -and $useProfile) {
            try { & idsec profiles delete --profile-name $useProfile --silent 2>&1 | Out-Null } catch { }
        }
    }
}
