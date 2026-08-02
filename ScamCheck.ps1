param(
    [Parameter(Position = 0)]
    [string]$Url
)

$ErrorActionPreference = "Stop"

$MaxTimeSeconds = 15
$ConnectTimeoutSeconds = 5
$MaxRedirects = 5
$BodyLimitBytes = 32768

$RiskScore = 0
$Findings = [System.Collections.Generic.List[string]]::new()

function Add-RedFlag {
    param(
        [int]$Points,
        [string]$Message
    )

    $script:RiskScore += $Points
    $script:Findings.Add("+$Points`: $Message")
}

function Add-Information {
    param(
        [string]$Message
    )

    $script:Findings.Add("Info: $Message")
}

function ConvertTo-NormalizedUrl {
    param(
        [string]$InputUrl
    )

    $InputUrl = $InputUrl.Trim()

    if ($InputUrl -notmatch '^https?://') {
        return "https://$InputUrl"
    }

    return $InputUrl
}

function Get-UrlHostname {
    param(
        [string]$InputUrl
    )

    try {
        $Uri = [System.Uri]$InputUrl
        return $Uri.DnsSafeHost.ToLowerInvariant()
    }
    catch {
        return $null
    }
}

function Test-PrivateIpAddress {
    param(
        [string]$Address
    )

    try {
        $Ip = [System.Net.IPAddress]::Parse($Address)
    }
    catch {
        return $false
    }

    if ($Ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        $Bytes = $Ip.GetAddressBytes()

        if ($Bytes[0] -eq 10) {
            return $true
        }

        if ($Bytes[0] -eq 127) {
            return $true
        }

        if ($Bytes[0] -eq 169 -and $Bytes[1] -eq 254) {
            return $true
        }

        if ($Bytes[0] -eq 192 -and $Bytes[1] -eq 168) {
            return $true
        }

        if (
            $Bytes[0] -eq 172 -and
            $Bytes[1] -ge 16 -and
            $Bytes[1] -le 31
        ) {
            return $true
        }

        return $false
    }

    if ($Ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
        if ([System.Net.IPAddress]::IsLoopback($Ip)) {
            return $true
        }

        $Bytes = $Ip.GetAddressBytes()

        # fc00::/7
        if (($Bytes[0] -band 0xFE) -eq 0xFC) {
            return $true
        }

        # fe80::/10
        if ($Bytes[0] -eq 0xFE -and (($Bytes[1] -band 0xC0) -eq 0x80)) {
            return $true
        }
    }

    return $false
}

function Test-BrandImpersonation {
    param(
        [string]$Hostname
    )

    $Brands = @{
        "amazon"     = "amazon.com"
        "apple"      = "apple.com"
        "chase"      = "chase.com"
        "coinbase"   = "coinbase.com"
        "discord"    = "discord.com"
        "docusign"   = "docusign.com"
        "dropbox"    = "dropbox.com"
        "facebook"   = "facebook.com"
        "fedex"      = "fedex.com"
        "github"     = "github.com"
        "google"     = "google.com"
        "instagram"  = "instagram.com"
        "linkedin"   = "linkedin.com"
        "microsoft"  = "microsoft.com"
        "netflix"    = "netflix.com"
        "paypal"     = "paypal.com"
        "steam"      = "steampowered.com"
        "tiktok"     = "tiktok.com"
        "ups"        = "ups.com"
        "usps"       = "usps.com"
        "walmart"    = "walmart.com"
        "yahoo"      = "yahoo.com"
    }

    $CompactHostname = $Hostname -replace '[.\-]', ''

    foreach ($Brand in $Brands.Keys) {
        $OfficialDomain = $Brands[$Brand]

        $IsOfficial = (
            $Hostname -eq $OfficialDomain -or
            $Hostname.EndsWith(".$OfficialDomain")
        )

        if ($IsOfficial) {
            continue
        }

        if ($CompactHostname.Contains($Brand)) {
            Add-RedFlag 35 (
                "The hostname mentions '$Brand' but is not under " +
                "$OfficialDomain."
            )

            return
        }
    }
}

function Test-Hostname {
    param(
        [string]$Hostname
    )

    if (
        $Hostname -eq "localhost" -or
        $Hostname.EndsWith(".localhost")
    ) {
        Add-RedFlag 40 "The hostname points to localhost."
    }

    if (
        $Hostname.StartsWith("xn--") -or
        $Hostname.Contains(".xn--")
    ) {
        Add-RedFlag 25 (
            "The domain contains Punycode and may use lookalike Unicode characters."
        )
    }

    $HyphenCount = (
        [regex]::Matches($Hostname, "-")
    ).Count

    if ($HyphenCount -ge 2) {
        Add-RedFlag 8 "The hostname contains several hyphens."
    }

    if ($Hostname.Length -gt 50) {
        Add-RedFlag 8 "The hostname is unusually long."
    }

    $LabelCount = $Hostname.Split(".").Count

    if ($LabelCount -ge 5) {
        Add-RedFlag 8 "The URL has an unusually deep subdomain structure."
    }

    $SuspiciousTerms = @(
        "account",
        "auth",
        "billing",
        "confirm",
        "login",
        "payment",
        "recover",
        "secure",
        "security",
        "signin",
        "support",
        "update",
        "verification",
        "verify",
        "wallet"
    )

    $TermMatches = 0

    foreach ($Term in $SuspiciousTerms) {
        if ($Hostname.Contains($Term)) {
            $TermMatches++
        }
    }

    if ($TermMatches -ge 2) {
        Add-RedFlag 10 (
            "The hostname combines several account or security-related words."
        )
    }

    Test-BrandImpersonation -Hostname $Hostname
}

function Test-ResponseHeaders {
    param(
        [string]$HeaderPath
    )

    if (-not (Test-Path $HeaderPath)) {
        return
    }

    $Headers = Get-Content $HeaderPath -Raw -ErrorAction SilentlyContinue

    if ($Headers -match '(?im)^location:\s*http://') {
        Add-RedFlag 10 "A redirect points to an unencrypted HTTP address."
    }

    if ($Headers -match '(?im)^content-disposition:.*attachment') {
        Add-RedFlag 15 "The server attempts to return a file attachment."
    }

    if (
        $Headers -match
        '(?im)^content-type:.*(application/octet-stream|' +
        'application/x-msdownload|' +
        'application/vnd\.android\.package-archive)'
    ) {
        Add-RedFlag 30 "The server reports an executable or binary download."
    }

    if ($Headers -match '(?im)^set-cookie:.*(session|auth|token)') {
        Add-Information (
            "The server attempts to set an authentication or session cookie."
        )
    }
}

function Test-PageContent {
    param(
        [string]$BodyPath
    )

    if (
        -not (Test-Path $BodyPath) -or
        (Get-Item $BodyPath).Length -eq 0
    ) {
        return
    }

    try {
        $Body = Get-Content $BodyPath -Raw -ErrorAction Stop
        $LowerBody = $Body.ToLowerInvariant()
    }
    catch {
        return
    }

    $UrgencyTerms = @(
        "act now",
        "urgent",
        "immediate action",
        "final warning",
        "account suspended",
        "account has been suspended",
        "account locked",
        "within 24 hours",
        "verify immediately"
    )

    $CredentialTerms = @(
        "verify your password",
        "confirm your password",
        "enter your password",
        "verify your identity",
        "confirm your identity",
        "update your payment",
        "security verification"
    )

    $PaymentTerms = @(
        "gift card",
        "wire transfer",
        "western union",
        "moneygram",
        "bitcoin",
        "cryptocurrency",
        "processing fee",
        "release fee"
    )

    $RewardTerms = @(
        "you have won",
        "you've won",
        "claim your prize",
        "selected as a winner",
        "unclaimed funds",
        "inheritance"
    )

    $UrgencyFound = $false
    $CredentialsFound = $false
    $PaymentFound = $false
    $RewardFound = $false

    foreach ($Term in $UrgencyTerms) {
        if ($LowerBody.Contains($Term)) {
            $UrgencyFound = $true
            break
        }
    }

    foreach ($Term in $CredentialTerms) {
        if ($LowerBody.Contains($Term)) {
            $CredentialsFound = $true
            break
        }
    }

    foreach ($Term in $PaymentTerms) {
        if ($LowerBody.Contains($Term)) {
            $PaymentFound = $true
            break
        }
    }

    foreach ($Term in $RewardTerms) {
        if ($LowerBody.Contains($Term)) {
            $RewardFound = $true
            break
        }
    }

    if ($UrgencyFound) {
        Add-RedFlag 15 "Urgency or account-pressure language appears on the page."
    }

    if ($CredentialsFound) {
        Add-RedFlag 20 (
            "The page contains password or identity-verification language."
        )
    }

    if ($PaymentFound) {
        Add-RedFlag 25 "The page contains suspicious payment language."
    }

    if ($RewardFound) {
        Add-RedFlag 18 "The page contains unexpected prize or reward language."
    }

    if (
        $Body -match
        '(?i)<input[^>]+type\s*=\s*["'']?(password|hidden)'
    ) {
        Add-RedFlag 12 "The page contains password or hidden form fields."
    }
}

function Get-RiskClassification {
    param(
        [int]$Score
    )

    if ($Score -ge 70) {
        return "VERY HIGH RISK"
    }

    if ($Score -ge 45) {
        return "HIGH RISK"
    }

    if ($Score -ge 25) {
        return "SUSPICIOUS"
    }

    if ($Score -ge 10) {
        return "LOW RISK - USE CAUTION"
    }

    return "NO OBVIOUS RED FLAGS"
}

function Convert-CurlMetadata {
    param(
        [string]$MetadataPath
    )

    $Result = @{}

    if (-not (Test-Path $MetadataPath)) {
        return $Result
    }

    foreach ($Line in Get-Content $MetadataPath) {
        if ($Line -match '^([^=]+)=(.*)$') {
            $Result[$Matches[1]] = $Matches[2]
        }
    }

    return $Result
}

if (-not $Url) {
    $Url = Read-Host "Paste the suspicious URL"
}

if ([string]::IsNullOrWhiteSpace($Url)) {
    Write-Error "No URL was supplied."
    exit 1
}

if (-not (Get-Command "curl.exe" -ErrorAction SilentlyContinue)) {
    Write-Error "curl.exe could not be found."
    exit 1
}

$Url = ConvertTo-NormalizedUrl -InputUrl $Url

try {
    $ParsedUri = [System.Uri]$Url
}
catch {
    Write-Error "The supplied URL is not valid."
    exit 1
}

if ($ParsedUri.Scheme -notin @("http", "https")) {
    Write-Error "Only HTTP and HTTPS URLs are accepted."
    exit 1
}

$OriginalHostname = Get-UrlHostname -InputUrl $Url

if (-not $OriginalHostname) {
    Write-Error "The hostname could not be extracted."
    exit 1
}

Test-Hostname -Hostname $OriginalHostname

if ($ParsedUri.Scheme -eq "http") {
    Add-RedFlag 10 "The submitted URL uses HTTP instead of HTTPS."
}

if ($ParsedUri.UserInfo) {
    Add-RedFlag 25 (
        "The URL contains user information before the hostname, which may hide " +
        "the real destination."
    )
}

if (
    $ParsedUri.AbsolutePath -match
    '\.(exe|scr|msi|bat|cmd|ps1|vbs|js|apk)$'
) {
    Add-RedFlag 30 (
        "The URL appears to point directly to an executable or script file."
    )
}

$TempDirectory = Join-Path $env:TEMP (
    "ScamCheck-" + [guid]::NewGuid().ToString()
)

New-Item -ItemType Directory -Path $TempDirectory | Out-Null

$HeaderPath = Join-Path $TempDirectory "headers.txt"
$BodyPath = Join-Path $TempDirectory "body.txt"
$MetadataPath = Join-Path $TempDirectory "metadata.txt"
$ErrorPath = Join-Path $TempDirectory "curl-error.txt"

try {
    Write-Host ""
    Write-Host "Connecting without opening the page in a browser..."

    $WriteFormat = @"
http_code=%{http_code}
url_effective=%{url_effective}
remote_ip=%{remote_ip}
remote_port=%{remote_port}
num_redirects=%{num_redirects}
content_type=%{content_type}
size_download=%{size_download}
ssl_verify_result=%{ssl_verify_result}
"@

$CurlArguments = @(
    "-q",
    "--silent",
    "--show-error",

    "--proxy", "socks5h://127.0.0.1:9150",

    "--location",
    "--max-redirs", $MaxRedirects,
    "--connect-timeout", $ConnectTimeoutSeconds,
    "--max-time", $MaxTimeSeconds,
    "--proto", "=http,https",
    "--proto-redir", "=http,https",
    "--range", "0-$($BodyLimitBytes - 1)",
    "--dump-header", $HeaderPath,
    "--output", $BodyPath,
    "--write-out", $WriteFormat,
    $Url
)

$PreviousErrorActionPreference = $ErrorActionPreference

try {
    # Prevent PowerShell from printing curl's raw native error.
    $ErrorActionPreference = "SilentlyContinue"

    & curl.exe @CurlArguments 1> $MetadataPath 2> $ErrorPath

    $CurlExitCode = $LASTEXITCODE
}
finally {
    $ErrorActionPreference = $PreviousErrorActionPreference
}

if ($CurlExitCode -ne 0) {
    switch ($CurlExitCode) {
        5 {
            Add-RedFlag 8 "The proxy hostname could not be resolved."
        }

        6 {
            Add-RedFlag 8 "The website hostname could not be resolved."
        }

        7 {
            Add-RedFlag 8 "The connection could not be established."
        }

        28 {
            Add-RedFlag 8 (
                "The connection timed out. Tor may not be connected, " +
                "the proxy port may be incorrect, or the website may be unavailable."
            )
        }

        35 {
            Add-RedFlag 15 "A secure TLS connection could not be established."
        }

        47 {
            Add-RedFlag 10 "The website exceeded the redirect limit."
        }

        60 {
            Add-RedFlag 25 (
                "The website's TLS certificate could not be verified."
            )
        }

        default {
            Add-RedFlag 8 (
                "The connection failed. curl exit code: $CurlExitCode"
            )
        }
    }

    if (
        (Test-Path $ErrorPath) -and
        (Get-Item $ErrorPath).Length -gt 0
    ) {
        $CurlError = (
            Get-Content $ErrorPath -Raw
        ).Trim() -replace '\s+', ' '

        Add-Information "Technical detail: $CurlError"
    }
}

    $Metadata = Convert-CurlMetadata -MetadataPath $MetadataPath

    $HttpCode = $Metadata["http_code"]
    $FinalUrl = $Metadata["url_effective"]
    $RemoteIp = $Metadata["remote_ip"]
    $RedirectCount = $Metadata["num_redirects"]
    $ContentType = $Metadata["content_type"]
    $SslResult = $Metadata["ssl_verify_result"]

    if (-not $RedirectCount) {
        $RedirectCount = "0"
    }

    if ($RemoteIp -and (Test-PrivateIpAddress -Address $RemoteIp)) {
        Add-RedFlag 35 (
            "The hostname resolved to a private or local IP address: $RemoteIp"
        )
    }

    if ($FinalUrl) {
        $FinalHostname = Get-UrlHostname -InputUrl $FinalUrl

        if (
            $FinalHostname -and
            $FinalHostname -ne $OriginalHostname
        ) {
            Add-RedFlag 10 (
                "The URL redirects from $OriginalHostname to a different " +
                "hostname: $FinalHostname"
            )

            Test-Hostname -Hostname $FinalHostname
        }
    }

    if (
        $SslResult -and
        $SslResult -ne "0"
    ) {
        Add-RedFlag 25 (
            "TLS certificate verification failed with code $SslResult."
        )
    }

    if ($HttpCode -match '^[45]') {
        Add-Information "The server returned HTTP status $HttpCode."
    }

    if ([int]$RedirectCount -gt 0) {
        Add-Information "The server followed $RedirectCount redirect(s)."
    }

    Test-ResponseHeaders -HeaderPath $HeaderPath
    Test-PageContent -BodyPath $BodyPath

    if ($RiskScore -gt 100) {
        $RiskScore = 100
    }

    $Classification = Get-RiskClassification -Score $RiskScore

    Write-Host ""
    Write-Host ("=" * 72)
    Write-Host "SCAM-CHECK REPORT"
    Write-Host ("=" * 72)
    Write-Host "Submitted URL : $Url"
    Write-Host "Original host : $OriginalHostname"
    Write-Host "Final URL     : $(if ($FinalUrl) { $FinalUrl } else { 'Unavailable' })"
    Write-Host "Remote IP     : $(if ($RemoteIp) { $RemoteIp } else { 'Unavailable' })"
    Write-Host "HTTP status   : $(if ($HttpCode) { $HttpCode } else { 'Unavailable' })"
    Write-Host "Content type  : $(if ($ContentType) { $ContentType } else { 'Unavailable' })"
    Write-Host "Redirects     : $RedirectCount"
    Write-Host ""
    Write-Host "Risk score    : $RiskScore/100"
    Write-Host "Classification: $Classification"
    Write-Host ""
    Write-Host "Findings:"

    if ($Findings.Count -eq 0) {
        Write-Host "  - No obvious indicators were detected."
    }
    else {
        foreach ($Finding in $Findings) {
            Write-Host "  - $Finding"
        }
    }

    Write-Host ""
    Write-Host "A low score does not prove that the site is safe."
    Write-Host (
        "For important accounts, open the official app or manually type the " +
        "company's known website."
    )
    Write-Host ("=" * 72)
}
finally {
    if (Test-Path $TempDirectory) {
        Remove-Item $TempDirectory -Recurse -Force
    }
}