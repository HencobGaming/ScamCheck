param(
    [Parameter(Position = 0)]
    [string]$Url
)

$ErrorActionPreference = "Stop"

# ----------------------------------------------------------------------
# Configuration
# ----------------------------------------------------------------------

$MaxTimeSeconds = 15
$ConnectTimeoutSeconds = 5
$MaxRedirects = 5
$BodyLimitBytes = 32768

$TorHost = "127.0.0.1"
$TorPort = 9150
$TorProxy = "socks5h://${TorHost}:${TorPort}"

$RiskScore = 0
$Findings = [System.Collections.Generic.List[string]]::new()
$TempDirectory = $null


# ----------------------------------------------------------------------
# Display and utility functions
# ----------------------------------------------------------------------

function Wait-ForScamCheckExit {
    Write-Host ""
    Read-Host "Press Enter to close ScamCheck"
}

function Stop-ScamCheck {
    param(
        [string]$Message
    )

    Write-Host ""
    Write-Host "ERROR: $Message" -ForegroundColor Red

    Wait-ForScamCheckExit
    exit 1
}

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


# ----------------------------------------------------------------------
# IP address checks
# ----------------------------------------------------------------------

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

    if (
        $Ip.AddressFamily -eq
        [System.Net.Sockets.AddressFamily]::InterNetwork
    ) {
        $Bytes = $Ip.GetAddressBytes()

        if ($Bytes[0] -eq 10) {
            return $true
        }

        if ($Bytes[0] -eq 127) {
            return $true
        }

        if (
            $Bytes[0] -eq 169 -and
            $Bytes[1] -eq 254
        ) {
            return $true
        }

        if (
            $Bytes[0] -eq 192 -and
            $Bytes[1] -eq 168
        ) {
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

    if (
        $Ip.AddressFamily -eq
        [System.Net.Sockets.AddressFamily]::InterNetworkV6
    ) {
        if ([System.Net.IPAddress]::IsLoopback($Ip)) {
            return $true
        }

        $Bytes = $Ip.GetAddressBytes()

        # fc00::/7
        if (($Bytes[0] -band 0xFE) -eq 0xFC) {
            return $true
        }

        # fe80::/10
        if (
            $Bytes[0] -eq 0xFE -and
            (($Bytes[1] -band 0xC0) -eq 0x80)
        ) {
            return $true
        }
    }

    return $false
}


# ----------------------------------------------------------------------
# Domain and brand checks
# ----------------------------------------------------------------------

function Test-BrandImpersonation {
    param(
        [string]$Hostname
    )

    $Brands = @{
        "amazon"        = "amazon.com"
        "apple"         = "apple.com"
        "bankofamerica" = "bankofamerica.com"
        "chase"         = "chase.com"
        "coinbase"      = "coinbase.com"
        "discord"       = "discord.com"
        "docusign"      = "docusign.com"
        "dropbox"       = "dropbox.com"
        "facebook"      = "facebook.com"
        "fedex"         = "fedex.com"
        "github"        = "github.com"
        "google"        = "google.com"
        "instagram"     = "instagram.com"
        "linkedin"      = "linkedin.com"
        "microsoft"     = "microsoft.com"
        "netflix"       = "netflix.com"
        "paypal"        = "paypal.com"
        "steam"         = "steampowered.com"
        "tiktok"        = "tiktok.com"
        "ups"           = "ups.com"
        "usps"          = "usps.com"
        "walmart"       = "walmart.com"
        "yahoo"         = "yahoo.com"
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
            "The domain contains Punycode and may use lookalike characters."
        )
    }

    $HyphenCount = [regex]::Matches(
        $Hostname,
        "-"
    ).Count

    if ($HyphenCount -ge 2) {
        Add-RedFlag 8 "The hostname contains several hyphens."
    }

    if ($Hostname.Length -gt 50) {
        Add-RedFlag 8 "The hostname is unusually long."
    }

    $LabelCount = $Hostname.Split(".").Count

    if ($LabelCount -ge 5) {
        Add-RedFlag 8 (
            "The URL has an unusually deep subdomain structure."
        )
    }

    $SuspiciousTerms = @(
        "account",
        "auth",
        "billing",
        "confirm",
        "invoice",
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


# ----------------------------------------------------------------------
# Header checks
# ----------------------------------------------------------------------

function Test-ResponseHeaders {
    param(
        [string]$HeaderPath
    )

    if (-not (Test-Path $HeaderPath)) {
        return
    }

    try {
        $Headers = Get-Content `
            -Path $HeaderPath `
            -Raw `
            -ErrorAction Stop
    }
    catch {
        return
    }

    if ($Headers -match '(?im)^location:\s*http://') {
        Add-RedFlag 10 (
            "A redirect points to an unencrypted HTTP address."
        )
    }

    if ($Headers -match '(?im)^content-disposition:.*attachment') {
        Add-RedFlag 15 (
            "The server attempts to return a file attachment."
        )
    }

    $BinaryContentPattern = (
        '(?im)^content-type:.*(' +
        'application/octet-stream|' +
        'application/x-msdownload|' +
        'application/vnd\.android\.package-archive|' +
        'application/x-executable' +
        ')'
    )

    if ($Headers -match $BinaryContentPattern) {
        Add-RedFlag 30 (
            "The server reports an executable or binary download."
        )
    }

    if ($Headers -match '(?im)^set-cookie:.*(session|auth|token)') {
        Add-Information (
            "The server attempts to set an authentication or session cookie."
        )
    }
}


# ----------------------------------------------------------------------
# Page text checks
# ----------------------------------------------------------------------

function Test-PageContent {
    param(
        [string]$BodyPath
    )

    if (-not (Test-Path $BodyPath)) {
        return
    }

    if ((Get-Item $BodyPath).Length -eq 0) {
        return
    }

    try {
        $Body = Get-Content `
            -Path $BodyPath `
            -Raw `
            -ErrorAction Stop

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
        "last chance",
        "account suspended",
        "account has been suspended",
        "account locked",
        "within 24 hours",
        "within 48 hours",
        "verify immediately"
    )

    $CredentialTerms = @(
        "verify your password",
        "confirm your password",
        "enter your password",
        "verify your identity",
        "confirm your identity",
        "update your payment",
        "security verification",
        "login to verify",
        "log in to verify"
    )

    $PaymentTerms = @(
        "gift card",
        "wire transfer",
        "western union",
        "moneygram",
        "bitcoin",
        "cryptocurrency",
        "processing fee",
        "release fee",
        "advance fee"
    )

    $RewardTerms = @(
        "you have won",
        "you've won",
        "claim your prize",
        "selected as a winner",
        "unclaimed funds",
        "inheritance",
        "lottery winner"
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
        Add-RedFlag 15 (
            "Urgency or account-pressure language appears on the page."
        )
    }

    if ($CredentialsFound) {
        Add-RedFlag 20 (
            "The page contains password or identity-verification language."
        )
    }

    if ($PaymentFound) {
        Add-RedFlag 25 (
            "The page contains suspicious payment language."
        )
    }

    if ($RewardFound) {
        Add-RedFlag 18 (
            "The page contains unexpected prize or reward language."
        )
    }

    if (
        $Body -match
        '(?i)<input[^>]+type\s*=\s*["'']?(password|hidden)'
    ) {
        Add-RedFlag 12 (
            "The page contains password or hidden form fields."
        )
    }
}


# ----------------------------------------------------------------------
# Report and metadata functions
# ----------------------------------------------------------------------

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

function ConvertFrom-CurlMetadata {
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

function Add-CurlErrorMessage {
    param(
        [int]$ExitCode
    )

    switch ($ExitCode) {
        5 {
            Add-RedFlag 8 (
                "The proxy hostname could not be resolved."
            )
        }

        6 {
            Add-RedFlag 8 (
                "The website hostname could not be resolved."
            )
        }

        7 {
            Add-RedFlag 8 (
                "The connection could not be established. " +
                "Tor may not be running or the website may be unavailable."
            )
        }

        18 {
            Add-Information (
                "The server returned only part of the requested response."
            )
        }

        28 {
            Add-RedFlag 8 (
                "The connection timed out. The website may be unavailable " +
                "or the Tor route may be slow."
            )
        }

        35 {
            Add-RedFlag 15 (
                "A secure TLS connection could not be established."
            )
        }

        47 {
            Add-RedFlag 10 (
                "The website exceeded the allowed redirect limit."
            )
        }

        52 {
            Add-RedFlag 8 (
                "The server returned an empty response."
            )
        }

        56 {
            Add-RedFlag 8 (
                "The network connection was interrupted."
            )
        }

        60 {
            Add-RedFlag 25 (
                "The website's TLS certificate could not be verified."
            )
        }

        97 {
            Add-RedFlag 8 (
                "The SOCKS proxy connection failed."
            )
        }

        default {
            Add-RedFlag 8 (
                "The connection failed. curl exit code: $ExitCode"
            )
        }
    }
}


# ----------------------------------------------------------------------
# Main program
# ----------------------------------------------------------------------

try {
    Clear-Host

    Write-Host ("=" * 72)
    Write-Host "ScamCheck for Windows"
    Write-Host ("=" * 72)
    Write-Host "This utility checks a suspicious URL without opening a browser."
    Write-Host "Connections are routed through Tor Browser."
    Write-Host ""

    if (-not (Get-Command "curl.exe" -ErrorAction SilentlyContinue)) {
        Stop-ScamCheck (
            "curl.exe could not be found. Update Windows or install curl."
        )
    }

    if (-not $Url) {
        $Url = Read-Host "Paste the suspicious URL"
    }

    if ([string]::IsNullOrWhiteSpace($Url)) {
        Stop-ScamCheck "No URL was supplied."
    }

    $Url = ConvertTo-NormalizedUrl -InputUrl $Url

    try {
        $ParsedUri = [System.Uri]$Url
    }
    catch {
        Stop-ScamCheck "The supplied URL is not valid."
    }

    if ($ParsedUri.Scheme -notin @("http", "https")) {
        Stop-ScamCheck (
            "Only HTTP and HTTPS URLs are accepted."
        )
    }

    $OriginalHostname = Get-UrlHostname -InputUrl $Url

    if (-not $OriginalHostname) {
        Stop-ScamCheck (
            "The hostname could not be extracted from the URL."
        )
    }

    Write-Host "Checking Tor proxy at ${TorHost}:${TorPort}..."

    $TorClient = $null

    try {
        $TorClient = New-Object System.Net.Sockets.TcpClient

        $TorConnection = $TorClient.BeginConnect(
            $TorHost,
            $TorPort,
            $null,
            $null
        )

        $TorConnected = $TorConnection.AsyncWaitHandle.WaitOne(
            3000,
            $false
        )

        if (-not $TorConnected) {
            throw "Tor connection timed out."
        }

        $TorClient.EndConnect($TorConnection)
    }
    catch {
        Stop-ScamCheck (
            "Tor Browser is not available on ${TorHost}:${TorPort}. " +
            "Open Tor Browser, connect to Tor, and run ScamCheck again."
        )
    }
    finally {
        if ($null -ne $TorClient) {
            $TorClient.Close()
        }
    }

    Write-Host "Tor proxy detected." -ForegroundColor Green
    Write-Host ""

    Test-Hostname -Hostname $OriginalHostname

    if ($ParsedUri.Scheme -eq "http") {
        Add-RedFlag 10 (
            "The submitted URL uses HTTP instead of HTTPS."
        )
    }

    if ($ParsedUri.UserInfo) {
        Add-RedFlag 25 (
            "The URL contains user information before the hostname, " +
            "which may disguise the real destination."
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

    if ($Url.Length -gt 150) {
        Add-RedFlag 8 (
            "The complete URL is unusually long."
        )
    }

    $TempDirectory = Join-Path $env:TEMP (
        "ScamCheck-" + [guid]::NewGuid().ToString()
    )

    New-Item `
        -ItemType Directory `
        -Path $TempDirectory |
        Out-Null

    $HeaderPath = Join-Path $TempDirectory "headers.txt"
    $BodyPath = Join-Path $TempDirectory "body.txt"
    $MetadataPath = Join-Path $TempDirectory "metadata.txt"
    $ErrorPath = Join-Path $TempDirectory "curl-error.txt"

    Write-Host "Connecting through Tor without opening a browser..."
    Write-Host ""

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

        "--proxy", $TorProxy,

        "--location",
        "--max-redirs", $MaxRedirects,
        "--connect-timeout", $ConnectTimeoutSeconds,
        "--max-time", $MaxTimeSeconds,

        "--proto", "=http,https",
        "--proto-redir", "=http,https",

        "--range", "0-$($BodyLimitBytes - 1)",

        "--user-agent", "ScamCheck/1.0",
        "--header", "Accept: text/html,*/*;q=0.8",
        "--header", "Accept-Language:",
        "--header", "Referer:",

        "--dump-header", $HeaderPath,
        "--output", $BodyPath,
        "--write-out", $WriteFormat,

        $Url
    )

    $PreviousErrorActionPreference = $ErrorActionPreference
    $CurlExitCode = 0

    try {
        $ErrorActionPreference = "SilentlyContinue"

        & curl.exe @CurlArguments `
            1> $MetadataPath `
            2> $ErrorPath

        $CurlExitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $PreviousErrorActionPreference
    }

    if ($CurlExitCode -ne 0) {
        Add-CurlErrorMessage -ExitCode $CurlExitCode

        # Raw curl errors are intentionally not printed to the terminal.
        # They remain temporarily available in $ErrorPath for debugging.
    }

    $Metadata = ConvertFrom-CurlMetadata `
        -MetadataPath $MetadataPath

    $HttpCode = $Metadata["http_code"]
    $FinalUrl = $Metadata["url_effective"]
    $RemoteIp = $Metadata["remote_ip"]
    $RedirectCount = $Metadata["num_redirects"]
    $ContentType = $Metadata["content_type"]
    $SslResult = $Metadata["ssl_verify_result"]

    if (-not $RedirectCount) {
        $RedirectCount = "0"
    }

    if (
        $RemoteIp -and
        (Test-PrivateIpAddress -Address $RemoteIp)
    ) {
        Add-RedFlag 35 (
            "The hostname resolved to a private or local IP address: " +
            "$RemoteIp"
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
        Add-Information (
            "The server returned HTTP status $HttpCode."
        )
    }

    if (
        $RedirectCount -match '^\d+$' -and
        [int]$RedirectCount -gt 0
    ) {
        Add-Information (
            "The server followed $RedirectCount redirect(s)."
        )
    }

    Test-ResponseHeaders -HeaderPath $HeaderPath
    Test-PageContent -BodyPath $BodyPath

    if ($RiskScore -gt 100) {
        $RiskScore = 100
    }

    $Classification = Get-RiskClassification `
        -Score $RiskScore

    if ($FinalUrl) {
        $DisplayedFinalUrl = $FinalUrl
    }
    else {
        $DisplayedFinalUrl = "Unavailable"
    }

    if ($RemoteIp) {
        $DisplayedRemoteIp = $RemoteIp
    }
    else {
        $DisplayedRemoteIp = "Unavailable"
    }

    if ($HttpCode -and $HttpCode -ne "000") {
        $DisplayedHttpCode = $HttpCode
    }
    else {
        $DisplayedHttpCode = "Unavailable"
    }

    if ($ContentType) {
        $DisplayedContentType = $ContentType
    }
    else {
        $DisplayedContentType = "Unavailable"
    }

    Write-Host ""
    Write-Host ("=" * 72)
    Write-Host "SCAM-CHECK REPORT"
    Write-Host ("=" * 72)
    Write-Host "Submitted URL : $Url"
    Write-Host "Original host : $OriginalHostname"
    Write-Host "Final URL     : $DisplayedFinalUrl"
    Write-Host "Remote IP     : $DisplayedRemoteIp"
    Write-Host "HTTP status   : $DisplayedHttpCode"
    Write-Host "Content type  : $DisplayedContentType"
    Write-Host "Redirects     : $RedirectCount"
    Write-Host "Network route : Tor SOCKS proxy"
    Write-Host ""

    if ($RiskScore -ge 70) {
        Write-Host "Risk score    : $RiskScore/100" `
            -ForegroundColor Red

        Write-Host "Classification: $Classification" `
            -ForegroundColor Red
    }
    elseif ($RiskScore -ge 25) {
        Write-Host "Risk score    : $RiskScore/100" `
            -ForegroundColor Yellow

        Write-Host "Classification: $Classification" `
            -ForegroundColor Yellow
    }
    else {
        Write-Host "Risk score    : $RiskScore/100" `
            -ForegroundColor Green

        Write-Host "Classification: $Classification" `
            -ForegroundColor Green
    }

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
    Write-Host (
        "A low score does not prove that the site is safe."
    )

    Write-Host (
        "For important accounts, manually open the official application " +
        "or type the known website address yourself."
    )

    Write-Host ("=" * 72)
}
catch {
    Write-Host ""
    Write-Host "ScamCheck encountered an unexpected error." `
        -ForegroundColor Red

    Write-Host $_.Exception.Message
}
finally {
    if (
        $TempDirectory -and
        (Test-Path $TempDirectory)
    ) {
        Remove-Item `
            -Path $TempDirectory `
            -Recurse `
            -Force `
            -ErrorAction SilentlyContinue
    }

    Wait-ForScamCheckExit
}