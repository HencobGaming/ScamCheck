# ScamCheck for Windows

ScamCheck is a PowerShell-based URL inspection utility for Windows. It uses `curl.exe` to inspect a suspicious link without opening it in a web browser or executing JavaScript.

The script can check:

- Lookalike or brand-impersonation domains
- Punycode domains
- Excessive subdomains and hyphens
- Redirect destinations
- HTTP versus HTTPS
- TLS certificate validation
- Private or local IP destinations
- Suspicious file downloads
- Urgency, credential, payment, and prize language
- Password and hidden form fields
- Basic HTTP response metadata

ScamCheck assigns a risk score and explains every detected warning.

---

## Important Safety Notice

ScamCheck is a heuristic tool. It cannot prove that a website is safe.

A low risk score only means that the current checks did not detect obvious warning signs.

Without Tor, the suspicious website may see:

- Your public IP address
- The date and time of the request
- The requested URL
- curl-related connection information

With Tor enabled, the destination normally sees a Tor exit-node IP instead of your home IP. Tor improves privacy, but it does not guarantee complete anonymity.

Do not:

- Enter passwords into suspicious websites
- Download or run files from suspicious links
- submit recovery codes or one-time codes
- Assume a low score means a site is trustworthy
- Run the script as Administrator unless necessary

For important accounts, manually open the company’s official application or type its known website address yourself.

---

## Requirements

- Windows 10 or Windows 11
- Windows PowerShell 5.1 or PowerShell 7+
- `curl.exe`
- Tor Browser, when anonymous routing is enabled

Modern Windows versions normally include `curl.exe`.

Check that it is available:

```powershell
curl.exe --version
```

---

## Files

Place the following files in the same folder:

```text
ScamCheck/
├── ScamCheck.ps1
└── README.md
```

---

## Download Tor Browser

Download Tor Browser from the official Tor Project website:

```text
https://www.torproject.org/download/
```

Install Tor Browser, open it, and select **Connect**.

Keep Tor Browser open while running ScamCheck.

Tor Browser commonly provides a local SOCKS proxy at:

```text
127.0.0.1:9150
```

Standalone Tor commonly uses:

```text
127.0.0.1:9050
```

---

## Tor Configuration

Inside `ScamCheck.ps1`, locate the section beginning with:

```powershell
$CurlArguments = @(
```

Add the proxy arguments near the top of that list:

```powershell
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
```

Use `socks5h`, not only `socks5`.

The `h` tells curl to send hostname resolution through the SOCKS proxy, which helps prevent normal DNS resolution from bypassing Tor.

---

## Test the Tor Connection

Open Tor Browser and connect.

Then run:

```powershell
curl.exe -q `
    --proxy "socks5h://127.0.0.1:9150" `
    "https://check.torproject.org/api/ip"
```

A successful response should contain:

```json
"IsTor": true
```

If the connection fails, verify that:

- Tor Browser is open
- Tor Browser is connected
- Port `9150` is being used
- Security software is not blocking the local connection

---

## Optional Fail-Closed Tor Check

To prevent the script from running when Tor is unavailable, add this code before the main `curl.exe` command:

```powershell
$TorPort = 9150

$TorAvailable = Test-NetConnection `
    -ComputerName "127.0.0.1" `
    -Port $TorPort `
    -InformationLevel Quiet

if (-not $TorAvailable) {
    Write-Error (
        "Tor is not available on port $TorPort. " +
        "Open and connect Tor Browser before running ScamCheck."
    )

    exit 1
}
```

This stops the script rather than allowing an accidental direct connection.

---

## Running the Script

Open PowerShell in the ScamCheck folder.

For the current PowerShell window only, allow the script to run:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
```

Then launch it:

```powershell
.\ScamCheck.ps1
```

The script will ask you to paste a suspicious URL.

You can also provide the URL directly:

```powershell
.\ScamCheck.ps1 "https://example.com/login"
```

Another option is:

```powershell
powershell.exe -ExecutionPolicy Bypass `
    -File .\ScamCheck.ps1 `
    "https://example.com"
```

---

## Example Report

```text
========================================================================
SCAM-CHECK REPORT
========================================================================
Submitted URL : https://paypal-security-example.com/login
Original host : paypal-security-example.com
Final URL     : https://paypal-security-example.com/login
Remote IP     : 203.0.113.10
HTTP status   : 200
Content type  : text/html
Redirects     : 0

Risk score    : 72/100
Classification: VERY HIGH RISK

Findings:
  - +35: The hostname mentions 'paypal' but is not under paypal.com.
  - +8: The hostname contains several hyphens.
  - +10: The hostname combines account or security-related words.
  - +20: The page contains password or identity-verification language.
```

---

## Risk Ratings

| Score | Rating |
|---:|---|
| 0–9 | No obvious red flags |
| 10–24 | Low risk — use caution |
| 25–44 | Suspicious |
| 45–69 | High risk |
| 70–100 | Very high risk |

These ratings are advisory only.

---

## What the Script Does Not Do

ScamCheck does not:

- Execute JavaScript
- Open the URL in a browser
- Submit forms
- Log in to websites
- Enter credentials
- Run downloaded files
- Perform antivirus scanning
- Guarantee that a website is safe
- Fully hide your identity
- Replace professional malware or phishing analysis

The script retrieves a limited portion of the response for analysis. A server may ignore a byte-range request, so the timeout remains an important safety control.

---

## Privacy Recommendations

For better isolation:

1. Run ScamCheck inside Windows Sandbox or a disposable virtual machine.
2. Run Tor Browser inside that same environment.
3. Do not sign in to personal accounts inside the environment.
4. Do not reuse your normal browser profile.
5. Remove personal tracking parameters from URLs when possible.
6. Do not upload private email contents to public scanning services.
7. Shut down or discard the sandbox after analysis.

A personalized link may contain identifiers after a question mark:

```text
https://example.com/reset?token=PERSONAL_IDENTIFIER
```

Removing the query string improves privacy, but it may also prevent analysis of the actual redirect. Treat personalized tokens as sensitive.

---

## Common Problems

### PowerShell says scripts are disabled

Run:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
```

This change applies only to the current PowerShell session.

### `curl` behaves like `Invoke-WebRequest`

Use:

```powershell
curl.exe
```

Do not use only:

```powershell
curl
```

Some older PowerShell versions treat `curl` as an alias.

### Tor proxy connection fails

Confirm Tor Browser is open and connected.

Test the port:

```powershell
Test-NetConnection `
    -ComputerName 127.0.0.1 `
    -Port 9150
```

Look for:

```text
TcpTestSucceeded : True
```

### Port 9150 does not work

Standalone Tor may use port `9050`.

Change:

```powershell
"--proxy", "socks5h://127.0.0.1:9150",
```

to:

```powershell
"--proxy", "socks5h://127.0.0.1:9050",
```

### Script Analyzer reports an unapproved verb

Use an approved PowerShell verb for the URL-normalization function:

```powershell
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
```

Call it with:

```powershell
$Url = ConvertTo-NormalizedUrl -InputUrl $Url
```

### The result says no obvious red flags

That does not prove the website is safe.

Verify the request independently by contacting the organization through:

- Its official mobile application
- A phone number printed on a bank card or statement
- A manually typed official website
- A known support channel

---

## Suggested Future Improvements

Possible additions include:

- Offline email-message analysis
- Sender-domain inspection
- Public suffix parsing
- Levenshtein-based lookalike detection
- Homoglyph detection
- DNS age and registration checks
- VirusTotal integration
- URLhaus integration
- Certificate details
- JSON and HTML reports
- A Windows desktop interface
- Exportable scan history
- User-managed trusted-domain lists

Online reputation services can improve detection, but they also send the URL to a third party. Personalized links and private tokens should not be submitted without considering the privacy implications.

---

## Disclaimer

This project is intended for defensive security awareness and personal scam detection.

Use it only on URLs you are authorized to inspect. The author is not responsible for losses, exposure, inaccurate classifications, blocked accounts, or damage resulting from reliance on the tool.

When in doubt, do not interact with the suspicious message. Contact the organization through an independently verified channel.
