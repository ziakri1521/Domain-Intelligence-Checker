# Domain Intelligence Checker

A Windows desktop application for bulk domain registration and hosting/network lookups.

**Current version:** 0.2.0  
**Status:** Early development / testing  
**Platform:** Windows 10/11  
**Interface:** Python Tkinter GUI

## Features

- Import domains from TXT or CSV files
- Normalize common URL inputs and remove duplicate domains
- Retrieve domain registration data through public RDAP
- Parse readable registrar names from RDAP entities
- Retrieve registration, expiration, and last-updated dates when published
- Retrieve domain status and nameservers
- Resolve DNS A and AAAA records
- Look up public IP network registration details
- Retrieve reverse DNS (PTR) where available
- Retry transient RDAP failures and HTTP 429/5xx responses
- Apply shared RDAP request throttling and exponential backoff
- Cache successful domain RDAP responses locally for seven days
- Retry failed domain registration lookups without repeating successful domain RDAP lookups
- Clear the current result list
- Export results to CSV and Excel

## Screenshots

Screenshots can be added here after the interface is finalized.

## Requirements

- Windows 10 or Windows 11
- Python 3.10 or newer
- Internet connection

## Installation

1. Download or clone this repository.
2. Open PowerShell or Command Prompt in the project directory.
3. Create a virtual environment:

   ```powershell
   py -m venv .venv
   ```

4. Activate it:

   ```powershell
   .venv\Scripts\Activate.ps1
   ```

   If PowerShell blocks activation, use Command Prompt:

   ```bat
   .venv\Scripts\activate.bat
   ```

5. Install dependencies:

   ```powershell
   python -m pip install -r requirements.txt
   ```

6. Start the application:

   ```powershell
   python app.py
   ```

## Input format

TXT files should contain one domain per line. CSV files may contain domains in one or more columns. Invalid values and header text are ignored during import.

A small example list is provided in `sample-domains.txt`.

## RDAP and lookup behavior

- The application uses `rdap.org` for domain and IP RDAP lookups.
- RDAP responses may omit registrar, registrant, or date fields.
- Registrar IDs and numeric handles are not treated as registrar company names.
- Public RDAP services can impose rate limits. The application spaces requests, retries selected temporary errors, and honors numeric `Retry-After` values within a bounded wait.
- Successful domain RDAP responses are cached locally in `rdap_cache.json` for seven days. The cache is created beside `app.py` and is excluded from version control.
- Retry Failed retries eligible failed domain RDAP lookups. Definitive HTTP 404 responses are not retried.
- IP network RDAP lookups use the shared throttle/retry logic but are not cached in this version.

## Important limitations

- RDAP is the structured registration-data protocol used by many registries; it does not guarantee that all WHOIS information is publicly available.
- Registrant details may be redacted or withheld.
- Hosting/network organization is inferred from the resolved public IP allocation. It does not prove the website's origin hosting provider.
- CDNs, reverse proxies, shared hosting, load balancers, and geo-routed DNS can hide the origin server.
- ASN information is only populated when it can be extracted from the returned RDAP data; a dedicated BGP/ASN source may be needed for more complete ASN coverage.
- Results are point-in-time observations and should be independently verified before operational decisions.
- The current implementation has had basic manual testing, but broader compatibility, rate-limit, and data-quality testing is still required.

## Privacy and responsible use

The application sends domain names and resolved public IP addresses to public RDAP services and DNS resolvers to perform lookups. Do not submit confidential internal hostnames or sensitive customer data unless you are authorized to disclose them to those services.

Please use public lookup services responsibly and respect their acceptable-use policies and rate limits.

## Development status

This is an early-stage project. Issues and contributions are welcome, but please report reproducible bugs with sample domains that do not contain confidential customer information.

## License

This project is licensed under the **GNU General Public License v3.0 only (GPL-3.0-only)**. See the [`LICENSE`](LICENSE) file for the complete license text.

You may use, study, modify, and redistribute this software under the terms of GPL-3.0. If you distribute the program or a modified version, you must comply with the license, including its applicable source-code and notice requirements. GPL-3.0 permits commercial use and the sale of copies; it does not prohibit someone from selling a compliant copy.

Contributions are welcome. By submitting a contribution, you agree that it may be distributed as part of this project under GPL-3.0. You retain the copyright to your own contributions.
