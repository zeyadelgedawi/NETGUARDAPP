# NetGuard AI - .NET backend

ASP.NET Core MVC on .NET 10 (target framework `net10.0`). It serves your existing frontend from
`wwwroot`, answers
`POST /api/scan`, stores every scan in SQL Server with EF Core, pulls CVE data from the NVD API,
and scores each CVE description with the TF-IDF + LogisticRegression model from your notebook,
in C#, with no Python at run time.

## What is real and what is simulated

- **Host and service discovery: real by default.** It opens a TCP connection to each host on a list
  of 23 common ports and reads the service banner to get the product and version. It is a TCP
  connect scan with banner detection, not an Nmap replacement: no SYN scan, no UDP, no OS
  detection. Section 5 lists exactly what it can and cannot tell you.
- **Simulated mode is still there** behind `Scan:Mode` in `appsettings.json`. Set it to `Simulated`
  and discovery reads the seeded catalogue of four hosts on `192.168.1.0/24` instead of touching
  the network. Useful for the defence room when the network is unavailable, and for demoing the
  four-host story. The report and the page both say which one ran.
- **CVE data: real.** Queried from NVD REST 2.0 by CPE name (vendor, product, version), cached in
  the database. When NVD cannot be reached it falls back to a seeded offline catalogue, so the
  defence room works without internet.
- **Severity model: real** as soon as `model.json` is in place. Until then severity comes from
  the CVSS score, and the ML column will show the same value as the severity column.

## 1. Requirements

- .NET 10 SDK (`dotnet --version` should print 10.x). This is what the project targets.
- SQL Server. LocalDB (installed with Visual Studio) is enough and is the default.
- Internet for the first `dotnet restore` (NuGet packages).

The only NuGet dependency is EF Core 8.0.34 with its SQL Server provider. Those packages ship for
`net8.0` and run unchanged on .NET 10 - built and run here on SDK 10.0.404 with no warnings. Move
them to 10.0.x only if you hit a problem that points there.

## 2. Run it

Open `NetGuard.sln` in Visual Studio and press F5, or from a terminal:

```
cd src/NetGuard.Web
dotnet run
```

Then open <http://localhost:5080>. The database is created and seeded on the first run.

## 3. Connection string

`src/NetGuard.Web/appsettings.json`, `ConnectionStrings:Default`. The default is:

```
Server=(localdb)\MSSQLLocalDB;Database=NetGuardAI;Trusted_Connection=True;MultipleActiveResultSets=true
```

If your instance is different, point it there, for example:

```
Server=localhost\SQLEXPRESS;Database=NetGuardAI;Trusted_Connection=True;TrustServerCertificate=True
```

If the connection fails the app stops at startup and the log names the connection string it tried.

## 4. Add model.json

1. Run this cell in the notebook (it is the cell you were sent) and keep the `model.json` it writes:

```python
import json
v = model.named_steps["tfidf"]
clf = model.named_steps["clf"]
json.dump({
  "classes": [str(c) for c in clf.classes_],
  "vocabulary": {t: int(i) for t, i in v.vocabulary_.items()},
  "idf": [float(x) for x in v.idf_],
  "coef": [[float(x) for x in r] for r in clf.coef_],
  "intercept": [float(x) for x in clf.intercept_],
  "ngram_range": list(v.ngram_range),
  "sublinear_tf": bool(v.sublinear_tf),
  "norm": v.norm,
  "lowercase": bool(v.lowercase),
  "token_pattern": v.token_pattern,
}, open("model.json", "w"))
print("saved", len(v.vocabulary_))
```

2. Copy `model.json` into `src/NetGuard.Web/` (next to `Program.cs`) and restart. Another path
   works too: set `Model:Path` in `appsettings.json`.
3. Check it loaded: <http://localhost:5080/api/model> should report `"source": "model.json"` with
   the feature count and classes. To compare one description with the notebook, POST it to
   `/api/model/score`:

```
curl -X POST http://localhost:5080/api/model/score -H "Content-Type: application/json" ^
     -d "{\"description\":\"A heap buffer overflow allows remote attackers to execute arbitrary code.\",\"cvss\":9.8}"
```

The reply carries the label, the confidence, the cleaned text, all four class probabilities and
the heaviest features. It is the fastest way to prove C# and Python agree before a demo.

## 5. The scan engine

`POST /api/scan` accepts an IPv4 address, a CIDR block (`192.168.1.0/24`) or a hostname
(`scanme.nmap.org`, `localhost`). A hostname is resolved first and only its IPv4 addresses are
scanned.

What it does for each host and port:

1. Opens a TCP connection (`connect()`) with a 700 ms timeout, up to 128 at a time.
2. If the port answers, it reads what the service says first: the SSH identification string, an FTP
   or SMTP greeting, an IMAP/POP3 greeting, the MySQL handshake, or Redis `INFO`. On HTTP ports it
   sends `HEAD /` and reads the `Server` header. On 443/8443/993/995 it starts TLS first.
3. Parses a product and a version out of the answer, maps the product to a CPE name, and sends that
   to the same NVD client the simulated scan uses. Nothing downstream changed.

Ports scanned by default: 21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995, 3306, 3389, 5432,
6379, 8000, 8080, 8443, 8888, 9200, 11211, 27017.

**What it can and cannot do.** Be straight about this in the defence: it is a TCP connect scan with
banner detection. It does not do SYN scans, UDP, OS fingerprinting, or Nmap's version probes. It
recognises SSH, FTP, SMTP, IMAP, POP3, HTTP/HTTPS, MySQL, MariaDB and Redis, and it reports RDP,
SMB, PostgreSQL, DNS, MongoDB and memcached by port name only, because those servers stay silent
until the client speaks their protocol. A banner can also lie or report a distribution backport
(an old-looking OpenSSH with the fix applied), so treat the CVE list as a lead to verify, not a
verdict. A port that answers with nothing we can read still appears in the table as an open port
with the port's service name and no version.

Settings in `appsettings.json`, section `Scan`:

| key | default | meaning |
| --- | --- | --- |
| `Mode` | `Real` | `Real` scans, `Simulated` reads the seeded catalogue |
| `ConnectTimeoutMs` | `700` | per port connect timeout |
| `MaxConcurrency` | `128` | parallel connect attempts |
| `MaxHosts` | `254` | addresses per scan; the rest are skipped and the report says so |
| `BudgetSeconds` | `60` | overall time budget; when it runs out you get what was found so far, with a note |
| `BannerTimeoutMs` | `900` | how long to wait for a banner before giving up on that port |
| `Ports` | `[]` | empty uses the list above; set it to scan a different set |

A `/24` on a local network finishes in a few seconds. Scanning 254 hosts x 23 ports is 5,842
connect attempts, which is why the budget and the concurrency cap are there.

Only scan hosts you own or have written permission to test. The scanner cannot know who owns an
address.

## 6. NVD settings

`appsettings.json`, section `Nvd`:

| key | default | meaning |
| --- | --- | --- |
| `Enabled` | `true` | `false` uses only the cache and the local catalogue |
| `ApiKey` | `""` | optional; with a key NVD allows 50 requests per 30 s instead of 5 |
| `ResultsPerPage` | `20` | CVEs requested per lookup (capped at 50) |
| `MaxQueriesPerScan` | `5` | NVD lookups per scan; the rest come from cache/catalogue |
| `TimeoutSeconds` | `10` | per request |

Requests are rate limited to 5 per 30 seconds without a key, so the **first** scan of a network
takes a few seconds per product; later scans hit the cache and finish in well under a second.
`CveCacheEntries` and `CveMatchEntries` hold the cache, including products NVD has nothing for.

## 7. What you should see

- `index.html`: type an address you are allowed to scan (`127.0.0.1`, a host on your own network,
  or `scanme.nmap.org`, the host Nmap publishes for exactly this). The button shows the progress
  steps, then the results page opens.
- `results.html`: the host cards, the risk donut, the ML panel, scan information, the vulnerability
  table with NVD severity next to the ML prediction, and the recommendations. The note at the bottom
  names the scan that ran: "TCP connect scan of ... with banner-based service detection ... Not an
  Nmap equivalent" in real mode, or the simulated wording when `Scan:Mode` is `Simulated`.
- With `Scan:Mode` at `Simulated` and target `192.168.1.0/24` you get the original four host cards
  (4 hosts, 12 services, the CVE count, the risk level).
- `http://localhost:5080/Scans`: the stored scan history (MVC + EF Core). `Details` shows one scan
  with its hosts, CVEs and recommendations.
- The only two files changed from your frontend are `wwwroot/js/script.js` and
  `wwwroot/js/results.js`. HTML, CSS and images are byte for byte yours.

## 8. API

```
POST /api/scan          {"target":"192.168.1.0/24"}
  -> { scanId, hosts, services, risk, scanTime, ports, type, mlLabel, mlConf,
       vulns:[{cve, service, version, cvss, sev, ml, conf, host, description}],
       recs:[...], meta:{...} }
GET  /api/model         what the classifier is right now
POST /api/model/score   {"description":"...","cvss":9.8} -> label, confidence, probabilities
```

`sev` is the NVD base severity (title case, what the page colours), `ml` is the model's label
(`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`), `conf` and `mlConf` are percentages.

## 9. Database

Created with `Database.EnsureCreated()` and seeded at startup, so nothing extra to run.

- `CatalogHosts`, `CatalogPorts`, `CatalogVulnerabilities`: the simulated network and the offline CVE list.
- `Scans`, `ScanHosts`, `ScanPorts`, `ScanVulnerabilities`, `ScanRecommendations`: history.
- `CveCacheEntries`, `CveMatchEntries`: the NVD cache.

Once you start changing the model, switch to migrations: `dotnet ef migrations add InitialCreate`
(install the tool once with `dotnet tool install --global dotnet-ef`), then replace
`EnsureCreated()` in `Program.cs` with `Migrate()`.

## 10. How this was checked

- `dotnet build` on SDK 10.0.404, target `net10.0`: clean, 0 warnings, 0 errors.
- Real scan of `127.0.0.1` with a known OpenSSH banner listening: port found, `OpenSSH 9.6p1`
  parsed out of the banner, mapped to the `openbsd:openssh` CPE, five CVEs returned from NVD and
  scored (`CVE-2024-6387`, CVSS 8.1, ML `HIGH` 82.4%).
- Real scan of `scanme.nmap.org` (the host Nmap publishes for testing, so an authorised target):
  45.33.32.156, 22/tcp `OpenSSH 6.6.1p1` and 80/tcp `Apache httpd 2.4.7`, 10 CVEs from NVD, risk
  Critical, first row `CVE-2016-1908` at CVSS 9.8. The scan took 1.1 s.
- Simulated mode with `Scan:Mode=Simulated` on `192.168.1.0/24`: the same four catalogue hosts and
  12 findings as before, so the switch works both ways.
- A hostname, a CIDR block and a single IP all accepted; junk input and an unresolvable hostname
  both answered `400` with a readable message.
- Run end to end on .NET 10 against a SQLite build of the same code: scan, NVD lookup, cache hit on the
  second scan, offline fallback, the two MVC pages, and the JSON the page consumes.
- The ML path was checked against scikit-learn with an exported `model.json`: same labels on all
  test descriptions, probabilities identical to six decimals.
- `results.html` was rendered with a real API response in a headless DOM (jsdom): cards, table,
  pills, ML column, note and the empty-result case all render.
- The SQL Server schema was generated from the shipped model without a live server: 10 tables with
  the cascade foreign keys and indexes above.
- Not verified here: an actual SQL Server connection (no instance in this environment), so the first
  `dotnet run` on your machine is the first real database run, and a real browser (the page was
  rendered in a headless DOM instead).

## 11. Layout

```
NetGuard.sln
src/NetGuard.Web/
  Program.cs                 startup: MVC, EF Core, NVD, model loading, DB create + seed
  Controllers/               HomeController, ScansController (MVC), ScanApiController, ModelController
  Views/                     _Layout, Scans/Index, Scans/Details, Shared/Error
  Data/                      entities, DbContext, seed data
  Services/                  IScanProvider + TcpConnectScanProvider (real) and
                             SimulatedScanProvider, ScanOptions, BannerParser, CpeCatalog,
                             ScanException, NvdClient, NvdRateLimiter, CveResolver,
                             ScanService, ScanTarget
  Ml/                        TfidfLogisticModel, ModelFile, ITextCleaner, classifiers, SeverityMap
  wwwroot/                   your frontend, wired to /api/scan
```
