# SU-Spec

**SU-Spec (Source Untrusted - Spec)** is a static triage scanner that reviews a project’s code, files, dependencies, endpoints, and configuration for potentially suspicious indicators. It encourages skeptical review: findings are leads, not proof that a project is compromised or malicious, and a report with no findings is not a guarantee that the project is safe.

It can be used as part of a project security spec, saving agents time by providing a preliminary overview of the project's security-relevant surface in a single execution.

## Requirements

- Python 3.10 or newer
- No pip packages are required; the scanner uses Python's standard library.

## Run

From PowerShell:

```powershell
py -3 .\inspect_source.py
```

Or, if `python` is on `PATH`:

```powershell
python .\inspect_source.py
```

On Linux or macOS:

```sh
python3 ./inspect_source.py
```

The script prompts for the **absolute path** of the project to inspect. It then asks for a scan scope:

- **F — Focused** (default): skips common dependency and generated-output directories to reduce scan time and noise.
- **E — Extensive**: scans those directories too. This can take substantially longer, especially for projects with large dependency trees.

Android and iOS source directories are not excluded by either scope. Focused mode skips generated or bundled directories such as Android build output or iOS `Pods`, while still scanning project source, manifests, entitlements, and build configuration. IDE configuration such as `.vscode` files is also scanned.

### Scope and exclusions

Both scopes skip repository metadata, Python bytecode and test/lint caches, and the `security_report` directory.

Focused mode additionally skips common dependency, environment, and generated directories when present, including:

- Dependencies: `node_modules`, `vendor`, `Pods`, `Carthage`, `SourcePackages`
- Environments: `.venv`, `venv`, `env`, `.tox`
- Build and package output: `build`, `dist`, `target`, `bin`, `obj`, `out`, `coverage`
- Platform and framework output/caches: `.gradle`, `.cxx`, `.externalNativeBuild`, `.dart_tool`, `DerivedData`, `.build`, `.next`, `.nuxt`, `.svelte-kit`, `.angular`, `.turbo`, `.vite`, `.parcel-cache`
- Unity-generated directories (`Library`, `Temp`, `obj`) when the selected root looks like a Unity project
- Unreal-generated directories (`Binaries`, `Intermediate`, `Saved`, `DerivedDataCache`) when the selected root contains a `.uproject` file

Extensive mode includes these directories but continues to skip the always-excluded version-control and transient cache directories. In both scopes, the report lists the directories actually excluded. Exclusion matching is case-insensitive and based on directory names; use focused mode with care if your project uses one of these names for first-party source.

You can add directory names to exclude in either scope:

```powershell
python .\inspect_source.py --exclude generated --exclude local-data
```

Custom exclusions match directory names at any depth and are listed in scan coverage.
Use `--show-context` to display lower-confidence context indicators and their locations in the terminal report.
If the scanner itself is located inside the target project, its own source file is skipped by default to avoid matching its embedded detection rules. Add `--scan-scanner` to include it deliberately.

### Scan limits

These command-line options can be used to tune file and archive limits:

| Option | Default | Purpose |
| --- | ---: | --- |
| `--max-file-mb` | 20 | Maximum file size for content inspection |
| `--max-archive-entry-mb` | 10 | Maximum size of an inspected archive entry |
| `--max-archive-total-mb` | 100 | Maximum total archive data inspected |
| `--max-archive-entries` | 5000 | Maximum number of archive entries inspected |
| `--max-archive-depth` | 2 | Maximum nested archive depth |

For example:

```sh
python3 ./inspect_source.py --max-file-mb 40 --exclude generated
```

## Review and saving reports

After scanning, SU-Spec prints higher-priority indicators with their file locations. Lower-confidence matches—such as ordinary network APIs, telemetry names, and permissions—are summarized as **context, not alerts**. Use `--show-context` to print their details in the CLI. The saved text and JSON reports include context details regardless. Ordering is heuristic, not a severity rating.

At the end of the screen report:

- Press **Enter** to exit without saving.
- Press **S** to save, then enter an absolute path for the report directory. The directory is created if it does not already exist.

The selected directory receives:

- `report.json` — complete structured report
- `report.txt` — readable text report
- `extracted_urls.txt` — URLs found
- `extracted_ips.txt` — IPv4 addresses found
- `extracted_hosts.txt` — hostnames found

Reports may contain excerpts from project configuration or source files. Review them for sensitive information before sharing.

## What it checks

Among other indicators, the scanner checks for:

- Executable/binary candidates, signature-extension mismatches, archive-link anomalies, and higher-priority patterns related to persistence, credential access, security evasion, destructive actions, and remote execution
- URLs, IPv4 addresses, and hostnames, with locations where found
- URL or local-path dependency sources in manifests
- Literal telemetry SDK hints and mobile permissions/capabilities, reported as context
- Lower-confidence filename matches, common code APIs, duplicate hashes, and high-entropy files, reported as context rather than alerts
- ZIP and TAR archives, subject to the configured size, entry, and depth limits
- Scan coverage, including excluded directories, oversized files, skipped archive entries, and unsupported archive formats

Ordinary script files (such as `.py`, `.js`, and `.sh`) are scanned for content patterns but are not individually listed as suspicious merely because of their extension. Filename matches, telemetry hints, network destinations, dependency sources, archive inventory, and high-entropy/duplicate-file observations are separated into a lower-confidence context section.

## Important limitations

- This is a **static heuristic scanner**, not an antivirus product, sandbox, or security audit. A finding is a lead for review, not proof of malicious behavior; no findings do not prove a project is safe.
- The scanner does not execute or import project files, install dependencies, or make network requests on their behalf.
- Pattern and telemetry checks can produce false positives and miss dynamically constructed, encoded, generated, or otherwise unrecognized behavior. Telemetry keyword matching does not establish SDK use or analyze transitive dependencies.
- Endpoint extraction uses static patterns and a limited hostname suffix list; it cannot reliably identify every domain or dynamically assembled destination.
- Focused mode intentionally does not inspect the contents of its excluded directories. Extensive mode can be much slower and noisier.
- `.7z` and `.rar` archives are identified but not opened; standalone compressed streams are not recursively inspected. Coverage and archive limits are recorded in the report.

## Support

If you find this project useful and would like to show your appreciation, you can leave a tip on Ko-fi:

[Buy me a coffee](https://ko-fi.com/igniotech)