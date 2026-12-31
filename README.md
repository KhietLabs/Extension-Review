# KhietLabs Extension Review · v1.0.0

**Zero-upload Manifest V3 browser extension permission-drift & supply-chain audit studio for IT, SOC, and MSP teams.**

- **Live Zero-Upload Web Studio:** https://khietlabs.github.io/extensionreview/
- **Pro License ($79 / engineer, lifetime v1.x offline Ed25519 key):** https://khietlabs.gumroad.com/l/extension-review
- **Publisher:** KhietLabs (`khietlabs@gmail.com`)

## Why Extension Review Exists

Most endpoint tools dump static lists of installed Chrome and Edge extensions — creating alert fatigue while missing **silent permission escalations** when a benign extension auto-updates from `storage + activeTab` (`Score 7 · LOW`) to `cookies + scripting + <all_urls>` (`Score 92 · CRITICAL`), or mutates its `manifest.json` hash without bumping its version (`SAME_VERSION_HASH_CHANGED`).

**KhietLabs Extension Review** compares **Period A vs. Period B** snapshots 100% locally across:
1. **`osquery`** (`chrome_extensions` joined with preferences state & SHA-256 `manifest_hash`)
2. **`NinjaOne`** Custom Fields (`ER1.` base64url JSON & CSV exports)
3. **`Microsoft Intune`** Proactive Remediations (`DeviceRunStatesByProactiveRemediation` CSV exports, including `OVERFLOW` > 2,048 UTF-16 character detection)

### Key Capabilities
- **42-API `ER-MV3-1` Risk Scoring & Combination Bonuses:** Quantifies required vs. optional permission ceilings (`cookies + <all_urls>`, `scripting + <all_urls>`, `debugger`, `nativeMessaging`, `proxy`, `downloads.open`).
- **Host Wildcard Containment Algebra:** Distinguishes true host scope expansion (`https://*.example.com/*` -> `*://*/*` or `<all_urls>`) from harmless subset narrowing.
- **`SCOPE_GAP` (`DATA` Lane) Telemetry Guard:** Never mistakes an Intune output truncation or failed NinjaOne device run for an "uninstalled" extension — locks those tickets to `NEEDS_DATA`.
- **Four-Eyes Approval Register:** Enforces `Owner ≠ Reviewer`, UTC due/expiry dates, formula-injection-hardened (`TEXT `) UTF-8-BOM CSV exports, and standalone printable HTML audit tickets.
- **Zero Telemetry:** Zero network calls, zero third-party Python dependencies, and browser Web Crypto (`SubtleCrypto`) Ed25519 offline license verification.

## Quick Start (Python 3.11+ CLI)

```bash
# Run deterministic 3-source SOC/MSP benchmark (19 tickets across osquery, NinjaOne, Intune)
python src/extreview.py --demo

# Compare two real Period A & Period B snapshots and export formula-safe CSV + JSON
python src/extreview.py \
  --source osquery \
  --period-a samples/01-osquery-A.json \
  --period-b samples/01-osquery-B.json \
  --tenant acme-corp \
  --csv out/acme-extension-register.csv \
  --json out/acme-extension-audit.json

# Run unit tests (19/19 checks)
python -m unittest discover -s tests -v
```

## License

MIT License for the core CLI & collector contracts; Pro Web Studio multi-device batch export unlocked via offline Ed25519 `grant.json` (`$79` on Gumroad).
