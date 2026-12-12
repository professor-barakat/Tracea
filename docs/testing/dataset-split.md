# Dataset split (SOC-02)

- Unit of split: **incident** (one APT29 day or one atomic dataset), never single events, so related events cannot leak between splits (§19.2).
- Atomic incidents are grouped by ATT&CK category, sorted by dataset id, and assigned in the repeating pattern train, train, train, validation, test. Every category appears in every split where it has 5+ incidents.
- APT29 day 1: **train** (development and demo scenario). APT29 day 2: **test** (held out).
- Counts: train 64, validation 18, test 17 (see `datasets/splits/manifest.json`).
- The **test split is frozen** until week 8 (SOC-21, AI-17). Checksums are in the manifest; CI runs `datasets/scripts/check_test_freeze.py`.
- Who uses what: rule tuning (SOC-17) and AI prompt work (AI-10, AI-16) use train and validation only. Held-out evaluation (SOC-21, AI-17) is the only place the test split is read.
