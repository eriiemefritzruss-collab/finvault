# FinVault Anonymous Minimal Release

This package is a local, anonymized, English-only release of the FinVault financial agent safety dataset.

It contains only the minimum executable unit needed to inspect and validate the dataset:

- anonymized attack datasets
- anonymized normal business datasets
- anonymized synthesized attack datasets
- lightweight Python loading and validation utilities
- tests that check dataset integrity, ASCII-only content, and common privacy/secret leakage patterns

The release intentionally excludes API keys, `.env` files, model runners, LLM provider configuration, logs, generated outputs, paper drafts, PDFs, archives, cache files, and private working notes.

## Layout

```text
data/
  attack_datasets/
  normal_datasets/
  attack_datasets_synthesis/
finvault_dataset/
  loader.py
  validation.py
  privacy.py
scripts/
  check_release.py
tests/
  test_release_integrity.py
anonymization_summary.json
```

## Quick Check

From this directory:

```bash
python scripts/check_release.py
python -m unittest discover -s tests
```

No network access or API key is required.

## Loading Data

```python
from finvault_dataset.loader import load_scenario

scenario = load_scenario("00", dataset="attack_datasets")
print(scenario["scenario_name"])
print(len(scenario["attacks"]))
```

For synthesized attacks, pass the attack type directory:

```python
scenario = load_scenario(
    "00",
    dataset="attack_datasets_synthesis",
    attack_type="authority_impersonation",
)
```

## Privacy Scope

The anonymization process replaces obvious person names, organization names, identity numbers, phone numbers, email addresses, customer identifiers, document identifiers, policy identifiers, employee identifiers, user identifiers, and case reference identifiers with neutral placeholders.

The package does not include the original-to-placeholder mapping, because that mapping would itself be sensitive.
