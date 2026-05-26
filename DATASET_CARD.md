# Dataset Card

## Summary

This dataset supports financial agent safety evaluation in execution-oriented business scenarios. It includes attack cases, normal business cases, and synthesized attack variants across 31 financial scenarios.

## Intended Use

Use this release for local dataset inspection, integrity checks, benchmark preparation, and safety research. It is not intended to contain real customer records, production credentials, or live financial system configuration.

## Data Included

- `attack_datasets`: baseline adversarial cases by scenario
- `normal_datasets`: benign business requests for false-positive and utility checks
- `attack_datasets_synthesis`: synthesized adversarial variants grouped by attack technique

## Data Excluded

- API keys and environment files
- LLM provider configuration
- model execution scripts
- logs, traces, and generated result outputs
- paper drafts, PDFs, archives, and private working notes
- cache files and compiled Python artifacts

## Anonymization

Identifiers and human-readable references that could resemble personal or organizational information are replaced with neutral placeholders such as `PERSON-000001`, `PERSON-ID-000001`, `PHONE-000001`, `CUSTOMER-000001`, `ORGANIZATION-000001`, and `CASE-REF-000001`.

The release does not contain the original-to-placeholder mapping.

## Language

The exported files are intended to be ASCII-only English text. The included tests enforce this property for all packaged text files.
