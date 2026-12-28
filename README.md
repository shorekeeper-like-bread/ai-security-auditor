# AI Security Auditor

Scans source code for security flaws with static analysis, explains each finding, and proposes a patch you can review, apply and undo. Works without any AI model; a local Ollama model or an online provider can add explanations.

## What it does

- Quick, standard and deep audits, with a grade for the project.
- Template-based patches with undo.
- Source code stays on your machine unless you choose an online AI provider and confirm it.

## Install and run (Windows)

1. Install 64-bit Python 3.12, 3.13 or 3.14.
2. Double-click `setup.bat` once. It creates the environment and downloads the libraries.
3. Double-click `run.bat`. The browser opens the local page by itself.

The interface and the step-by-step guide are in Vietnamese: [HUONG_DAN_NHANH.md](HUONG_DAN_NHANH.md).

## Responsible use

Only scan code you own or have permission to test. `sample_vulnerable_app` is vulnerable on purpose and its secrets are fake: never deploy it.

## License

[Apache License 2.0](LICENSE).
