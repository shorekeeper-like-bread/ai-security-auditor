# AI Security Auditor

[![CI](https://github.com/shorekeeper-like-bread/ai-security-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/shorekeeper-like-bread/ai-security-auditor/actions/workflows/ci.yml)

Scans source code for security flaws with static analysis, explains each finding, and proposes a patch you can review, apply and undo. Works without any AI model; a local Ollama model or an online provider can add explanations.

![An SQL injection traced from the request parameter to the database call](docs/anh/4-duong-di-du-lieu.png)

<details><summary>The proposed patch, side by side</summary>

![The query becomes a fixed string with a bound parameter](docs/anh/5-ban-va.png)

</details>

*The interface is in Vietnamese. The pictures show the sample project that comes with the tool.*

## What it does

- Quick, standard and deep audits, with a grade for the project.
- Template-based patches with undo.
- Follows data from the request to the dangerous call, and lists findings that a safeguard already covers as false alarms.
- Python, JavaScript and TypeScript in most depth; Java, PHP and C# with fewer checks.
- Source code stays on your machine unless you choose an online AI provider and confirm it.

## Measured results (December 2026, one laptop)

| Test | Result |
|---|---|
| 24 labelled cases, no AI | 22 of 24 labelled correctly, no real flaw hidden |
| Patched apps run for real (Java Servlet, Spring 5.3, ASP.NET Core, Express with Sequelize) | 4 of 4 passed after patching |
| 1,000 files, 217,000 lines | 33 to 44 seconds |
| OWASP Juice Shop, 899 files | 36 findings verified, 14 to review, 8 marked as false alarms |

I wrote the 24 cases myself, so expect a lower rate on real code. Juice Shop was not checked against its full list of known flaws, so that row is not a detection rate.

The local AI model labelled 6 of 8 built-in check cases correctly. The tool asks for 7, so it lets this model write explanations but not change a verdict.

## Install and run (Windows)

1. Install 64-bit Python 3.12, 3.13 or 3.14.
2. Double-click `setup.bat` once. It creates the environment and downloads the libraries.
3. Double-click `run.bat`. The browser opens the local page by itself.

Step-by-step guide: [QUICK_START.md](QUICK_START.md). The interface is in Vietnamese, and the guide explains each label in English.

## Tests

```
%USERPROFILE%\.aisec\venv\Scripts\python -X utf8 tests\run_all.py
```

Tests that need Tomcat, Spring, Semgrep or similar are skipped when those are not installed, which is the case in CI.

## Responsible use

Only scan code you own or have permission to test. `sample_vulnerable_app` is vulnerable on purpose and its secrets are fake: never deploy it.

## License

[Apache License 2.0](LICENSE).
