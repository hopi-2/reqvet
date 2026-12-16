# reqvet

[![CI](https://github.com/hopi-2/reqvet/actions/workflows/ci.yml/badge.svg)](https://github.com/hopi-2/reqvet/actions)
[![PyPI version](https://img.shields.io/pypi/v/hopi-reqvet.svg)](https://pypi.org/project/hopi-reqvet/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)

A fast, zero-dependency requirements.txt auditor and linter designed to enforce clean, deterministic dependency trees in local development and CI/CD pipelines.

## Features
- Detects unpinned dependencies (`--require-pinned`)
- Flags conflicting duplicate specifications
- Warns on insecure `http://` package sources
- Warns on loose open-ended `>=` ranges without upper bounds
- Structured `--json` reporting for CI automation
- Zero third-party dependencies (Python 3.10+ standard library only)

## Installation

    pip install hopi-reqvet

Or install directly from GitHub:

    pip install git+https://github.com/hopi-2/reqvet.git

## Usage

    # Basic audit
    reqvet requirements.txt

    # Enforce strict pinning and output JSON for CI
    reqvet requirements.txt --require-pinned --json

The text report ends with a summary such as `Packages: 3, passed: 1, warnings: 1, errors: 3`.
Each normalized package name counts once. A package passes if it has no warnings or errors.
Finding totals include all messages, including malformed lines and index warnings.
Warnings alone still allow a successful exit. The JSON format is unchanged.

## Run Tests

    python -m unittest discover -s tests -v

## License
MIT
