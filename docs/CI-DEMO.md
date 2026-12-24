# Demo: the pipeline blocks a critical vulnerability

To prove the pipeline really blocks, a pull request added `pyyaml==5.3.1`, which has a known critical vulnerability (CVE-2020-14343, arbitrary code execution). On that branch only, both scans ran in parallel so that each one could be seen failing. Both jobs failed and the pull request was closed without merging: [pull request #1](https://github.com/omiiima/ransomware-monitor/pull/1).

On `main`, the jobs stay chained with `needs` (tests, then pip-audit, then the image scan): see "CI pipeline" in the [README](../README.md#ci-pipeline).

## Trivy

Trivy finds CVE-2020-14343 with severity CRITICAL and stops the job with exit code 1:

![Trivy blocking the pipeline](ci-blocked-trivy.png)

## pip-audit

pip-audit finds the same vulnerability under its PyPI identifier, PYSEC-2021-142:

![pip-audit blocking the pipeline](ci-blocked-pip-audit.png)
