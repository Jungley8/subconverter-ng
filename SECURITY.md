# Security Policy

The subconverter-ng team takes security issues seriously.

## Supported Versions

Only the latest release on the `main` branch receives security updates.

| Version | Supported          |
| ------- | ------------------ |
| main    | :white_check_mark: |
| < 0.9.0 | :x:                |

## Verifying Releases

Release checksums are signed with cosign keyless; the checksum file covers the release archives and their SBOMs. Container images are signed and include SBOM and provenance attestations. See [Verifying release assets](https://sub.jungley.net/en/quickstart/) for the verification commands.

## Reporting a Vulnerability

Do not report security vulnerabilities through public GitHub issues.
Report security vulnerabilities privately via GitHub Security Advisories or email the maintainer.
Send details to `yejing@live.cn`.

Include the following information in your report:
- A description of the vulnerability.
- Steps to reproduce the issue.
- Potential impact and affected configurations.
- Any proposed fix or workaround.

You will receive an initial response within 48 hours.
We will coordinate a patch and disclosure timeline before public release.
