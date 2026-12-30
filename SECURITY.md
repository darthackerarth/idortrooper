# Security

Report issues privately via [GitHub security advisories](https://github.com/darthackerarth/idortrooper/security/advisories/new).
Include the version, affected component and minimal synthetic test evidence.
Remove real hostnames, credentials and customer information before sharing.

IDORTrooper evaluates local observations. Keep test credentials in the
application test environment. Store input files in the project's private CI
workspace and export only the JSON needed for assertions. Use aliases that
are safe to share in reports. Review the raw inputs independently before
attaching them to issues or build artifacts.

See [the workflow](.github/workflows/ci.yml) for dependency and test checks.
