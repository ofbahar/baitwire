# Target configuration lives in the team's repository

A target's configuration (URL, request and response shape, tool definitions) is YAML in the team's own repository, and the CLI in CI reads it from there. An upload sends the target's id and a copy of the configuration without credentials. The configuration is versioned and reviewed with the application's code, and CI can still scan when the platform is down.

Scheduled scans and scans started from the platform have no CI job, so for those the platform keeps an encrypted copy of the configuration and its secrets. A target can therefore have two configuration sources; every scan records which one it used and a copy of the configuration, and a difference between the two is shown as a warning.

## Considered Options

- **The platform as the only source:** the CLI would fetch the configuration from the platform. Consistent, but CI would depend on the platform being up, and configuration changes would skip code review.
