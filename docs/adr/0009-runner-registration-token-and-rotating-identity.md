# A runner registers with a single-use token and gets its own rotating identity

An administrator creates a single-use, short-lived registration token. The runner registers with it and receives its own long-lived token, which the server stores only as a hash and which the runner rotates regularly. Each runner belongs to one organization and only receives that organization's jobs. Target secrets are not given to the runner permanently: they come with each job and are never written to disk. The connection between runner and API is always TLS.

A runner in a customer's network only opens outgoing connections, and installing it should take one command and one token. Because the registration token works once, a leaked install command cannot be reused.

## Considered Options

- **mTLS from the start:** a client certificate for every runner. Stronger, but it needs infrastructure to issue, renew and revoke certificates and makes installation harder. It can be added later as an option.
