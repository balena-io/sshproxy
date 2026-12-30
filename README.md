# sshproxy

Configuration is possible via commandline flags, environment variables
and config files.

Config files should be named `sshproxy.<ext>` and exist in the sshproxy
work dir. The following config file formats are supported:

* [YAML](http://yaml.org) (`sshproxy.yml`)
* [JSON](http://www.json.org) (`sshproxy.json`)
* [TOML](https://github.com/toml-lang/toml) (`sshproxy.toml`)
* [HCL](https://github.com/hashicorp/hcl) (`sshproxy.hcl`)
* [Java .properties](https://en.wikipedia.org/wiki/.properties) (`sshproxy.properties`)

There are a total of 18 configuration options and with the exception of `dir`
they can all be set via commandline, environment or config file.

| Name               | Commandline                 | Environment                   | Config               |
|--------------------|-----------------------------|-------------------------------|----------------------|
| Allow Env          | `--allow-env` `-E`          | `SSHPROXY_ALLOW_ENV`          | `allow-env`          |
| API Host           | `--apihost`, `-H`           | `BALENA_API_HOST`             | `apihost`            |
| API Key            | `--apikey`, `-K`            | `SSHPROXY_API_KEY`            | `apikey`             |
| API Port           | `--apiport`, `-P`           | `BALENA_API_PORT`             | `apiport`            |
| Auth Failed Banner | `--auth-failed-banner` `-b` | `SSHPROXY_AUTH_FAILED_BANNER` | `auth-failed-banner` |
| Bind               | `--bind`, `-b`              | `SSHPROXY_BIND`               | `bind`               |
| Dir                | `--dir`, `-d`               | `SSHPROXY_DIR`                |                      |
| Idle Timeout       | `--idle-timeout`, `-i`      | `SSHPROXY_IDLE_TIMEOUT`       | `idle-timeout`       |
| Max Auth Tries     | `--max-auth-tries` `-m`     | `SSHPROXY_MAX_AUTH_TRIES`     | `max-auth-tries`     |
| Metrics Bind       | `--metrics-bind`, `-M`      | `SSHPROXY_METRICS_BIND`       | `metrics-bind`       |
| Sentry DSN         | `--sentry-dsn` `-S`         | `SSHPROXY_SENTRY_DSN`         | `sentry-dsn`         |
| Shell              | `--shell`, `-s`             | `SSHPROXY_SHELL`              | `shell`              |
| Shell GID          | `--shell-gid`, `-g`         | `SSHPROXY_SHELL_GID`          | `shell-gid`          |
| Shell UID          | `--shell-uid`, `-u`         | `SSHPROXY_SHELL_UID`          | `shell-uid`          |
| Shutdown Drain Delay | `--shutdown-drain-delay`  | `SSHPROXY_SHUTDOWN_DRAIN_DELAY` | `shutdown-drain-delay` |
| Shutdown Timeout   | `--shutdown-timeout`        | `SSHPROXY_SHUTDOWN_TIMEOUT`   | `shutdown-timeout`   |
| Use Proxy Protocol | `--use-proxyprotocol`, `-p` | `SSHPROXY_USE_PROXYPROTOCOL`  | `use-proxyprotocol`  |
| Verbosity          | `--verbosity`, `-v`         | `SSHPROXY_VERBOSITY`          | `verbosity`	 	  |

```
Usage of sshproxy:
  -E, --allow-env string                 List of environment variables to pass from client to shell (default: None)
  -H, --apihost string                   Balena API Host (default "api.balena-cloud.com")
  -K, --apikey string                    Balena API Key (required)
  -P, --apiport string                   Balena API Port (default "443")
  -B, --auth-failed-banner string        Path to template displayed after failed authentication
  -b, --bind string                      Address the ssh service will bind to (default ":22")
  -d, --dir string                       Work dir, holds ssh keys and sshproxy config (default "/etc/sshproxy")
  -i, --idle-timeout string              Idle timeout, in seconds or as a duration such as 30s (0 = none) (default "0")
  -m, --max-auth-tries int               Maximum number of authentication attempts per connection (default 0; unlimited)
  -M, --metrics-bind string              Address the prometheus metrics server should bind to (default: disabled)
  -S, --sentry-dsn string                Sentry DSN for error reporting
  -s, --shell string                     Path to shell to execute post-authentication (default "shell.sh")
  -g, --shell-gid int                    Group to run shell as (default: current gid) (default -1)
  -u, --shell-uid int                    User to run shell as (default: current uid) (default -1)
      --shutdown-drain-delay string      On SIGTERM, how long to keep accepting connections, in seconds or as a duration such as 10s (requires shutdown-timeout) (default "0")
      --shutdown-timeout string          On SIGTERM, how long to wait for the open connections to close before closing them, in seconds or as a duration such as 45m, including the drain delay (0 = exit immediately) (default "0")
  -p, --use-proxyprotocol[=true|false]   Enable Proxy Protocol support
  -v, --verbosity int                    Set verbosity level (0 = quiet, 1 = normal, 2 = verbose, 3 = debug, default: 1) (default 1)
      --version[=true|false]             Display version and exit
```

## Graceful Shutdown

By default, sshproxy exits as soon as it receives SIGTERM, closing every open connection. With
`shutdown-timeout` set, it instead:

1. keeps accepting connections for `shutdown-drain-delay`, while load balancers (e.g. Kubernetes
   Service endpoints) stop sending it new ones,
2. stops accepting connections and waits for the open ones to close, including connections that
   are still authenticating, then for any shell that outlived its connection to exit, and
3. closes whatever is still open once `shutdown-timeout` has passed since the SIGTERM, then exits.

`shutdown-timeout` must be greater than `shutdown-drain-delay`, and should be a few seconds shorter
than the time the process is given before it's killed (e.g. the pod's
`terminationGracePeriodSeconds`).

Set `idle-timeout` as well: without it, nothing closes a connection whose client stops sending
partway through the ssh handshake, and the shutdown waits for it until `shutdown-timeout`. Even
with it, an authenticated connection that's kept alive without a session (e.g. an OpenSSH
`ControlMaster` connection with `ServerAliveInterval`) holds the shutdown until `shutdown-timeout`.

## Auth Failed Banner/Template

The 'auth failed banner' is a template rendered and displayed to the user after failed authentication. It should be a
[Go template](https://golang.org/pkg/text/template/) has two available properties; `.user` and `.fingerprints`.

## Example Usage

```
% go get github.com/balena-io/sshproxy/balena
% export SSHPROXY_DIR=$(mktemp -d /tmp/sshproxy.XXXXXXXX)
% echo -e '#!/usr/bin/env bash\nenv' > ${SSHPROXY_DIR}/shell.sh && chmod +x ${SSHPROXY_DIR}/shell.sh
  SSHPROXY_PORT=2222 \
  SSHPROXY_API_KEY=... \
  go run ${GOPATH}/src/github.com/balena-io/sshproxy/main.go
...
% ssh -o 'StrictHostKeyChecking=no' \
      -o 'UserKnownHostsFile=/dev/null' \
    balena@localhost -p2222 -- some command
Warning: Permanently added '[localhost]:2222' (RSA) to the list of known hosts.
SSH_USER=balena
PWD=...
LANG=en_GB.UTF-8
SHLVL=1
SSH_ORIGINAL_COMMAND=some command
LC_CTYPE=en_GB.UTF-8
_=/usr/bin/env
```

### Building

The `Makefile` in the project root contains all necessary rules for linting, testing and building sshproxy packages.
Building via a Docker image can be achieved with, for example:
`docker run --rm -v $PWD:/go/src/github.com/balena-io/sshproxy golang make -C /go/src/github.com/balena-io/sshproxy lint test release`.
