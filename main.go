/*
Copyright 2017 Balena Ltd.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// See https://github.com/balena-io/sshproxy#readme
package main

import (
	"fmt"
	"io/ioutil"
	"log"
	"math"
	"net"
	"os"
	"os/signal"
	"path"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	raven "github.com/getsentry/raven-go"
	"github.com/gliderlabs/ssh"
	proxyproto "github.com/pires/go-proxyproto"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	gossh "golang.org/x/crypto/ssh"
)

var version string

func init() {
	pflag.CommandLine.StringP("allow-env", "E", "", "List of environment variables to pass from client to shell (default: None)")
	pflag.CommandLine.StringP("apihost", "H", "api.balena-cloud.com", "Balena API Host")
	pflag.CommandLine.StringP("apikey", "K", "", "Balena API Key (required)")
	pflag.CommandLine.StringP("apiport", "P", "443", "Balena API Port")
	pflag.CommandLine.StringP("auth-failed-banner", "B", "", "Path to template displayed after failed authentication")
	pflag.CommandLine.StringP("bind", "b", ":22", "Address the ssh service will bind to")
	pflag.CommandLine.StringP("dir", "d", "/etc/sshproxy", "Work dir, holds ssh keys and sshproxy config")
	pflag.CommandLine.StringP("idle-timeout", "i", "0", "Idle timeout, in seconds or as a duration such as 30s (0 = none)")
	pflag.CommandLine.IntP("max-auth-tries", "m", 0, "Maximum number of authentication attempts per connection (default 0; unlimited)")
	pflag.CommandLine.StringP("metrics-bind", "M", "", "Address the prometheus metrics server should bind to (default: disabled)")
	pflag.CommandLine.StringP("sentry-dsn", "S", "", "Sentry DSN for error reporting")
	pflag.CommandLine.StringP("shell", "s", "shell.sh", "Path to shell to execute post-authentication")
	pflag.CommandLine.StringP("shutdown-drain-delay", "", "0", "On SIGTERM, how long to keep accepting connections, in seconds or as a duration such as 10s (requires shutdown-timeout)")
	pflag.CommandLine.StringP("shutdown-timeout", "", "0", "On SIGTERM, how long to wait for the open connections to close before closing them, in seconds or as a duration such as 45m, including the drain delay (0 = exit immediately)")
	pflag.CommandLine.Int64P("shell-gid", "g", -1, "Group to run shell as (default: current gid)")
	pflag.CommandLine.Int64P("shell-uid", "u", -1, "User to run shell as (default: current uid)")
	pflag.CommandLine.BoolP("use-proxyprotocol", "p", false, "Enable Proxy Protocol support")
	pflag.CommandLine.IntP("verbosity", "v", 1, "Set verbosity level (0 = quiet, 1 = normal, 2 = verbose, 3 = debug, default: 1)")
	pflag.CommandLine.BoolP("version", "", false, "Display version and exit")

	viper.SetConfigName("sshproxy")
	viper.SetEnvPrefix("SSHPROXY")
	err := func() error {
		if err := viper.BindPFlags(pflag.CommandLine); err != nil {
			return err
		}
		if err := viper.BindEnv("allow-env", "SSHPROXY_ALLOW_ENV"); err != nil {
			return err
		}
		if err := viper.BindEnv("apihost", "BALENA_API_HOST"); err != nil {
			return err
		}
		if err := viper.BindEnv("apikey", "SSHPROXY_API_KEY"); err != nil {
			return err
		}
		if err := viper.BindEnv("apiport", "BALENA_API_PORT"); err != nil {
			return err
		}
		if err := viper.BindEnv("auth-failed-banner", "SSHPROXY_AUTH_FAILED_BANNER"); err != nil {
			return err
		}
		if err := viper.BindEnv("bind"); err != nil {
			return err
		}
		if err := viper.BindEnv("dir"); err != nil {
			return err
		}
		if err := viper.BindEnv("idle-timeout", "SSHPROXY_IDLE_TIMEOUT"); err != nil {
			return err
		}
		if err := viper.BindEnv("max-auth-tries", "SSHPROXY_MAX_AUTH_TRIES"); err != nil {
			return err
		}
		if err := viper.BindEnv("metrics-bind", "SSHPROXY_METRICS_BIND"); err != nil {
			return err
		}
		if err := viper.BindEnv("sentry-dsn", "SSHPROXY_SENTRY_DSN"); err != nil {
			return err
		}
		if err := viper.BindEnv("shell"); err != nil {
			return err
		}
		if err := viper.BindEnv("shutdown-drain-delay", "SSHPROXY_SHUTDOWN_DRAIN_DELAY"); err != nil {
			return err
		}
		if err := viper.BindEnv("shutdown-timeout", "SSHPROXY_SHUTDOWN_TIMEOUT"); err != nil {
			return err
		}
		if err := viper.BindEnv("shell-gid", "SSHPROXY_SHELL_GID"); err != nil {
			return err
		}
		if err := viper.BindEnv("shell-uid", "SSHPROXY_SHELL_UID"); err != nil {
			return err
		}
		if err := viper.BindEnv("use-proxyprotocol", "SSHPROXY_USE_PROXYPROTOCOL"); err != nil {
			return err
		}
		if err := viper.BindEnv("verbosity"); err != nil {
			return err
		}
		return nil
	}()
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s", err)
		os.Exit(1)
	}
}

func main() {
	log.SetFlags(0)
	pflag.Parse()
	viper.AddConfigPath(viper.GetString("dir"))
	viper.AddConfigPath("/etc")
	_ = viper.ReadInConfig()

	if viper.GetBool("version") {
		fmt.Printf("sshproxy %s (%s)\n", version, runtime.Version())
		return
	}

	// API Key is required
	if viper.GetString("apikey") == "" {
		fmt.Fprintln(os.Stderr, "Error: Balena API Key is required.")
		pflag.Usage()
		os.Exit(2)
	}

	// `dir` path must be absolute
	if viper.GetString("dir")[0] != '/' {
		fmt.Fprintln(os.Stderr, "Error: dir must be absolute.")
		os.Exit(2)
	}

	// if paths are relative, prepend with dir and verify files exist
	fixPathCheckExists := func(key string) {
		if viper.GetString(key)[0] != '/' {
			viper.Set(key, path.Join(viper.GetString("dir"), viper.GetString(key)))
		}
		if _, err := os.Stat(viper.GetString(key)); err != nil {
			fmt.Fprintf(os.Stderr, "%s: No such file or directory\n", viper.Get(key))
			os.Exit(2)
		}
	}
	fixPathCheckExists("shell")
	if viper.GetString("auth-failed-banner") != "" {
		fixPathCheckExists("auth-failed-banner")
	}

	shellCreds := &syscall.Credential{}
	if viper.GetInt64("shell-uid") > 0 {
		shellCreds.Uid = uint32(viper.GetInt64("shell-uid"))
	}
	if viper.GetInt64("shell-gid") > 0 {
		shellCreds.Gid = uint32(viper.GetInt64("shell-gid"))
	}

	apiURL := fmt.Sprintf("https://%s:%d", viper.GetString("apihost"), viper.GetInt("apiport"))

	if viper.GetString("sentry-dsn") != "" {
		if err := raven.SetDSN(viper.GetString("sentry-dsn")); err != nil {
			log.Fatal("Sentry initialisation failed", err)
		}
	}

	verbosity := viper.GetInt("verbosity")
	auth := newAuthHandler(apiURL, viper.GetString("apikey"), verbosity)
	server := ssh.Server{
		PublicKeyHandler:     auth.publicKeyHandler,
		ServerConfigCallback: newServerConfigCallback(viper.GetInt("max-auth-tries")),
	}
	idleTimeout, err := parseIdleTimeout(viper.GetString("idle-timeout"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: invalid idle-timeout: %s\n", err)
		os.Exit(2)
	}
	if idleTimeout > 0 {
		server.IdleTimeout = idleTimeout
	}
	shutdownDrainDelay, err := parseShutdownDuration(viper.GetString("shutdown-drain-delay"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: invalid shutdown-drain-delay: %s\n", err)
		os.Exit(2)
	}
	shutdownTimeout, err := parseShutdownDuration(viper.GetString("shutdown-timeout"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: invalid shutdown-timeout: %s\n", err)
		os.Exit(2)
	}
	if shutdownDrainDelay > 0 && shutdownTimeout <= shutdownDrainDelay {
		fmt.Fprintln(os.Stderr, "Error: shutdown-timeout must be greater than shutdown-drain-delay.")
		os.Exit(2)
	}
	for _, keyType := range []string{"ed25519", "rsa", "ecdsa"} {
		if err := addHostKey(&server, viper.GetString("dir"), keyType); err != nil {
			fmt.Fprintf(os.Stderr, "%s", err)
			os.Exit(2)
		}
	}
	if viper.GetString("auth-failed-banner") != "" {
		tmpl, err := ioutil.ReadFile(viper.GetString("auth-failed-banner"))
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s", err)
			os.Exit(2)
		}
		auth.template = string(tmpl)
		server.KeyboardInteractiveHandler = auth.keyboardInteractiveHandler
	}

	server.ConnCallback = func(ctx ssh.Context, conn net.Conn) net.Conn {
		if verbosity >= 2 {
			log.Printf("inbound connection from %s", conn.RemoteAddr())
		}
		remoteAddrParts := strings.Split(conn.RemoteAddr().String(), ":")
		ip := strings.Join(remoteAddrParts[0:len(remoteAddrParts)-1], ":")
		totalConnections.With(prometheus.Labels{"ip": ip}).Inc()
		return conn
	}

	server.Handle(makeHandler(
		viper.GetString("shell"),
		shellCreds,
		strings.Split(viper.GetString("allow-env"), ","),
		verbosity,
	))

	if metricsBind := viper.GetString("metrics-bind"); metricsBind != "" {
		if verbosity >= 1 {
			log.Printf("starting metrics server on %s", metricsBind)
		}
		go serveMetrics(metricsBind)
	}

	listener, err := net.Listen("tcp", viper.GetString("bind"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s", err)
		os.Exit(1)
	}
	if viper.GetBool("use-proxyprotocol") {
		listener = &proxyproto.Listener{Listener: listener}
	}

	if verbosity >= 1 {
		log.Printf("starting ssh server on %s", viper.GetString("bind"))
	}
	// Without a shutdown timeout, SIGTERM keeps its default action of exiting immediately
	var signals chan os.Signal
	if shutdownTimeout > 0 {
		signals = make(chan os.Signal, 1)
		signal.Notify(signals, syscall.SIGTERM)
	}
	if err := serve(&server, listener, signals, shutdownDrainDelay, shutdownTimeout); err != nil {
		fmt.Fprintf(os.Stderr, "%s", err)
		os.Exit(1)
	}
}

// newServerConfigCallback returns a new config for every connection. They can't share one, because
// the server sets authentication callbacks on it that belong to the connection it's for.
func newServerConfigCallback(maxAuthTries int) ssh.ServerConfigCallback {
	return func(ssh.Context) *gossh.ServerConfig {
		return &gossh.ServerConfig{MaxAuthTries: maxAuthTries}
	}
}

// maxSeconds is the largest number of seconds a time.Duration can hold
const maxSeconds = int64(math.MaxInt64 / time.Second)

// parseIdleTimeout accepts a number of seconds, or a duration such as `30s` or `5m`
func parseIdleTimeout(value string) (time.Duration, error) {
	if value == "" {
		return 0, nil
	}
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil {
		if seconds > maxSeconds || seconds < -maxSeconds {
			return 0, fmt.Errorf("out of range (at most %d seconds), got %s", maxSeconds, value)
		}
		return time.Duration(seconds) * time.Second, nil
	}
	return time.ParseDuration(value)
}
