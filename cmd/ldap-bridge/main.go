// Command ldap-bridge runs the LDAP bridge server: it speaks LDAP to clients
// (e.g. Keycloak's User Federation) and delegates to a user repository.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/verdigado/icewarp-ldap-bridge/internal/icewarp"
	"github.com/verdigado/icewarp-ldap-bridge/internal/ldapserver"
	"github.com/verdigado/icewarp-ldap-bridge/internal/users"
	"github.com/verdigado/icewarp-ldap-bridge/internal/users/cache"
	"github.com/verdigado/icewarp-ldap-bridge/internal/users/memory"
)

// envVars documents every environment variable the bridge reads. It is the
// single source for both the runtime defaults (via env) and the --help text
// (via usage). ICEWARP_ADMIN_EMAIL has no static default — it derives from
// ICEWARP_DOMAIN in buildRepository — and INTROSPECT_ICEWARP is off when empty.
var envVars = []struct{ name, def, desc string }{
	{"ICEWARP_URL", "https://icewarp/icewarpapi/", "IceWarp admin RPC HTTPS endpoint"},
	{"ICEWARP_DOMAIN", "icewarp.local", "mail domain"},
	{"ICEWARP_ADMIN_EMAIL", "", "service account, must be an IceWarp admin (default: admin@$ICEWARP_DOMAIN)"},
	{"ICEWARP_ADMIN_PASSWORD", "", "service account password (required; no default — set it, e.g. via .env)"},
	{"LDAP_USER_BASE_DN", "ou=people,dc=icewarp,dc=local", "DN users are exposed under"},
	{"LDAP_EMAIL_AS_UID", "", "expose the primary email as the uid/RDN, for Keycloak's \"Use email as username\"; off when empty"},
	{"LDAP_GROUP_BASE_DN", "ou=groups,dc=icewarp,dc=local", "serve groups as LDAP entries under this DN and add memberOf to users (Keycloak Group mapper); empty disables it"},
	{"LDAP_GROUP_INCLUDE_MAILING_LISTS", "", "include IceWarp mailing lists (accounttype 1) as LDAP groups alongside groups (accounttype 7); off when empty"},
	{"LDAP_ALLOW_ANONYMOUS_READS", "", "serve searches on connections without a bind (anonymous read access); off when empty"},
	{"LDAP_WRITE_BIND_DN", "", "Keycloak service account DN authorized to write; empty disables writes"},
	{"CACHE_REFRESH_INTERVAL", "10m", "how often the cached directory snapshot is refreshed (Go duration); 0 or off serves every read from IceWarp"},
	{"LOG_LEVEL", "info", "log level: debug | info | warn | error"},
	{"INTROSPECT_ICEWARP", "", "dir (or a truthy value) to dump raw IceWarp RPC bodies; off when empty"},
}

func main() {
	addr := flag.String("addr", ":3389", "address to listen on (use 127.0.0.1:3389 for IPv4 localhost only)")
	useMemory := flag.Bool("use-in-memory-dummy", false, "use the in-memory dummy backend instead of IceWarp")
	flag.Usage = usage
	flag.Parse()

	logger := newLogger(env("LOG_LEVEL"))

	schema := ldapserver.Schema{
		BaseUserDN:          env("LDAP_USER_BASE_DN"),
		Domain:              env("ICEWARP_DOMAIN"),
		EmailAsUID:          truthy(env("LDAP_EMAIL_AS_UID")),
		GroupBaseDN:         optionalEnv("LDAP_GROUP_BASE_DN"),
		IncludeMailingLists: truthy(env("LDAP_GROUP_INCLUDE_MAILING_LISTS")),
		AllowAnonymousReads: truthy(env("LDAP_ALLOW_ANONYMOUS_READS")),
		WriteBindDN:         env("LDAP_WRITE_BIND_DN"),
	}
	if schema.AllowAnonymousReads {
		logger.Info("anonymous reads: enabled, searches are served without a bind")
	} else {
		logger.Info("anonymous reads: disabled")
	}

	// Stop the server on SIGINT/SIGTERM so in-flight requests and the cached
	// IceWarp session are released cleanly instead of dropped on process kill.
	// The same context stops the cache refresher.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv, err := ldapserver.New(buildRepository(ctx, *useMemory, logger), schema, logger)
	if err != nil {
		logger.Error("create server", "err", err)
		os.Exit(1)
	}
	if schema.WriteBindDN != "" {
		logger.Warn("LDAP writes enabled", "bind_dn", schema.WriteBindDN)
	} else {
		logger.Info("LDAP writes disabled")
	}

	go func() {
		<-ctx.Done()
		logger.Info("shutdown signal received, stopping")
		if err := srv.Stop(); err != nil {
			logger.Error("stop server", "err", err)
		}
	}()

	logger.Info("ldap-bridge listening", "addr", *addr, "base_dn", schema.BaseUserDN)
	if err := srv.Run(*addr); err != nil {
		logger.Error("server stopped", "err", err)
		os.Exit(1)
	}
}

// buildRepository selects the backend. The default is IceWarp, configured from
// the ICEWARP_* env vars (defaulting to the dev stack) and fronted by the
// refreshing cache unless it is turned off. The --use-in-memory-dummy flag swaps
// in the in-memory backend with a dev admin.
func buildRepository(ctx context.Context, useMemory bool, logger *slog.Logger) users.Repository {
	if useMemory {
		repo := memory.New()
		seedDev(repo)
		logger.Info("backend: in-memory dummy (dev admin seeded)")
		return repo
	}

	endpoint := env("ICEWARP_URL")
	domain := env("ICEWARP_DOMAIN")
	adminEmail := env("ICEWARP_ADMIN_EMAIL")
	if adminEmail == "" {
		adminEmail = "admin@" + domain
	}
	adminPassword := env("ICEWARP_ADMIN_PASSWORD")
	if adminPassword == "" {
		logger.Error("ICEWARP_ADMIN_PASSWORD is required for the IceWarp backend (set it, e.g. via .env, or use --use-in-memory-dummy)")
		os.Exit(1)
	}

	opts := []icewarp.Option{icewarp.WithLogger(logger)}
	if dir := introspectDir(); dir != "" {
		opts = append(opts, icewarp.WithIntrospection(dir))
		logger.Info("icewarp introspection enabled", "dir", dir)
	}
	client, err := icewarp.NewClient(endpoint, adminEmail, adminPassword, opts...)
	if err != nil {
		logger.Error("invalid IceWarp configuration", "err", err)
		os.Exit(1)
	}
	logger.Info("backend: IceWarp", "url", endpoint, "domain", domain)
	repoOpts := []icewarp.RepositoryOption{}
	if truthy(env("LDAP_GROUP_INCLUDE_MAILING_LISTS")) {
		repoOpts = append(repoOpts, icewarp.WithMailingLists())
	}
	repo := icewarp.NewRepository(client, domain, logger, repoOpts...)

	ttl, err := cacheInterval()
	if err != nil {
		logger.Error("invalid CACHE_REFRESH_INTERVAL", "err", err)
		os.Exit(1)
	}
	if ttl <= 0 {
		logger.Info("cache: disabled, every LDAP read hits IceWarp")
		return repo
	}
	cached := cache.New(repo, ttl, logger)
	go cached.Run(ctx)
	logger.Info("cache: enabled", "refresh_interval", ttl)
	return cached
}

// cacheInterval reads CACHE_REFRESH_INTERVAL as a Go duration; a falsy value
// (0/false/no/off) disables caching.
func cacheInterval() (time.Duration, error) {
	v := env("CACHE_REFRESH_INTERVAL")
	if !truthy(v) {
		return 0, nil
	}
	return time.ParseDuration(v)
}

// seedDev gives the in-memory backend a single admin user to bind as, so the
// bridge is usable without a real backend.
func seedDev(repo *memory.Repository) {
	repo.Seed(users.User{
		Username: "admin",
		Fileas:   "Admin",
		Lastname: "Admin",
		Email:    "admin@icewarp.local",
		Password: "password",
	})
}

// newLogger builds a text logger at the given level (debug|info|warn|error).
func newLogger(level string) *slog.Logger {
	var lvl slog.Level
	switch strings.ToLower(level) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn", "warning":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
}

// introspectDir reads INTROSPECT_ICEWARP: unset or a falsy value (0/false/no/
// off) disables IceWarp request/response body dumps; a truthy value (1/true/
// yes/on) uses a default folder; any other value is the target directory.
func introspectDir() string {
	switch v := os.Getenv("INTROSPECT_ICEWARP"); strings.ToLower(v) {
	case "", "0", "false", "no", "off":
		return ""
	case "1", "true", "yes", "on":
		return "icewarp-introspect"
	default:
		return v
	}
}

// truthy reports whether an env value is an enabled flag (anything other than
// empty or an explicit falsy token).
func truthy(v string) bool {
	switch strings.ToLower(v) {
	case "", "0", "false", "no", "off":
		return false
	default:
		return true
	}
}

// env returns the value of an environment variable, falling back to its
// documented default in envVars.
func env(name string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	for _, e := range envVars {
		if e.name == name {
			return e.def
		}
	}
	return ""
}

// optionalEnv is like env but honors an explicit empty value as "disabled"
// rather than falling back to the default — for optional features (e.g. the
// group base DN) that a deployment may want to turn off.
func optionalEnv(name string) string {
	if v, ok := os.LookupEnv(name); ok {
		return v
	}
	return env(name)
}

// usage prints the flag and environment-variable reference (the binary is the
// authoritative source for its own config — see envVars).
func usage() {
	out := flag.CommandLine.Output()
	fmt.Fprint(out, "ldap-bridge — LDAP front-end for IceWarp accounts (e.g. Keycloak User Federation).\n\n")
	fmt.Fprint(out, "Usage:\n  ldap-bridge [flags]\n\nFlags:\n")
	flag.PrintDefaults()
	fmt.Fprint(out, "\nEnvironment (IceWarp backend; defaults target the dev stack):\n")
	for _, e := range envVars {
		fmt.Fprintf(out, "  %-23s %s\n", e.name, e.desc)
		if e.def != "" {
			fmt.Fprintf(out, "  %-23s (default: %s)\n", "", e.def)
		}
	}
}
