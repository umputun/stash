package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	log "github.com/go-pkgz/lgr"
	"github.com/jessevdk/go-flags"

	"github.com/umputun/stash/app/enum"
	"github.com/umputun/stash/app/git"
	"github.com/umputun/stash/app/server"
	"github.com/umputun/stash/app/server/auth"
	"github.com/umputun/stash/app/server/sse"
	"github.com/umputun/stash/app/store"
	"github.com/umputun/stash/app/validator"
	"github.com/umputun/stash/lib/stash"
)

var opts struct {
	DB string `short:"d" long:"db" env:"STASH_DB" default:"stash.db" description:"database URL (sqlite file or postgres://...)"`

	Git struct {
		Enabled bool   `long:"enabled" env:"ENABLED" description:"enable git tracking"`
		Path    string `long:"path" env:"PATH" default:".history" description:"git repository path"`
		Branch  string `long:"branch" env:"BRANCH" default:"master" description:"git branch"`
		Remote  string `long:"remote" env:"REMOTE" description:"git remote name (optional)"`
		URL     string `long:"url" env:"URL" description:"git remote URL; the local repository becomes a clone of it"`
		Push    bool   `long:"push" env:"PUSH" description:"auto-push after commits"`
		SSHKey  string `long:"ssh-key" env:"SSH_KEY" description:"SSH private key path for git clone, pull and push"`
	} `group:"git" namespace:"git" env-namespace:"STASH_GIT"`

	Server struct {
		Address         string        `long:"address" env:"ADDRESS" default:":8080" description:"server listen address"`
		ReadTimeout     time.Duration `long:"read-timeout" env:"READ_TIMEOUT" default:"5s" description:"read timeout"`
		WriteTimeout    time.Duration `long:"write-timeout" env:"WRITE_TIMEOUT" default:"30s" description:"write timeout"`
		IdleTimeout     time.Duration `long:"idle-timeout" env:"IDLE_TIMEOUT" default:"30s" description:"idle timeout"`
		ShutdownTimeout time.Duration `long:"shutdown-timeout" env:"SHUTDOWN_TIMEOUT" default:"5s" description:"shutdown timeout"`
		BaseURL         string        `long:"base-url" env:"BASE_URL" description:"base URL path for reverse proxy (e.g., /stash)"`
		PageSize        int           `long:"page-size" env:"PAGE_SIZE" default:"50" description:"keys per page, 0 to disable"`
		TrustedProxies  []string      `long:"trusted-proxies" env:"TRUSTED_PROXIES" env-delim:"," description:"proxy IPs or CIDRs whose X-Forwarded-For/X-Real-IP headers are trusted"`
	} `group:"server" namespace:"server" env-namespace:"STASH_SERVER"`

	Limits struct {
		BodySize         int64   `long:"body-size" env:"BODY_SIZE" default:"1048576" description:"max body size in bytes"`
		RequestsPerSec   float64 `long:"requests-per-sec" env:"REQUESTS_PER_SEC" default:"100" description:"max requests per second (rate limit)"`
		MaxConcurrent    int64   `long:"max-concurrent" env:"MAX_CONCURRENT" default:"1000" description:"max concurrent in-flight requests"`
		LoginConcurrency int64   `long:"login-concurrency" env:"LOGIN_CONCURRENCY" default:"5" description:"max concurrent logins"`
	} `group:"limits" namespace:"limits" env-namespace:"STASH_LIMITS"`

	Cache struct {
		Enabled bool `long:"enabled" env:"ENABLED" description:"enable in-memory cache for reads"`
		MaxKeys int  `long:"max-keys" env:"MAX_KEYS" default:"1000" description:"maximum number of cached keys"`
	} `group:"cache" namespace:"cache" env-namespace:"STASH_CACHE"`

	Auth struct {
		File      string        `long:"file" env:"FILE" description:"path to auth config file (stash-auth.yml)"`
		LoginTTL  time.Duration `long:"login-ttl" env:"LOGIN_TTL" default:"720h" description:"login session TTL"`
		HotReload bool          `long:"hot-reload" env:"HOT_RELOAD" description:"watch auth config for changes and reload"`
	} `group:"auth" namespace:"auth" env-namespace:"STASH_AUTH"`

	Secrets struct {
		Key string `long:"key" env:"KEY" description:"master key for encrypting secrets (min 16 chars)"`
	} `group:"secrets" namespace:"secrets" env-namespace:"STASH_SECRETS"`

	Audit struct {
		Enabled    bool          `long:"enabled" env:"ENABLED" description:"enable audit logging"`
		Retention  time.Duration `long:"retention" env:"RETENTION" default:"2160h" description:"audit log retention period (default 90d)"`
		QueryLimit int           `long:"query-limit" env:"QUERY_LIMIT" default:"10000" description:"max entries per audit query"`
	} `group:"audit" namespace:"audit" env-namespace:"STASH_AUDIT"`

	ServerCmd struct {
	} `command:"server" description:"run the stash server"`

	RestoreCmd struct {
		Rev string `long:"rev" required:"true" description:"git revision to restore (commit/tag/branch)"`
	} `command:"restore" description:"restore database from a git revision"`

	Debug   bool `long:"dbg" env:"DEBUG" description:"debug mode"`
	Version bool `long:"version" description:"show version and exit"`
}

var revision = "unknown"

func main() {
	if os.Getenv("GO_FLAGS_COMPLETION") == "" {
		fmt.Printf("stash %s\n", revision)
	}

	p := flags.NewParser(&opts, flags.Default)

	if _, err := p.Parse(); err != nil {
		var flagsErr *flags.Error
		if errors.As(err, &flagsErr) && flagsErr.Type == flags.ErrHelp {
			os.Exit(0)
		}
		os.Exit(1)
	}

	if opts.Version {
		os.Exit(0)
	}

	setupLogs(opts.Debug)

	defer func() {
		if x := recover(); x != nil {
			log.Printf("[WARN] run time panic:\n%v", x)
			panic(x)
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	signals(cancel)

	var err error
	switch {
	case p.Active != nil && p.Find("server") == p.Active:
		err = runServer(ctx)
	case p.Active != nil && p.Find("restore") == p.Active:
		err = runRestore(ctx)
	default:
		p.WriteHelp(os.Stderr)
		os.Exit(2)
	}

	if err != nil {
		log.Printf("[ERROR] %v", err)
		os.Exit(1)
	}
}

func runServer(ctx context.Context) error {
	baseURL, err := validateBaseURL(opts.Server.BaseURL)
	if err != nil {
		return fmt.Errorf("invalid base URL: %w", err)
	}
	logServerConfig(baseURL)

	// configure secrets encryption if key is provided
	var storeOpts []store.Option
	encryptor, encErr := initSecretsEncryptor(opts.Secrets.Key)
	if encErr != nil {
		return encErr
	}
	if encryptor != nil {
		storeOpts = append(storeOpts, store.WithEncryptor(encryptor))
		log.Printf("[INFO] secrets encryption enabled")
	}

	// initialize store - keep raw store reference for session operations
	rawStore, err := store.New(opts.DB, storeOpts...)
	if err != nil {
		return fmt.Errorf("failed to initialize store: %w", err)
	}

	// kvStore is used for KV operations (may be cached)
	var kvStore store.Interface = rawStore
	if opts.Cache.Enabled {
		kvStore, err = store.NewCached(rawStore, opts.Cache.MaxKeys)
		if err != nil {
			return fmt.Errorf("failed to initialize cache: %w", err)
		}
	}
	defer kvStore.Close()

	gitStore, err := initGitStore(encryptor)
	if err != nil {
		return err
	}
	if gitStore != nil && opts.Git.URL != "" {
		if syncErr := syncGit(ctx, rawStore, gitStore); syncErr != nil {
			return syncErr
		}
	}

	// determine audit store (nil if disabled)
	var auditStore *store.Store
	if opts.Audit.Enabled {
		auditStore = rawStore
	}

	// initialize auth service if config file is provided
	authSvc, err := initAuthService(ctx, rawStore)
	if err != nil {
		return err
	}

	// create SSE service for key change subscriptions
	sseService := sse.New(authSvc)

	deps := server.Deps{
		Store:      kvStore,
		Validator:  validator.NewService(),
		Auth:       authSvc,
		AuditStore: auditStore,
		SSE:        sseService,
	}
	// assigned only when enabled: a nil *git.Service in the interface field is not nil
	var gitSvc *git.Service
	if gitStore != nil {
		gitSvc = git.NewService(gitStore, gitServiceOpts())
		deps.Git = gitSvc
	}

	srv, err := server.New(
		deps,
		server.Config{
			Address:          opts.Server.Address,
			ReadTimeout:      opts.Server.ReadTimeout,
			WriteTimeout:     opts.Server.WriteTimeout,
			IdleTimeout:      opts.Server.IdleTimeout,
			ShutdownTimeout:  opts.Server.ShutdownTimeout,
			Version:          revision,
			BaseURL:          baseURL,
			BodySizeLimit:    opts.Limits.BodySize,
			RequestsPerSec:   opts.Limits.RequestsPerSec,
			MaxConcurrent:    opts.Limits.MaxConcurrent,
			LoginConcurrency: opts.Limits.LoginConcurrency,
			PageSize:         opts.Server.PageSize,
			TrustedProxies:   opts.Server.TrustedProxies,
			AuditEnabled:     opts.Audit.Enabled,
			AuditQueryLimit:  opts.Audit.QueryLimit,
		})
	if err != nil {
		return fmt.Errorf("failed to initialize server: %w", err)
	}

	// set up SIGHUP handler for auth config reload (only if auth is enabled)
	if authSvc != nil {
		sighupHandler(ctx, authSvc.Reload)
	}

	// start audit cleanup goroutine if enabled
	if opts.Audit.Enabled && opts.Audit.Retention > 0 {
		startAuditCleanup(ctx, rawStore, opts.Audit.Retention)
	}

	return serve(ctx, srv, gitSvc)
}

// serve runs the HTTP server and the git push worker. The worker is stopped only after the server
// returns, on every path, so writes that finished during the drain are pushed before exit.
func serve(ctx context.Context, srv *server.Server, gitSvc *git.Service) error {
	workerCtx, stopWorker := context.WithCancel(context.WithoutCancel(ctx))
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		if gitSvc != nil {
			gitSvc.Run(workerCtx)
		}
	}()

	err := srv.Run(ctx)
	stopWorker()
	<-workerDone
	if err != nil {
		return fmt.Errorf("server failed: %w", err)
	}
	return nil
}

// gitServiceOpts returns when the git service pushes: in the background with --git.url,
// inline after each commit with --git.push.
func gitServiceOpts() git.ServiceOpts {
	if opts.Git.URL != "" {
		return git.ServiceOpts{PushInterval: time.Minute}
	}
	return git.ServiceOpts{PushSync: opts.Git.Push}
}

func runRestore(ctx context.Context) error {
	log.Printf("[INFO] restoring from revision %s", opts.RestoreCmd.Rev)
	log.Printf("[INFO] git path: %s, db: %s", opts.Git.Path, opts.DB)

	// configure secrets encryption if key is provided
	var storeOpts []store.Option
	encryptor, encErr := initSecretsEncryptor(opts.Secrets.Key)
	if encErr != nil {
		return encErr
	}
	if encryptor != nil {
		storeOpts = append(storeOpts, store.WithEncryptor(encryptor))
		log.Printf("[INFO] secrets encryption enabled")
	}

	gitStore, err := git.New(gitConfig(encryptor))
	if err != nil {
		return fmt.Errorf("failed to initialize git store: %w", err)
	}

	// pull from remote if configured; with --git.url the store names the remote origin by default
	if opts.Git.Remote != "" || opts.Git.URL != "" {
		log.Printf("[INFO] pulling from remote")
		if pullErr := gitStore.Pull(); pullErr != nil {
			log.Printf("[WARN] pull failed: %v", pullErr)
		}
	}

	// checkout specified revision
	log.Printf("[INFO] checking out revision %s", opts.RestoreCmd.Rev)
	if chkErr := gitStore.Checkout(opts.RestoreCmd.Rev); chkErr != nil {
		return fmt.Errorf("failed to checkout revision %s: %w", opts.RestoreCmd.Rev, chkErr)
	}

	// read all key-value pairs from git; an undecryptable secret fails here, before the database is cleared
	kvPairs, readErr := gitStore.ReadAll()
	if readErr != nil {
		return fmt.Errorf("failed to read keys from git: %w", readErr)
	}

	if chkErr := checkRestorable(kvPairs, encryptor != nil); chkErr != nil {
		return chkErr
	}

	// initialize database store
	kvStore, dbErr := store.New(opts.DB, storeOpts...)
	if dbErr != nil {
		return fmt.Errorf("failed to initialize store: %w", dbErr)
	}
	defer kvStore.Close()

	// clear all keys from database
	existingKeys, listErr := kvStore.List(ctx, enum.SecretsFilterAll)
	if listErr != nil {
		return fmt.Errorf("failed to list existing keys: %w", listErr)
	}
	for _, k := range existingKeys {
		if delErr := kvStore.Delete(ctx, k.Key); delErr != nil {
			log.Printf("[WARN] failed to delete key %s: %v", k.Key, delErr)
		}
	}
	log.Printf("[INFO] cleared %d existing keys", len(existingKeys))

	// insert all key-value pairs from git with their formats and notes
	var restored int
	for key, kv := range kvPairs {
		if _, _, setErr := kvStore.Set(ctx, key, store.Write{Value: kv.Value, Format: kv.Format, Notes: &kv.Notes}); setErr != nil {
			log.Printf("[WARN] failed to restore key %s: %v", key, setErr)
			continue
		}
		restored++
	}

	log.Printf("[INFO] restored %d keys from revision %s", restored, opts.RestoreCmd.Rev)
	fmt.Printf("restored %d keys from revision %s\n", restored, opts.RestoreCmd.Rev)
	return nil
}

// checkRestorable refuses a restore with a pair the store would reject, since restore clears the
// database first and would then drop that key.
func checkRestorable(kvPairs map[string]git.KeyValue, secretsEnabled bool) error {
	// unmarked plaintext secrets read fine without a key but the store refuses to write them
	if !secretsEnabled {
		for key := range kvPairs {
			if store.IsSecret(key) {
				return fmt.Errorf("repository holds secret key %q, --secrets.key is required to restore it", key)
			}
		}
	}

	// a commit not written by stash can carry notes or a ZK envelope the store refuses
	for key, kv := range kvPairs {
		if !store.ValidNotes(kv.Notes) {
			return fmt.Errorf("repository key %q has notes the store cannot hold: %w", key, store.ErrInvalidNotes)
		}
		if store.IsSecret(key) && stash.IsZKEncrypted(kv.Value) && !stash.IsValidZKPayload(kv.Value) {
			return fmt.Errorf("repository key %q holds a malformed ZK payload: %w", key, store.ErrInvalidZKPayload)
		}
	}
	return nil
}

// initSecretsEncryptor creates a secrets encryptor from the given key.
// Returns nil, nil if key is empty (secrets disabled).
// Returns error if key is too short.
func initSecretsEncryptor(key string) (*store.Crypto, error) {
	if key == "" {
		return nil, nil //nolint:nilnil // nil encryptor is valid when secrets disabled
	}
	if len(key) < 16 {
		return nil, errors.New("secrets key must be at least 16 characters")
	}
	enc, err := store.NewCrypto([]byte(key))
	if err != nil {
		return nil, fmt.Errorf("failed to create secrets encryptor: %w", err)
	}
	return enc, nil
}

// validateBaseURL validates and normalizes the base URL.
// Returns empty string for empty input, ensures it starts with / and has no trailing /.
func validateBaseURL(baseURL string) (string, error) {
	if baseURL == "" {
		return "", nil
	}
	if !strings.HasPrefix(baseURL, "/") {
		return "", errors.New("base URL must start with /")
	}
	return strings.TrimSuffix(baseURL, "/"), nil
}

func setupLogs(debug bool) {
	log.Setup(log.Msec)
	if debug {
		log.Setup(log.Debug, log.CallerFunc, log.CallerPkg, log.CallerFile)
	}
}

// signals handles SIGQUIT, SIGTERM and SIGINT signals and calls cancel on context
func signals(cancel context.CancelFunc) {
	sigChan := make(chan os.Signal, 1)
	go func() {
		stacktrace := make([]byte, 8192)
		for sig := range sigChan {
			switch sig {
			case syscall.SIGQUIT:
				length := runtime.Stack(stacktrace, true)
				fmt.Println(string(stacktrace[:length]))
			case syscall.SIGTERM, syscall.SIGINT:
				cancel()
			}
		}
	}()
	signal.Notify(sigChan, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGINT)
}

// sighupHandler sets up a SIGHUP handler that calls reload func on context
func sighupHandler(ctx context.Context, reload func(context.Context) error) {
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGHUP)
	go func() {
		for range sigChan {
			if err := reload(ctx); err != nil {
				log.Printf("[WARN] failed to reload auth config: %v", err)
			} else {
				log.Printf("[INFO] auth config reloaded via SIGHUP")
			}
		}
	}()
}

// auditCleaner defines the interface for audit cleanup operations.
type auditCleaner interface {
	DeleteAuditOlderThan(ctx context.Context, olderThan time.Time) (int64, error)
}

// startAuditCleanup starts a background goroutine that periodically deletes old audit entries.
func startAuditCleanup(ctx context.Context, cleaner auditCleaner, retention time.Duration) {
	// run cleanup every hour
	ticker := time.NewTicker(time.Hour)
	go func() {
		// run initial cleanup
		cleanupAudit(ctx, cleaner, retention)

		for {
			select {
			case <-ctx.Done():
				ticker.Stop()
				return
			case <-ticker.C:
				cleanupAudit(ctx, cleaner, retention)
			}
		}
	}()
}

// cleanupAudit deletes audit entries older than retention period.
func cleanupAudit(ctx context.Context, cleaner auditCleaner, retention time.Duration) {
	olderThan := time.Now().Add(-retention)
	deleted, err := cleaner.DeleteAuditOlderThan(ctx, olderThan)
	if err != nil {
		log.Printf("[WARN] audit cleanup failed: %v", err)
	} else if deleted > 0 {
		log.Printf("[INFO] audit cleanup: deleted %d entries older than %s", deleted, olderThan.Format(time.RFC3339))
	}
}

// logServerConfig logs startup configuration.
func logServerConfig(baseURL string) {
	log.Printf("[INFO] starting stash server on %s", opts.Server.Address)
	if baseURL != "" {
		log.Printf("[INFO] base URL: %s", baseURL)
	}
	if opts.Auth.File != "" {
		log.Printf("[INFO] authentication enabled from %s", opts.Auth.File)
		if opts.Auth.HotReload {
			log.Printf("[INFO] auth config hot-reload enabled")
		}
	}
	if opts.Git.Enabled {
		log.Printf("[INFO] git tracking enabled, path: %s, branch: %s", opts.Git.Path, opts.Git.Branch)
	}
	if opts.Cache.Enabled {
		log.Printf("[INFO] cache enabled, max keys: %d", opts.Cache.MaxKeys)
	}
	if opts.Audit.Enabled {
		log.Printf("[INFO] audit logging enabled, retention: %s", opts.Audit.Retention)
	}
}

// initGitStore opens the git store when git is enabled, nil otherwise.
func initGitStore(encryptor *store.Crypto) (*git.Store, error) {
	if !opts.Git.Enabled {
		if opts.Git.URL != "" {
			return nil, errors.New("--git.url requires --git.enabled")
		}
		return nil, nil //nolint:nilnil // nil git store is valid when disabled
	}
	gitStore, err := git.New(gitConfig(encryptor))
	if err != nil {
		return nil, fmt.Errorf("failed to initialize git store: %w", err)
	}
	return gitStore, nil
}

// syncGit commits the database state to git before serving, so history matches the database
// after the local repository was lost or missed writes. A value it cannot read stops startup,
// since leaving it out would make the sync delete it from git.
func syncGit(ctx context.Context, kv *store.Store, gs *git.Store) error {
	// the sync deletes stored keys the database lacks, so it must run on the remote's history, and
	// the key list must be taken after the fetch, or a key pushed in between would be deleted
	ffCtx, cancel := context.WithTimeout(ctx, git.FetchTimeout)
	ffErr := gs.FastForward(ffCtx)
	cancel()
	switch {
	case errors.Is(ffErr, git.ErrDiverged):
		log.Printf("[ERROR] git branch diverged from the remote, commits stay unpushed until resolved: %v", ffErr)
	case ffErr != nil:
		log.Printf("[WARN] git fast-forward failed, syncing on the local history: %v", ffErr)
	}

	keys, err := kv.List(ctx, enum.SecretsFilterAll)
	if err != nil {
		return fmt.Errorf("failed to list keys for git sync: %w", err)
	}
	want := make(map[string]git.KeyValue, len(keys))
	for _, k := range keys {
		entry, getErr := kv.GetEntry(ctx, k.Key)
		if errors.Is(getErr, store.ErrSecretsNotConfigured) {
			return fmt.Errorf("git sync cannot read secret %q: --secrets.key is required", k.Key)
		}
		if getErr != nil {
			return fmt.Errorf("git sync cannot read %q: %w", k.Key, getErr)
		}
		want[k.Key] = git.KeyValue{Value: entry.Value, Format: entry.Format, Notes: entry.Notes}
	}

	res, err := gs.Sync(want)
	if err != nil {
		return fmt.Errorf("git sync failed: %w", err)
	}
	log.Printf("[INFO] git sync: %d keys committed, %d deleted, %d skipped", res.Updated, res.Deleted, res.Skipped)
	return nil
}

// gitConfig builds the git store config from options. The encryptor is set only when
// non-nil, since a nil pointer inside the interface would still count as configured.
func gitConfig(encryptor *store.Crypto) git.Config {
	cfg := git.Config{
		Path:   opts.Git.Path,
		Branch: opts.Git.Branch,
		Remote: opts.Git.Remote,
		URL:    opts.Git.URL,
		SSHKey: opts.Git.SSHKey,
	}
	if encryptor != nil {
		cfg.Encryptor = encryptor
	}
	return cfg
}

// initAuthService creates auth service if enabled and activates it.
func initAuthService(ctx context.Context, sessionStore auth.SessionStore) (*auth.Service, error) {
	if opts.Auth.File == "" {
		return nil, nil //nolint:nilnil // nil auth service is valid when auth is disabled
	}
	authSvc, err := auth.New(opts.Auth.File, opts.Auth.LoginTTL, opts.Auth.HotReload, sessionStore, server.VerifyAuthConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize auth: %w", err)
	}
	if err := authSvc.Activate(ctx); err != nil {
		return nil, fmt.Errorf("failed to activate auth: %w", err)
	}
	return authSvc, nil
}
