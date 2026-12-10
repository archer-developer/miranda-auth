// Command miranda-auth is the household's credential and key authority:
// passwords, passkeys, the keyring and login sessions for Miranda and the
// baby terminal (see README.md and CLAUDE.md). Startup order follows the
// skeleton: bootstrap logger → .env → config → real logger → run().
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/archer-developer/miranda-auth/internal/api"
	"github.com/archer-developer/miranda-auth/internal/config"
	"github.com/archer-developer/miranda-auth/internal/envfile"
	"github.com/archer-developer/miranda-auth/internal/keyring"
	"github.com/archer-developer/miranda-auth/internal/ratelimit"
	"github.com/archer-developer/miranda-auth/internal/sessions"
	"github.com/archer-developer/miranda-auth/internal/tlscert"
	"github.com/archer-developer/miranda-auth/internal/users"
	"github.com/archer-developer/miranda-auth/internal/webauthn"
)

const (
	dotEnvPath        = ".env"
	defaultConfigDir  = "config"
	configDirEnv      = "MIRANDA_AUTH_CONFIG_DIR"
	shutdownTimeout   = 10 * time.Second
	readHeaderTimeout = 10 * time.Second
	readTimeout       = 30 * time.Second
	idleTimeout       = 2 * time.Minute
	ceremonyTTL       = 5 * time.Minute
	debugLogDir       = "logs"
	debugLogFile      = "debug.log"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))

	if err := envfile.Load(dotEnvPath); err != nil {
		logger.Warn("failed to load .env, continuing with process environment", "error", err)
	}

	cfgDir := defaultConfigDir
	if v := os.Getenv(configDirEnv); v != "" {
		cfgDir = v
	}
	configPaths, err := configFilePaths(cfgDir, logger)
	if err != nil {
		logger.Error("fatal", "error", err)
		os.Exit(1)
	}
	cfg, err := config.Load(configPaths...)
	if err != nil {
		logger.Error("fatal", "error", err)
		os.Exit(1)
	}

	realLogger, closeLogger, err := buildLogger(cfg.Logging)
	if err != nil {
		logger.Error("fatal", "error", err)
		os.Exit(1)
	}
	logger = realLogger

	if err := run(cfg, logger); err != nil {
		logger.Error("fatal", "error", err)
		closeLogger()
		os.Exit(1)
	}
	closeLogger()
}

// configFilePaths lists every *.yaml file directly in cfgDir, sorted (the
// skeleton's semantics, covered by main_test.go). A missing directory means
// built-in defaults only — which fail validation here, by design.
func configFilePaths(cfgDir string, logger *slog.Logger) ([]string, error) {
	entries, err := os.ReadDir(cfgDir)
	if err != nil {
		if os.IsNotExist(err) {
			logger.Warn("config directory not found, using built-in defaults", "dir", cfgDir)
			return nil, nil
		}
		return nil, fmt.Errorf("main: read config dir %s: %w", cfgDir, err)
	}

	var paths []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yaml") {
			continue
		}
		paths = append(paths, filepath.Join(cfgDir, entry.Name()))
	}
	logger.Info("config files discovered", "dir", cfgDir, "paths", paths)
	return paths, nil
}

func run(cfg config.Config, logger *slog.Logger) error {
	clients, err := resolveClients(cfg.Clients, os.Getenv)
	if err != nil {
		return err
	}
	registry, err := users.NewRegistry(cfg.Users)
	if err != nil {
		return fmt.Errorf("main: build user registry: %w", err)
	}

	if err := checkStorageFiles(cfg.Storage); err != nil {
		return err
	}
	for _, path := range []string{cfg.Storage.KeyringSQLitePath, cfg.Storage.WebAuthnSQLitePath} {
		if err := ensureDataDir(path); err != nil {
			return err
		}
	}
	krStore, err := keyring.Open(cfg.Storage.KeyringSQLitePath)
	if err != nil {
		return fmt.Errorf("main: open keyring store: %w", err)
	}
	defer func() { _ = krStore.Close() }()
	waStore, err := webauthn.Open(cfg.Storage.WebAuthnSQLitePath)
	if err != nil {
		return fmt.Errorf("main: open webauthn store: %w", err)
	}
	defer func() { _ = waStore.Close() }()
	if err := restrictFiles(cfg.Storage.KeyringSQLitePath, cfg.Storage.WebAuthnSQLitePath); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := checkStores(ctx, registry, krStore, waStore, cfg.WebAuthn, logger); err != nil {
		return err
	}

	// Background loops run on their own cancellable context: run cancels it
	// and waits for every loop to return on any exit path (signal, serve
	// error, startup error below), before the deferred store closes run.
	loopCtx, cancelLoops := context.WithCancel(ctx)
	var loops sync.WaitGroup
	defer func() {
		cancelLoops()
		loops.Wait()
	}()

	kr := keyring.NewService(krStore, keyring.NewCache())
	var wa *webauthn.Service
	if cfg.WebAuthn.Enabled {
		ceremonies := webauthn.NewCeremonyStore(ceremonyTTL)
		loops.Go(func() { ceremonies.RunSweeper(loopCtx, ceremonyTTL) })
		wa, err = webauthn.NewService(cfg.WebAuthn.RPID, cfg.WebAuthn.RPDisplayName, cfg.WebAuthn.RPOrigins,
			waStore, ceremonies, registry)
		if err != nil {
			return fmt.Errorf("main: configure webauthn: %w", err)
		}
	}

	// lockExpired locks a user's key when their last key-bearing session
	// expired: run by the reaper, and by a login that reaps the user's
	// expired sessions before it tries to unlock. A no-op when
	// keys.lock_on_expiry is false. Logout has its own lock callback in
	// internal/api.
	lockExpired := expiryLock(cfg.Keys.LockOnExpiry, func(username string) {
		kr.Lock(username)
		logger.Info("keyring: locked after the last key-bearing session ended", "username", username, "reason", "expiry")
	})
	sess := sessions.New(cfg.SessionTTL, sessions.WithLockCallback(lockExpired))
	loops.Go(func() { sess.RunReaper(loopCtx, cfg.SessionReaperInterval, lockExpired) })

	limiter := ratelimit.New(cfg.LoginRateLimit.MaxFailures, cfg.LoginRateLimit.Window, cfg.LoginRateLimit.PerClientGlobalMax)
	loops.Go(func() { limiter.RunSweeper(loopCtx, cfg.LoginRateLimit.Window) })

	handler := api.New(api.Deps{
		Clients:  clients,
		Users:    registry,
		Sessions: sess,
		Keyring:  kr,
		WebAuthn: wa,
		Limiter:  limiter,
		Logger:   logger,

		RetainKeysAfterExpiry: !cfg.Keys.LockOnExpiry,
	})

	if cfg.TLS.Enabled {
		if err := tlscert.EnsureSelfSigned(cfg.TLS.CertFile, cfg.TLS.KeyFile, cfg.TLS.Hosts); err != nil {
			return fmt.Errorf("main: prepare TLS certificate: %w", err)
		}
	}
	httpServer := newHTTPServer(cfg.HTTPAddr, handler)

	logger.Info("miranda-auth ready",
		"addr", cfg.HTTPAddr, "tls", cfg.TLS.Enabled, "webauthn", cfg.WebAuthn.Enabled,
		"clients", len(clients), "users", len(cfg.Users), "session_ttl", cfg.SessionTTL,
		"keys_lock_on_expiry", cfg.Keys.LockOnExpiry)
	return serveUntilInterrupted(ctx, httpServer, cfg.TLS, logger)
}

// newHTTPServer bounds how long a client may take to send a request and
// how long an idle keep-alive connection stays open.
func newHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		IdleTimeout:       idleTimeout,
	}
}

// shutdownServer drains in-flight requests for up to timeout, then
// force-closes whatever is still open so the process can exit.
func shutdownServer(httpServer *http.Server, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := httpServer.Shutdown(ctx); err != nil {
		return errors.Join(err, httpServer.Close())
	}
	return nil
}

func serveUntilInterrupted(ctx context.Context, httpServer *http.Server, tlsCfg config.TLSConfig, logger *slog.Logger) error {
	errCh := make(chan error, 1)
	go func() {
		logger.Info("listening", "addr", httpServer.Addr, "tls", tlsCfg.Enabled)
		if tlsCfg.Enabled {
			errCh <- httpServer.ListenAndServeTLS(tlsCfg.CertFile, tlsCfg.KeyFile)
			return
		}
		errCh <- httpServer.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	case <-ctx.Done():
		logger.Info("shutting down")
		return shutdownServer(httpServer, shutdownTimeout)
	}
}

// buildLogger is the skeleton's: info+ to stdout, and at "debug" the
// debug-level lines go to logs/debug.log instead of the journal.
func buildLogger(cfg config.LoggingConfig) (*slog.Logger, func(), error) {
	noop := func() {}

	var level slog.Level
	if err := level.UnmarshalText([]byte(cfg.Level)); err != nil {
		return nil, noop, fmt.Errorf("main: invalid logging.level %q: %w", cfg.Level, err)
	}

	stdoutLevel := max(level, slog.LevelInfo)
	stdoutHandler := slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: stdoutLevel})
	if level > slog.LevelDebug {
		return slog.New(stdoutHandler), noop, nil
	}

	if err := os.MkdirAll(debugLogDir, 0o755); err != nil {
		return nil, noop, fmt.Errorf("main: create debug log dir: %w", err)
	}
	debugPath := filepath.Join(debugLogDir, debugLogFile)
	debugWriter, err := os.OpenFile(debugPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, noop, fmt.Errorf("main: open debug log %s: %w", debugPath, err)
	}
	debugHandler := slog.NewTextHandler(debugWriter, &slog.HandlerOptions{Level: slog.LevelDebug})
	return slog.New(&levelSplitHandler{stdout: stdoutHandler, debugFile: debugHandler}), func() { _ = debugWriter.Close() }, nil
}

// levelSplitHandler routes records below Info to the debug file and the
// rest to stdout.
type levelSplitHandler struct {
	stdout    slog.Handler
	debugFile slog.Handler
}

func (h *levelSplitHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.stdout.Enabled(ctx, level) || h.debugFile.Enabled(ctx, level)
}

func (h *levelSplitHandler) Handle(ctx context.Context, r slog.Record) error {
	if r.Level < slog.LevelInfo {
		return h.debugFile.Handle(ctx, r)
	}
	return h.stdout.Handle(ctx, r)
}

func (h *levelSplitHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &levelSplitHandler{stdout: h.stdout.WithAttrs(attrs), debugFile: h.debugFile.WithAttrs(attrs)}
}

func (h *levelSplitHandler) WithGroup(name string) slog.Handler {
	return &levelSplitHandler{stdout: h.stdout.WithGroup(name), debugFile: h.debugFile.WithGroup(name)}
}
