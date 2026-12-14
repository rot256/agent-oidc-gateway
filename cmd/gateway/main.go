// Command gateway serves agent enrollment and the owner UI on separate TLS listeners.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	stdlog "log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/agenthttp"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/buildinfo"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/gitgw"
	"github.com/rot256/agent-oidc-gateway/internal/github"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
	"github.com/rot256/agent-oidc-gateway/internal/procutil"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/statuspage"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

const (
	defaultMaxStatusConnections = 128
	defaultMaxAgentConnections  = tlsutil.DefaultMaxAgentConnections
	defaultMaxSSHConnections    = 256
)

func init() {
	// Silence third-party standard-library and SOPS logrus writers so libraries
	// never write raw diagnostics or decrypted YAML comments to stderr.
	stdlog.SetOutput(io.Discard)
	config.SilenceSOPSLogging()
}

var disableCoreDumps = procutil.DisableCoreDumps

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	for part := range strings.SplitSeq(v, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			*s = append(*s, part)
		}
	}
	return nil
}

type gatewayOptions struct {
	configPath         string
	rawYAML            []byte
	allowedTypes       []string
	allowedRecipients  []string
	minKeyGroups       int
	minShamirThreshold int
	ageKeyFiles        []string
	uiAgeRecipients    []string

	statusAddrOverride       string
	statusCertOverride       string
	statusKeyOverride        string
	uiClientIDOverride       string
	issuerOverride           string
	unlockPrincipalsOverride []string
	maxStatusConns           int
	maxAgentConns            int
	maxSSHConns              int
	inherited                inheritedListeners
	log                      *auditlog.Logger
	oidcHTTPClient           *http.Client
	githubHTTPClient         *http.Client
	managerOpts              []credservice.ManagerOption
	uiAuthOverride           statuspage.UIAuthClient
}

type runningGateway struct {
	svc            *credservice.Manager
	statusReloader *tlsutil.CertReloader
	agentReloader  *tlsutil.CertReloader
	statusServer   *http.Server
	agentServer    *http.Server
	agentHandler   *agenthttp.Handler
	statusAddr     string
	agentAddr      string
	sshMu          sync.Mutex
	sshClosed      bool
	sshServer      *sshgw.Server
	sshListener    net.Listener
	gitHandler     *gitgw.Handler
	// statusListener and agentListener are closed by shutdown too, in
	// case their server's Serve has not taken them over yet.
	statusListener net.Listener
	agentListener  net.Listener
	maxSSHConns    int
	inheritedSSH   net.Listener
	// sshBound, set only by tests, runs right after the SSH listener is
	// bound, before it is published.
	sshBound func(addr string)
	doneCh   chan struct{}
	stopOnce sync.Once
	reloadCh chan struct{}
	errCh    chan error
}

func (g *runningGateway) startSSH(cfg *config.Config, log *auditlog.Logger) error {
	if cfg == nil {
		return nil
	}
	if strings.TrimSpace(cfg.SSH.Addr) == "" {
		if g.inheritedSSH != nil {
			return fmt.Errorf("-ssh-fd without ssh.addr: %w", ErrUnusedListenerFD)
		}
		return nil
	}

	gitHandler, err := g.newGitHandler(cfg, log)
	if err != nil {
		return err
	}

	sshMaxConns := g.maxSSHConns
	if sshMaxConns <= 0 {
		sshMaxConns = defaultMaxSSHConnections
	}
	sshCfg := sshgw.Config{
		HostKeyPEM:     cfg.SSH.HostKey.Reveal(),
		CAKeyPEM:       cfg.SSH.CAKey.Reveal(),
		MaxConnections: sshMaxConns,
	}
	if gitHandler != nil {
		sshCfg.GitHandler = gitHandler
	}
	sshSrv, err := sshgw.NewServer(sshCfg, g.svc, log)
	if err != nil {
		closeGitHandler(gitHandler)
		return fmt.Errorf("initialize ssh server: %w", err)
	}
	// Bind and publish the listener under sshMu, so a shutdown either
	// runs first (and nothing is bound) or sees the listener and closes it.
	g.sshMu.Lock()
	if g.sshClosed {
		g.sshMu.Unlock()
		_ = sshSrv.Close()
		closeGitHandler(gitHandler)
		return nil
	}
	sshLn, err := bindTCP("ssh", g.inheritedSSH, cfg.SSH.Addr)
	if err == nil && g.sshBound != nil {
		g.sshBound(addrString(sshLn))
	}
	if err != nil {
		g.sshMu.Unlock()
		_ = sshSrv.Close()
		closeGitHandler(gitHandler)
		return fmt.Errorf("listen ssh on %s: %w", cfg.SSH.Addr, err)
	}
	g.sshServer = sshSrv
	g.sshListener = sshLn
	g.gitHandler = gitHandler
	addr := addrString(sshLn)
	g.sshMu.Unlock()

	log.Info("ssh_listener_started",
		"addr", addr,
		"host_key_fingerprint", ssh.FingerprintSHA256(sshSrv.HostPublicKey()),
	)
	go func() {
		// net.ErrClosed is the server shutting down (Serve called after
		// Close), not a failure.
		if err := sshSrv.Serve(sshLn); err != nil && !errors.Is(err, net.ErrClosed) {
			g.errCh <- fmt.Errorf("ssh listener: %w", err)
		}
	}()
	return nil
}

func classifyCertReloadError(err error) string {
	switch {
	case errors.Is(err, tlsutil.ErrInlinePEMNotAllowed):
		return "inline_pem_not_allowed"
	case errors.Is(err, tlsutil.ErrCertFileStat):
		return "cert_file_unreadable"
	case errors.Is(err, tlsutil.ErrKeyFileStat):
		return "key_file_unreadable"
	case errors.Is(err, tlsutil.ErrKeyPairLoad):
		return "invalid_key_pair"
	default:
		return "reload_failed"
	}
}

func (g *runningGateway) reloadCerts(log *auditlog.Logger) {
	if err := g.statusReloader.Reload(); err != nil {
		log.Warn("status_cert_reload_failed", "reason", classifyCertReloadError(err))
	} else {
		log.Info("status_cert_reloaded")
	}
	if g.agentReloader != nil {
		if err := g.agentReloader.Reload(); err != nil {
			log.Warn("agent_cert_reload_failed", "reason", classifyCertReloadError(err))
		} else {
			log.Info("agent_cert_reloaded")
		}
	}
}

func (g *runningGateway) shutdown(ctx context.Context) error {
	g.stopOnce.Do(func() { close(g.doneCh) })
	var scopeStopDone chan struct{}
	if g.agentHandler != nil {
		// Cancel and wait for background scope checks concurrently with
		// service teardown so a stalled scope check cannot consume ctx before
		// credservice cleanup and audit draining begin.
		scopeStopDone = make(chan struct{})
		go func() {
			defer close(scopeStopDone)
			g.agentHandler.StopTokenScopeChecks(ctx)
		}()
	}
	g.sshMu.Lock()
	g.sshClosed = true
	sshSrv := g.sshServer
	sshLn := g.sshListener
	// An inherited SSH listener is the gateway's from startup, before
	// unlock binds the server to it.
	inheritedSSH := g.inheritedSSH
	gitHandler := g.gitHandler
	g.sshServer = nil
	g.sshListener = nil
	g.gitHandler = nil
	g.sshMu.Unlock()
	if sshSrv != nil {
		_ = sshSrv.Close()
	}
	// Release the listener before returning, also when Serve has not
	// started yet (and so Close did not close it).
	for _, ln := range []net.Listener{sshLn, inheritedSSH} {
		if ln != nil {
			_ = ln.Close()
		}
	}
	closeGitHandler(gitHandler)
	var closeErr error
	if g.svc != nil {
		closeErr = g.svc.CloseContext(ctx)
	}
	if g.statusServer != nil {
		_ = g.statusServer.Shutdown(ctx)
	}
	if g.agentServer != nil {
		_ = g.agentServer.Shutdown(ctx)
	}
	if scopeStopDone != nil {
		<-scopeStopDone
	}
	if g.agentHandler != nil {
		g.agentHandler.CloseIdleConnections()
	}
	for _, ln := range []net.Listener{g.statusListener, g.agentListener} {
		if ln != nil {
			_ = ln.Close()
		}
	}
	return closeErr
}

func main() {
	// with AGEDEBUG=plugin, age's plugin client (used by sops for plugin
	// keys) copies file keys to stderr, and so into the logs
	os.Unsetenv("AGEDEBUG")

	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "init-ca", "init-namespace", "verify-namespace", "recover-namespace":
			if err := disableCoreDumps(); err != nil {
				fmt.Fprintf(os.Stderr, "gateway: %v\n", err)
				os.Exit(1)
			}
			os.Exit(runIdentitySubcommand(os.Args[1], os.Args[2:], os.Stdout, os.Stderr))
		}
	}

	var (
		showVersion    = flag.Bool("version", false, "print the gateway version and exit")
		configPath     = flag.String("config", "", "path to SOPS-encrypted gateway YAML config (required)")
		allowedTypes   = flag.String("allowed-key-types", "age", "comma-separated allowed SOPS key types")
		allowedRecips  = flag.String("allowed-recipients", "", "comma-separated allowed SOPS recipients (required)")
		minKeyGroups   = flag.Int("min-key-groups", 0, "optional minimum required SOPS key groups (0 = no extra minimum)")
		minThreshold   = flag.Int("min-shamir-threshold", 0, "optional minimum required SOPS shamir_threshold (0 = no extra minimum)")
		statusAddrFlag = flag.String("status-addr", "", "optional override for status_page.addr while locked")
		statusCertFlag = flag.String("status-cert", "", "optional override for status_page.cert while locked")
		statusKeyFlag  = flag.String("status-key", "", "optional override for status_page.key while locked")
		uiClientIDFlag = flag.String("ui-client-id", "", "optional override for OIDC login client_id")
		issuerFlag     = flag.String("idp-issuer", "", "optional override for OIDC issuer URL while locked")
		unlockFlag     = flag.String("unlock", "", "optional comma-separated principals (user:<name>,idp:<group>) allowed to unlock while locked")
		uiAgeRecips    = flag.String("ui-age-recipients", "", "comma-separated age recipients permitted via pasted key on the unlock page")
		statusFD       = flag.Int("status-page-fd", -1, "optional inherited TCP listener fd for status_page.addr")
		agentFD        = flag.Int("listen-fd", -1, "optional inherited TCP listener fd for listen.addr")
		sshFD          = flag.Int("ssh-fd", -1, "optional inherited TCP listener fd for ssh.addr")
		ageKeyFiles    stringSliceFlag
	)
	flag.Var(&ageKeyFiles, "age-key-file", "path to a plain age identity file (repeatable)")
	flag.Parse()
	if *showVersion {
		fmt.Println(buildinfo.Version)
		return
	}

	if strings.TrimSpace(*configPath) == "" {
		fmt.Fprintln(os.Stderr, "gateway: -config is required")
		os.Exit(1)
	}

	if err := disableCoreDumps(); err != nil {
		fmt.Fprintf(os.Stderr, "gateway: %v\n", err)
		os.Exit(1)
	}

	rawYAML, err := os.ReadFile(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gateway: read config %q: %v\n", *configPath, err)
		os.Exit(1)
	}

	inherited, err := inheritListenerFDs(*statusFD, *agentFD, *sshFD)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gateway: %v\n", err)
		os.Exit(1)
	}

	log := auditlog.New(os.Stderr, 200)

	gw, err := startGateway(gatewayOptions{
		rawYAML:                  rawYAML,
		configPath:               *configPath,
		allowedTypes:             splitCSV(*allowedTypes),
		allowedRecipients:        splitCSV(*allowedRecips),
		minKeyGroups:             *minKeyGroups,
		minShamirThreshold:       *minThreshold,
		ageKeyFiles:              ageKeyFiles,
		uiAgeRecipients:          splitCSV(*uiAgeRecips),
		statusAddrOverride:       *statusAddrFlag,
		statusCertOverride:       *statusCertFlag,
		statusKeyOverride:        *statusKeyFlag,
		uiClientIDOverride:       *uiClientIDFlag,
		issuerOverride:           *issuerFlag,
		unlockPrincipalsOverride: splitCSV(*unlockFlag),
		inherited:                inherited,
		log:                      log,
	})
	if err != nil {
		diag := cfgval.Diagnostic(err, "gateway startup failed")
		var discErr *idp.DiscoveryError
		if errors.As(err, &discErr) {
			log.Error("gateway_startup_failed", "reason", diag.Error(), "class", string(discErr.Class))
		} else {
			log.Error("gateway_startup_failed", "reason", diag.Error())
		}
		fmt.Fprintf(os.Stderr, "gateway: %v\n", diag)
		os.Exit(1)
	}

	ctx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()

	// SIGHUP also covers changes to file-backed identities and TLS material.
	sighupCh := make(chan os.Signal, 1)
	signal.Notify(sighupCh, syscall.SIGHUP)
	defer signal.Stop(sighupCh)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-sighupCh:
				gw.reloadCerts(log)
				select {
				case gw.reloadCh <- struct{}{}:
				default:
				}
			}
		}
	}()

	runErr, shutdownErr := runUntilShutdown(ctx, gw, log, 10*time.Second)
	if runErr != nil || shutdownErr != nil {
		if runErr != nil {
			fmt.Fprintf(os.Stderr, "gateway: %v\n", runErr)
		}
		if shutdownErr != nil {
			fmt.Fprintf(os.Stderr, "gateway: shutdown: %v\n", shutdownErr)
		}
		os.Exit(1)
	}
}

func runUntilShutdown(ctx context.Context, gw *runningGateway, log *auditlog.Logger, shutdownTimeout time.Duration) (runErr, shutdownErr error) {
	signaled := false
	select {
	case <-ctx.Done():
		signaled = true
	case err := <-gw.errCh:
		runErr = err
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	var logDone chan struct{}
	if signaled && log != nil {
		// Emit gateway_shutting_down asynchronously so a stalled log writer
		// cannot block shutdown from starting.
		logDone = make(chan struct{})
		go func() {
			defer close(logDone)
			log.Info("gateway_shutting_down")
		}()
	}
	shutdownErr = gw.shutdown(shutdownCtx)
	if logDone != nil {
		if shutdownCtx.Err() == nil {
			// Best-effort brief wait so a non-stalled gateway_shutting_down
			// line flushes before exit without blocking on a stalled writer.
			timer := time.NewTimer(50 * time.Millisecond)
			select {
			case <-logDone:
				timer.Stop()
			case <-shutdownCtx.Done():
				timer.Stop()
			case <-timer.C:
			}
		} else {
			select {
			case <-logDone:
			default:
			}
		}
	}
	return runErr, shutdownErr
}

func startGateway(opts gatewayOptions) (*runningGateway, error) {
	if err := disableCoreDumps(); err != nil {
		return nil, cfgval.Check("disable core dumps failed", err)
	}
	log := opts.log
	if log == nil {
		log = auditlog.New(os.Stderr, 200)
	}

	bootstrapOpts := bootstrapOptions{
		statusAddr: opts.statusAddrOverride, statusCert: opts.statusCertOverride, statusKey: opts.statusKeyOverride,
		uiClientID: opts.uiClientIDOverride, issuer: opts.issuerOverride, unlockPrincipals: opts.unlockPrincipalsOverride,
	}
	statusBS, err := bootstrapOpts.parse(opts.rawYAML)
	if err != nil {
		return nil, cfgval.Check("bootstrap status_page validation failed", err)
	}

	var providers []config.IdentityProvider
	for _, p := range opts.ageKeyFiles {
		providers = append(providers, config.FileIdentityProvider{Path: p})
	}
	if len(opts.uiAgeRecipients) > 0 {
		providers = append(providers, config.UIKeyIdentityProvider{AllowedRecipients: opts.uiAgeRecipients})
	}

	loadOpts := config.LoadOptions{
		AutoSymRecipient: true,
		Policy: config.LoadPolicy{
			AllowedKeyTypes:    opts.allowedTypes,
			AllowedRecipients:  opts.allowedRecipients,
			MinKeyGroups:       opts.minKeyGroups,
			MinShamirThreshold: opts.minShamirThreshold,
		},
		Providers: providers,
	}

	// Construct the credential service BEFORE constructing HTTP handlers so no
	// callback can ever observe an uninitialized Manager pointer.
	unlockCh := make(chan *config.Config, 1)
	mgrOpts := append([]credservice.ManagerOption(nil), opts.managerOpts...)
	mgrOpts = append(mgrOpts, credservice.WithReloadValidation(func(raw []byte, cfg *config.Config, locked bool) error {
		candidate, err := bootstrapOpts.parse(raw)
		if err != nil {
			return cfgval.Diagnostic(err, "raw bootstrap status_page validation failed")
		}
		candidate, err = completeBootstrap(candidate, cfg, locked)
		if err != nil {
			return err
		}
		if locked {
			if _, err := config.ParseBootstrapClientCACert(raw); err != nil {
				return cfgval.Diagnostic(err, "bootstrap agent_identity.ca_cert validation failed")
			}
		}
		// The UI session lifetime applies on reload (see OnReload below).
		candidate.Session = statusBS.Session
		if !reflect.DeepEqual(candidate, statusBS) {
			return errors.New("effective listener or login bootstrap configuration change requires restart")
		}
		return validateGitReload(cfg)
	}))
	mgrOpts = append(mgrOpts, credservice.WithOnUnlock(func(cfg *config.Config) {
		select {
		case unlockCh <- cfg:
		default:
		}
	}))

	if len(opts.unlockPrincipalsOverride) > 0 {
		mgrOpts = append(mgrOpts, credservice.WithUnlockPrincipals(opts.unlockPrincipalsOverride))
	}
	svc, err := credservice.NewManager(opts.rawYAML, loadOpts, log, mgrOpts...)
	if err != nil {
		return nil, cfgval.Check("initialize credential service failed", fmt.Errorf("initialize credential service: %w", err))
	}
	statusBS, err = completeBootstrap(statusBS, svc.Config(), svc.IsLocked())
	if err != nil {
		_ = svc.Close()
		return nil, cfgval.Check(err.Error(), err)
	}

	uiAuth := opts.uiAuthOverride
	if uiAuth == nil {
		idpClient, err := idp.NewClient(idp.Config{
			Issuer:              statusBS.Issuer,
			ClientID:            statusBS.UIClientID,
			ClientSecret:        statusBS.ClientSecret,
			GroupsClaim:         statusBS.GroupsClaim,
			GroupsScope:         statusBS.GroupsScope,
			UsernameClaim:       statusBS.UsernameClaim,
			UsernameClaimUnique: statusBS.UsernameClaimUnique,
			HTTPClient:          opts.oidcHTTPClient,
		})
		if err != nil {
			_ = svc.Close()
			return nil, cfgval.Check("initialize owner UI login client failed", fmt.Errorf("initialize owner UI login client: %w", err))
		}
		capCtx, cancelCap := context.WithTimeout(context.Background(), 15*time.Second)
		capErr := idpClient.CheckCapabilities(capCtx)
		cancelCap()
		if capErr != nil {
			_ = svc.Close()
			var discErr *idp.DiscoveryError
			if errors.As(capErr, &discErr) {
				return nil, cfgval.Check("verify identity provider capabilities: "+discErr.Error(), fmt.Errorf("verify identity provider capabilities: %w", capErr))
			}
			return nil, cfgval.Check("verify identity provider capabilities failed", fmt.Errorf("verify identity provider capabilities: %w", capErr))
		}
		uiAuth = idpClient
	}

	// Bind the owner UI HTTPS listener (external TLS cert outside SOPS, §10b).
	statusReloader, err := tlsutil.NewCertReloader(statusBS.Cert, statusBS.Key.Reveal())
	if err != nil {
		_ = svc.Close()
		return nil, cfgval.Check("load status page TLS certificate failed", fmt.Errorf("load status page TLS certificate: %w", err))
	}
	maxStatusConns := opts.maxStatusConns
	if maxStatusConns <= 0 {
		maxStatusConns = defaultMaxStatusConnections
	}
	statusRaw, err := bindTCP("status_page", opts.inherited.status, statusBS.Addr)
	if err != nil {
		_ = svc.Close()
		return nil, inheritedListenerCheck("listen status page failed", fmt.Errorf("listen status page on %s: %w", statusBS.Addr, err))
	}
	statusLn, err := tlsutil.WrapWithReloaderLimit(statusRaw, statusReloader, maxStatusConns)
	if err != nil {
		_ = statusRaw.Close()
		_ = svc.Close()
		return nil, inheritedListenerCheck("listen status page failed", fmt.Errorf("listen status page on %s: %w", statusBS.Addr, err))
	}
	statusLn = tlsutil.WrapHandshakeListener(statusLn, tlsutil.DefaultHandshakeTimeout, func(err error) {
		log.LogTLSHandshakeError("status", err)
	})

	// Bind the agent HTTPS listener immediately when cert/key are available.
	// Support both external key file paths (reloadable on SIGHUP, works while
	// locked) and inline decrypted private key PEM from SOPS without ever
	// passing key material to os.Stat or echoing it in errors (§3, §12a).

	var (
		agentReloader *tlsutil.CertReloader
		agentLn       net.Listener
	)
	agentTLSOpts := svc.AgentTLSOptions()
	agentTLSOpts.MaxConnections = opts.maxAgentConns
	if agentTLSOpts.MaxConnections <= 0 {
		agentTLSOpts.MaxConnections = defaultMaxAgentConnections
	}
	if tlsutil.IsInlinePEM(statusBS.ListenKey.Reveal()) {
		keyBytes := []byte(statusBS.ListenKey.Reveal())
		cert, err := tlsutil.LoadCertFileWithKeyPEM(statusBS.ListenCert, keyBytes)
		clear(keyBytes)
		if err != nil {
			_ = statusLn.Close()
			_ = svc.Close()
			return nil, cfgval.Check("load agent listener inline TLS key pair failed", fmt.Errorf("load agent listener inline TLS key pair: %w", err))
		}
		agentLn, err = listenAgent(opts.inherited.agent, statusBS.ListenAddr, func(raw net.Listener) (net.Listener, error) {
			return tlsutil.WrapAgent(raw, cert, agentTLSOpts)
		})
		if err != nil {
			_ = statusLn.Close()
			_ = svc.Close()
			return nil, inheritedListenerCheck("listen agent endpoint failed", fmt.Errorf("listen agent endpoint on %s: %w", statusBS.ListenAddr, err))
		}
	} else {
		var err error
		agentReloader, err = tlsutil.NewCertReloader(statusBS.ListenCert, statusBS.ListenKey.Reveal())
		if err != nil {
			_ = statusLn.Close()
			_ = svc.Close()
			return nil, cfgval.Check("load agent listener TLS certificate failed", fmt.Errorf("load agent listener TLS certificate: %w", err))
		}
		agentLn, err = listenAgent(opts.inherited.agent, statusBS.ListenAddr, func(raw net.Listener) (net.Listener, error) {
			return tlsutil.WrapAgentWithReloader(raw, agentReloader, agentTLSOpts)
		})
		if err != nil {
			_ = statusLn.Close()
			_ = svc.Close()
			return nil, inheritedListenerCheck("listen agent endpoint failed", fmt.Errorf("listen agent endpoint on %s: %w", statusBS.ListenAddr, err))
		}
	}
	agentLn = tlsutil.WrapHandshakeListener(agentLn, tlsutil.DefaultHandshakeTimeout, func(err error) {
		log.LogTLSHandshakeError("agent", err)
	})

	errCh := make(chan error, 3)

	effectiveBaseURL := statusBS.EffectiveBaseURL()
	if strings.TrimSpace(statusBS.BaseURL) == "" {
		effectiveBaseURL = (&url.URL{Scheme: "https", Host: statusLn.Addr().String()}).String()
	}
	if err := cfgval.ValidateHTTPSOrigin("status_page.base_url", effectiveBaseURL); err != nil {
		_ = agentLn.Close()
		_ = statusLn.Close()
		_ = svc.Close()
		return nil, err
	}

	ui := statuspage.NewHandler(svc, uiAuth, log, statusBS.Instance,
		statuspage.WithBaseURL(effectiveBaseURL), statuspage.WithSessionLifetime(statusBS.Session))
	// Unlock and each reload apply the current config's session lifetime.
	// The mutex orders reading the config with applying it, so a slower
	// caller never applies an older config over a newer one.
	var uiSessionMu sync.Mutex
	applyUISession := func() {
		uiSessionMu.Lock()
		defer uiSessionMu.Unlock()
		if cfg := svc.Config(); cfg != nil {
			ui.SetSessionLifetime(cfg.StatusPage.Session.Effective())
		}
	}
	svc.OnReload(applyUISession)
	statusHandler := recoverHTTPMiddleware(log, "status", ui)
	statusSrv := &http.Server{
		Handler:           statusHandler,
		ErrorLog:          log.HTTPServerErrorLogger("status"),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		// Keep WriteTimeout above statuspage.LoginAuthTimeout (20s) so timed-out
		// OIDC login callbacks still write an error response cleanly.
		WriteTimeout:   30 * time.Second,
		IdleTimeout:    2 * time.Minute,
		MaxHeaderBytes: 64 << 10,
	}

	var ghOpts []github.Option
	if opts.githubHTTPClient != nil {
		ghOpts = append(ghOpts, github.WithHTTPClient(opts.githubHTTPClient))
	}
	agentHandler := agenthttp.NewWithGitHubOptions(svc, log, ghOpts)
	agentSrv := agenthttp.NewServer(agentHandler)

	gw := &runningGateway{
		svc:            svc,
		statusReloader: statusReloader,
		agentReloader:  agentReloader,
		statusServer:   statusSrv,
		agentServer:    agentSrv,
		agentHandler:   agentHandler,
		statusAddr:     addrString(statusLn),
		agentAddr:      addrString(agentLn),
		statusListener: statusLn,
		agentListener:  agentLn,
		maxSSHConns:    opts.maxSSHConns,
		inheritedSSH:   opts.inherited.ssh,
		doneCh:         make(chan struct{}),
		reloadCh:       make(chan struct{}, 1),
		errCh:          errCh,
	}

	unlockedAtStartup := false
	if cfg := svc.Config(); cfg != nil {
		// Startup already supplied the config. Release the callback's copy so
		// it does not keep the initial decrypted config alive after reload.
		<-unlockCh
		unlockedAtStartup = true
		if err := gw.startSSH(cfg, log); err != nil {
			agentHandler.CloseIdleConnections()
			_ = agentLn.Close()
			_ = statusLn.Close()
			_ = svc.Close()
			return nil, inheritedListenerCheck("start SSH listener failed", err)
		}
	}

	log.Info("status_listener_started", "addr", gw.statusAddr, "locked", svc.IsLocked())
	go func() {
		if err := statusSrv.Serve(statusLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("status listener: %w", err)
		}
	}()

	log.Info("agent_listener_started", "addr", gw.agentAddr, "locked", svc.IsLocked(), "version", buildinfo.Version)
	go func() {
		if err := agentSrv.Serve(agentLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("agent listener: %w", err)
		}
	}()

	// Start the initial token scope check (or unlock watcher) only after the
	// listener startup messages have been emitted and Serve goroutines launched
	// so a stalled scope log write can never block gateway startup.
	if unlockedAtStartup {
		agentHandler.CheckGitHubToken()
	} else {
		go func() {
			select {
			case cfg := <-unlockCh:
				applyUISession()
				if err := gw.startSSH(cfg, log); err != nil {
					errCh <- err
					return
				}
				agentHandler.CheckGitHubToken()
			case <-gw.doneCh:
			}
		}()
	}

	if opts.configPath != "" {
		go gw.watchConfig(opts.configPath, opts.rawYAML)
	}
	return gw, nil
}

func recoverHTTPMiddleware(log *auditlog.Logger, server string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tw := auditlog.NewResponseTracker(w)
		defer func() {
			auditlog.FinishHTTPPanic(tw, recover(), func(stack []string) {
				if log != nil {
					log.Error("http_handler_panic", "server", server, "stack", stack)
				}
			})
		}()
		next.ServeHTTP(tw, r)
	})
}

// listenAgent binds (or takes the inherited) agent listener and wraps it in
// the agent mTLS configuration.
func listenAgent(inherited net.Listener, addr string, wrap func(net.Listener) (net.Listener, error)) (net.Listener, error) {
	raw, err := bindTCP("listen", inherited, addr)
	if err != nil {
		return nil, err
	}
	ln, err := wrap(raw)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	return ln, nil
}

func addrString(ln net.Listener) string {
	if ln == nil || ln.Addr() == nil {
		return ""
	}
	return ln.Addr().String()
}

func splitCSV(s string) []string {
	var out []string
	for part := range strings.SplitSeq(s, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

type bootstrapOptions struct {
	statusAddr, statusCert, statusKey, uiClientID, issuer string
	unlockPrincipals                                      []string
}

// parse reads the cleartext bootstrap and applies the startup flags. With
// all of -status-addr, -status-cert and -status-key set, a bootstrap that
// cannot be read is tolerated: completeBootstrap then fills the listen, login
// and session settings from the decrypted config, which only an unattended
// startup has. A locked startup always needs a readable bootstrap and fails
// in completeBootstrap without one.
func (opts bootstrapOptions) parse(raw []byte) (config.BootstrapStatusPage, error) {
	statusBS, err := config.ParseBootstrapStatusPage(raw)
	if err != nil && (errors.Is(err, config.ErrYAMLReference) || errors.Is(err, config.ErrNonScalarYAMLKey) || opts.statusAddr == "" || opts.statusCert == "" || opts.statusKey == "") {
		return config.BootstrapStatusPage{}, fmt.Errorf("bootstrap status_page config: %w", err)
	}
	if opts.statusAddr != "" {
		statusBS.Addr = opts.statusAddr
	}
	if opts.statusCert != "" {
		statusBS.Cert = opts.statusCert
	}
	if opts.statusKey != "" {
		statusBS.Key = secret.New(opts.statusKey)
	}
	if opts.uiClientID != "" {
		statusBS.UIClientID = opts.uiClientID
	}
	if opts.issuer != "" {
		statusBS.Issuer = opts.issuer
	}
	if len(opts.unlockPrincipals) > 0 {
		for _, p := range opts.unlockPrincipals {
			if err := config.ValidatePrincipal(p); err != nil {
				return config.BootstrapStatusPage{}, fmt.Errorf("invalid -unlock principal: %w", err)
			}
		}
		statusBS.UnlockPrincipals = append([]string(nil), opts.unlockPrincipals...)
	}

	return statusBS, nil
}

func completeBootstrap(statusBS config.BootstrapStatusPage, cfg *config.Config, locked bool) (config.BootstrapStatusPage, error) {
	if locked && len(statusBS.UnlockPrincipals) == 0 {
		return statusBS, errors.New("locked startup requires unlock principals (configure unencrypted unlock: [...] or -unlock)")
	}

	// Fill any listener or UI login fields from the decrypted config if unlocked;
	// when locked, these come from the unencrypted section of the SOPS file.
	if !locked {
		if statusBS.Instance == "" {
			statusBS.Instance = cfg.Instance
		}
		if statusBS.Session == (config.UISessionLifetime{}) {
			statusBS.Session = cfg.StatusPage.Session.Effective()
		}
		if statusBS.ListenAddr == "" {
			statusBS.ListenAddr = cfg.Listen.Addr
		}
		if statusBS.ListenCert == "" {
			statusBS.ListenCert = cfg.Listen.Cert
		}
		if statusBS.ListenKey.IsEmpty() {
			statusBS.ListenKey = cfg.Listen.Key
		}
		if statusBS.UIClientID == "" {
			statusBS.UIClientID = cfg.EffectiveUIClientID()
		}
		if statusBS.Issuer == "" {
			statusBS.Issuer = cfg.IDP.Issuer
		}
		if statusBS.ClientSecret.IsEmpty() {
			statusBS.ClientSecret = cfg.IDP.ClientSecret
		}
		if statusBS.GroupsClaim == "" {
			statusBS.GroupsClaim = cfg.IDP.EffectiveGroupsClaim()
		}
		if statusBS.GroupsScope == "" {
			statusBS.GroupsScope = cfg.IDP.GroupsScope
		}
		if statusBS.UsernameClaim == "" {
			statusBS.UsernameClaim = cfg.IDP.EffectiveUsernameClaim()
			statusBS.UsernameClaimUnique = cfg.IDP.UsernameClaimUnique
		}
	}

	if statusBS.ListenAddr == "" || statusBS.ListenCert == "" || statusBS.ListenKey.IsEmpty() {
		return statusBS, errors.New("listen.addr, listen.cert, and listen.key must be configured")
	}
	return statusBS, nil
}
