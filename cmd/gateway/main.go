// Command gateway runs the Phase 1 credential gateway: in-memory credential
// service, generic OIDC login client, MCP server over streamable HTTP
// (TLS 1.3 + X25519MLKEM768), and the owner status page on its dedicated
// HTTPS listener (§2, §3, §5.6, §10b, §12a).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/buildinfo"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/gitgw"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
	"github.com/rot256/agent-oidc-gateway/internal/mcpserver"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/statuspage"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy"
)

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
	dataDir                  string

	log               *auditlog.Logger
	allowInsecureOIDC bool
	oidcHTTPClient    *http.Client
	managerOpts       []credservice.ManagerOption
	tokenProxyOpts    []tokenproxy.Option
	hcloudProxyOpts   []hcloudproxy.Option
	uiAuthOverride    statuspage.UIAuthClient
}

type runningGateway struct {
	svc            *credservice.Manager
	statusReloader *tlsutil.CertReloader
	agentReloader  *tlsutil.CertReloader
	statusServer   *http.Server
	agentServer    *http.Server
	tokenProxy     *tokenproxy.Handler
	hcloudProxy    *hcloudproxy.Handler
	statusAddr     string
	agentAddr      string
	sshMu          sync.Mutex
	sshClosed      bool
	sshServer      *sshgw.Server
	gitHandler     *gitgw.Handler
	dataDir        string
	tempDataDir    string
	doneCh         chan struct{}
	reloadCh       chan struct{}
	errCh          chan error
}

func (g *runningGateway) startSSH(cfg *config.Config, log *auditlog.Logger) error {
	if cfg == nil || strings.TrimSpace(cfg.SSH.Addr) == "" {
		return nil
	}

	gitHandler, tempDataDir, err := g.newGitHandler(cfg, log)
	if err != nil {
		return err
	}

	sshSrv, err := sshgw.NewServer(sshgw.Config{
		HostKeyPEM: cfg.SSH.HostKey,
		CAKeyPEM:   cfg.SSH.CAKey,
		GitHandler: gitHandler,
	}, g.svc, log)
	if err != nil {
		closeGitHandler(gitHandler, tempDataDir)
		return fmt.Errorf("initialize ssh server: %w", err)
	}
	sshLn, err := net.Listen("tcp", cfg.SSH.Addr)
	if err != nil {
		_ = sshSrv.Close()
		closeGitHandler(gitHandler, tempDataDir)
		return fmt.Errorf("listen ssh on %s: %w", cfg.SSH.Addr, err)
	}

	g.sshMu.Lock()
	if g.sshClosed {
		g.sshMu.Unlock()
		_ = sshLn.Close()
		_ = sshSrv.Close()
		closeGitHandler(gitHandler, tempDataDir)
		return nil
	}
	g.sshServer = sshSrv
	g.gitHandler = gitHandler
	g.tempDataDir = tempDataDir
	addr := addrString(sshLn)
	g.sshMu.Unlock()

	log.Info("ssh_listener_started",
		"addr", addr,
		"host_key_fingerprint", ssh.FingerprintSHA256(sshSrv.HostPublicKey()),
	)
	go func() {
		if err := sshSrv.Serve(sshLn); err != nil {
			g.errCh <- fmt.Errorf("ssh listener: %w", err)
		}
	}()
	return nil
}

func (g *runningGateway) reloadCerts(log *auditlog.Logger) {
	if err := g.statusReloader.Reload(); err != nil {
		log.Warn("status_cert_reload_failed", "error", err.Error())
	} else {
		log.Info("status_cert_reloaded")
	}
	if g.agentReloader != nil {
		if err := g.agentReloader.Reload(); err != nil {
			log.Warn("agent_cert_reload_failed", "error", err.Error())
		} else {
			log.Info("agent_cert_reloaded")
		}
	}
}

func (g *runningGateway) shutdown(ctx context.Context) {
	g.sshMu.Lock()
	alreadyClosed := g.sshClosed
	g.sshClosed = true
	sshSrv := g.sshServer
	gitHandler := g.gitHandler
	tempDataDir := g.tempDataDir
	g.sshServer = nil
	g.gitHandler = nil
	g.tempDataDir = ""
	g.sshMu.Unlock()
	if !alreadyClosed && g.doneCh != nil {
		close(g.doneCh)
	}
	if sshSrv != nil {
		_ = sshSrv.Close()
	}
	closeGitHandler(gitHandler, tempDataDir)
	if g.statusServer != nil {
		_ = g.statusServer.Shutdown(ctx)
	}
	if g.agentServer != nil {
		_ = g.agentServer.Shutdown(ctx)
	}
	if g.tokenProxy != nil {
		g.tokenProxy.CloseIdleConnections()
	}
	if g.hcloudProxy != nil {
		g.hcloudProxy.CloseIdleConnections()
	}
	if g.svc != nil {
		_ = g.svc.Close()
	}
}

// Integration builds can inject upstream fixtures before startup.
var managerOptions []credservice.ManagerOption
var hcloudOptions []hcloudproxy.Option

func main() {
	// with AGEDEBUG=plugin, age's plugin client (used by sops for plugin
	// keys) copies file keys to stderr, and so into the logs
	os.Unsetenv("AGEDEBUG")

	if code, handled := gitgw.MaybeRunHelper(os.Args); handled {
		os.Exit(code)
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
		dataDirFlag    = flag.String("data-dir", "", "optional data directory for gateway state such as git mirrors")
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

	rawYAML, err := os.ReadFile(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gateway: read config %q: %v\n", *configPath, err)
		os.Exit(1)
	}

	// TODO(phase-2): set PR_SET_DUMPABLE=0 on Linux and split front, git worker,
	// and credential service into separate processes connected over private sockets (§2, §10).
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
		dataDir:                  *dataDirFlag,
		managerOpts:              managerOptions,
		hcloudProxyOpts:          hcloudOptions,
		log:                      log,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "gateway: %v\n", err)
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

	var runErr error
	select {
	case <-ctx.Done():
		log.Info("gateway_shutting_down")
	case err := <-gw.errCh:
		runErr = err
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	gw.shutdown(shutdownCtx)
	if runErr != nil {
		fmt.Fprintf(os.Stderr, "gateway: %v\n", runErr)
		os.Exit(1)
	}
}

func startGateway(opts gatewayOptions) (*runningGateway, error) {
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
		return nil, err
	}

	var providers []config.IdentityProvider
	for _, p := range opts.ageKeyFiles {
		providers = append(providers, config.FileIdentityProvider{Path: p})
	}
	hasSym, symErr := config.HasSymRecipient(opts.rawYAML)
	if symErr != nil {
		return nil, fmt.Errorf("inspect sops recipients: %w", symErr)
	}
	if hasSym {
		providers = append(providers, config.PassphraseIdentityProvider{})
	}
	if len(opts.uiAgeRecipients) > 0 {
		providers = append(providers, config.UIKeyIdentityProvider{AllowedRecipients: opts.uiAgeRecipients})
	}

	loadOpts := config.LoadOptions{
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
		return nil, fmt.Errorf("initialize credential service: %w", err)
	}
	statusBS, err = completeBootstrap(statusBS, svc.Config(), svc.IsLocked())
	if err != nil {
		_ = svc.Close()
		return nil, err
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
			AllowInsecureHTTP:   opts.allowInsecureOIDC,
		})
		if err != nil {
			_ = svc.Close()
			return nil, fmt.Errorf("initialize owner UI login client: %w", err)
		}
		capCtx, cancelCap := context.WithTimeout(context.Background(), 15*time.Second)
		capErr := idpClient.CheckCapabilities(capCtx)
		cancelCap()
		if capErr != nil {
			_ = svc.Close()
			return nil, fmt.Errorf("verify identity provider capabilities: %w", capErr)
		}
		uiAuth = idpClient
	}

	// Bind the owner UI HTTPS listener (external TLS cert outside SOPS, §10b).
	statusReloader, err := tlsutil.NewCertReloader(statusBS.Cert, statusBS.Key)
	if err != nil {
		_ = svc.Close()
		return nil, fmt.Errorf("load status page TLS certificate: %w", err)
	}
	statusLn, err := tlsutil.ListenWithReloader(statusBS.Addr, statusReloader)
	if err != nil {
		_ = svc.Close()
		return nil, fmt.Errorf("listen status page on %s: %w", statusBS.Addr, err)
	}

	// Bind the agent MCP HTTPS listener immediately when cert/key are available.
	// Support both external key file paths (reloadable on SIGHUP, works while
	// locked) and inline decrypted private key PEM from SOPS without ever
	// passing key material to os.Stat or echoing it in errors (§3, §12a).

	var (
		agentReloader *tlsutil.CertReloader
		agentLn       net.Listener
	)
	if tlsutil.IsInlinePEM(statusBS.ListenKey) {
		keyBytes := []byte(statusBS.ListenKey)
		cert, err := tlsutil.LoadCertFileWithKeyPEM(statusBS.ListenCert, keyBytes)
		clear(keyBytes)
		if err != nil {
			_ = statusLn.Close()
			_ = svc.Close()
			return nil, fmt.Errorf("load agent listener inline TLS key pair: %w", err)
		}
		agentLn, err = tlsutil.Listen(statusBS.ListenAddr, cert)
		if err != nil {
			_ = statusLn.Close()
			_ = svc.Close()
			return nil, fmt.Errorf("listen agent endpoint on %s: %w", statusBS.ListenAddr, err)
		}
	} else {
		var err error
		agentReloader, err = tlsutil.NewCertReloader(statusBS.ListenCert, statusBS.ListenKey)
		if err != nil {
			_ = statusLn.Close()
			_ = svc.Close()
			return nil, fmt.Errorf("load agent listener TLS certificate: %w", err)
		}
		agentLn, err = tlsutil.ListenWithReloader(statusBS.ListenAddr, agentReloader)
		if err != nil {
			_ = statusLn.Close()
			_ = svc.Close()
			return nil, fmt.Errorf("listen agent endpoint on %s: %w", statusBS.ListenAddr, err)
		}
	}

	errCh := make(chan error, 3)

	effectiveBaseURL := statusBS.EffectiveBaseURL()
	if strings.TrimSpace(statusBS.BaseURL) == "" {
		effectiveBaseURL = "https://" + statusLn.Addr().String()
	}

	statusSrv := &http.Server{
		Handler:           statuspage.NewHandler(svc, uiAuth, log, statusBS.Instance, statuspage.WithBaseURL(effectiveBaseURL)),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
	}

	tokenProxyHandler := tokenproxy.NewHandler(svc, log, opts.tokenProxyOpts...)
	hcloudProxyHandler := hcloudproxy.NewHandler(svc, log, opts.hcloudProxyOpts...)
	agentMux := http.NewServeMux()
	agentMux.Handle("/mcp", mcpserver.NewHTTPHandler(svc, log))
	agentMux.Handle("/fwd/", tokenProxyHandler)
	agentMux.HandleFunc(aws.Endpoint, svc.ServeAWSCredentials)
	agentMux.Handle("/hcloud/", hcloudProxyHandler)
	agentMux.Handle("/hetzner/", hcloudProxyHandler)
	// TODO(phase-2): mount commit signing (§7) and git transport (§6.2).
	agentSrv := &http.Server{
		Handler:           agentMux,
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      16 * time.Minute, // covers 15m access_status long-poll (§5.2)
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
	}

	gw := &runningGateway{
		svc:            svc,
		statusReloader: statusReloader,
		agentReloader:  agentReloader,
		statusServer:   statusSrv,
		agentServer:    agentSrv,
		tokenProxy:     tokenProxyHandler,
		hcloudProxy:    hcloudProxyHandler,
		statusAddr:     addrString(statusLn),
		agentAddr:      addrString(agentLn),
		dataDir:        opts.dataDir,
		doneCh:         make(chan struct{}),
		reloadCh:       make(chan struct{}, 1),
		errCh:          errCh,
	}

	if cfg := svc.Config(); cfg != nil {
		// Startup already supplied the config. Release the callback's copy so
		// it does not keep the initial decrypted config alive after reload.
		<-unlockCh
		if err := gw.startSSH(cfg, log); err != nil {
			_ = agentLn.Close()
			_ = statusLn.Close()
			_ = svc.Close()
			return nil, err
		}
	} else {
		go func() {
			select {
			case cfg := <-unlockCh:
				if err := gw.startSSH(cfg, log); err != nil {
					errCh <- err
				}
			case <-gw.doneCh:
			}
		}()
	}

	log.Info("status_listener_started", "addr", gw.statusAddr, "locked", svc.IsLocked())
	go func() {
		if err := statusSrv.Serve(statusLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("status listener: %w", err)
		}
	}()

	log.Info("agent_listener_started", "addr", gw.agentAddr, "locked", svc.IsLocked())
	go func() {
		if err := agentSrv.Serve(agentLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("agent listener: %w", err)
		}
	}()

	if opts.configPath != "" {
		go gw.watchConfig(opts.configPath, opts.rawYAML)
	}
	return gw, nil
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

func (opts bootstrapOptions) parse(raw []byte) (config.BootstrapStatusPage, error) {
	statusBS, err := config.ParseBootstrapStatusPage(raw)
	if err != nil && (opts.statusAddr == "" || opts.statusCert == "" || opts.statusKey == "") {
		return config.BootstrapStatusPage{}, fmt.Errorf("bootstrap status_page config: %w", err)
	}
	if opts.statusAddr != "" {
		statusBS.Addr = opts.statusAddr
	}
	if opts.statusCert != "" {
		statusBS.Cert = opts.statusCert
	}
	if opts.statusKey != "" {
		statusBS.Key = opts.statusKey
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
		if statusBS.ListenAddr == "" {
			statusBS.ListenAddr = cfg.Listen.Addr
		}
		if statusBS.ListenCert == "" {
			statusBS.ListenCert = cfg.Listen.Cert
		}
		if statusBS.ListenKey == "" {
			statusBS.ListenKey = cfg.Listen.Key
		}
		if statusBS.UIClientID == "" {
			statusBS.UIClientID = cfg.EffectiveUIClientID()
		}
		if statusBS.Issuer == "" {
			statusBS.Issuer = cfg.IDP.Issuer
		}
		if statusBS.ClientSecret == "" {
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

	if statusBS.ListenAddr == "" || statusBS.ListenCert == "" || statusBS.ListenKey == "" {
		return statusBS, errors.New("listen.addr, listen.cert, and listen.key must be configured")
	}
	return statusBS, nil
}
