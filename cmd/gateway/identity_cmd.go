package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/namestore"
)

func runIdentitySubcommand(subcmd string, args []string, stdout, stderr io.Writer) int {
	var err error
	switch subcmd {
	case "init-ca":
		err = runInitCA(args, stdout, stderr)
	case "init-namespace":
		err = runInitNamespace(args, stdout, stderr)
	case "verify-namespace", "recover-namespace":
		err = runNamespaceCheck(subcmd, args, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "gateway: unknown subcommand %q\n", subcmd)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "gateway %s: %v\n", subcmd, err)
		return 1
	}
	return 0
}

func writeExclusiveFile0600(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(data)
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil {
		_ = os.Remove(path)
		return writeErr
	}
	if syncErr != nil {
		_ = os.Remove(path)
		return syncErr
	}
	return closeErr
}

func isTTYWriter(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

func runInitCA(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("init-ca", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cn := fs.String("cn", "agent-oidc-gateway client CA", "Common Name for the ML-DSA-65 client CA certificate")
	validity := fs.Duration("validity", agentpki.DefaultCAValidity, "client CA validity duration")
	certOut := fs.String("cert-out", "", "path to write client CA certificate PEM (0600, no overwrite)")
	keyOut := fs.String("key-out", "", "path to write client CA PKCS#8 private key PEM (0600, no overwrite)")
	stdoutSOPS := fs.Bool("stdout-sops", false, "emit YAML ca_cert/ca_key snippet to non-TTY stdout for piping into SOPS")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	if *validity <= 0 {
		return errors.New("validity must be positive")
	}

	hasFiles := *certOut != "" || *keyOut != ""
	if *stdoutSOPS && hasFiles {
		return errors.New("--stdout-sops cannot be combined with --cert-out/--key-out")
	}
	if !*stdoutSOPS && (*certOut == "" || *keyOut == "") {
		return errors.New("both --cert-out and --key-out are required (or pass --stdout-sops to pipe into SOPS)")
	}
	if *stdoutSOPS && isTTYWriter(stdout) {
		return errors.New("--stdout-sops refuses to write private key material to a terminal")
	}

	ca, err := agentpki.GenerateCA(*cn, time.Now().UTC(), *validity)
	if err != nil {
		return err
	}

	if !*stdoutSOPS {
		if err := writeExclusiveFile0600(*certOut, ca.CertPEM); err != nil {
			return fmt.Errorf("write cert: %w", err)
		}
		if err := writeExclusiveFile0600(*keyOut, ca.KeyPEM); err != nil {
			_ = os.Remove(*certOut)
			return fmt.Errorf("write key: %w", err)
		}
		fmt.Fprintf(stdout, "issuer_spki: %s\nnot_before: %s\nnot_after: %s\n",
			ca.SPKIDigest,
			ca.Cert.NotBefore.UTC().Format(time.RFC3339),
			ca.Cert.NotAfter.UTC().Format(time.RFC3339),
		)
		return nil
	}

	fmt.Fprintf(stdout, "# issuer_spki: %s\n", ca.SPKIDigest)
	fmt.Fprintf(stdout, "# not_before: %s\n", ca.Cert.NotBefore.UTC().Format(time.RFC3339))
	fmt.Fprintf(stdout, "# not_after: %s\n", ca.Cert.NotAfter.UTC().Format(time.RFC3339))
	fmt.Fprintln(stdout, "# gateway-bootstrap")
	fmt.Fprintln(stdout, "ca_cert: |")
	for line := range strings.SplitSeq(strings.TrimRight(string(ca.CertPEM), "\n"), "\n") {
		fmt.Fprintf(stdout, "  %s\n", line)
	}
	fmt.Fprintln(stdout, "ca_key: |")
	for line := range strings.SplitSeq(strings.TrimRight(string(ca.KeyPEM), "\n"), "\n") {
		fmt.Fprintf(stdout, "  %s\n", line)
	}
	return nil
}

func runInitNamespace(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("init-namespace", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "absolute path to the durable namespace state directory (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	if strings.TrimSpace(*dir) == "" {
		return errors.New("--dir is required")
	}

	rep, err := namestore.Init(*dir)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "namespace_id: %s\nrevision: %d\nsha256: %s\n",
		rep.NamespaceID, rep.Revision, rep.SHA256)
	return nil
}

func runNamespaceCheck(command string, args []string, stdout, stderr io.Writer) error {
	recover := command == "recover-namespace"
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		checkpoint := "--expect-namespace-id <id> --expect-revision <rev> --expect-sha256 <sha256>"
		if recover {
			fmt.Fprintf(stderr, "Usage: gateway %s --dir <abs-path> %s\n", command, checkpoint)
			fmt.Fprintln(stderr, "Verifies the checkpoint and clears the fence while holding the writer lock.")
			fmt.Fprintln(stderr, "Use only an independent final checkpoint and confirm there were no later writes.")
		} else {
			fmt.Fprintf(stderr, "Usage: gateway %s --dir <abs-path> [--client <name>] [%s]\n", command, checkpoint)
			fmt.Fprintln(stderr, "Validates a quiesced namespace store on disk.")
		}
		fs.PrintDefaults()
	}
	dir := fs.String("dir", "", "absolute path to the durable namespace state directory (required)")
	var client string
	if !recover {
		fs.StringVar(&client, "client", "", "optional client name to inspect durable watermark and cutoff")
	}
	expectNS := fs.String("expect-namespace-id", "", "expected independent checkpoint namespace ID")
	expectRev := fs.String("expect-revision", "", "expected independent checkpoint revision")
	expectSHA := fs.String("expect-sha256", "", "expected independent checkpoint SHA-256 digest")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	if strings.TrimSpace(*dir) == "" {
		return errors.New("--dir is required")
	}

	var (
		rep namestore.VerificationReport
		err error
	)
	anyExpect := *expectNS != "" || *expectRev != "" || *expectSHA != ""
	if recover || anyExpect {
		if *expectNS == "" || *expectRev == "" || *expectSHA == "" {
			return errors.New("--expect-namespace-id, --expect-revision, and --expect-sha256 must all be provided together")
		}
		rev, parseErr := strconv.ParseUint(strings.TrimSpace(*expectRev), 10, 64)
		if parseErr != nil {
			return fmt.Errorf("invalid --expect-revision %q: %w", *expectRev, parseErr)
		}
		checkpoint := namestore.Checkpoint{
			NamespaceID: strings.TrimSpace(*expectNS),
			Revision:    rev,
			HasRevision: true,
			SHA256:      strings.TrimSpace(*expectSHA),
		}
		if recover {
			store, openErr := namestore.OpenRecovered(*dir, checkpoint)
			if openErr != nil {
				return openErr
			}
			rep = store.Inspect()
			err = store.Close()
		} else {
			rep, err = namestore.VerifyCheckpoint(*dir, checkpoint)
		}
	} else {
		rep, err = namestore.Verify(*dir)
	}
	if err != nil {
		return err
	}

	fmt.Fprintf(stdout, "namespace_id: %s\nrevision: %d\nsha256: %s\nfenced: %t\nslugs: %d\nenrollments: %d\ncompacted_enrollments: %d\nsnapshot_bytes: %d/%d\n",
		rep.NamespaceID, rep.Revision, rep.SHA256, rep.Fenced, rep.SlugCount, rep.EnrollmentCount, rep.CompactedEnrollments, rep.SnapshotBytes, rep.MaxSnapshotBytes)
	clientNames := make([]string, 0, len(rep.Clients))
	for name := range rep.Clients {
		clientNames = append(clientNames, name)
	}
	slices.Sort(clientNames)
	for _, name := range clientNames {
		fmt.Fprintf(stdout, "client_introduced_slugs.%s: %d\n", name, rep.Clients[name].IntroducedSlugs)
	}

	if name := strings.TrimSpace(client); name != "" {
		rec, exists := rep.Clients[name]
		fmt.Fprintf(stdout, "client: %s\n", name)
		if !exists {
			fmt.Fprintln(stdout, "present: false")
			fmt.Fprintln(stdout, "watermark: none")
			fmt.Fprintln(stdout, "cutoff: none")
			return nil
		}
		fmt.Fprintln(stdout, "present: true")
		fmt.Fprintf(stdout, "introduced_slugs: %d\n", rec.IntroducedSlugs)
		fmt.Fprintf(stdout, "removed: %t\n", rec.Removed)
		if rec.HasWatermark {
			fmt.Fprintf(stdout, "watermark: %s (%d)\n",
				time.Unix(0, rec.WatermarkUnixNano).UTC().Format(time.RFC3339Nano),
				rec.WatermarkUnixNano,
			)
		} else {
			fmt.Fprintln(stdout, "watermark: none")
		}
		if rec.HasCutoff {
			fmt.Fprintf(stdout, "cutoff: %s (%d)\n",
				time.Unix(0, rec.CutoffUnixNano).UTC().Format(time.RFC3339Nano),
				rec.CutoffUnixNano,
			)
		} else {
			fmt.Fprintln(stdout, "cutoff: none")
		}
	}
	return nil
}
