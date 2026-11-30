package cmd

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/nokey-ai/nokey/internal/approval"
	"github.com/nokey-ai/nokey/internal/env"
	iexec "github.com/nokey-ai/nokey/internal/exec"
	"github.com/nokey-ai/nokey/internal/keyring"
	"github.com/nokey-ai/nokey/internal/policy"
	"github.com/nokey-ai/nokey/internal/proxy"
	"github.com/nokey-ai/nokey/internal/redact"
	"github.com/nokey-ai/nokey/internal/sensitive"
	"github.com/nokey-ai/nokey/internal/session"
	"github.com/spf13/cobra"
)

// Injectable function vars for testing.
var (
	execRunFn   = iexec.Run
	redactRunFn = redact.Run
	osExitFn    = os.Exit
)

var (
	enableRedact  bool
	enableIsolate bool
	onlySecrets   string
	exceptSecrets string
	skipConfirm   bool
	authMethod    string
)

var execCmd = &cobra.Command{
	Use:   "exec -- COMMAND [ARGS...]",
	Short: "Execute a command with secrets injected as environment variables",
	Long: `Execute a command with stored secrets injected as environment variables.

By default, you will be prompted to confirm which secrets to inject (security feature).
Use --yes to skip confirmation, or --only/--except to selectively filter secrets.

Security Options:
  --only          Only inject specific secrets (comma-separated)
  --except        Exclude specific secrets (comma-separated)
  --yes           Skip confirmation prompt (use with caution)
  --auth-method   Authentication method (pin, none); it can require a PIN
                  the config doesn't, but never skip one it does
  --isolate       Route HTTP(S) through the nokey proxy, which refuses hosts
                  without a proxy rule (needs the client to honour proxy env vars)

Examples:
  # Confirm before injecting (default - shows what will be injected)
  nokey exec -- claude "do the thing"

  # Only inject specific secrets (most secure)
  nokey exec --only OPENAI_API_KEY -- claude "do the thing"

  # Inject all except certain secrets
  nokey exec --except DATABASE_URL,AWS_SECRET -- python script.py

  # Skip confirmation (original behavior)
  nokey exec --yes -- cursor .

  # Combine with redaction for extra safety
  nokey exec --only GITHUB_TOKEN --redact -- gh api /user

  # Require the PIN for this run even if the config doesn't
  nokey exec --auth-method pin -- command

  # Block egress to hosts without a proxy rule
  nokey exec --isolate -- curl https://api.openai.com/v1/models`,
	Args:                  cobra.MinimumNArgs(1),
	DisableFlagsInUseLine: true,
	RunE:                  runExec,
}

func init() {
	rootCmd.AddCommand(execCmd)
	execCmd.Flags().BoolVar(&enableRedact, "redact", false, "Enable output redaction (replaces secret values with [REDACTED:KEY_NAME])")
	execCmd.Flags().StringVar(&onlySecrets, "only", "", "Only inject these secrets (comma-separated, e.g., API_KEY,TOKEN)")
	execCmd.Flags().StringVar(&exceptSecrets, "except", "", "Exclude these secrets (comma-separated)")
	execCmd.Flags().BoolVar(&skipConfirm, "yes", false, "Skip confirmation prompt (inject all secrets without asking)")
	execCmd.Flags().StringVar(&authMethod, "auth-method", "", "Authentication method (pin, none); can require a PIN the config does not, never skip one it does")
	execCmd.Flags().BoolVar(&enableIsolate, "isolate", false, "Route HTTP(S) through the nokey proxy, which refuses hosts without a proxy rule (clients must honour proxy env vars)")
}

func runExec(cmd *cobra.Command, args []string) error {
	// Get all secrets
	store, err := getKeyring()
	if err != nil {
		return fmt.Errorf("failed to open keyring: %w\n\nRun 'nokey status' to check your setup", err)
	}

	// Get auth method: the flag may strengthen the configured method but
	// never weaken it
	authMethodUsed, err := resolveAuthMethod(store, authMethod)
	if err != nil {
		return err
	}

	// Parse session TTL for PIN caching.
	sessionTTL, err := session.ParseTTL(cfg.Auth.SessionTTL)
	if err != nil {
		return fmt.Errorf("config error: %w", err)
	}

	// Apply --only/--except to the names first so that only the selected
	// values are read from the keyring, as export does.
	names, err := store.List()
	if err != nil {
		return fmt.Errorf("failed to retrieve secrets: %w", err)
	}
	if len(names) == 0 {
		fmt.Fprintln(os.Stderr, "Warning: no secrets stored")
	}
	if onlySecrets != "" && exceptSecrets != "" {
		return fmt.Errorf("cannot use both --only and --except flags")
	}
	names, err = env.FilterNames(names, onlySecrets, exceptSecrets)
	if err != nil {
		return err
	}
	if names == nil {
		// nil would mean "every secret" to getSecretsForMethod
		names = []string{}
	}

	secrets, err := getSecretsForMethod(store, authMethodUsed, sessionTTL, true, names)
	if err != nil {
		return err
	}

	defer sensitive.ClearMap(secrets)
	// Secrets are injected as environment variables, so one stored under a
	// name such as BASH_ENV would steer the command.
	for name := range secrets {
		if env.ReservedSecretName(name) {
			return keyring.ReservedNameError(name)
		}
	}

	// Enforce policy rules from policies.yaml, as the MCP server and proxy
	// do. auth.cli_enforce_policy: false used to switch this off, but
	// config.yaml is writable by any process running as the user, so it no
	// longer can.
	configDir, err := getConfigDir()
	if err != nil {
		return fmt.Errorf("failed to resolve config dir for policy check: %w", err)
	}
	pol, err := loadApprovedPolicy(store, configDir)
	if err != nil {
		return fmt.Errorf("failed to load policy: %w", err)
	}
	secretNames := make([]string, 0, len(secrets))
	for name := range secrets {
		secretNames = append(secretNames, name)
	}
	sort.Strings(secretNames)
	if checkErr := pol.Check(args[0], secretNames); checkErr != nil {
		AppFromCmd(cmd).RecordAudit(store, "exec:policy_deny", args[0], authMethodUsed, secretNames, false, checkErr.Error())
		return fmt.Errorf("%w\n\nEdit %s/policies.yaml to allow this, then run 'nokey policy approve'", checkErr, configDir)
	}
	// token_required rules exist to stop an agent reaching a secret
	// without a minted session token. Tokens only exist inside the MCP
	// server, so the CLI must refuse rather than quietly skip the rule.
	if pol.RequiresToken(args[0], secretNames) {
		msg := fmt.Sprintf("policy requires a session token for %q with these secrets; session tokens exist only in the MCP server, so run this through nokey's MCP tools", policy.CommandKey(args[0]))
		AppFromCmd(cmd).RecordAudit(store, "exec:policy_deny", args[0], authMethodUsed, secretNames, false, msg)
		return fmt.Errorf("%s\n\nEdit %s/policies.yaml to drop token_required for this command, then run 'nokey policy approve'", msg, configDir)
	}
	// approval: always needs the person at the machine: the presence
	// dialog, or a fresh PIN where there is none. The PIN session ticket
	// doesn't count, and neither does the y/N prompt below.
	//
	// So does running with no policy at all. A process running as the user
	// can delete the approved digest from the keychain with the OS's own
	// tools and remove policies.yaml, which leaves no policy; that must not
	// leave no gate.
	if (pol == nil && len(secretNames) > 0) || pol.RequiresApproval(args[0], secretNames) {
		if err := confirmHuman(cmdContext(cmd), store, presenceReason(args[0], secretNames, approval.FormatArgs(args[1:]), false), false); err != nil {
			AppFromCmd(cmd).RecordAudit(store, "exec:approval_denied", args[0], authMethodUsed, secretNames, false, err.Error())
			return fmt.Errorf("approval denied: %w", err)
		}
	}

	// Show confirmation prompt unless --yes flag or skip_confirm config is set
	if !skipConfirm && !cfg.Auth.SkipConfirm {
		confirmed, err := confirmSecrets(secrets, args[0])
		if err != nil {
			return err
		}
		if !confirmed {
			return fmt.Errorf("aborted")
		}
	}

	if len(secrets) == 0 {
		fmt.Fprintln(os.Stderr, "Warning: no secrets will be injected")
	}

	// Override with config default if flag not explicitly set
	if !cmd.Flags().Changed("redact") {
		enableRedact = cfg.RedactByDefault
	}

	// Set up egress-filtering proxy if --isolate is enabled.
	var proxyEnv []string
	stopProxy := func() {}
	if enableIsolate {
		env, cleanup, err := setupIsolationProxy(store, pol, secrets)
		if err != nil {
			return err
		}
		defer cleanup()
		proxyEnv = env
		stopProxy = cleanup
	}

	// Execute the command
	var exitCode int
	var execErr error
	if enableRedact {
		exitCode, execErr = redactRunFn(args[0], args[1:], secrets, proxyEnv...)
	} else {
		exitCode, execErr = execRunFn(args[0], args[1:], secrets, proxyEnv...)
	}

	// Record audit entry
	{
		secretNames := make([]string, 0, len(secrets))
		for name := range secrets {
			secretNames = append(secretNames, name)
		}
		errorMsg := ""
		if execErr != nil {
			errorMsg = execErr.Error()
		}
		AppFromCmd(cmd).RecordAudit(store, "exec", args[0], authMethodUsed, secretNames, execErr == nil && exitCode == 0, errorMsg)
	}

	if execErr != nil {
		return execErr
	}

	// Exit with the same code as the subprocess. os.Exit skips deferred
	// calls, so stop the proxy and wipe the secrets first.
	stopProxy()
	sensitive.ClearMap(secrets)
	osExitFn(exitCode)
	return nil
}

// confirmSecrets shows a confirmation prompt asking the user to approve
// secret injection. It reads stdin, which any caller can answer, so it
// guards against mistakes, not against a program running nokey: policy
// approval goes through confirmHuman.
func confirmSecrets(secrets map[string]string, command string) (bool, error) {
	if len(secrets) == 0 {
		return true, nil
	}

	// Get sorted list of secret names
	names := make([]string, 0, len(secrets))
	for name := range secrets {
		names = append(names, name)
	}
	sort.Strings(names)

	// Show what will be injected
	fmt.Fprintf(os.Stderr, "\n")
	fmt.Fprintf(os.Stderr, "Command '%s' will have access to %d secret(s):\n", command, len(secrets))
	for _, name := range names {
		fmt.Fprintf(os.Stderr, "  • %s\n", name)
	}
	fmt.Fprintf(os.Stderr, "\n")
	fmt.Fprintf(os.Stderr, "⚠️  The subprocess will be able to read these secrets from its environment.\n")
	fmt.Fprintf(os.Stderr, "   Only proceed if you trust this command.\n")
	fmt.Fprintf(os.Stderr, "\n")
	fmt.Fprintf(os.Stderr, "Continue? [y/N]: ")

	// Read response
	reader := bufio.NewReader(os.Stdin)
	response, err := reader.ReadString('\n')
	if err != nil {
		return false, fmt.Errorf("failed to read confirmation: %w", err)
	}

	response = strings.ToLower(strings.TrimSpace(response))
	return response == "y" || response == "yes", nil
}

// setupIsolationProxy starts a local proxy that blocks egress to hosts without
// a matching proxy rule in pol, the approved policy. The CA key is kept in
// store. Returns env vars to inject and a cleanup function.
func setupIsolationProxy(store *keyring.Store, pol *policy.Policy, secrets map[string]string) ([]string, func(), error) {
	noop := func() {}

	// Determine config directory.
	configDir, err := getConfigDir()
	if err != nil {
		return nil, noop, fmt.Errorf("failed to get config directory: %w", err)
	}

	rules := pol.ProxyRules()
	if len(rules) == 0 {
		return nil, noop, fmt.Errorf("--isolate requires at least one proxy rule in %s/policies.yaml", configDir)
	}

	// Load or create the local CA.
	ca, err := proxy.LoadOrCreateCA(configDir, caKeys{store}, proxy.RuleHosts(rules))
	if err != nil {
		return nil, noop, fmt.Errorf("failed to load CA: %w", err)
	}

	srv := proxy.NewServer(ca, rules, secrets, recordAudit)
	srv.SetBlockUnmatched(true)

	if _, err := srv.Start("127.0.0.1:0"); err != nil {
		return nil, noop, fmt.Errorf("failed to start isolation proxy: %w", err)
	}

	cleanup := func() {
		_ = srv.Stop(context.Background())
	}

	// The URL carries the proxy's credential: only this child may use it.
	proxyURL := srv.URL()
	certFile := configDir + "/ca/ca-cert.pem"

	envVars := []string{
		"http_proxy=" + proxyURL,
		"https_proxy=" + proxyURL,
		"HTTP_PROXY=" + proxyURL,
		"HTTPS_PROXY=" + proxyURL,
		"all_proxy=" + proxyURL,
		"ALL_PROXY=" + proxyURL,
		// Clear any inherited bypass list, which would let the child
		// reach hosts directly and skip the egress filter.
		"no_proxy=",
		"NO_PROXY=",
		"SSL_CERT_FILE=" + certFile,
		"NODE_EXTRA_CA_CERTS=" + certFile,
		"REQUESTS_CA_BUNDLE=" + certFile,
	}

	return envVars, cleanup, nil
}

// authMethodFactors lists the factors each auth method requires.
var authMethodFactors = map[string][]string{
	"none": nil,
	"pin":  {"pin"},
}

// resolveAuthMethod returns the auth method to use: pin when a PIN is
// required or set, else the configured one (auth.default_method, default
// none), or override when it is set. Config can only add authentication:
// default_method none does not switch off a stored PIN, because config.yaml
// is a file any process running as the user can rewrite. An override must
// require every factor the resolved method does, so a flag can add
// authentication but never skip it either.
func resolveAuthMethod(store *keyring.Store, override string) (string, error) {
	configured := cfg.Auth.DefaultMethod
	if configured == "" {
		configured = "none"
	}
	if _, ok := authMethodFactors[configured]; !ok {
		return "", invalidAuthMethod(configured, " in config")
	}
	hasPIN, err := store.HasPIN()
	if err != nil {
		return "", err
	}
	if cfg.RequireAuth || hasPIN {
		configured = "pin"
	}
	configuredFactors := authMethodFactors[configured]
	if override == "" {
		return configured, nil
	}

	overrideFactors, ok := authMethodFactors[override]
	if !ok {
		return "", invalidAuthMethod(override, "")
	}
	for _, factor := range configuredFactors {
		if !slices.Contains(overrideFactors, factor) {
			return "", fmt.Errorf("--auth-method %s would skip %s required by config (auth method %s); the flag can only add authentication, not remove it", override, factor, configured)
		}
	}
	return override, nil
}

// getSecretsForMethod authenticates with the given auth method (as
// returned by resolveAuthMethod) and returns the named secrets, or every
// secret when names is nil. Only the requested values are read. With
// useSession a valid PIN session skips the prompt and a fresh entry starts
// one; without it every PIN method prompts.
func getSecretsForMethod(store *keyring.Store, method string, sessionTTL time.Duration, useSession bool, names []string) (map[string]string, error) {
	switch method {
	case "pin":
		// PIN authentication only
		return getSecretsWithPIN(store, sessionTTL, useSession, names)

	case "none":
		// No authentication required
		return readSecrets(store, names)

	default:
		return nil, invalidAuthMethod(method, "")
	}
}

// readSecrets reads the named secrets, or every secret when names is nil,
// without authenticating.
func readSecrets(store *keyring.Store, names []string) (map[string]string, error) {
	var secrets map[string]string
	var err error
	if names == nil {
		secrets, err = store.GetAll()
	} else {
		secrets, err = store.GetMany(names)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve secrets: %w", err)
	}
	return secrets, nil
}

// getSecretsWithPIN returns the named secrets (every secret when names is
// nil) after PIN authentication. With useSession the prompt is skipped
// while a session created by an earlier successful entry of the same PIN
// is still valid, and a fresh successful entry starts a new session.
func getSecretsWithPIN(store *keyring.Store, sessionTTL time.Duration, useSession bool, names []string) (map[string]string, error) {
	storedHash, err := store.GetPINHash()
	if err != nil {
		return nil, fmt.Errorf("PIN authentication failed: %w", err)
	}

	var secrets map[string]string
	if useSession && session.Valid(storedHash, sessionTTL) {
		if names == nil {
			secrets, err = store.GetAll()
		} else {
			secrets, err = store.GetMany(names)
		}
	} else {
		if names == nil {
			secrets, err = store.AuthenticatedGetAll()
		} else {
			secrets, err = store.AuthenticatedGetMany(names)
		}
		if err == nil && useSession {
			_ = session.Create(storedHash)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("PIN authentication failed: %w", err)
	}
	return secrets, nil
}

// invalidAuthMethod explains a rejected auth method. oauth and both get
// their own message: they were removed in v0.9.0, and a config that still
// names them must fail rather than fall back to a weaker method.
func invalidAuthMethod(method, where string) error {
	if method == "oauth" || method == "both" {
		return fmt.Errorf("auth method '%s'%s was removed in nokey v0.9.0 (OAuth is no longer supported); use pin or none", method, where)
	}
	return fmt.Errorf("invalid auth method '%s'%s (supported: pin, none)", method, where)
}
