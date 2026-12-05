// Package vauthlogin authenticates to Vault using ssh-agent or JWT and
// caches the token with ssh-agent-crypt. It does not resolve environments.
package vauthlogin

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	nyksdate "github.com/131/nyks/v6/date"
	sshagentcrypt "github.com/131/ssh-agent-crypt/v2"
	"github.com/Masterminds/semver/v3"
)

// PackageName is the npm name a project uses to pin vauth:
// `"dependencies": {"vauth-login": "^1.0.0"}` in its package.json.
const PackageName = "vauth-login"

// Version is the running version (ldflags -X or debug.ReadBuildInfo), checked
// by constructors against the current directory's package.json; empty or non-semver
// values ("(devel)") skip the check.
var Version string

// Vauth is a configured client. Constructors load a file or an in-memory RC;
// authentication data and configuration provenance are private.
type Vauth struct {
	rc         RC
	vaultAddr  string
	vaultToken string
	// Agent is the ssh-agent address; empty disables ssh authentication.
	Agent string
	// TokenCache enables the on-disk token cache in CacheDir.
	TokenCache bool
	CacheDir   string
	HomeDir    string
	// Environ is the process environment snapshot used for macros.
	Environ map[string]string
	// Stderr defaults to the process error stream.
	Stderr     io.Writer
	HTTPClient *http.Client
	// Now overrides the clock (tests).
	Now func() time.Time
	// rcFile identifies the selected file or an in-memory RC in diagnostics.
	rcFile string

	connected    bool
	unknownVault bool
}

// RC returns an independent snapshot of the complete parsed document.
func (v *Vauth) RC() map[string]any {
	document := map[string]any{}
	if len(v.rc.document) != 0 {
		json.Unmarshal(v.rc.document, &document)
	}
	return document
}

// VAULT_ADDR returns the effective address, including the environment fallback.
func (v *Vauth) VAULT_ADDR() string { return v.vaultAddr }

// VAULT_TOKEN returns the current token; Connect owns changes to it.
func (v *Vauth) VAULT_TOKEN() string { return v.vaultToken }

// token is an established token with its remaining validity.
type token struct {
	Value         string
	TTL           float64 // seconds; 0 means unlimited
	LeaseDuration int64
	Renewable     bool
}

// CheckProjectVersion fails when manifest (a package.json) declares a
// dependency on PackageName that version does not satisfy. A missing manifest,
// dependency or unparseable version is not an error.
func CheckProjectVersion(manifest, version string) error {
	body, err := os.ReadFile(manifest)
	if err != nil {
		return nil
	}
	var pkg struct {
		Dependencies map[string]string `json:"dependencies"`
	}
	if json.Unmarshal(body, &pkg) != nil {
		return nil
	}
	required, ok := pkg.Dependencies[PackageName]
	if !ok || required == "" {
		return nil
	}
	current, err := semver.NewVersion(version)
	if err != nil {
		return nil
	}
	constraint, err := semver.NewConstraint(required)
	if err != nil {
		return fmt.Errorf("Invalid %s version requirement '%s' in %s", PackageName, required, manifest)
	}
	if !constraint.Check(current) {
		return fmt.Errorf("Unsupported %s version %s (project requires %s)", PackageName, version, required)
	}
	return nil
}

// Environ converts os.Environ() into a map.
func Environ() map[string]string {
	environ := map[string]string{}
	for _, entry := range os.Environ() {
		if key, value, ok := strings.Cut(entry, "="); ok {
			environ[key] = value
		}
	}
	return environ
}

// New loads the configuration from the environment and the first .vauthrc
// found (VAUTHRC, ./.vauthrc, ~/.vauthrc).
func New() (*Vauth, error) {
	v, cwd, err := newClient(nil)
	if err != nil {
		return nil, err
	}
	if file := LocateRC(v.Environ, cwd, v.HomeDir); file != "" {
		body, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		// A project's ./.vauthrc chooses the Vault; the user's home file vouches for it.
		checkKnown := file == filepath.Join(cwd, ".vauthrc") && file != filepath.Join(v.HomeDir, ".vauthrc")
		if err := v.loadRC(body, file, checkKnown); err != nil {
			return nil, err
		}
	}
	return v, nil
}

// NewFromRC loads a YAML/JSON RC supplied in memory instead of discovering a
// configuration file. A nil environ uses the process environment; otherwise it
// is copied. Home/cache/agent defaults remain native; SSH_AUTH_SOCK can override
// the agent. A selected Vault must be vouched for by the user's ~/.vauthrc or
// environ's VAULT_ADDR before network requests are allowed.
func NewFromRC(body []byte, environ map[string]string) (*Vauth, error) {
	v, _, err := newClient(environ)
	if err != nil {
		return nil, err
	}
	if err := v.loadRC(body, "<memory>", true); err != nil {
		return nil, err
	}
	return v, nil
}

// newClient establishes the common constructor context without selecting an RC.
func newClient(environ map[string]string) (*Vauth, string, error) {
	explicitEnvironment := environ != nil
	if environ == nil {
		environ = Environ()
	} else {
		environ = maps.Clone(environ)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, "", fmt.Errorf("Could not determine user home directory: %w", err)
	}
	cwd, err := os.Getwd()
	if err != nil {
		return nil, "", fmt.Errorf("Could not determine working directory: %w", err)
	}
	if err := CheckProjectVersion(filepath.Join(cwd, "package.json"), Version); err != nil {
		return nil, "", err
	}
	agent := sshagentcrypt.DefaultAgentAddress()
	if address, exists := environ["SSH_AUTH_SOCK"]; explicitEnvironment && exists {
		agent = address
	}
	return &Vauth{
		Agent:      agent,
		TokenCache: agent != "",
		HomeDir:    home,
		CacheDir:   filepath.Join(home, ".vauth", "tokens"),
		Environ:    environ,
		vaultAddr:  environ["VAULT_ADDR"],
		vaultToken: environ["VAULT_TOKEN"],
	}, cwd, nil
}

// loadRC shares parsing/defaults; in-memory RCs never authorize their own Vault.
func (v *Vauth) loadRC(body []byte, file string, checkKnown bool) error {
	rc, err := ParseRC(body, file, v.Environ)
	if err != nil {
		return err
	}
	v.rc, v.rcFile = *rc, file
	if rc.VaultAddr != "" {
		v.vaultAddr = rc.VaultAddr
		if checkKnown {
			v.unknownVault = !KnownVault(rc.VaultAddr, v.HomeDir, v.Environ)
		}
	}
	if rc.TokenCache != nil && !*rc.TokenCache {
		v.TokenCache = false
	}
	return nil
}

func (v *Vauth) stderr() io.Writer {
	if v.Stderr != nil {
		return v.Stderr
	}
	return os.Stderr
}

func (v *Vauth) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

func (v *Vauth) debug(format string, args ...any) {
	if strings.Contains(v.Environ["DEBUG"], "vauth-login") {
		fmt.Fprintf(v.stderr(), "vauth-login "+format+"\n", args...)
	}
}

func (v *Vauth) tokenStatus(operation string, token *token) {
	validity := "valid indefinitely"
	if token.TTL != 0 {
		validity = nyksdate.HumanDiff(token.TTL, 2)
	}
	fmt.Fprintf(v.stderr(), "Vauth token: %s · %s\n", operation, validity)
}

// Connect establishes VaultToken: an inherited token is returned as is;
// otherwise the cached one (renewed in the last third of its lease), then a
// new login. With renew, a new login is forced. Without an authentication
// method, no token is used.
func (v *Vauth) Connect(renew bool) (string, error) {
	if v.connected && !renew {
		return v.vaultToken, nil
	}
	// An inherited token is the caller's: never looked up, renewed or persisted.
	if v.vaultToken != "" && !renew {
		fmt.Fprintln(v.stderr(), "Vauth token: inherited")
		v.connected = true
		return v.vaultToken, nil
	}
	if v.rc.SSHAuth == nil && v.rc.JWTAuth == nil {
		v.vaultToken = ""
		return "", nil
	}
	v.connected = false

	cached := v.readTokenCache()
	hadToken := cached != nil
	operation := "reused"
	now := v.now().UnixMilli()
	if renew || (cached != nil && cached.ExpiresAt != nil && *cached.ExpiresAt <= now) {
		cached = nil
	}

	var established *token
	if cached != nil {
		established = &token{Value: cached.Token, LeaseDuration: cached.LeaseDuration, Renewable: cached.Renewable}
		if cached.ExpiresAt != nil {
			established.TTL = float64(*cached.ExpiresAt-now) / 1000
		}
		if established.TTL > 0 && established.TTL <= float64(established.LeaseDuration)/3 {
			if established.Renewable {
				renewed, err := v.renewToken(cached.Token)
				if err := reauthenticable(err); err != nil {
					return "", err
				}
				if err != nil {
					established = nil
				} else {
					established = fromAuth(renewed)
					operation = "renewed"
				}
			} else {
				established = nil
			}
		}
	}

	if established == nil {
		var granted *auth
		var err error
		if v.rc.SSHAuth != nil && v.Agent != "" {
			granted, err = v.loginVaultSSH(v.rc.SSHAuth)
		} else if v.rc.JWTAuth != nil && v.rc.JWTAuth.JWT != "" {
			path := v.rc.JWTAuth.Path
			if path == "" {
				path = "jwt"
			}
			granted, err = v.loginVault(path, map[string]string{"jwt": v.rc.JWTAuth.JWT, "role": v.rc.JWTAuth.Role})
		}
		if err != nil {
			return "", err
		}
		if granted == nil {
			if renew || hadToken {
				return "", errors.New("Could not login to vault: no authentication method available")
			}
		} else {
			established = fromAuth(granted)
		}
		operation = "generated"
	}

	v.vaultToken = ""
	if established != nil {
		if operation != "reused" {
			v.saveTokenCache(established)
		}
		v.tokenStatus(operation, established)
		v.vaultToken = established.Value
	}
	v.connected = true
	return v.vaultToken, nil
}

// reauthenticable returns err unless it is an invalid token (400/403), in
// which case a new login is appropriate.
func reauthenticable(err error) error {
	var failure *HTTPError
	if err == nil || (errors.As(err, &failure) && (failure.Status == 400 || failure.Status == 403)) {
		return nil
	}
	return err
}

func fromAuth(granted *auth) *token {
	return &token{Value: granted.ClientToken, TTL: float64(granted.LeaseDuration), LeaseDuration: granted.LeaseDuration, Renewable: granted.Renewable}
}
