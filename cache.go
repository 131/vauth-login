package vauthlogin

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	sshagentcrypt "github.com/131/ssh-agent-crypt/v2"
)

// tokenCache is the clear content of ~/.vauth/tokens/<key>.creds.
type tokenCache struct {
	Token         string `json:"token"`
	LeaseDuration int64  `json:"lease_duration"`
	Renewable     bool   `json:"renewable"`
	ExpiresAt     *int64 `json:"expires_at"` // unix milliseconds, null when unlimited
}

// tokenCacheKey isolates cached tokens by Vault address and authentication
// configuration. It matches the Node implementation byte for byte.
func (v *Vauth) tokenCacheKey() string {
	key := strings.Trim(v.vaultAddr, "/") + "/" + v.rc.AuthKey()
	digest := sha256.Sum256([]byte(key))
	return hex.EncodeToString(digest[:])
}

// tokenCacheFile is the armored cache file for this configuration.
func (v *Vauth) tokenCacheFile() string {
	return filepath.Join(v.CacheDir, v.tokenCacheKey()+".creds")
}

// Logout removes this profile's cached token and forgets the in-memory token.
// An absent cache is a success. If removal fails, the session stays intact.
// Logout does not contact Vault or change the SSH agent.
func (v *Vauth) Logout() error {
	if !filepath.IsAbs(v.CacheDir) {
		return errors.New("Vauth token cache directory must be absolute")
	}
	file := v.tokenCacheFile()
	info, err := os.Lstat(file)
	if err == nil {
		if !info.Mode().IsRegular() {
			return errors.New("Vauth token cache is not a regular file")
		}
		err = os.Remove(file)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove Vauth token cache: %w", err)
	}
	v.vaultToken = ""
	v.connected = false
	return nil
}

func (v *Vauth) agentOptions() *sshagentcrypt.Options {
	return &sshagentcrypt.Options{AgentSocket: v.Agent}
}

func (v *Vauth) readTokenCache() *tokenCache {
	if !v.TokenCache {
		return nil
	}
	armor, err := os.ReadFile(v.tokenCacheFile())
	if err != nil {
		return nil
	}
	body, err := sshagentcrypt.Decrypt(armor, "", v.agentOptions())
	if err != nil {
		return nil
	}
	var cache tokenCache
	if json.Unmarshal(body, &cache) != nil || cache.Token == "" {
		return nil
	}
	return &cache
}

func (v *Vauth) saveTokenCache(token *token) {
	if !v.TokenCache {
		return
	}
	file := v.tokenCacheFile()
	cache := tokenCache{Token: token.Value, LeaseDuration: token.LeaseDuration, Renewable: token.Renewable}
	if token.TTL != 0 {
		expires := v.now().UnixMilli() + int64(token.TTL*1000)
		cache.ExpiresAt = &expires
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		fmt.Fprintln(v.stderr(), "Could not encrypt/write token cache; token not persisted")
		return
	}
	temporary, err := os.CreateTemp(filepath.Dir(file), filepath.Base(file)+".*.next")
	if err == nil {
		name := temporary.Name()
		defer os.Remove(name)
		err = temporary.Close()
		if err == nil {
			err = v.writeTokenCache(file, name, &cache)
		}
	}
	if err != nil {
		// Cache failures must not prevent authentication or expose credentials.
		fmt.Fprintln(v.stderr(), "Could not encrypt/write token cache; token not persisted")
	}
}

func (v *Vauth) writeTokenCache(file, temporary string, cache *tokenCache) error {
	body, err := json.Marshal(cache)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	identity := v.Environ["VAUTH_USER_IDENTITY"]
	if identity == "" {
		identity = v.Environ["VAUTH_USER_MAIL"]
	}
	armor, err := sshagentcrypt.Encrypt(body, identity, v.agentOptions())
	if err != nil {
		return err
	}
	if err := os.WriteFile(temporary, []byte(armor), 0o600); err != nil {
		return err
	}
	return os.Rename(temporary, file)
}
