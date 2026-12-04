//go:build !windows

package vauthlogin

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

type securityKeyAgent struct {
	agent.Agent
	key  *agent.Key
	sign func([]byte) (*ssh.Signature, error)
}

func (a securityKeyAgent) List() ([]*agent.Key, error) { return []*agent.Key{a.key}, nil }
func (a securityKeyAgent) Sign(_ ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.sign(data)
}

func TestSecurityKeyLoginPreservesWireSignature(t *testing.T) {
	const algorithm = ssh.KeyAlgoSKED25519
	const nonce = "test-nonce"
	key := &agent.Key{Format: algorithm, Blob: ssh.Marshal(struct {
		Type        string
		Key         []byte
		Application string
	}{algorithm, make([]byte, 32), "ssh:medtech-workstation"})}
	sig := &ssh.Signature{Format: algorithm, Blob: bytes.Repeat([]byte{42}, 64), Rest: []byte{5, 0, 0, 0, 12}}
	address := filepath.Join(t.TempDir(), "agent")
	listener, err := net.Listen("unix", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = agent.ServeAgent(securityKeyAgent{key: key, sign: func(data []byte) (*ssh.Signature, error) {
			if !bytes.HasPrefix(data, []byte("SSHSIG")) || !bytes.Equal(data, securityKeyChallenge([]byte(nonce))) {
				t.Errorf("incorrect security-key challenge: %x", data)
			}
			return sig, nil
		}}, conn)
	}()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/ssh/nonce":
			w.Write([]byte(`{"data":{"nonce":"test-nonce"}}`))
		case "/v1/auth/ssh/login":
			var payload map[string]string
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Error(err)
			}
			if payload["signature"] != base64.StdEncoding.EncodeToString(ssh.Marshal(sig)) || payload["nonce"] != base64.StdEncoding.EncodeToString([]byte(nonce)) {
				t.Error("did not forward the original nonce and complete security-key signature")
			}
			w.Write([]byte(`{"auth":{"client_token":"fixture-token","lease_duration":60}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	v := &Vauth{vaultAddr: server.URL, Agent: address, HTTPClient: server.Client()}
	if got, err := v.loginVaultSSH(&SSHAuth{Role: "fido"}); err != nil || got.ClientToken != "fixture-token" {
		t.Fatalf("login = %v, %v", got, err)
	}
}
