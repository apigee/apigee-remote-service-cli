// Copyright 2020 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package provision

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/apigee/apigee-remote-service-cli/v2/apigee"
	"github.com/apigee/apigee-remote-service-cli/v2/cmd"
	"github.com/apigee/apigee-remote-service-cli/v2/shared"
	"github.com/apigee/apigee-remote-service-cli/v2/testutil"
	"github.com/apigee/apigee-remote-service-envoy/v2/server"
	"github.com/lestrrat-go/jwx/jwa"
	"github.com/lestrrat-go/jwx/jwk"
	"github.com/spf13/cobra"
)

func TestVerifyRemoteServiceProxyTLS(t *testing.T) {

	count := 0
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "verifyApiKey") {
			w.WriteHeader(http.StatusUnauthorized)
		} else {
			w.WriteHeader(http.StatusOK)
		}
		count++
	}))
	defer ts.Close()

	duration = 200 * time.Millisecond
	interval = 100 * time.Millisecond

	authTS := httptest.NewServer(handler(t))
	defer authTS.Close()
	apigee.SetOAuthURL(authTS.URL + "/oauth/token")

	// try without InsecureSkipVerify
	p := &provision{
		RootArgs: &shared.RootArgs{
			RuntimeBase:        ts.URL,
			Token:              "-",
			InsecureSkipVerify: false,
			IsLegacySaaS:       true,
			Org:                "hi",
			Env:                "test",
		},
	}
	if err := p.Resolve(false, false); err != nil {
		t.Fatal(err)
	}
	client, err := p.createAuthorizedClient(p.createConfig(nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.verifyRemoteServiceProxy(client, shared.Printf); err == nil {
		t.Errorf("got nil error, want TLS failure")
	}

	// try with InsecureSkipVerify
	p.InsecureSkipVerify = true
	client, err = p.createAuthorizedClient(p.createConfig(nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Resolve(false, false); err != nil {
		t.Fatal(err)
	}

	if err := p.verifyRemoteServiceProxy(client, shared.Printf); err != nil {
		t.Errorf("unexpected: %v", err)
	}
	if count != 4 {
		t.Errorf("got %d, want %d", count, 4)
	}
}

func testCmd(rootArgs *shared.RootArgs, printf shared.FormatFn, f func(r *shared.RootArgs)) *cobra.Command {
	c := Cmd(rootArgs, printf)

	defaultPersistentPreRun := c.PersistentPreRunE
	c.PersistentPreRunE = func(cmd *cobra.Command, args []string) error {
		if err := defaultPersistentPreRun(cmd, args); err != nil {
			return err
		}
		f(rootArgs)
		return nil
	}

	return c
}

func setTestUrls(rootArgs *shared.RootArgs, url string) {
	rootArgs.RemoteServiceProxyURL = fmt.Sprintf("%s/remote-service", url)
	rootArgs.RemoteTokenProxyURL = fmt.Sprintf("%s/remote-token", url)
	rootArgs.ManagementBase = url
	rootArgs.InternalProxyURL = url
	rootArgs.ClientOpts.MgmtURL = url
	rootArgs.ApigeeClient, _ = apigee.NewEdgeClient(rootArgs.ClientOpts)
}

// return a fake remote-service propertyset
func fakePropertyset() ([]byte, error) {
	certKeyLength := 2048
	keyID := time.Now().Format(time.RFC3339)
	privateKey, err := rsa.GenerateKey(rand.Reader, certKeyLength)
	if err != nil {
		return nil, err
	}

	jwkKey, err := jwk.New(&privateKey.PublicKey)
	if err != nil {
		return nil, err
	}

	if err := jwkKey.Set(jwk.KeyIDKey, keyID); err != nil {
		return nil, err
	}
	if err := jwkKey.Set(jwk.AlgorithmKey, jwa.RS256); err != nil {
		return nil, err
	}

	jwks := jwk.NewSet()
	jwks.Add(jwkKey)

	privateKeyBytes := pem.EncodeToMemory(&pem.Block{Type: server.PEMKeyType,
		Bytes: x509.MarshalPKCS1PrivateKey(privateKey)})

	// create CRD for policy secret
	jwksBytes, err := json.Marshal(jwks)
	if err != nil {
		return nil, err
	}

	props := map[string]string{
		server.SecretPropsKIDKey: keyID,
		"crt":                    string(jwksBytes),
		"key":                    strings.ReplaceAll(string(privateKeyBytes), "\n", `\n`),
	}

	buf := new(bytes.Buffer)
	if err := server.WriteProperties(buf, props); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func serveMux(t *testing.T) *http.ServeMux {
	m := http.NewServeMux()
	m.HandleFunc("/v1/organizations/gcp/environments/test/apis/remote-service/deployments", func(w http.ResponseWriter, r *http.Request) {
		res := apigee.GCPDeployments{
			Deployments: []apigee.GCPDeployment{
				{
					Environment: "test",
					Name:        "remote-service",
					Revision:    "3",
				},
				{
					Environment: "test",
					Name:        "remote-service",
					Revision:    "2",
				},
				{
					Environment: "test",
					Name:        "remote-service",
					Revision:    "1",
				},
			},
		}
		switch r.Method {
		default:
			t.Fatalf("%s to %s not allowed", r.Method, r.URL.Path)
		case http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(res); err != nil {
				t.Fatalf("want no error %v", err)
			}
		}
	})
	m.HandleFunc("/v1/organizations/gcp/apis/remote-service", func(w http.ResponseWriter, r *http.Request) {
		res := apigee.Proxy{
			Name:      "remote-service",
			Revisions: []apigee.Revision{3, 2, 1},
			MetaData: apigee.ProxyMetadata{
				LastModifiedBy: "gcp",
				CreatedBy:      "gcp",
			},
		}
		switch r.Method {
		default:
			t.Fatalf("%s to %s not allowed", r.Method, r.URL.Path)
		case http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(res); err != nil {
				t.Fatalf("want no error %v", err)
			}
		}
	})
	m.HandleFunc("/v1/organizations/saas/environments/test/apis/remote-service/deployments", func(w http.ResponseWriter, r *http.Request) {
		res := apigee.EnvironmentDeployment{
			Name: "remote-service",
			Revision: []apigee.RevisionDeployment{
				{
					Number: 3,
					State:  "deployed",
				},
				{
					Number: 2,
					State:  "undeployed",
				},
				{
					Number: 1,
					State:  "undeployed",
				},
			},
		}
		switch r.Method {
		default:
			t.Fatalf("%s to %s not allowed", r.Method, r.URL.Path)
		case http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(res); err != nil {
				t.Fatalf("want no error %v", err)
			}
		}
	})
	m.HandleFunc("/v1/organizations/saas/environments/dev/apis/remote-service/deployments", func(w http.ResponseWriter, r *http.Request) {
		res := apigee.EnvironmentDeployment{
			Name: "remote-service",
			Revision: []apigee.RevisionDeployment{
				{
					Number: 3,
					State:  "undeployed",
				},
				{
					Number: 2,
					State:  "undeployed",
				},
				{
					Number: 1,
					State:  "undeployed",
				},
			},
		}
		switch r.Method {
		default:
			t.Fatalf("%s to %s not allowed", r.Method, r.URL.Path)
		case http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(res); err != nil {
				t.Fatalf("want no error %v", err)
			}
		}
	})
	m.HandleFunc("/v1/organizations/saas/apis/remote-service", func(w http.ResponseWriter, r *http.Request) {
		res := apigee.Proxy{
			Name:      "remote-service",
			Revisions: []apigee.Revision{3, 2, 1},
			MetaData: apigee.ProxyMetadata{
				LastModifiedBy: "gcp",
				CreatedBy:      "gcp",
			},
		}
		switch r.Method {
		default:
			t.Fatalf("%s to %s not allowed", r.Method, r.URL.Path)
		case http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(res); err != nil {
				t.Fatalf("want no error %v", err)
			}
		}
	})
	m.HandleFunc("/credential/organization/", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		default:
			t.Fatalf("%s to %s not allowed", r.Method, r.URL.Path)
		case http.MethodPost:
			if strings.Contains(r.URL.Path, "nocred") {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			jsonBody := make(map[string]interface{})
			if err := json.NewDecoder(r.Body).Decode(&jsonBody); err != nil {
				t.Fatalf("error in generating credential request %v", err)
			}
			if _, ok := jsonBody["key"]; !ok {
				t.Error("generating credential request has no key")
			}
			if _, ok := jsonBody["secret"]; !ok {
				t.Error("generating credential request has no secret")
			}
			w.WriteHeader(http.StatusOK)
		}
	})
	m.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		res := apigee.OAuthResponse{
			AccessToken:  "access-token",
			RefreshToken: "refresh-token",
			TokenType:    "bearer",
		}
		if err := json.NewEncoder(w).Encode(res); err != nil {
			t.Fatalf("error in generating oauth response %v", err)
		}
	})
	// internal proxy verification
	m.HandleFunc("/analytics/", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "badinternal") {
			http.Error(w, "Not Found", http.StatusNotFound)
		} else {
			w.WriteHeader(http.StatusOK)
		}
	})
	m.HandleFunc("/axpublisher/", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "badinternal") {
			http.Error(w, "Not Found", http.StatusNotFound)
		} else {
			w.WriteHeader(http.StatusOK)
		}
	})
	// catch-all handler for remote-service proxy verification
	m.HandleFunc("/remote-service/", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "verifyApiKey") {
			w.WriteHeader(http.StatusUnauthorized)
		} else {
			w.WriteHeader(http.StatusOK)
		}
	})
	// catch-all handler for remote-token proxy verification
	m.HandleFunc("/remote-token/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	m.HandleFunc("/v1/organizations/gcp", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		default:
			t.Fatalf("%s to %s not allowed", r.Method, r.URL.Path)
		case http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			res := apigee.Organization{
				Name:        "gcp",
				ProjectID:   "gcp",
				RuntimeType: "HYBRID",
			}
			if err := json.NewEncoder(w).Encode(res); err != nil {
				t.Fatalf("want no error %v", err)
			}
		}
	})
	m.HandleFunc("/v1/organizations/ng", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		default:
			t.Fatalf("%s to %s not allowed", r.Method, r.URL.Path)
		case http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			res := apigee.Organization{
				Name:        "ng",
				ProjectID:   "ng",
				RuntimeType: "CLOUD",
			}
			if err := json.NewEncoder(w).Encode(res); err != nil {
				t.Fatalf("want no error %v", err)
			}
		}
	})
	m.HandleFunc("/v1/organizations/badng", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "Not Found", http.StatusNotFound)
	})
	// catch-all handler for proxy management
	m.HandleFunc("/v1/organizations/", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		default:
			t.Fatalf("%s to %s not allowed", r.Method, r.URL.Path)
		case http.MethodGet:
			if strings.Contains(r.URL.Path, "resourcefiles") && !strings.Contains(r.URL.Path, "notfoundng") {
				w.Header().Set("Content-Type", "text/plain")
				b, err := fakePropertyset()
				if err != nil {
					t.Fatalf("error generating fake remote-service propertyset: %v", err)
				}
				_, _ = w.Write(b)
			} else {
				_, _ = w.Write([]byte("{}"))
			}
		case http.MethodPut:
			if strings.Contains(r.URL.Path, "notfoundng") {
				w.WriteHeader(http.StatusBadRequest)
			} else {
				w.WriteHeader(http.StatusNotFound) // to trigger the POST following PUT
			}
		case http.MethodPost:
			if strings.Contains(r.URL.Path, "keyvaluemaps") {
				if !strings.Contains(r.URL.Path, "/environments/") {
					if strings.Contains(r.URL.Path, "nocred") {
						w.WriteHeader(http.StatusForbidden)
					} else {
						w.WriteHeader(http.StatusCreated)
						_, _ = w.Write([]byte("{}"))
					}
				} else if strings.Contains(r.URL.Path, "conflictkvm") {
					w.WriteHeader(http.StatusConflict)
					_, _ = w.Write([]byte("{}"))
				} else if strings.Contains(r.URL.Path, "nokvm") {
					w.WriteHeader(http.StatusForbidden)
				} else if strings.Contains(r.URL.Path, "badkvm") {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("{}"))
				} else {
					w.WriteHeader(http.StatusCreated)
					_, _ = w.Write([]byte("{}"))
				}
			} else if strings.Contains(r.URL.Path, "caches") {
				if strings.Contains(r.URL.Path, "conflictcache") {
					w.WriteHeader(http.StatusConflict)
					_, _ = w.Write([]byte("{}"))
				} else if strings.Contains(r.URL.Path, "nocache") {
					w.WriteHeader(http.StatusForbidden)
				} else if strings.Contains(r.URL.Path, "badcache") {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("{}"))
				} else {
					w.WriteHeader(http.StatusCreated)
					_, _ = w.Write([]byte("{}"))
				}
			} else if strings.Contains(r.URL.Path, "resourcefiles") {
				if strings.Contains(r.URL.Path, "conflictproperty") {
					w.WriteHeader(http.StatusConflict)
					_, _ = w.Write([]byte("{}"))
				} else if strings.Contains(r.URL.Path, "notfoundng") {
					w.WriteHeader(http.StatusNotFound)
				} else {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("{}"))
				}
			} else {
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte("{}"))
			}
		}
	})
	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// This matches every other route - we should not hit this one.
		t.Fatalf("Unknown route %s hit", r.URL.Path)
	})
	return m
}

func handler(t *testing.T) http.Handler {
	return serveMux(t)
}

func TestProvisionLegacySaaS(t *testing.T) {
	ts := httptest.NewServer(handler(t))
	defer ts.Close()

	print := testutil.Printer("TestProvisionLegacySaaS")

	// good provision
	apigee.SetOAuthURL(ts.URL + "/oauth/token")

	rootArgs := &shared.RootArgs{}
	flags := []string{"provision", "-o", "hi", "-e", "test", "-u", "me", "-p", "password", "--legacy"}
	rootCmd := cmd.GetRootCmd(flags, print.Printf)
	shared.AddCommandWithFlags(rootCmd, rootArgs, testCmd(rootArgs, print.Printf, func(r *shared.RootArgs) { setTestUrls(r, ts.URL) }))

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("want no error: %v", err)
	}

	want := []string{
		"# Configuration for apigee-remote-service-envoy (platform: SaaS)",
		"# generated by apigee-remote-service-cli provision on",
		`apiVersion: v1
kind: Secret
metadata:
  name: apigee-remote-service-envoy
  namespace: apigee
type: Opaque
data:
  config.yaml:`,
	}

	print.CheckPrefix(t, want)

	// force replacing existing proxies
	rootArgs = &shared.RootArgs{}
	flags = []string{"provision", "-o", "saas", "-e", "test", "-u", "me", "-p", "password", "-f", "--legacy"}
	rootCmd = cmd.GetRootCmd(flags, print.Printf)
	shared.AddCommandWithFlags(rootCmd, rootArgs, testCmd(rootArgs, print.Printf, func(r *shared.RootArgs) { setTestUrls(r, ts.URL) }))

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("want no error: %v", err)
	}

	// deploying existing but undeployed proxies
	rootArgs = &shared.RootArgs{}
	flags = []string{"provision", "-o", "saas", "-e", "dev", "-u", "me", "-p", "password", "--legacy"}
	rootCmd = cmd.GetRootCmd(flags, print.Printf)
	shared.AddCommandWithFlags(rootCmd, rootArgs, testCmd(rootArgs, print.Printf, func(r *shared.RootArgs) { setTestUrls(r, ts.URL) }))

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("want no error: %v", err)
	}

	// error on having rotate > 0 on saas
	rootArgs = &shared.RootArgs{}
	flags = []string{"provision", "-o", "saas", "-e", "test", "-u", "me", "-p", "password", "-f", "--legacy", "--rotate", "1"}
	rootCmd = cmd.GetRootCmd(flags, print.Printf)
	shared.AddCommandWithFlags(rootCmd, rootArgs, testCmd(rootArgs, print.Printf, func(r *shared.RootArgs) { setTestUrls(r, ts.URL) }))

	err := rootCmd.Execute()
	testutil.ErrorContains(t, err, "--rotate only valid for hybrid, use 'token rotate-cert' for others")
}

func TestProvisionOPDK(t *testing.T) {
	ts := httptest.NewServer(handler(t))
	defer ts.Close()

	print := testutil.Printer("TestProvisionOPDK")

	// good provision
	rootArgs := &shared.RootArgs{}
	flags := []string{"provision", "-o", "opdk", "-e", "test", "-u", "me", "-p", "password", "-r", ts.URL, "-n", "ns", "-m", ts.URL, "--opdk"}
	rootCmd := cmd.GetRootCmd(flags, print.Printf)
	shared.AddCommandWithFlags(rootCmd, rootArgs, testCmd(rootArgs, print.Printf, func(r *shared.RootArgs) { setTestUrls(r, ts.URL) }))

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("want no error: %v", err)
	}
}

func TestProvisionHybrid(t *testing.T) {
	ts := httptest.NewServer(handler(t))
	defer ts.Close()

	duration = 200 * time.Millisecond
	interval = 100 * time.Millisecond

	print := testutil.Printer("TestProvisionHybrid")

	// good provision
	rootArgs := &shared.RootArgs{}
	flags := []string{"provision", "-o", "gcp", "-e", "test", "-r", ts.URL, "-n", "ns", "-t", "token"}
	rootCmd := cmd.GetRootCmd(flags, print.Printf)
	shared.AddCommandWithFlags(rootCmd, rootArgs, testCmd(rootArgs, print.Printf, func(r *shared.RootArgs) { setTestUrls(r, ts.URL) }))

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("want no error: %v", err)
	}

	want := []string{
		"# Configuration for apigee-remote-service-envoy (platform: GCP)",
		"# generated by apigee-remote-service-cli provision on",
		`apiVersion: v1
kind: ConfigMap
metadata:
  name: apigee-remote-service-envoy
  namespace: ns
data:
  config.yaml:`,
	}

	print.CheckPrefix(t, want)

	// force replacing existing proxies
	flags = []string{"provision", "-o", "gcp", "-e", "test", "-r", ts.URL, "-n", "ns", "-t", "token", "-f", "-v"}
	rootCmd = cmd.GetRootCmd(flags, print.Printf)
	shared.AddCommandWithFlags(rootCmd, rootArgs, testCmd(rootArgs, print.Printf, func(r *shared.RootArgs) { setTestUrls(r, ts.URL) }))

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("want no error: %v", err)
	}

	// error on missing token
	flags = []string{"provision", "-o", "gcp", "-e", "test", "-r", ts.URL, "-n", "ns", "-t", "", "-f", "-v"}
	rootCmd = cmd.GetRootCmd(flags, print.Printf)
	shared.AddCommandWithFlags(rootCmd, rootArgs, testCmd(rootArgs, print.Printf, func(r *shared.RootArgs) { setTestUrls(r, ts.URL) }))

	err := rootCmd.Execute()
	testutil.ErrorContains(t, err, "--token is required for hybrid")
}

func TestProvisionNGSaaS(t *testing.T) {
	ts := httptest.NewServer(handler(t))
	defer ts.Close()

	duration = 200 * time.Millisecond
	interval = 100 * time.Millisecond

	print := testutil.Printer("TestProvisionNGSaaS")

	credDir, err := os.MkdirTemp("", "analytics-secret")
	if err != nil {
		t.Fatalf("%v", err)
	}
	credFile := path.Join(credDir, "client_secret.json")
	if err := os.WriteFile(credFile, []byte(`{"type": "service_account"}`), 0644); err != nil {
		t.Fatalf("%v", err)
	}
	defer func() { _ = os.RemoveAll(credDir) }()

	// good provision with rotate
	rootArgs := &shared.RootArgs{}
	flags := []string{"provision", "-o", "ng", "-e", "test", "-r", ts.URL, "-n", "ns", "-t", "token", "--rotate", "1", "--analytics-sa", credFile}
	rootCmd := cmd.GetRootCmd(flags, print.Printf)
	shared.AddCommandWithFlags(rootCmd, rootArgs, testCmd(rootArgs, print.Printf, func(r *shared.RootArgs) { setTestUrls(r, ts.URL) }))

	if err := rootCmd.Execute(); err != nil {
		t.Errorf("want no error: %v", err)
	}

	want := []string{
		"# Configuration for apigee-remote-service-envoy (platform: GCP)",
		"# generated by apigee-remote-service-cli provision on",
		`apiVersion: v1
kind: ConfigMap
metadata:
  name: apigee-remote-service-envoy
  namespace: ns
data:
  config.yaml:`,
	}

	if !strings.Contains(print.Prints[len(print.Prints)-1], "client_secret.json") {
		t.Error("analytics secret not found in the config")
	}

	print.CheckPrefix(t, want)

	// good provision without rotate
	rootArgs = &shared.RootArgs{}
	flags = []string{"provision", "-o", "ng", "-e", "test", "-r", ts.URL, "-n", "ns", "-t", "token", "--analytics-sa", credFile}
	rootCmd = cmd.GetRootCmd(flags, print.Printf)
	shared.AddCommandWithFlags(rootCmd, rootArgs, testCmd(rootArgs, print.Printf, func(r *shared.RootArgs) { setTestUrls(r, ts.URL) }))

	if err := rootCmd.Execute(); err != nil {
		t.Errorf("want no error: %v", err)
	}

	// request to get runtime type returns 404
	rootArgs = &shared.RootArgs{}
	flags = []string{"provision", "-o", "badng", "-e", "test", "-r", ts.URL, "-n", "ns", "-t", "token", "--analytics-sa", credFile}
	rootCmd = cmd.GetRootCmd(flags, print.Printf)
	shared.AddCommandWithFlags(rootCmd, rootArgs, testCmd(rootArgs, print.Printf, func(r *shared.RootArgs) { setTestUrls(r, ts.URL) }))

	err = rootCmd.Execute()
	testutil.ErrorContains(t, err, "404")

	// propertyset rotation request returns 400
	rootArgs = &shared.RootArgs{}
	flags = []string{"provision", "-o", "ng", "-e", "notfoundng", "-r", ts.URL, "-n", "ns", "-t", "token", "--analytics-sa", credFile}
	rootCmd = cmd.GetRootCmd(flags, print.Printf)
	shared.AddCommandWithFlags(rootCmd, rootArgs, testCmd(rootArgs, print.Printf, func(r *shared.RootArgs) { setTestUrls(r, ts.URL) }))

	err = rootCmd.Execute()
	testutil.ErrorContains(t, err, "400")
}

func TestKVMCreation(t *testing.T) {
	ts := httptest.NewServer(handler(t))
	defer ts.Close()

	print := testutil.Printer("TestKVMCreation")

	// error on failing in creating kvm
	rootArgs := &shared.RootArgs{}
	flags := []string{"provision", "-o", "nokvm", "-e", "test", "-u", "me", "-p", "password", "-r", ts.URL, "-n", "ns", "-m", ts.URL, "--opdk"}
	rootCmd := cmd.GetRootCmd(flags, print.Printf)
	shared.AddCommandWithFlags(rootCmd, rootArgs, testCmd(rootArgs, print.Printf, func(r *shared.RootArgs) { setTestUrls(r, ts.URL) }))

	err := rootCmd.Execute()
	testutil.ErrorContains(t, err, "retrieving or creating kvm")

	// unexpected status code on creating kvm
	flags = []string{"provision", "-o", "badkvm", "-e", "test", "-u", "me", "-p", "password", "-r", ts.URL, "-n", "ns", "-m", ts.URL, "--opdk"}
	rootCmd = cmd.GetRootCmd(flags, print.Printf)
	shared.AddCommandWithFlags(rootCmd, rootArgs, testCmd(rootArgs, print.Printf, func(r *shared.RootArgs) { setTestUrls(r, ts.URL) }))

	err = rootCmd.Execute()
	testutil.ErrorContains(t, err, "creating kvm remote-service, status code: 200")

	// kvm already exist
	flags = []string{"provision", "-o", "conflictkvm", "-e", "test", "-u", "me", "-p", "password", "-r", ts.URL, "-n", "ns", "-m", ts.URL, "--opdk"}
	rootCmd = cmd.GetRootCmd(flags, print.Printf)
	shared.AddCommandWithFlags(rootCmd, rootArgs, testCmd(rootArgs, print.Printf, func(r *shared.RootArgs) { setTestUrls(r, ts.URL) }))

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("want no error: %v", err)
	}

	want := []string{
		"# Configuration for apigee-remote-service-envoy (platform: OPDK)",
		"# generated by apigee-remote-service-cli provision on",
		`apiVersion: v1
kind: Secret
metadata:
  name: apigee-remote-service-envoy
  namespace: ns
type: Opaque
data:
  config.yaml:`,
	}

	print.CheckPrefix(t, want)
}

func TestCacheCreation(t *testing.T) {
	ts := httptest.NewServer(handler(t))
	defer ts.Close()

	print := testutil.Printer("TestCacheCreation")

	// error on failing in creating caches
	rootArgs := &shared.RootArgs{}
	flags := []string{"provision", "-o", "nocache", "-e", "test", "-u", "me", "-p", "password", "-r", ts.URL, "-n", "ns", "-m", ts.URL, "--opdk"}
	rootCmd := cmd.GetRootCmd(flags, print.Printf)
	shared.AddCommandWithFlags(rootCmd, rootArgs, testCmd(rootArgs, print.Printf, func(r *shared.RootArgs) { setTestUrls(r, ts.URL) }))

	err := rootCmd.Execute()
	testutil.ErrorContains(t, err, "deploying internal proxy")

	// unexpected status code on creating caches
	flags = []string{"provision", "-o", "badcache", "-e", "test", "-u", "me", "-p", "password", "-r", ts.URL, "-n", "ns", "-m", ts.URL, "--opdk"}
	rootCmd = cmd.GetRootCmd(flags, print.Printf)
	shared.AddCommandWithFlags(rootCmd, rootArgs, testCmd(rootArgs, print.Printf, func(r *shared.RootArgs) { setTestUrls(r, ts.URL) }))

	err = rootCmd.Execute()
	testutil.ErrorContains(t, err, "creating cache remote-service, status code: 200")

	// caches already exist
	flags = []string{"provision", "-o", "conflictcache", "-e", "test", "-u", "me", "-p", "password", "-r", ts.URL, "-n", "ns", "-m", ts.URL, "--opdk"}
	rootCmd = cmd.GetRootCmd(flags, print.Printf)
	shared.AddCommandWithFlags(rootCmd, rootArgs, testCmd(rootArgs, print.Printf, func(r *shared.RootArgs) { setTestUrls(r, ts.URL) }))

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("want no error: %v", err)
	}
}

func TestCredentialsCreation(t *testing.T) {
	ts := httptest.NewServer(handler(t))
	defer ts.Close()

	print := testutil.Printer("TestCredentialsCreation")

	// error on failing in creating credentials
	rootArgs := &shared.RootArgs{}
	flags := []string{"provision", "-o", "nocred", "-e", "test", "-u", "me", "-p", "password", "-r", ts.URL, "-n", "ns", "-m", ts.URL, "--opdk"}
	rootCmd := cmd.GetRootCmd(flags, print.Printf)
	shared.AddCommandWithFlags(rootCmd, rootArgs, testCmd(rootArgs, print.Printf, func(r *shared.RootArgs) { setTestUrls(r, ts.URL) }))

	err := rootCmd.Execute()
	testutil.ErrorContains(t, err, "generating credential")
}

func TestInternalProxyVerification(t *testing.T) {
	ts := httptest.NewServer(handler(t))
	defer ts.Close()

	print := testutil.Printer("TestInternalProxyVerification")

	apigee.SetOAuthURL(ts.URL + "/oauth/token")

	// error on failing in verifying for opdk
	rootArgs := &shared.RootArgs{}
	flags := []string{"provision", "-o", "badinternal", "-e", "test", "-u", "me", "-p", "password", "-r", ts.URL, "-n", "ns", "-m", ts.URL, "--opdk"}
	rootCmd := cmd.GetRootCmd(flags, print.Printf)
	shared.AddCommandWithFlags(rootCmd, rootArgs, testCmd(rootArgs, print.Printf, func(r *shared.RootArgs) { setTestUrls(r, ts.URL) }))

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("want no error: %v", err)
	}

	// error on failing in verifying for legacy saas
	flags = []string{"provision", "-o", "badinternal", "-e", "test", "-u", "me", "-p", "password", "--legacy"}
	rootCmd = cmd.GetRootCmd(flags, print.Printf)
	shared.AddCommandWithFlags(rootCmd, rootArgs, testCmd(rootArgs, print.Printf, func(r *shared.RootArgs) { setTestUrls(r, ts.URL) }))

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("want no error: %v", err)
	}
}

func TestVerifyRemoteServiceProxyError(t *testing.T) {
	runtimeTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "edgemicro") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("{}"))
		} else {
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer runtimeTS.Close()

	ts := httptest.NewServer(handler(t))
	defer ts.Close()

	duration = 200 * time.Millisecond
	interval = 100 * time.Millisecond

	print := testutil.Printer("TestInternalProxyVerification")

	apigee.SetOAuthURL(ts.URL + "/oauth/token")

	// error on failing in verifying for opdk
	rootArgs := &shared.RootArgs{}
	flags := []string{"provision", "-o", "opdk", "-e", "test", "-u", "me", "-p", "password", "-r", runtimeTS.URL, "-m", ts.URL, "--opdk", "-v"}
	rootCmd := cmd.GetRootCmd(flags, print.Printf)
	shared.AddCommandWithFlags(rootCmd, rootArgs, Cmd(rootArgs, print.Printf))

	if err := rootCmd.Execute(); err == nil {
		t.Fatalf("want error on verifying remote-service proxies, got nil")
	}

	// error on failing in verifying for hybrid
	rootArgs = &shared.RootArgs{}
	flags = []string{"provision", "-o", "gcp", "-e", "test", "-r", ts.URL, "-n", "ns", "-t", "token", "--rotate", "1", "-v"}
	rootCmd = cmd.GetRootCmd(flags, print.Printf)
	shared.AddCommandWithFlags(rootCmd, rootArgs, testCmd(rootArgs, print.Printf, func(r *shared.RootArgs) {
		setTestUrls(r, ts.URL)
		r.RemoteServiceProxyURL = runtimeTS.URL
		r.RemoteTokenProxyURL = runtimeTS.URL
	}))

	if err := rootCmd.Execute(); err == nil {
		t.Fatalf("want error on verifying remote-service proxies, got nil")
	}
}

func TestCreateLegacyCredentialOPDK(t *testing.T) {
	const (
		org            = "myorg"
		env            = "prod"
		wantKVMName    = "apigee$edgemico$credentials$myorg$prod"
		createPath     = "/v1/organizations/myorg/keyvaluemaps"
		updatePath     = "/v1/organizations/myorg/keyvaluemaps/" + wantKVMName
		entriesPath    = updatePath + "/entries"
		credentialPath = "/credential/"
	)

	newProvision := func(t *testing.T, baseURL string) *provision {
		t.Helper()
		client, err := apigee.NewEdgeClient(&apigee.EdgeClientOptions{
			MgmtURL: baseURL,
			Org:     org,
			Env:     env,
			Auth: &apigee.EdgeAuth{
				Username: "admin",
				Password: "secret",
			},
		})
		if err != nil {
			t.Fatalf("NewEdgeClient: %v", err)
		}
		return &provision{
			RootArgs: &shared.RootArgs{
				Org:              org,
				Env:              env,
				IsOPDK:           true,
				InternalProxyURL: baseURL,
				ApigeeClient:     client,
			},
		}
	}

	t.Run("creates new org KVM with sha256 base64 secret", func(t *testing.T) {
		var gotPath, gotMethod, gotUser, gotPass string
		var gotKVM apigee.KVM
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, credentialPath) {
				t.Fatalf("OPDK must not call internal-proxy %s", r.URL.Path)
			}
			gotPath = r.URL.Path
			gotMethod = r.Method
			gotUser, gotPass, _ = r.BasicAuth()
			if err := json.NewDecoder(r.Body).Decode(&gotKVM); err != nil {
				t.Fatalf("decode body: %v", err)
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte("{}"))
		}))
		defer ts.Close()

		p := newProvision(t, ts.URL)
		cred, err := p.createLegacyCredential(shared.NoPrintf)
		if err != nil {
			t.Fatalf("createLegacyCredential: %v", err)
		}
		if gotMethod != http.MethodPost || gotPath != createPath {
			t.Fatalf("got %s %s, want POST %s", gotMethod, gotPath, createPath)
		}
		if gotUser != "admin" || gotPass != "secret" {
			t.Fatalf("basic auth mismatch: got (%q, %q)", gotUser, gotPass)
		}
		if gotKVM.Name != wantKVMName || gotKVM.Encrypted {
			t.Fatalf("unexpected KVM header: %+v", gotKVM)
		}
		if len(gotKVM.Entries) != 1 {
			t.Fatalf("want 1 entry, got %d", len(gotKVM.Entries))
		}
		sum := sha256.Sum256([]byte(cred.Secret))
		wantHash := base64.StdEncoding.EncodeToString(sum[:])
		if gotKVM.Entries[0].Name != cred.Key || gotKVM.Entries[0].Value != wantHash {
			t.Fatalf("unexpected entry: got %+v, want key=%q hash=%q", gotKVM.Entries[0], cred.Key, wantHash)
		}
	})

	t.Run("updates existing org KVM on 409 conflict", func(t *testing.T) {
		var paths []string
		var updatedKVM apigee.KVM
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			paths = append(paths, r.URL.Path)
			switch r.URL.Path {
			case createPath:
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"message":"already exists"}`))
			case updatePath:
				if err := json.NewDecoder(r.Body).Decode(&updatedKVM); err != nil {
					t.Fatalf("decode update body: %v", err)
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("{}"))
			default:
				t.Fatalf("unexpected path %s", r.URL.Path)
			}
		}))
		defer ts.Close()

		p := newProvision(t, ts.URL)
		cred, err := p.createLegacyCredential(shared.NoPrintf)
		if err != nil {
			t.Fatalf("createLegacyCredential: %v", err)
		}
		if len(paths) != 2 || paths[0] != createPath || paths[1] != updatePath {
			t.Fatalf("unexpected request sequence: %v", paths)
		}
		if updatedKVM.Name != wantKVMName || len(updatedKVM.Entries) != 1 || updatedKVM.Entries[0].Name != cred.Key {
			t.Fatalf("unexpected update payload: %+v", updatedKVM)
		}
	})

	t.Run("falls back to /entries for CPS-enabled orgs", func(t *testing.T) {
		var paths []string
		var gotEntry apigee.Entry
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			paths = append(paths, r.URL.Path)
			switch r.URL.Path {
			case createPath:
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte("{}"))
			case updatePath:
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"message":"UpdateKeyValueMap is not supported"}`))
			case entriesPath:
				if err := json.NewDecoder(r.Body).Decode(&gotEntry); err != nil {
					t.Fatalf("decode entry body: %v", err)
				}
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte("{}"))
			default:
				t.Fatalf("unexpected path %s", r.URL.Path)
			}
		}))
		defer ts.Close()

		p := newProvision(t, ts.URL)
		cred, err := p.createLegacyCredential(shared.NoPrintf)
		if err != nil {
			t.Fatalf("createLegacyCredential: %v", err)
		}
		if len(paths) != 3 || paths[2] != entriesPath {
			t.Fatalf("unexpected request sequence: %v", paths)
		}
		if gotEntry.Name != cred.Key || gotEntry.Value != hashOPDKCredentialSecret(cred.Secret) {
			t.Fatalf("unexpected entry payload: %+v", gotEntry)
		}
	})

	t.Run("fails immediately on 403 forbidden without fallback", func(t *testing.T) {
		calls := 0
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"insufficient permissions"}`))
		}))
		defer ts.Close()

		p := newProvision(t, ts.URL)
		if _, err := p.createLegacyCredential(shared.NoPrintf); err == nil {
			t.Fatalf("expected error on 403, got nil")
		}
		if calls != 1 {
			t.Fatalf("expected exactly 1 management API call on 403, got %d", calls)
		}
	})
}

func TestCreateLegacyCredentialSaaS(t *testing.T) {
	var gotPath string
	var gotBody keySecret
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "keyvaluemaps") {
			t.Fatalf("Legacy SaaS must not write org KVM directly: %s", r.URL.Path)
		}
		gotPath = r.URL.Path
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	client, err := apigee.NewEdgeClient(&apigee.EdgeClientOptions{
		MgmtURL: ts.URL,
		Org:     "saasorg",
		Env:     "test",
		Auth: &apigee.EdgeAuth{
			BearerToken: "oauth-token",
		},
	})
	if err != nil {
		t.Fatalf("NewEdgeClient: %v", err)
	}
	p := &provision{
		RootArgs: &shared.RootArgs{
			Org:              "saasorg",
			Env:              "test",
			IsLegacySaaS:     true,
			InternalProxyURL: ts.URL,
			ApigeeClient:     client,
		},
	}

	cred, err := p.createLegacyCredential(shared.NoPrintf)
	if err != nil {
		t.Fatalf("createLegacyCredential: %v", err)
	}
	wantPath := "/credential/organization/saasorg/environment/test"
	if gotPath != wantPath {
		t.Fatalf("got path %q, want %q", gotPath, wantPath)
	}
	if gotBody.Key != cred.Key || gotBody.Secret != cred.Secret {
		t.Fatalf("body mismatch: got %+v, want %+v", gotBody, cred)
	}
}

func TestInternalProxyCalloutNeverServesCredential(t *testing.T) {
	data, err := embedded.ReadFile("proxies/internal-proxy/apiproxy/proxies/default.xml")
	if err != nil {
		t.Fatalf("reading internal-proxy default.xml: %v", err)
	}

	type stepXML struct {
		Name string `xml:"Name"`
	}
	type flowXML struct {
		Name      string    `xml:"name,attr"`
		Condition string    `xml:"Condition"`
		Request   []stepXML `xml:"Request>Step"`
		Response  []stepXML `xml:"Response>Step"`
	}
	type proxyEndpointXML struct {
		Flows []flowXML `xml:"Flows>Flow"`
	}

	var ep proxyEndpointXML
	if err := xml.Unmarshal(data, &ep); err != nil {
		t.Fatalf("unmarshalling default.xml: %v", err)
	}

	hasStep := func(f flowXML, name string) bool {
		for _, s := range append(append([]stepXML(nil), f.Request...), f.Response...) {
			if s.Name == name {
				return true
			}
		}
		return false
	}

	blockIdx := -1
	firstCalloutIdx := -1
	var blockCond string
	for i, f := range ep.Flows {
		if hasStep(f, "Callout") {
			if strings.Contains(strings.ToLower(f.Condition), "credential") {
				t.Fatalf("flow %q still routes credential path to Callout: %s", f.Name, f.Condition)
			}
			if firstCalloutIdx == -1 {
				firstCalloutIdx = i
			}
		}
		if hasStep(f, "Return404") && strings.Contains(f.Condition, "request.path") && strings.Contains(strings.ToLower(f.Condition), "credential") {
			if blockIdx == -1 {
				blockIdx = i
				blockCond = f.Condition
			}
		}
	}

	if blockIdx == -1 {
		t.Fatalf("expected an early Return404 flow blocking request.path containing credential")
	}
	if firstCalloutIdx == -1 {
		t.Fatalf("expected at least one Callout flow (Bootstrap/Region/AXPublisher)")
	}
	if blockIdx >= firstCalloutIdx {
		t.Fatalf("credential Return404 flow (index %d) must precede first Callout flow (index %d)", blockIdx, firstCalloutIdx)
	}

	// Extract the JavaRegex pattern from the XML Condition and test it against
	// every path that edge-micro-javacallout's Callout.execute would dispatch to Credential.
	m := regexp.MustCompile(`request\.path\s+(?:JavaRegex|~~)\s+"([^"]+)"`).FindStringSubmatch(blockCond)
	if len(m) != 2 {
		t.Fatalf("expected request.path JavaRegex condition, got %q", blockCond)
	}
	re, err := regexp.Compile("^" + m[1] + "$")
	if err != nil {
		t.Fatalf("compiling condition regex %q: %v", m[1], err)
	}

	blockedPaths := []string{
		"/edgemicro/credential/organization/org/environment/env",
		"/edgemicro/credential/organization/org/environment/env/",
		"/edgemicro/axpublisher/organization/org/environment/env/credential",
		"/edgemicro/axpublisher/organization/org/environment/env/xcredentialy",
		"/edgemicro/bootstrap/organization/org/environment/env/credential",
		"/edgemicro/region/organization/org/environment/env/credential",
		"/edgemicro/axpublisher/organization/org/environment/env/CREDENTIAL",
		"/edgemicro/axpublisher/organization/org/environment/env/foo\ncredential",
	}
	for _, p := range blockedPaths {
		if !re.MatchString(p) {
			t.Errorf("expected condition %q to block %q", blockCond, p)
		}
	}

	allowedPaths := []string{
		"/edgemicro/v2/version",
		"/edgemicro/quotas/organization/org/environment/env",
		"/edgemicro/bootstrap/organization/org/environment/env",
		"/edgemicro/region/organization/org/environment/env",
		"/edgemicro/axpublisher/organization/org/environment/env",
	}
	for _, p := range allowedPaths {
		if re.MatchString(p) {
			t.Errorf("expected condition %q NOT to block legitimate path %q", blockCond, p)
		}
	}
}

func TestNewHashCryptoRand(t *testing.T) {
	hexRe := regexp.MustCompile(`^[0-9a-f]{64}$`)

	seen := make(map[string]struct{}, 64)
	for i := 0; i < 64; i++ {
		before := time.Now()
		got, err := newHash()
		after := time.Now()
		if err != nil {
			t.Fatalf("newHash() unexpected error: %v", err)
		}
		if !hexRe.MatchString(got) {
			t.Fatalf("newHash() = %q, want 64 lowercase hex characters", got)
		}
		if raw, err := hex.DecodeString(got); err != nil || len(raw) != 32 {
			t.Fatalf("newHash() decoded length = %d, err = %v; want 32 bytes", len(raw), err)
		}
		if _, dup := seen[got]; dup {
			t.Fatalf("newHash() returned duplicate value %q", got)
		}
		seen[got] = struct{}{}

		// Verify output is not generated from the legacy predictable timestamp + U+FFFD hash.
		for _, ts := range []time.Time{before, after} {
			legacy := sha256.Sum256([]byte(ts.String() + string(rune(0xFFFD))))
			if got == hex.EncodeToString(legacy[:]) {
				t.Fatalf("newHash() matched legacy timestamp-based hash %q", got)
			}
		}
	}

	t.Run("propagates crypto/rand failure", func(t *testing.T) {
		orig := randRead
		t.Cleanup(func() { randRead = orig })
		randRead = func([]byte) (int, error) {
			return 0, fmt.Errorf("entropy source unavailable")
		}
		if got, err := newHash(); err == nil {
			t.Fatalf("newHash() = %q, nil; want error", got)
		}
	})
}

func TestInternalProxyRequiresAuthOnProtectedFlows(t *testing.T) {
	data, err := embedded.ReadFile("proxies/internal-proxy/apiproxy/proxies/default.xml")
	if err != nil {
		t.Fatalf("reading internal-proxy default.xml: %v", err)
	}

	type stepXML struct {
		Name string `xml:"Name"`
	}
	type flowXML struct {
		Name      string    `xml:"name,attr"`
		Condition string    `xml:"Condition"`
		Request   []stepXML `xml:"Request>Step"`
		Response  []stepXML `xml:"Response>Step"`
	}
	type proxyEndpointXML struct {
		Flows []flowXML `xml:"Flows>Flow"`
	}

	var ep proxyEndpointXML
	if err := xml.Unmarshal(data, &ep); err != nil {
		t.Fatalf("unmarshalling default.xml: %v", err)
	}

	authGateRe := regexp.MustCompile(`apigee\.edgemicro\.authenicate\s*=\s*"true"`)
	hasBalancedParens := func(s string) bool {
		depth := 0
		for _, r := range s {
			switch r {
			case '(':
				depth++
			case ')':
				depth--
				if depth < 0 {
					return false
				}
			}
		}
		return depth == 0
	}
	hasStep := func(f flowXML, name string) bool {
		for _, s := range append(append([]stepXML(nil), f.Request...), f.Response...) {
			if s.Name == name {
				return true
			}
		}
		return false
	}

	requiredAuthFlows := map[string]bool{
		"DistributedQuota": false,
		"Bootstrap":        false,
		"Region":           false,
		"AXPublisher":      false,
	}

	noAuthIdx := -1
	maxProtectedIdx := -1
	for i, f := range ep.Flows {
		if !hasBalancedParens(f.Condition) {
			t.Errorf("flow %q has unbalanced parentheses in condition: %q", f.Name, f.Condition)
		}
		if _, required := requiredAuthFlows[f.Name]; required {
			requiredAuthFlows[f.Name] = true
			if i > maxProtectedIdx {
				maxProtectedIdx = i
			}
			if !authGateRe.MatchString(f.Condition) {
				t.Errorf("flow %q must require apigee.edgemicro.authenicate = \"true\"; got condition %q", f.Name, f.Condition)
			}
		}
		if (hasStep(f, "DistributedQuota") || hasStep(f, "Callout")) && !authGateRe.MatchString(f.Condition) {
			t.Errorf("flow %q invokes DistributedQuota/Callout without auth gate: %q", f.Name, f.Condition)
		}
		if f.Name == "NoAuthFlow" && hasStep(f, "Return401") {
			noAuthIdx = i
		}
	}

	for name, seen := range requiredAuthFlows {
		if !seen {
			t.Errorf("expected flow %q in internal-proxy default.xml", name)
		}
	}
	if noAuthIdx == -1 || noAuthIdx <= maxProtectedIdx {
		t.Errorf("expected NoAuthFlow (index %d) to follow protected flows (max index %d) to return 401 on unauthenticated requests", noAuthIdx, maxProtectedIdx)
	}
}
