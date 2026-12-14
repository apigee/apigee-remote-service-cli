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
	"encoding/base64"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/apigee/apigee-remote-service-cli/v2/shared"
	"github.com/apigee/apigee-remote-service-cli/v2/testutil"
	"github.com/apigee/apigee-remote-service-envoy/v2/server"
	"gopkg.in/yaml.v3"
)

func TestConfigWithAnalyticsSecretFile(t *testing.T) {
	print := testutil.Printer("TestConfigWithAnalyticsSecretFile")

	r := &shared.RootArgs{
		Namespace:             "apigee",
		Org:                   "hi",
		Env:                   "test",
		IsGCPManaged:          true,
		InternalProxyURL:      "https://mock.com/internal",
		RemoteServiceProxyURL: "https://mock.com/remote-service",
	}

	tmpFile, err := os.CreateTemp("", "client_secret.json")
	if err != nil {
		t.Fatalf("%v", err)
	}
	if _, err := tmpFile.Write(fakeServiceAccount()); err != nil {
		t.Fatalf("%v", err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()

	p := &provision{
		RootArgs:                r,
		analyticsServiceAccount: tmpFile.Name(),
	}

	cfg := p.createConfig(nil)

	keyID, privateKey, jwks, err := p.CreateNewKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Tenant.PrivateKey = privateKey
	cfg.Tenant.PrivateKeyID = keyID
	cfg.Tenant.JWKS = jwks

	err = p.createPolicySecretData(cfg, print.Printf)
	if err != nil {
		t.Error(err)
	}

	err = p.createAnalyticsSecretData(cfg, print.Printf)
	if err != nil {
		t.Error(err)
	}

	err = p.printConfig(cfg, print.Printf, nil, print.Printf)
	if err != nil {
		t.Error(err)
	}

	if len(print.Prints) != 3 {
		t.Errorf("want 3 prints, got %d", len(print.Prints))
	}

	// test if the generated config has all three CRDs
	cfgBytes := []byte(print.Prints[2])
	configMap := &server.ConfigMapCRD{}
	secret := &server.SecretCRD{}
	serviceAccount := &server.ConfigMapCRD{}
	decoder := yaml.NewDecoder(bytes.NewReader(cfgBytes))
	if err := decoder.Decode(configMap); err != nil {
		t.Errorf("decoding ConfigMap error: %v", err)
	} else if configMap.Kind != "ConfigMap" {
		t.Errorf("ConfigMap has the wrong Kind: %q", configMap.Kind)
	}

	if err := decoder.Decode(secret); err != nil {
		t.Errorf("decoding policy Secret error: %v", err)
	} else if secret.Kind != "Secret" {
		t.Errorf("policy Secret has the wrong Kind: %q", secret.Kind)
	}

	if err := decoder.Decode(secret); err != nil {
		t.Errorf("decoding analytics Secret error: %v", err)
	} else if secret.Kind != "Secret" {
		t.Errorf("analytics Secret has the wrong Kind: %q", secret.Kind)
	}

	if err := decoder.Decode(serviceAccount); err != nil {
		t.Errorf("decoding ServiceAccount error: %v", err)
	} else if serviceAccount.Kind != "ServiceAccount" {
		t.Errorf("ServiceAccount has the wrong Kind: %q", serviceAccount.Kind)
	}
}

func TestConfigWithAnalyticsSecretInConfig(t *testing.T) {
	print := testutil.Printer("TestConfigWithAnalyticsSecretInConfig")

	r := &shared.RootArgs{
		Namespace:             "apigee",
		Org:                   "hi",
		Env:                   "test",
		IsGCPManaged:          true,
		InternalProxyURL:      "https://mock.com/internal",
		RemoteServiceProxyURL: "https://mock.com/remote-service",
	}

	p := &provision{
		RootArgs: r,
	}

	cfg := p.createConfig(nil)

	keyID, privateKey, jwks, err := p.CreateNewKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Tenant.PrivateKey = privateKey
	cfg.Tenant.PrivateKeyID = keyID
	cfg.Tenant.JWKS = jwks
	cfg.Analytics.CredentialsJSON = fakeServiceAccount()

	err = p.createPolicySecretData(cfg, print.Printf)
	if err != nil {
		t.Error(err)
	}

	err = p.createAnalyticsSecretData(cfg, print.Printf)
	if err != nil {
		t.Error(err)
	}

	err = p.printConfig(cfg, print.Printf, nil, print.Printf)
	if err != nil {
		t.Error(err)
	}

	if len(print.Prints) != 3 {
		t.Errorf("want 3 prints, got %d", len(print.Prints))
	}

	// test if the generated config has all three CRDs
	cfgBytes := []byte(print.Prints[2])
	configMap := &server.ConfigMapCRD{}
	secret := &server.SecretCRD{}
	serviceAccount := &server.ConfigMapCRD{}
	decoder := yaml.NewDecoder(bytes.NewReader(cfgBytes))
	if err := decoder.Decode(configMap); err != nil {
		t.Errorf("decoding ConfigMap error: %v", err)
	} else if configMap.Kind != "ConfigMap" {
		t.Errorf("ConfigMap has the wrong Kind: %q", configMap.Kind)
	}

	if err := decoder.Decode(secret); err != nil {
		t.Errorf("decoding policy Secret error: %v", err)
	} else if secret.Kind != "Secret" {
		t.Errorf("policy Secret has the wrong Kind: %q", secret.Kind)
	}

	if err := decoder.Decode(secret); err != nil {
		t.Errorf("decoding analytics Secret error: %v", err)
	} else if secret.Kind != "Secret" {
		t.Errorf("analytics Secret has the wrong Kind: %q", secret.Kind)
	}

	if err := decoder.Decode(serviceAccount); err != nil {
		t.Errorf("decoding ServiceAccount error: %v", err)
	} else if serviceAccount.Kind != "ServiceAccount" {
		t.Errorf("ServiceAccount has the wrong Kind: %q", serviceAccount.Kind)
	}
}

func fakeServiceAccount() []byte {
	sa := []byte(`{
	"type": "service_account",
	"project_id": "hi",
	"private_key_id": "5a0ef8b44fe312a005ac6e6fe59e2e559b40bff3",
	"private_key": "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n",
	"client_email": "client@hi.iam.gserviceaccount.com",
	"client_id": "111111111111111111",
	"auth_uri": "https://mock.com/o/oauth2/auth",
	"token_uri": "https://mock.com/token",
	"auth_provider_x509_cert_url": "https://mock.com/oauth2/v1/certs",
	"client_x509_cert_url": "https://mock.com/robot/v1/metadata/x509/client%40hi.iam.gserviceaccount.com"
}`)
	return sa
}

func TestConfigLegacyAndOPDKEmitSecret(t *testing.T) {
	cases := []struct {
		name     string
		rootArgs *shared.RootArgs
		cred     *keySecret
		reprint  bool
	}{
		{
			name: "legacy SaaS fresh provision",
			rootArgs: &shared.RootArgs{
				Namespace:             "apigee",
				Org:                   "myorg",
				Env:                   "prod",
				IsLegacySaaS:          true,
				InternalProxyURL:      server.LegacySaaSInternalBase,
				RemoteServiceProxyURL: "https://myorg-prod.apigee.net/remote-service",
			},
			cred: &keySecret{Key: "saas-tenant-key-123", Secret: "saas-tenant-secret-456"},
		},
		{
			name: "OPDK fresh provision",
			rootArgs: &shared.RootArgs{
				Namespace:             "custom-ns",
				Org:                   "opdkorg",
				Env:                   "test",
				IsOPDK:                true,
				InternalProxyURL:      "https://opdk.example.com/edgemicro",
				RemoteServiceProxyURL: "https://opdk.example.com/remote-service",
			},
			cred: &keySecret{Key: "opdk-tenant-key-789", Secret: "opdk-tenant-secret-012"},
		},
		{
			name: "re-print existing config with tenant credentials (-c)",
			rootArgs: &shared.RootArgs{
				Namespace:             "apigee",
				Org:                   "myorg",
				Env:                   "prod",
				IsOPDK:                true,
				InternalProxyURL:      "https://opdk.example.com/edgemicro",
				RemoteServiceProxyURL: "https://opdk.example.com/remote-service",
			},
			cred:    &keySecret{Key: "reprint-key-abc", Secret: "reprint-secret-def"},
			reprint: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			print := testutil.Printer(tc.name)
			p := &provision{RootArgs: tc.rootArgs}

			cfg := p.createConfig(tc.cred)
			if tc.reprint {
				// Simulate provision -c re-printing a loaded ServerConfig.
				p.ServerConfig = cfg
			}

			if err := p.printConfig(cfg, print.Printf, nil, print.Printf); err != nil {
				t.Fatalf("printConfig: %v", err)
			}
			if len(print.Prints) != 3 {
				t.Fatalf("want 3 prints, got %d", len(print.Prints))
			}

			yamlOut := print.Prints[2]
			// Raw output must never contain a ConfigMap or plaintext credentials.
			if strings.Contains(yamlOut, "kind: ConfigMap") {
				t.Fatalf("expected no ConfigMap in output:\n%s", yamlOut)
			}
			if strings.Contains(yamlOut, tc.cred.Key) || strings.Contains(yamlOut, tc.cred.Secret) {
				t.Fatalf("plaintext tenant credential leaked in YAML output:\n%s", yamlOut)
			}

			// Parse every YAML document and verify credentials exist only inside Secret.
			decoder := yaml.NewDecoder(bytes.NewReader([]byte(yamlOut)))
			var secretCRD server.SecretCRD
			if err := decoder.Decode(&secretCRD); err != nil {
				t.Fatalf("decoding Secret CRD: %v", err)
			}
			if secretCRD.Kind != "Secret" || secretCRD.Type != "Opaque" {
				t.Fatalf("got kind=%q type=%q, want Secret/Opaque", secretCRD.Kind, secretCRD.Type)
			}
			if secretCRD.Metadata.Name != defaultResourceName || secretCRD.Metadata.Namespace != tc.rootArgs.Namespace {
				t.Fatalf("unexpected Secret metadata: %+v", secretCRD.Metadata)
			}

			encodedCfg, ok := secretCRD.Data["config.yaml"]
			if !ok {
				t.Fatalf("Secret missing data[config.yaml]")
			}
			decodedCfg, err := base64.StdEncoding.DecodeString(encodedCfg)
			if err != nil {
				t.Fatalf("decoding base64 config.yaml: %v", err)
			}

			var saCRD ServiceAccountCRD
			if err := decoder.Decode(&saCRD); err != nil {
				t.Fatalf("decoding ServiceAccount CRD: %v", err)
			}
			if saCRD.Kind != "ServiceAccount" {
				t.Fatalf("got kind=%q, want ServiceAccount", saCRD.Kind)
			}
			var extra map[string]interface{}
			if err := decoder.Decode(&extra); err != io.EOF {
				t.Fatalf("expected EOF after ServiceAccount, got err=%v doc=%v", err, extra)
			}

			// Verify the decoded config.yaml loads cleanly in apigee-remote-service-envoy.
			plainFile, err := os.CreateTemp("", "decoded-config-*.yaml")
			if err != nil {
				t.Fatal(err)
			}
			defer os.Remove(plainFile.Name())
			if _, err := plainFile.Write(decodedCfg); err != nil {
				t.Fatal(err)
			}
			if err := plainFile.Close(); err != nil {
				t.Fatal(err)
			}

			adapterCfg := &server.Config{}
			if err := adapterCfg.Load(plainFile.Name(), "", "", false); err != nil {
				t.Fatalf("adapter server.Config.Load failed on decoded config.yaml: %v", err)
			}
			if adapterCfg.Tenant.Key != tc.cred.Key || adapterCfg.Tenant.Secret != tc.cred.Secret {
				t.Fatalf("adapter loaded credentials (%q, %q), want (%q, %q)",
					adapterCfg.Tenant.Key, adapterCfg.Tenant.Secret, tc.cred.Key, tc.cred.Secret)
			}

			// Verify CLI shared.LoadServerConfig loads the multi-doc Secret output directly.
			fullFile, err := os.CreateTemp("", "provision-secret-*.yaml")
			if err != nil {
				t.Fatal(err)
			}
			defer os.Remove(fullFile.Name())
			if _, err := fullFile.WriteString(yamlOut); err != nil {
				t.Fatal(err)
			}
			if err := fullFile.Close(); err != nil {
				t.Fatal(err)
			}

			cliCfg, fromSecret, err := shared.LoadServerConfig(fullFile.Name())
			if err != nil {
				t.Fatalf("shared.LoadServerConfig failed: %v", err)
			}
			if !fromSecret {
				t.Fatalf("expected fromSecret=true, got false")
			}
			if cliCfg.Tenant.Key != tc.cred.Key || cliCfg.Tenant.Secret != tc.cred.Secret {
				t.Fatalf("CLI loaded credentials (%q, %q), want (%q, %q)",
					cliCfg.Tenant.Key, cliCfg.Tenant.Secret, tc.cred.Key, tc.cred.Secret)
			}
			if cliCfg.Global.Namespace != tc.rootArgs.Namespace {
				t.Fatalf("got namespace %q, want %q", cliCfg.Global.Namespace, tc.rootArgs.Namespace)
			}
		})
	}
}
