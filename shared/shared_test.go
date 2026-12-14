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

package shared

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"os"
	"path"
	"strings"
	"testing"
	"time"

	"github.com/apigee/apigee-remote-service-envoy/v2/server"
	"github.com/apigee/apigee-remote-service-envoy/v2/testutil"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

func TestAddCommandWithFlags(t *testing.T) {
	rootArgs := &RootArgs{}
	c := &cobra.Command{
		Use:   "test",
		Short: "Test",
		Long:  "Test Root Command",
		Args:  cobra.NoArgs,
	}
	subC := &cobra.Command{
		Use:   "test",
		Short: "Test",
		Long:  "Test Sub Command",
		Args:  cobra.NoArgs,
	}
	AddCommandWithFlags(c, rootArgs, subC)
	f := subC.PersistentFlags()
	flagNames := []string{
		"runtime",
		"verbose",
		"organization",
		"environment",
		"config",
		"insecure",
	}
	for _, n := range flagNames {
		if f.Lookup(n) == nil {
			t.Errorf("want flag %s added but not found", n)
		}
	}
}

func TestResolveWithConfig(t *testing.T) {
	var tf *os.File
	var err error
	var config string
	var configCRD *server.ConfigMapCRD
	var secretCRD *server.SecretCRD
	var configMapYAML string
	r := &RootArgs{}

	config = `
tenant:
  remote_service_api: https://org-test.apigee.net/remote-service
  org_name: org
  env_name: env
analytics:
  fluentd_endpoint: apigee-udca-myorg-test.apigee.svc.cluster.local:20001`
	configCRD = makeConfigCRD(config)
	secretCRD, err = makeSecretCRD()
	if err != nil {
		t.Fatal(err)
	}
	configMapYAML, err = makeYAML(configCRD, secretCRD)
	if err != nil {
		t.Fatal(err)
	}

	tf, err = os.CreateTemp("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tf.Name()) }()
	if _, err := tf.WriteString(configMapYAML); err != nil {
		t.Fatal(err)
	}
	if err := tf.Close(); err != nil {
		t.Fatal(err)
	}
	r.ConfigPath = tf.Name()

	want := "--token is required for hybrid"
	if err := r.Resolve(false, true); err == nil || err.Error() != want {
		t.Errorf("want %s got %v", want, err)
	}

	// add token
	r.Token = "token"
	if err := r.Resolve(false, true); err != nil {
		t.Errorf("want no error got %v", err)
	}

	config = `
tenant:
  remote_service_api: https://org-test.apigee.net/remote-service
  internal_api: https://istioservices.apigee.net/edgemicro
  org_name: org
  env_name: env
analytics:
  fluentd_endpoint: apigee-udca-myorg-test.apigee.svc.cluster.local:20001`
	configCRD = makeConfigCRD(config)
	secretCRD, err = makeSecretCRD()
	if err != nil {
		t.Fatal(err)
	}
	configMapYAML, err = makeYAML(configCRD, secretCRD)
	if err != nil {
		t.Fatal(err)
	}

	tf, err = os.CreateTemp("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tf.Name()) }()
	if _, err := tf.WriteString(configMapYAML); err != nil {
		t.Fatal(err)
	}
	if err := tf.Close(); err != nil {
		t.Fatal(err)
	}
	r = &RootArgs{
		Token:      "token",
		ConfigPath: tf.Name(),
	}

	if err := r.Resolve(false, true); err != nil {
		t.Errorf("want no error got %v", err)
	}

	config = `
tenant:
  remote_service_api: https://org-test.apigee.net/remote-service
  internal_api: https://opdk.apigee.net/edgemicro
  org_name: org
  env_name: env
analytics:
  fluentd_endpoint: apigee-udca-myorg-test.apigee.svc.cluster.local:20001`
	configCRD = makeConfigCRD(config)
	secretCRD, err = makeSecretCRD()
	if err != nil {
		t.Fatal(err)
	}
	configMapYAML, err = makeYAML(configCRD, secretCRD)
	if err != nil {
		t.Fatal(err)
	}

	tf, err = os.CreateTemp("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tf.Name()) }()
	if _, err := tf.WriteString(configMapYAML); err != nil {
		t.Fatal(err)
	}
	if err := tf.Close(); err != nil {
		t.Fatal(err)
	}
	r = &RootArgs{
		Token:      "token",
		ConfigPath: tf.Name(),
	}

	if err := r.Resolve(false, true); err != nil {
		t.Errorf("want no error got %v", err)
	}
}

func TestResolveWithFlagOverride(t *testing.T) {
	var tf *os.File
	var err error
	var configCRD *server.ConfigMapCRD
	var secretCRD *server.SecretCRD
	var configMapYAML string
	var r *RootArgs
	var config string

	config = `
global:
  namespace: ns
tenant:
  remote_service_api: https://org-test.apigee.net/remote-service
  org_name: org
  env_name: env
  allow_unverified_ssl_cert: false`
	configCRD = makeConfigCRD(config)
	secretCRD, err = makeSecretCRD()
	if err != nil {
		t.Fatal(err)
	}
	configMapYAML, err = makeYAML(configCRD, secretCRD)
	if err != nil {
		t.Fatal(err)
	}

	tf, err = os.CreateTemp("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tf.Name()) }()
	if _, err := tf.WriteString(configMapYAML); err != nil {
		t.Fatal(err)
	}
	if err := tf.Close(); err != nil {
		t.Fatal(err)
	}
	r = &RootArgs{
		Org:                "my-org",
		Env:                "my-env",
		Namespace:          "my-ns",
		InsecureSkipVerify: true,
		Token:              "token",
		ConfigPath:         tf.Name(),
	}

	if err := r.Resolve(false, true); err != nil {
		t.Errorf("want no error got %v", err)
	}
	if r.Org != "my-org" {
		t.Errorf("want 'my-org', got '%s'", r.Org)
	}
	if r.Env != "my-env" {
		t.Errorf("want 'my-env', got '%s'", r.Env)
	}
	if r.Namespace != "my-ns" {
		t.Errorf("want 'my-ns', got '%s'", r.Namespace)
	}
	if !r.InsecureSkipVerify {
		t.Error("want InsecureSkipVerify to be true, got false")
	}

	config = `
global:
  namespace: ns
tenant:
  remote_service_api: https://org-test.apigee.net/remote-service
  internal_api: https://istioservices.apigee.net/edgemicro
  org_name: org
  env_name: env`
	configCRD = makeConfigCRD(config)
	secretCRD, err = makeSecretCRD()
	if err != nil {
		t.Fatal(err)
	}
	configMapYAML, err = makeYAML(configCRD, secretCRD)
	if err != nil {
		t.Fatal(err)
	}

	tf, err = os.CreateTemp("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tf.Name()) }()
	if _, err := tf.WriteString(configMapYAML); err != nil {
		t.Fatal(err)
	}
	if err := tf.Close(); err != nil {
		t.Fatal(err)
	}
	r = &RootArgs{
		IsOPDK:     true,
		ConfigPath: tf.Name(),
		Token:      "token",
	}

	if err := r.Resolve(false, true); err != nil {
		t.Errorf("want no error got %v", err)
	}
	if !r.IsOPDK {
		t.Error("want IsOPDK to be true, got false")
	}

	config = `
  global:
    namespace: ns
  tenant:
    remote_service_api: https://org-test.apigee.net/remote-service
    internal_api: https://opdk.apigee.net/edgemicro
    org_name: org
    env_name: env`
	configCRD = makeConfigCRD(config)
	secretCRD, err = makeSecretCRD()
	if err != nil {
		t.Fatal(err)
	}
	configMapYAML, err = makeYAML(configCRD, secretCRD)
	if err != nil {
		t.Fatal(err)
	}

	tf, err = os.CreateTemp("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tf.Name()) }()
	if _, err := tf.WriteString(configMapYAML); err != nil {
		t.Fatal(err)
	}
	if err := tf.Close(); err != nil {
		t.Fatal(err)
	}
	r = &RootArgs{
		IsLegacySaaS: true,
		ConfigPath:   tf.Name(),
		Token:        "token",
	}

	if err := r.Resolve(false, true); err != nil {
		t.Errorf("want no error got %v", err)
	}
	if !r.IsLegacySaaS {
		t.Error("want IsLegacySaaS to be true, got false")
	}

	config = `
  global:
    namespace: ns
  tenant:
    remote_service_api: https://org-test.apigee.net/remote-service
    org_name: org
    env_name: env`
	configCRD = makeConfigCRD(config)
	secretCRD, err = makeSecretCRD()
	if err != nil {
		t.Fatal(err)
	}
	configMapYAML, err = makeYAML(configCRD, secretCRD)
	if err != nil {
		t.Fatal(err)
	}

	tf, err = os.CreateTemp("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tf.Name()) }()
	if _, err := tf.WriteString(configMapYAML); err != nil {
		t.Fatal(err)
	}
	if err := tf.Close(); err != nil {
		t.Fatal(err)
	}
	r = &RootArgs{
		IsLegacySaaS: true,
		ConfigPath:   tf.Name(),
		Token:        "token",
	}

	if err := r.Resolve(false, true); err != nil {
		t.Errorf("want no error got %v", err)
	}
	if r.IsGCPManaged {
		t.Error("want IsGCPManaged to be false, got true")
	}
}

func TestResolveMissingSecret(t *testing.T) {
	const config = `
tenant:
  remote_service_api: https://org-test.apigee.net/remote-service
  org_name: org
  env_name: env
analytics:
  fluentd_endpoint: apigee-udca-myorg-test.apigee.svc.cluster.local:20001`
	configCRD := makeConfigCRD(config)
	configMapYAML, err := makeYAML(configCRD)
	if err != nil {
		t.Fatal(err)
	}

	tf, err := os.CreateTemp("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tf.Name()) }()
	if _, err := tf.WriteString(configMapYAML); err != nil {
		t.Fatal(err)
	}
	if err := tf.Close(); err != nil {
		t.Fatal(err)
	}
	r := &RootArgs{
		Token:      "token",
		ConfigPath: tf.Name(),
	}

	want := fmt.Sprintf("secret CRD not found in file: %s", tf.Name())
	if err := r.Resolve(false, true); err == nil || err.Error() != want {
		t.Errorf("want %s got %v", want, err)
	}
}

func TestResolveWithWrongConfigPath(t *testing.T) {
	r := &RootArgs{
		Token:      "token",
		ConfigPath: "no such file",
	}

	want := "open no such file: no such file or directory"
	if err := r.Resolve(false, true); err == nil || err.Error() != want {
		t.Errorf("want %s got %v", want, err)
	}
}

func TestResolveWithoutConfig(t *testing.T) {
	r := &RootArgs{}
	var want string

	want = "--runtime is required for hybrid or opdk (or --organization and --environment with --legacy)"
	if err := r.Resolve(false, true); err == nil || err.Error() != want {
		t.Errorf("want %s got %v", want, err)
	}

	r.IsLegacySaaS = true
	want = "--organization and --environment are required for legacy saas"
	if err := r.Resolve(false, true); err == nil || err.Error() != want {
		t.Errorf("want %s got %v", want, err)
	}

	r.Org = "hi"
	r.Env = "test"
	if err := r.Resolve(true, true); err != nil {
		t.Errorf("want no error got %v", err)
	}

	r.IsOPDK = true
	want = "--legacy and --opdk options are exclusive"
	if err := r.Resolve(false, true); err == nil || err.Error() != want {
		t.Errorf("want %s got %v", want, err)
	}

	r.IsLegacySaaS = false
	r.ManagementBase = "" // reset the management base
	r.RuntimeBase = ""    // reset the runtime base
	want = "--runtime or --config is required and used as the management url if --management is not explicitly set for opdk"
	if err := r.Resolve(false, true); err == nil || err.Error() != want {
		t.Errorf("want %s got %v", want, err)
	}

	r.RuntimeBase = "runtime"
	if err := r.Resolve(true, true); err != nil {
		t.Errorf("want no error got %v", err)
	}
}

func TestResolveAuth(t *testing.T) {
	var r *RootArgs
	var want string

	r = &RootArgs{
		Org:            "hi",
		Env:            "test",
		RuntimeBase:    "www.runtime.com",
		ManagementBase: "www.mgmt.com",
		IsOPDK:         true,
	}

	want = "no auth: must have username and password or a ~/.netrc entry for "
	if err := r.Resolve(false, true); err == nil || err.Error() != want {
		t.Errorf("want %s got %v", want, err)
	}

	r = &RootArgs{
		Org:          "hi",
		Env:          "test",
		Username:     "me",
		Password:     "secret",
		IsLegacySaaS: true,
	}

	want = "error authorizing for OAuth token"
	if err := r.Resolve(false, true); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("want %s... got %v", want, err)
	}
}

func TestResolveWithTLS(t *testing.T) {
	pemKey, pemCert, err := generateCert()
	if err != nil {
		t.Fatal(err)
	}

	tempDir, err := os.MkdirTemp("", "tls")
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = os.RemoveAll(tempDir) }()

	keyFile := path.Join(tempDir, "key.pem")
	certFile := path.Join(tempDir, "cert.pem")

	if err := os.WriteFile(keyFile, pemKey, os.FileMode(0755)); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(certFile, pemCert, os.FileMode(0755)); err != nil {
		t.Fatal(err)
	}

	r := &RootArgs{
		IsOPDK:      true,
		Org:         "hi",
		Env:         "test",
		RuntimeBase: "runtime",
		TLSCAFile:   certFile,
		TLSCertFile: certFile,
		TLSKeyFile:  keyFile,
	}

	if err := r.Resolve(true, true); err != nil {
		t.Errorf("want no error got %v", err)
	}

	var want string

	invalidCert, err := os.CreateTemp("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(invalidCert.Name()) }()

	r.TLSCertFile = invalidCert.Name()
	want = "tls: failed to find any PEM data in certificate input"
	if err := r.Resolve(true, true); err == nil || err.Error() != want {
		t.Errorf("want %s... got %v", want, err)
	}

	r.TLSCAFile = invalidCert.Name()
	want = "error appending CA to cert pool"
	if err := r.Resolve(true, true); err == nil || err.Error() != want {
		t.Errorf("want %s... got %v", want, err)
	}

	r.TLSCAFile = "invalid-ca-path"

	want = "open invalid-ca-path: no such file or directory"
	if err := r.Resolve(true, true); err == nil || err.Error() != want {
		t.Errorf("want %s... got %v", want, err)
	}
}

func TestWrite(t *testing.T) {
	var w io.Writer
	b := []byte("test")

	w = FormatFnWriter(Printf)
	if _, err := w.Write(b); err != nil {
		t.Error(err)
	}

	w = FormatFnWriter(Errorf)
	if _, err := w.Write(b); err != nil {
		t.Error(err)
	}
}

func TestPrint(t *testing.T) {
	defaultStdout := os.Stdout
	defer func() {
		os.Stdout = defaultStdout
	}()
	r, w, _ := os.Pipe()
	os.Stdout = w

	Printf("test %s", "Printf")

	_ = w.Close()
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "test Printf\n" {
		t.Errorf("want test got %s", string(out))
	}

	defaultStderr := os.Stderr
	defer func() {
		os.Stderr = defaultStderr
	}()
	r, w, _ = os.Pipe()
	os.Stderr = w

	Errorf("test %s", "Errorf")

	_ = w.Close()
	out, err = io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "test Errorf\n" {
		t.Errorf("want test got %s", string(out))
	}
}

func TestPrintMissingFlags(t *testing.T) {
	r := &RootArgs{}
	if err := r.PrintMissingFlags(nil); err != nil {
		t.Errorf("want no error got %v", err)
	}
	want := `required flag(s) "config" not set`
	if err := r.PrintMissingFlags([]string{"config"}); err == nil {
		t.Error("want error got none")
	} else if err.Error() != want {
		t.Errorf("want %s, got %v", want, err)
	}
}

func TestURLCreators(t *testing.T) {
	r := RootArgs{
		RuntimeBase: "runtime",
	}
	if err := r.Resolve(true, true); err != nil {
		t.Errorf("unexpected err: %v", err)
	}

	remoteServiceBase := "runtime" + remoteServicePath

	want := remoteServiceBase + "/products"
	got := r.GetProductsURL()
	if want != got {
		t.Errorf("want: %s, got: %s", want, got)
	}

	want = remoteServiceBase + "/verifyApiKey"
	got = r.GetVerifyAPIKeyURL()
	if want != got {
		t.Errorf("want: %s, got: %s", want, got)
	}

	want = remoteServiceBase + "/quotas"
	got = r.GetQuotasURL()
	if want != got {
		t.Errorf("want: %s, got: %s", want, got)
	}

	remoteTokenBase := "runtime" + remoteTokenPath

	want = remoteTokenBase + "/certs"
	got = r.GetCertsURL()
	if want != got {
		t.Errorf("want: %s, got: %s", want, got)
	}

	want = remoteTokenBase + "/token"
	got = r.GetTokenURL()
	if want != got {
		t.Errorf("want: %s, got: %s", want, got)
	}
}

func makeConfigCRD(config string) *server.ConfigMapCRD {
	data := map[string]string{"config.yaml": config}
	return &server.ConfigMapCRD{
		APIVersion: "v1",
		Kind:       "ConfigMap",
		Metadata: server.Metadata{
			Name:      "apigee-remote-service-envoy",
			Namespace: "apigee",
		},
		Data: data,
	}
}

func makeSecretCRD() (*server.SecretCRD, error) {
	kid := "my kid"
	privateKey, jwksBuf, err := testutil.GenerateKeyAndJWKs(kid)
	if err != nil {
		return nil, err
	}
	pkBytes := pem.EncodeToMemory(&pem.Block{Type: server.PEMKeyType, Bytes: x509.MarshalPKCS1PrivateKey(privateKey)})

	props := map[string]string{server.SecretPropsKIDKey: kid}
	propsBuf := new(bytes.Buffer)
	if err := server.WriteProperties(propsBuf, props); err != nil {
		return nil, err
	}

	data := map[string]string{
		server.SecretJWKSKey:    base64.StdEncoding.EncodeToString(jwksBuf),
		server.SecretPrivateKey: base64.StdEncoding.EncodeToString(pkBytes),
		server.SecretPropsKey:   base64.StdEncoding.EncodeToString(propsBuf.Bytes()),
	}

	return &server.SecretCRD{
		APIVersion: "v1",
		Kind:       "Secret",
		Type:       "Opaque",
		Metadata: server.Metadata{
			Name:      "org-env-policy-secret",
			Namespace: "apigee",
		},
		Data: data,
	}, nil
}

func makeYAML(crds ...interface{}) (string, error) {
	var yamlBuffer bytes.Buffer
	yamlEncoder := yaml.NewEncoder(&yamlBuffer)
	yamlEncoder.SetIndent(2)
	for _, crd := range crds {
		if err := yamlEncoder.Encode(crd); err != nil {
			return "", err
		}
	}
	return yamlBuffer.String(), nil
}

func generateCert() ([]byte, []byte, error) {
	privateKey, err := rsa.GenerateKey(rand.Reader, certKeyLength)
	if err != nil {
		return nil, nil, err
	}

	publicKey := &privateKey.PublicKey

	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization: []string{"Apigee"},
		},
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(time.Hour * 24),

		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	privateKeyBytes, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return nil, nil, err
	}

	certBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, publicKey, privateKey)
	if err != nil {
		return nil, nil, err
	}
	keyBuf := &bytes.Buffer{}
	if err := pem.Encode(keyBuf, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: privateKeyBytes}); err != nil {
		return nil, nil, err
	}
	certBuf := &bytes.Buffer{}
	if err := pem.Encode(certBuf, &pem.Block{Type: "CERTIFICATE", Bytes: certBytes}); err != nil {
		return nil, nil, err
	}

	return keyBuf.Bytes(), certBuf.Bytes(), nil
}

func TestLoadServerConfigFormats(t *testing.T) {
	writeTemp := func(t *testing.T, content string) string {
		t.Helper()
		f, err := os.CreateTemp("", "shared-cfg-*.yaml")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Remove(f.Name()) })
		if _, err := f.WriteString(content); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		return f.Name()
	}

	opdkConfigYAML := `tenant:
  internal_api: https://opdk.apigee.net/edgemicro
  remote_service_api: https://opdk.apigee.net/remote-service
  org_name: myorg
  env_name: myenv
  key: my-key
  secret: my-secret
`

	t.Run("loads Kubernetes Secret CRD and resolves RootArgs", func(t *testing.T) {
		secretCRD := &server.SecretCRD{
			APIVersion: "v1",
			Kind:       "Secret",
			Type:       "Opaque",
			Metadata: server.Metadata{
				Name:      "apigee-remote-service-envoy",
				Namespace: "sec-ns",
			},
			Data: map[string]string{
				"config.yaml": base64.StdEncoding.EncodeToString([]byte(opdkConfigYAML)),
			},
		}
		doc, err := makeYAML(secretCRD)
		if err != nil {
			t.Fatal(err)
		}
		cfgPath := writeTemp(t, doc)

		cfg, fromSecret, err := LoadServerConfig(cfgPath)
		if err != nil {
			t.Fatalf("LoadServerConfig: %v", err)
		}
		if !fromSecret {
			t.Fatalf("expected fromSecret=true")
		}
		if cfg.Tenant.Key != "my-key" || cfg.Tenant.Secret != "my-secret" {
			t.Fatalf("unexpected credentials: (%q, %q)", cfg.Tenant.Key, cfg.Tenant.Secret)
		}
		if cfg.Global.Namespace != "sec-ns" {
			t.Fatalf("got namespace %q, want sec-ns", cfg.Global.Namespace)
		}

		r := &RootArgs{
			ConfigPath: cfgPath,
			Token:      "tok",
		}
		if err := r.Resolve(false, true); err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		if !r.ConfigIsSecret || !r.IsOPDK || r.Org != "myorg" || r.Env != "myenv" || r.Namespace != "sec-ns" {
			t.Fatalf("unexpected resolved args: secret=%v opdk=%v org=%q env=%q ns=%q",
				r.ConfigIsSecret, r.IsOPDK, r.Org, r.Env, r.Namespace)
		}
	})

	t.Run("loads legacy ConfigMap with credentials and warns to stderr", func(t *testing.T) {
		cmDoc, err := makeYAML(makeConfigCRD(opdkConfigYAML))
		if err != nil {
			t.Fatal(err)
		}
		cfgPath := writeTemp(t, cmDoc)

		origStderr := os.Stderr
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stderr = pw
		cfg, fromSecret, loadErr := LoadServerConfig(cfgPath)
		pw.Close()
		os.Stderr = origStderr

		stderrOut, err := io.ReadAll(pr)
		if err != nil {
			t.Fatal(err)
		}
		if loadErr != nil {
			t.Fatalf("LoadServerConfig: %v", loadErr)
		}
		if fromSecret {
			t.Fatalf("expected fromSecret=false for ConfigMap")
		}
		if cfg.Tenant.Key != "my-key" || cfg.Tenant.Secret != "my-secret" {
			t.Fatalf("unexpected credentials: (%q, %q)", cfg.Tenant.Key, cfg.Tenant.Secret)
		}
		if !strings.Contains(string(stderrOut), "WARNING:") || !strings.Contains(string(stderrOut), "ConfigMap") {
			t.Fatalf("expected stderr warning about plaintext ConfigMap, got: %q", string(stderrOut))
		}
	})

	t.Run("loads plain config.yaml", func(t *testing.T) {
		cfgPath := writeTemp(t, opdkConfigYAML)
		cfg, fromSecret, err := LoadServerConfig(cfgPath)
		if err != nil {
			t.Fatalf("LoadServerConfig: %v", err)
		}
		if fromSecret {
			t.Fatalf("expected fromSecret=false for plain file")
		}
		if cfg.Tenant.Key != "my-key" || cfg.Tenant.Secret != "my-secret" {
			t.Fatalf("unexpected credentials: (%q, %q)", cfg.Tenant.Key, cfg.Tenant.Secret)
		}
	})

	t.Run("rejects invalid base64 in Secret", func(t *testing.T) {
		secretCRD := &server.SecretCRD{
			APIVersion: "v1",
			Kind:       "Secret",
			Metadata:   server.Metadata{Name: "apigee-remote-service-envoy", Namespace: "apigee"},
			Data:       map[string]string{"config.yaml": "!!!not-base64!!!"},
		}
		doc, err := makeYAML(secretCRD)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := LoadServerConfig(writeTemp(t, doc)); err == nil || !strings.Contains(err.Error(), "decoding config.yaml") {
			t.Fatalf("expected base64 decode error, got %v", err)
		}
	})

	t.Run("rejects invalid YAML inside Secret", func(t *testing.T) {
		secretCRD := &server.SecretCRD{
			APIVersion: "v1",
			Kind:       "Secret",
			Metadata:   server.Metadata{Name: "apigee-remote-service-envoy", Namespace: "apigee"},
			Data:       map[string]string{"config.yaml": base64.StdEncoding.EncodeToString([]byte(":\n\t[invalid"))},
		}
		doc, err := makeYAML(secretCRD)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := LoadServerConfig(writeTemp(t, doc)); err == nil || !strings.Contains(err.Error(), "bad config file format") {
			t.Fatalf("expected bad config file format error, got %v", err)
		}
	})

	t.Run("rejects invalid outer YAML", func(t *testing.T) {
		if _, _, err := LoadServerConfig(writeTemp(t, ":\n\t[invalid")); err == nil || !strings.Contains(err.Error(), "bad config file format") {
			t.Fatalf("expected bad config file format error, got %v", err)
		}
	})

	t.Run("validates decoded Secret config fields", func(t *testing.T) {
		secretCRD := &server.SecretCRD{
			APIVersion: "v1",
			Kind:       "Secret",
			Metadata:   server.Metadata{Name: "apigee-remote-service-envoy", Namespace: "apigee"},
			Data:       map[string]string{"config.yaml": base64.StdEncoding.EncodeToString([]byte("tenant:\n  org_name: only-org\n"))},
		}
		doc, err := makeYAML(secretCRD)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := LoadServerConfig(writeTemp(t, doc)); err == nil || !strings.Contains(err.Error(), "tenant.remote_service_api is required") {
			t.Fatalf("expected validation error, got %v", err)
		}
	})
}
