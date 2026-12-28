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
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestGetProxy(t *testing.T) {

	tempDir, err := os.MkdirTemp("", "TestVerifyRemoteServiceProxyTLS")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(tempDir) }()
	customizedProxy, err := getCustomizedProxy(tempDir, remoteServiceProxy, nil)
	if err != nil {
		t.Fatal(err)
	}

	if customizedProxy == "" {
		t.Errorf("failed")
	}
}

func TestSetJWTVariablesRejectsCommaInProductName(t *testing.T) {
	jsPaths := []string{
		"proxies/remote-service-gcp/apiproxy/resources/jsc/set-jwt-variables.js",
		"proxies/remote-service-legacy/apiproxy/resources/jsc/set-jwt-variables.js",
		"proxies/remote-token-gcp/apiproxy/resources/jsc/set-jwt-variables.js",
		"proxies/remote-token-legacy/apiproxy/resources/jsc/set-jwt-variables.js",
	}

	for _, p := range jsPaths {
		data, err := embedded.ReadFile(p)
		if err != nil {
			t.Fatalf("reading %s: %v", p, err)
		}
		src := string(data)
		if strings.Contains(src, "apiProductsList.push(apiProduct.Name)") {
			t.Errorf("%s still pushes raw apiProduct.Name without comma validation", p)
		}
		if !strings.Contains(src, `indexOf(",") === -1`) {
			t.Errorf("%s missing comma rejection check on apiProduct.Name", p)
		}
		if !strings.Contains(src, `/^\s|\s$/.test(productName)`) {
			t.Errorf("%s missing surrounding whitespace rejection check on apiProduct.Name", p)
		}
	}

	// Verify legacy proxy manifests keep exact SHA-512 digests for set-jwt-variables.js.
	manifestChecks := []struct {
		jsPath       string
		manifestPath string
	}{
		{
			jsPath:       "proxies/remote-service-legacy/apiproxy/resources/jsc/set-jwt-variables.js",
			manifestPath: "proxies/remote-service-legacy/apiproxy/manifests/manifest.xml",
		},
		{
			jsPath:       "proxies/remote-token-legacy/apiproxy/resources/jsc/set-jwt-variables.js",
			manifestPath: "proxies/remote-token-legacy/apiproxy/manifests/manifest.xml",
		},
	}
	for _, mc := range manifestChecks {
		jsBytes, err := embedded.ReadFile(mc.jsPath)
		if err != nil {
			t.Fatalf("reading %s: %v", mc.jsPath, err)
		}
		sum := sha512.Sum512(jsBytes)
		wantDigest := "SHA-512:" + hex.EncodeToString(sum[:])
		manifestBytes, err := embedded.ReadFile(mc.manifestPath)
		if err != nil {
			t.Fatalf("reading %s: %v", mc.manifestPath, err)
		}
		if !strings.Contains(string(manifestBytes), wantDigest) {
			t.Errorf("%s does not contain updated digest %s for %s", mc.manifestPath, wantDigest, mc.jsPath)
		}
	}

	// Execute every set-jwt-variables.js end-to-end when node or jjs is installed.
	var runner string
	var runnerArgs []string
	if path, err := exec.LookPath("node"); err == nil {
		runner = path
		runnerArgs = []string{"-e"}
	} else if path, err := exec.LookPath("jjs"); err == nil {
		runner = path
		runnerArgs = []string{"--no-deprecation-warning"}
	}
	if runner == "" {
		return
	}

	type testCase struct {
		name            string
		products        []string
		wantValid       string
		wantProductList string
	}
	cases := []testCase{
		{
			name:            "normal product names preserved",
			products:        []string{"details product", "billing-v1"},
			wantValid:       "true",
			wantProductList: "details product,billing-v1",
		},
		{
			name:            "comma split injection rejected",
			products:        []string{"mine,victimProduct"},
			wantValid:       "",
			wantProductList: "",
		},
		{
			name:            "comma collision name rejected not collapsed",
			products:        []string{"victim,Product"},
			wantValid:       "",
			wantProductList: "",
		},
		{
			name:            "surrounding whitespace rejected",
			products:        []string{" victimProduct", "victimProduct "},
			wantValid:       "",
			wantProductList: "",
		},
		{
			name:            "mixed valid and injected products keeps only valid",
			products:        []string{"legit-api", "mine,victimProduct", "victim,Product", "other-api"},
			wantValid:       "true",
			wantProductList: "legit-api,other-api",
		},
	}

	for _, jsPath := range jsPaths {
		jsBytes, err := embedded.ReadFile(jsPath)
		if err != nil {
			t.Fatalf("reading %s: %v", jsPath, err)
		}
		for _, tc := range cases {
			t.Run(jsPath+"/"+tc.name, func(t *testing.T) {
				apiProducts := make([]map[string]string, 0, len(tc.products))
				for _, name := range tc.products {
					apiProducts = append(apiProducts, map[string]string{
						"Name":   name,
						"Status": "approved",
					})
				}
				credJSON, err := json.Marshal(map[string]interface{}{
					"Credentials": map[string]interface{}{
						"Credential": []map[string]interface{}{
							{
								"ConsumerKey": "test-key",
								"ExpiresAt":   -1,
								"Status":      "approved",
								"ApiProducts": map[string]interface{}{
									"ApiProduct": apiProducts,
								},
							},
						},
					},
				})
				if err != nil {
					t.Fatalf("marshal cred: %v", err)
				}
				credStrJSON, _ := json.Marshal(string(credJSON))
				harness := fmt.Sprintf(`
var store = {
  "AccessEntity.ChildNodes.Access-App-Info.App.Status": "approved",
  "apiCredential": %s,
  "apikey": "test-key",
  "oauthv2accesstoken.AccessTokenRequest.scope": "read",
  "proxyProto": "https",
  "proxyHost": "example.com",
  "proxy.basepath": "/remote-service",
  "proxy.pathsuffix": "/verifyApiKey",
  "private.secret.remote-service.key": null,
  "propertyset.remote-service.key": "k",
  "propertyset.remote-service.kid": "kid1"
};
var context = {
  getVariable: function(k) { return (k in store) ? store[k] : null; },
  setVariable: function(k, v) { store[k] = v; }
};
var print = typeof print === "function" ? print : function() {};
%s
var out = JSON.stringify({
  isValidApiKey: store["isValidApiKey"] || "",
  apiProductList: store["apiProductList"] || ""
});
if (typeof console !== "undefined" && console.log) {
  console.log(out);
} else {
  print(out);
}
`, string(credStrJSON), string(jsBytes))

				var cmd *exec.Cmd
				if strings.HasSuffix(runner, "node") {
					cmd = exec.Command(runner, append(runnerArgs, harness)...)
				} else {
					tmpFile, err := os.CreateTemp("", "jwt-vars-*.js")
					if err != nil {
						t.Fatalf("temp js: %v", err)
					}
					defer func() { _ = os.Remove(tmpFile.Name()) }()
					if _, err := tmpFile.WriteString(harness); err != nil {
						t.Fatalf("write harness: %v", err)
					}
					_ = tmpFile.Close()
					cmd = exec.Command(runner, append(runnerArgs, tmpFile.Name())...)
				}
				rawOut, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("executing %s via %s failed: %v\noutput: %s", jsPath, runner, err, string(rawOut))
				}
				lines := strings.Split(strings.TrimSpace(string(rawOut)), "\n")
				lastLine := lines[len(lines)-1]
				var got struct {
					IsValidApiKey  string `json:"isValidApiKey"`
					ApiProductList string `json:"apiProductList"`
				}
				if err := json.Unmarshal([]byte(lastLine), &got); err != nil {
					t.Fatalf("unmarshal JS output %q: %v (full: %s)", lastLine, err, string(rawOut))
				}
				if got.IsValidApiKey != tc.wantValid || got.ApiProductList != tc.wantProductList {
					t.Errorf("got (isValidApiKey=%q, apiProductList=%q), want (%q, %q)",
						got.IsValidApiKey, got.ApiProductList, tc.wantValid, tc.wantProductList)
				}
			})
		}
	}
}
