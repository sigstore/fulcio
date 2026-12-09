// Copyright 2024 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ciprovider

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"reflect"
	"testing"
	"unsafe"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/sigstore/fulcio/pkg/certificate"
	"github.com/sigstore/fulcio/pkg/config"
	"go.yaml.in/yaml/v3"
)

func TestCarabinerIssuerConfiguration(t *testing.T) {
	data, err := os.ReadFile("../../../config/identity/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var cfg config.FulcioConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}

	const (
		tenantIssuer = "https://acme.auth.carabiner.dev"
		repository   = "repository://github/acme/widgets@acme.auth.carabiner.dev"
	)
	// A repository's token issued to a pipeline job describes the build.
	jobClaims := map[string]any{
		"sub":                   repository,
		"repository_id":         "8b777bdc-3012-44d6-bd9f-e6310bf717b2",
		"namespace":             "namespace://github/acme",
		"repository_url":        "https://github.com/acme/widgets",
		"repository_visibility": "public",
		"sha":                   "ac3a046e9dbf5c056b8c5fe85d5aa0a26225f462",
		"ref":                   "refs/tags/v1.0.0",
		"pipeline_path":         ".github/workflows/release.yaml",
		"pipeline_ref":          "https://github.com/acme/widgets/.github/workflows/release.yaml@refs/tags/v1.0.0",
		"pipeline_run_url":      "https://github.com/acme/widgets/actions/runs/46759985439",
		"runner_environment":    "github-hosted",
		"trigger":               "tag.created",
	}
	// What the source system's answers did not settle is left off the
	// token: here the ref, and with it the pipeline's reference, the runner
	// and the trigger.
	partialClaims := map[string]any{
		"sub":            repository,
		"repository_id":  "8b777bdc-3012-44d6-bd9f-e6310bf717b2",
		"namespace":      "namespace://github/acme",
		"repository_url": "https://github.com/acme/widgets",
		"sha":            "ac3a046e9dbf5c056b8c5fe85d5aa0a26225f462",
	}

	for _, tt := range []struct {
		name    string
		issuer  string
		claims  map[string]any
		wantSAN string
		want    certificate.Extensions
	}{
		{
			name:    "user",
			issuer:  "https://auth.carabiner.dev",
			claims:  map[string]any{"sub": "user://alice@auth.carabiner.dev"},
			wantSAN: "user://alice@auth.carabiner.dev",
			want: certificate.Extensions{
				Issuer:  "https://auth.carabiner.dev",
				Subject: "user://alice@auth.carabiner.dev",
			},
		},
		{
			name:    "service account",
			issuer:  tenantIssuer,
			claims:  map[string]any{"sub": "serviceAccount://releaser@acme.auth.carabiner.dev"},
			wantSAN: "serviceaccount://releaser@acme.auth.carabiner.dev",
			want: certificate.Extensions{
				Issuer:  tenantIssuer,
				Subject: "serviceAccount://releaser@acme.auth.carabiner.dev",
			},
		},
		{
			name:    "repository, with no job behind it",
			issuer:  tenantIssuer,
			claims:  map[string]any{"sub": repository, "repository_id": "8b777bdc-3012-44d6-bd9f-e6310bf717b2"},
			wantSAN: repository,
			want: certificate.Extensions{
				Issuer:                     tenantIssuer,
				Subject:                    repository,
				SourceRepositoryIdentifier: "8b777bdc-3012-44d6-bd9f-e6310bf717b2",
			},
		},
		{
			name:    "repository, a pipeline job",
			issuer:  tenantIssuer,
			claims:  jobClaims,
			wantSAN: repository,
			want: certificate.Extensions{
				Issuer:                              tenantIssuer,
				Subject:                             repository,
				BuildSignerURI:                      "https://github.com/acme/widgets/.github/workflows/release.yaml@refs/tags/v1.0.0",
				RunnerEnvironment:                   "github-hosted",
				SourceRepositoryURI:                 "https://github.com/acme/widgets",
				SourceRepositoryDigest:              "ac3a046e9dbf5c056b8c5fe85d5aa0a26225f462",
				SourceRepositoryRef:                 "refs/tags/v1.0.0",
				SourceRepositoryIdentifier:          "8b777bdc-3012-44d6-bd9f-e6310bf717b2",
				SourceRepositoryOwnerURI:            "namespace://github/acme",
				BuildConfigURI:                      "https://github.com/acme/widgets/.github/workflows/release.yaml@refs/tags/v1.0.0",
				BuildTrigger:                        "tag.created",
				RunInvocationURI:                    "https://github.com/acme/widgets/actions/runs/46759985439",
				SourceRepositoryVisibilityAtSigning: "public",
			},
		},
		{
			name:    "repository, a pipeline job whose ref was not settled",
			issuer:  tenantIssuer,
			claims:  partialClaims,
			wantSAN: repository,
			want: certificate.Extensions{
				Issuer:                     tenantIssuer,
				Subject:                    repository,
				SourceRepositoryURI:        "https://github.com/acme/widgets",
				SourceRepositoryDigest:     "ac3a046e9dbf5c056b8c5fe85d5aa0a26225f462",
				SourceRepositoryIdentifier: "8b777bdc-3012-44d6-bd9f-e6310bf717b2",
				SourceRepositoryOwnerURI:   "namespace://github/acme",
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			issuer, ok := cfg.GetIssuer(tt.issuer)
			if !ok || issuer.IssuerURL != tt.issuer || issuer.ClientID != "sigstore" || issuer.Type != config.IssuerTypeCIProvider {
				t.Fatalf("unexpected issuer configuration: %+v, found: %t", issuer, ok)
			}
			claims, err := json.Marshal(tt.claims)
			if err != nil {
				t.Fatal(err)
			}
			subject, _ := tt.claims["sub"].(string)
			token := &oidc.IDToken{Issuer: tt.issuer, Subject: subject}
			withClaims(token, claims)
			principal, err := WorkflowPrincipalFromIDToken(config.With(context.Background(), &cfg), token)
			if err != nil {
				t.Fatal(err)
			}
			cert := &x509.Certificate{}
			if err := principal.Embed(context.Background(), cert); err != nil {
				t.Fatal(err)
			}
			if len(cert.URIs) != 1 || cert.URIs[0].String() != tt.wantSAN {
				t.Errorf("got certificate URIs %v, want %s", cert.URIs, tt.wantSAN)
			}
			// The certificate carries exactly the extensions the token has
			// claims for: a claim that is absent leaves its extension out.
			got, err := certificate.ParseExtensions(cert.ExtraExtensions)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got extensions\n%+v\nwant\n%+v", got, tt.want)
			}
		})
	}

	for _, issuer := range []string{
		"https://auth.dev.carabiner.dev",
		"https://acme.auth.dev.carabiner.dev",
		"https://nested.acme.auth.carabiner.dev",
		"https://acme.auth.carabiner.dev.example.com",
	} {
		if _, ok := cfg.GetIssuer(issuer); ok {
			t.Errorf("unexpectedly accepted issuer %q", issuer)
		}
	}
}

func TestModernCIIssuerConfiguration(t *testing.T) {
	data, err := os.ReadFile("../../../config/identity/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var cfg config.FulcioConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}

	const (
		issuerURL = "https://oidc.modernci.dev/oidc"
		workspace = "3f1c9a2e-7b4d-4c1a-9e55-0d2b8c6f7a10"
		subject   = "repo:" + workspace + "/widgets:ref:refs/heads/main:check:release:trust:platform"
		wantSAN   = "https://modernci.dev/" + workspace + "/widgets/.ci/main.yaml@refs/heads/main"
	)
	releaseClaims := map[string]any{
		"sub":                subject,
		"workspace":          workspace,
		"job_config_ref":     workspace + "/widgets/.ci/main.yaml@refs/heads/main",
		"config_sha":         "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
		"server_url":         "https://git.example.com",
		"repository":         "acme/widgets",
		"repository_id":      "6a0d3c51-2f7e-4b8a-a1d4-93c0e7b25f18",
		"ref":                "refs/heads/main",
		"sha":                "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
		"trigger":            "push",
		"runner_environment": "modernci-hosted",
		"run_url":            "https://app.modernci.dev/runs/0b9e6f0e-5c1d-4f7a-8d2e-61a4c3b9e7d2",
	}
	releaseExtensions := certificate.Extensions{
		Issuer:                          issuerURL,
		Subject:                         subject,
		BuildSignerURI:                  wantSAN,
		BuildSignerDigest:               "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
		RunnerEnvironment:               "modernci-hosted",
		SourceRepositoryURI:             "https://git.example.com/acme/widgets",
		SourceRepositoryDigest:          "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
		SourceRepositoryRef:             "refs/heads/main",
		SourceRepositoryIdentifier:      "6a0d3c51-2f7e-4b8a-a1d4-93c0e7b25f18",
		SourceRepositoryOwnerURI:        "https://modernci.dev/" + workspace,
		SourceRepositoryOwnerIdentifier: workspace,
		BuildConfigURI:                  wantSAN,
		BuildConfigDigest:               "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
		BuildTrigger:                    "push",
		RunInvocationURI:                "https://app.modernci.dev/runs/0b9e6f0e-5c1d-4f7a-8d2e-61a4c3b9e7d2",
	}
	deployClaims := map[string]any{"environment": "production"}
	maps.Copy(deployClaims, releaseClaims)
	deployExtensions := releaseExtensions
	deployExtensions.DeploymentEnvironment = "production"

	for _, tt := range []struct {
		name   string
		claims map[string]any
		want   certificate.Extensions
	}{
		{name: "release job", claims: releaseClaims, want: releaseExtensions},
		{name: "deploy job", claims: deployClaims, want: deployExtensions},
	} {
		t.Run(tt.name, func(t *testing.T) {
			issuer, ok := cfg.GetIssuer(issuerURL)
			if !ok || issuer.IssuerURL != issuerURL || issuer.ClientID != "sigstore" || issuer.Type != config.IssuerTypeCIProvider {
				t.Fatalf("unexpected issuer configuration: %+v, found: %t", issuer, ok)
			}
			claims, err := json.Marshal(tt.claims)
			if err != nil {
				t.Fatal(err)
			}
			token := &oidc.IDToken{Issuer: issuerURL, Subject: subject}
			withClaims(token, claims)
			principal, err := WorkflowPrincipalFromIDToken(config.With(context.Background(), &cfg), token)
			if err != nil {
				t.Fatal(err)
			}
			cert := &x509.Certificate{}
			if err := principal.Embed(context.Background(), cert); err != nil {
				t.Fatal(err)
			}
			if len(cert.URIs) != 1 || cert.URIs[0].String() != wantSAN {
				t.Errorf("got certificate URIs %v, want %s", cert.URIs, wantSAN)
			}
			got, err := certificate.ParseExtensions(cert.ExtraExtensions)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got extensions\n%+v\nwant\n%+v", got, tt.want)
			}
		})
	}
}

func TestWorkflowPrincipalFromIDToken(t *testing.T) {
	tests := map[string]struct {
		ExpectedPrincipal ciPrincipal
	}{
		`Github workflow challenge should have all Github workflow extensions and issuer set`: {
			ExpectedPrincipal: ciPrincipal{
				ClaimsMetadata: config.IssuerMetadata{
					ExtensionTemplates: certificate.Extensions{
						Issuer:                              "issuer",
						GithubWorkflowTrigger:               "event_name",
						GithubWorkflowSHA:                   "sha",
						GithubWorkflowName:                  "workflow",
						GithubWorkflowRepository:            "repository",
						GithubWorkflowRef:                   "ref",
						BuildSignerURI:                      "{{ .url }}/{{ .job_workflow_ref }}",
						BuildSignerDigest:                   "job_workflow_sha",
						RunnerEnvironment:                   "runner_environment",
						SourceRepositoryURI:                 "{{ .url }}/{{ .repository }}",
						SourceRepositoryDigest:              "sha",
						SourceRepositoryRef:                 "ref",
						SourceRepositoryIdentifier:          "repository_id",
						SourceRepositoryOwnerURI:            "{{ .url }}/{{ .repository_owner }}",
						SourceRepositoryOwnerIdentifier:     "repository_owner_id",
						BuildConfigURI:                      "{{ .url }}/{{ .workflow_ref }}",
						BuildConfigDigest:                   "workflow_sha",
						BuildTrigger:                        "event_name",
						RunInvocationURI:                    "{{ .url }}/{{ .repository }}/actions/runs/{{ .run_id }}/attempts/{{ .run_attempt }}",
						SourceRepositoryVisibilityAtSigning: "repository_visibility",
						DeploymentEnvironment:               "environment",
					},
					DefaultTemplateValues: map[string]string{
						"url": "https://github.com",
					},
					SubjectAlternativeNameTemplate: "{{.url}}/{{.job_workflow_ref}}",
				},
			},
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			claims, err := json.Marshal(map[string]any{
				"issuer":                "https://token.actions.githubusercontent.com",
				"event_name":            "trigger",
				"sha":                   "sha",
				"workflow":              "workflowname",
				"repository":            "repository",
				"ref":                   "ref",
				"job_workflow_sha":      "jobWorkflowSha",
				"job_workflow_ref":      "jobWorkflowRef",
				"runner_environment":    "runnerEnv",
				"repository_id":         "repoID",
				"repository_owner":      "repoOwner",
				"repository_owner_id":   "repoOwnerID",
				"workflow_ref":          "workflowRef",
				"workflow_sha":          "workflowSHA",
				"run_id":                "runID",
				"run_attempt":           "runAttempt",
				"repository_visibility": "public",
				"environment":           "production",
			})
			if err != nil {
				t.Fatal(err)
			}
			token := &oidc.IDToken{}
			withClaims(token, claims)

			test.ExpectedPrincipal.Token = token
			ctx := context.TODO()
			OIDCIssuers :=
				map[string]config.OIDCIssuer{
					token.Issuer: {
						IssuerURL:  token.Issuer,
						Type:       config.IssuerTypeCIProvider,
						CIProvider: "github-workflow",
						ClientID:   "sigstore",
					},
				}
			meta := make(map[string]config.IssuerMetadata)
			meta["github-workflow"] = test.ExpectedPrincipal.ClaimsMetadata
			cfg := &config.FulcioConfig{
				OIDCIssuers:      OIDCIssuers,
				CIIssuerMetadata: meta,
			}
			ctx = config.With(ctx, cfg)
			principal, err := WorkflowPrincipalFromIDToken(ctx, token)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(principal, test.ExpectedPrincipal) {
				t.Error("Principals should be equals")
			}
		})
	}

}

// reflect hack because "claims" field is unexported by oidc IDToken
// https://github.com/coreos/go-oidc/pull/329
func withClaims(token *oidc.IDToken, data []byte) {
	val := reflect.Indirect(reflect.ValueOf(token))
	member := val.FieldByName("claims")
	pointer := unsafe.Pointer(member.UnsafeAddr())
	realPointer := (*[]byte)(pointer)
	*realPointer = data
}

func TestName(t *testing.T) {
	tests := map[string]struct {
		Claims     map[string]any
		ExpectName string
	}{
		`Valid token authenticates with correct claims`: {
			Claims: map[string]any{
				"aud":                   "sigstore",
				"event_name":            "push",
				"exp":                   "0",
				"iss":                   "https://token.actions.githubusercontent.com",
				"job_workflow_ref":      "sigstore/fulcio/.github/workflows/foo.yaml@refs/heads/main",
				"job_workflow_sha":      "example-sha",
				"ref":                   "refs/heads/main",
				"repository":            "sigstore/fulcio",
				"repository_id":         "12345",
				"repository_owner":      "username",
				"repository_owner_id":   "345",
				"repository_visibility": "public",
				"run_attempt":           "1",
				"run_id":                "42",
				"runner_environment":    "cloud-hosted",
				"sha":                   "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"sub":                   "repo:sigstore/fulcio:ref:refs/heads/main",
				"workflow":              "foo",
				"workflow_ref":          "sigstore/other/.github/workflows/foo.yaml@refs/heads/main",
				"workflow_sha":          "example-sha-other",
				"environment":           "production",
			},
			ExpectName: "repo:sigstore/fulcio:ref:refs/heads/main",
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			token := &oidc.IDToken{
				Issuer:  test.Claims["iss"].(string),
				Subject: test.Claims["sub"].(string),
			}
			claims, err := json.Marshal(test.Claims)
			if err != nil {
				t.Fatal(err)
			}
			withClaims(token, claims)
			ctx := context.TODO()
			template := "{{.foobar}}"
			ciissuerMetadata := make(map[string]config.IssuerMetadata)
			ciissuerMetadata["github-workflow"] = config.IssuerMetadata{
				ExtensionTemplates: certificate.Extensions{
					BuildTrigger: template,
				},
			}
			OIDCIssuers :=
				map[string]config.OIDCIssuer{
					token.Issuer: {
						IssuerURL:  token.Issuer,
						Type:       config.IssuerTypeCIProvider,
						CIProvider: "github-workflow",
						ClientID:   "sigstore",
					},
				}
			cfg := &config.FulcioConfig{
				OIDCIssuers:      OIDCIssuers,
				CIIssuerMetadata: ciissuerMetadata,
			}
			ctx = config.With(ctx, cfg)
			principal, err := WorkflowPrincipalFromIDToken(ctx, token)
			if err != nil {
				t.Fatal(err)
			}

			gotName := principal.Name(context.TODO())
			if gotName != test.ExpectName {
				t.Error("name should match sub claim")
			}
		})
	}
}

func TestGetTokenClaims(t *testing.T) {

	tokenClaims := map[string]any{
		"aud":                 "sigstore",
		"exp":                 "0",
		"iss":                 "https://example.com",
		"claim_string":        "bar",
		"claim_string_empty":  "",
		"claim_bool":          true,
		"claim_int":           1,
		"claim_float_zero":    1.0,
		"claim_float_low":     1.4,
		"claim_float_high":    1.7,
		"claim_float_million": 1000000.0,
		"claim_float_ts":      1753000000.0,
	}

	tests := map[string]struct {
		Claim          string
		InputClaims    map[string]any
		ExpectedResult string
		ExpectErr      bool
	}{
		`string claims pass through unchanged`: {
			InputClaims:    tokenClaims,
			Claim:          "claim_string",
			ExpectedResult: "bar",
			ExpectErr:      false,
		},
		`empty string claims pass through unchanged`: {
			InputClaims:    tokenClaims,
			Claim:          "claim_string_empty",
			ExpectedResult: "",
			ExpectErr:      false,
		},
		`bool claims pass through unchanged`: {
			InputClaims:    tokenClaims,
			Claim:          "claim_bool",
			ExpectedResult: "true",
			ExpectErr:      false,
		},
		`integer claims are converted to a string`: {
			InputClaims:    tokenClaims,
			Claim:          "claim_int",
			ExpectedResult: "1",
			ExpectErr:      false,
		},
		`float claims that are a whole number are converted to a string and formatted as an int`: {
			InputClaims:    tokenClaims,
			Claim:          "claim_float_zero",
			ExpectedResult: "1",
			ExpectErr:      false,
		},
		`float claims are converted to a string with no rounding down`: {
			InputClaims:    tokenClaims,
			Claim:          "claim_float_low",
			ExpectedResult: "1.4",
			ExpectErr:      false,
		},
		`float claims are converted to a string with no rounding up`: {
			InputClaims:    tokenClaims,
			Claim:          "claim_float_high",
			ExpectedResult: "1.7",
			ExpectErr:      false,
		},
		`large whole-number float claims keep their decimal form`: {
			InputClaims:    tokenClaims,
			Claim:          "claim_float_million",
			ExpectedResult: "1000000",
			ExpectErr:      false,
		},
		`timestamp claims keep their decimal form`: {
			InputClaims:    tokenClaims,
			Claim:          "claim_float_ts",
			ExpectedResult: "1753000000",
			ExpectErr:      false,
		},
		`token has no claims`: {
			ExpectErr: true,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			token := &oidc.IDToken{}
			token.Issuer = "https://example.com"
			if test.InputClaims != nil {
				claimsSerliaized, err := json.Marshal(test.InputClaims)
				if err != nil {
					t.Fatal(err)
				}
				withClaims(token, claimsSerliaized)
			}
			res, err := getTokenClaims(token)
			if (err != nil) != test.ExpectErr {
				t.Errorf("should raise an error don't matches: Expected %v, received: %v, error: %v",
					test.ExpectErr, err != nil, err)
			}
			if res[test.Claim] != test.ExpectedResult {
				t.Errorf("expected result don't matches: Expected %s, received: %s, error: %v",
					test.ExpectedResult, res[test.Claim], err)
			}
		})
	}
}

func TestApplyTemplateOrReplace(t *testing.T) {

	tokenClaims := map[string]string{
		"aud":                   "sigstore",
		"event_name":            "push",
		"exp":                   "0",
		"iss":                   "https://token.actions.githubusercontent.com",
		"job_workflow_ref":      "sigstore/fulcio/.github/workflows/foo.yaml@refs/heads/main",
		"job_workflow_sha":      "example-sha",
		"ref":                   "refs/heads/main",
		"repository":            "sigstore/fulcio",
		"repository_id":         "12345",
		"repository_owner":      "username",
		"repository_owner_id":   "345",
		"repository_visibility": "public",
		"run_attempt":           "1",
		"run_id":                "42",
		"runner_environment":    "cloud-hosted",
		"sha":                   "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"sub":                   "repo:sigstore/fulcio:ref:refs/heads/main",
		"workflow":              "foo",
		"workflow_ref":          "sigstore/other/.github/workflows/foo.yaml@refs/heads/main",
		"workflow_sha":          "example-sha-other",
		"ref_type":              "branch",
		"ref_gitlab":            "main",
		"ref_type_tag":          "tag",
		"ref_tag":               "1.0.0",
		"html_claim":            "<alert()/>",
		"claim_foo":             "bar",
		"with.dot.and/slash":    "cat",
	}
	issuerMetadata := map[string]string{
		"url":         "https://github.com",
		"claim_foo":   "default",
		"default_foo": "default_bar",
		"empty_value": "",
	}

	tests := map[string]struct {
		Template       string
		ExpectedResult string
		ExpectErr      bool
	}{
		`Valid template`: {
			Template:       "{{ .url }}/{{ .repository }}/actions/runs/{{ .run_id }}/attempts/{{ .run_attempt }}",
			ExpectedResult: "https://github.com/sigstore/fulcio/actions/runs/42/attempts/1",
			ExpectErr:      false,
		},
		// Tests fix for https://github.com/pypa/gh-action-pypi-publish/issues/355
		`Template with HTML`: {
			Template:       "{{ .html_claim }}",
			ExpectedResult: "<alert()/>",
			ExpectErr:      false,
		},
		`Empty template`: {
			Template:       "{{}}",
			ExpectedResult: "",
			ExpectErr:      true,
		},
		`Missing key for template`: {
			Template:       "{{ .foo }}",
			ExpectedResult: "",
			ExpectErr:      true,
		},
		`Empty string`: {
			Template:       "",
			ExpectedResult: "",
			ExpectErr:      true,
		},
		`Replaceable string`: {
			Template:       "job_workflow_ref",
			ExpectedResult: "sigstore/fulcio/.github/workflows/foo.yaml@refs/heads/main",
			ExpectErr:      false,
		},
		`Missing string`: {
			Template:       "bar",
			ExpectedResult: "",
			ExpectErr:      true,
		},
		`If else template`: {
			Template:       `refs/{{if eq .ref_type "branch"}}heads/{{ else }}tags/{{end}}{{ .ref_gitlab }}`,
			ExpectedResult: "refs/heads/main",
			ExpectErr:      false,
		},
		`If else template using else condition`: {
			Template:       `refs/{{if eq .ref_type_tag "branch"}}heads/{{ else }}tags/{{end}}{{ .ref_tag }}`,
			ExpectedResult: "refs/tags/1.0.0",
			ExpectErr:      false,
		},
		`Template with slash and dots in key`: {
			Template:       `{{ .aud }}/{{(index . "with.dot.and/slash")}}`,
			ExpectedResult: "sigstore/cat",
			ExpectErr:      false,
		},
		`Raise error for empty key in comparison`: {
			Template:       `{{if eq . ""}}foo{{else}}bar{{end}}`,
			ExpectedResult: "",
			ExpectErr:      true,
		},
		`Should use default when claim doesn't exist`: {
			Template:       "default_foo",
			ExpectedResult: "default_bar",
			ExpectErr:      false,
		},
		`Should prior claims over defaults when they has the same name`: {
			Template:       "claim_foo",
			ExpectedResult: "bar",
			ExpectErr:      false,
		},
		`Should return empty string for empty default`: {
			Template:       "empty_value",
			ExpectedResult: "",
			ExpectErr:      false,
		},
		`Should return empty string for empty default wrapped in template`: {
			Template:       "{{ .empty_value }}",
			ExpectedResult: "",
			ExpectErr:      false,
		},
		`Should return empty string for empty default with template and additional value`: {
			Template:       "{{ .empty_value }}/123",
			ExpectedResult: "/123",
			ExpectErr:      false,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			res, err := applyTemplateOrReplace(test.Template, tokenClaims, issuerMetadata,
				map[string]string{
					"Issuer": "https://token.actions.githubusercontent.com",
				})
			if res != test.ExpectedResult {
				t.Errorf("expected result don't matches: Expected %s, received: %s, error: %v",
					test.ExpectedResult, res, err)
			}
			if (err != nil) != test.ExpectErr {
				t.Errorf("should raise an error don't matches: Expected %v, received: %v, error: %v",
					test.ExpectErr, err != nil, err)
			}
		})
	}
}

func TestEmbed(t *testing.T) {
	tests := map[string]struct {
		WantFacts map[string]func(x509.Certificate) error
		Claims    map[string]any
		Principal ciPrincipal
	}{
		`GitHub workflow challenge should have all GitHub workflow extensions and issuer set`: {
			WantFacts: map[string]func(x509.Certificate) error{
				`Certifificate should have correct issuer`:                       factDeprecatedExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}, "https://token.actions.githubusercontent.com"),
				`Certificate has correct trigger extension`:                      factDeprecatedExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 2}, "trigger"),
				`Certificate has correct SHA extension`:                          factDeprecatedExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 3}, "sha"),
				`Certificate has correct workflow extension`:                     factDeprecatedExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 4}, "workflowname"),
				`Certificate has correct repository extension`:                   factDeprecatedExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 5}, "repository"),
				`Certificate has correct ref extension`:                          factDeprecatedExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 6}, "ref"),
				`Certificate has correct issuer (v2) extension`:                  factExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}, "https://token.actions.githubusercontent.com"),
				`Certificate has correct builder signer URI extension`:           factExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 9}, "https://github.com/jobWorkflowRef"),
				`Certificate has correct builder signer digest extension`:        factExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 10}, "jobWorkflowSha"),
				`Certificate has correct runner environment extension`:           factExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 11}, "runnerEnv"),
				`Certificate has correct source repo URI extension`:              factExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 12}, "https://github.com/repository"),
				`Certificate has correct source repo digest extension`:           factExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 13}, "sha"),
				`Certificate has correct source repo ref extension`:              factExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 14}, "ref"),
				`Certificate has correct source repo ID extension`:               factExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 15}, "repoID"),
				`Certificate has correct source repo owner URI extension`:        factExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 16}, "https://github.com/repoOwner"),
				`Certificate has correct source repo owner ID extension`:         factExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 17}, "repoOwnerID"),
				`Certificate has correct build config URI extension`:             factExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 18}, "https://github.com/workflowRef"),
				`Certificate has correct build config digest extension`:          factExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 19}, "workflowSHA"),
				`Certificate has correct build trigger extension`:                factExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 20}, "trigger"),
				`Certificate has correct run invocation ID extension`:            factExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 21}, "https://github.com/repository/actions/runs/runID/attempts/runAttempt"),
				`Certificate has correct source repository visibility extension`: factExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 22}, "public"),
				`Certificate has correct environment`:                            factExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 23}, "production"),
			},
			Claims: map[string]any{
				"event_name":            "trigger",
				"sha":                   "sha",
				"workflow":              "workflowname",
				"repository":            "repository",
				"ref":                   "ref",
				"job_workflow_sha":      "jobWorkflowSha",
				"job_workflow_ref":      "jobWorkflowRef",
				"runner_environment":    "runnerEnv",
				"repository_id":         "repoID",
				"repository_owner":      "repoOwner",
				"repository_owner_id":   "repoOwnerID",
				"workflow_ref":          "workflowRef",
				"workflow_sha":          "workflowSHA",
				"run_id":                "runID",
				"run_attempt":           "runAttempt",
				"repository_visibility": "public",
				"environment":           "production",
			},
			Principal: ciPrincipal{
				ClaimsMetadata: config.IssuerMetadata{
					ExtensionTemplates: certificate.Extensions{
						GithubWorkflowTrigger:               "event_name",
						GithubWorkflowSHA:                   "sha",
						GithubWorkflowName:                  "workflow",
						GithubWorkflowRepository:            "repository",
						GithubWorkflowRef:                   "ref",
						BuildSignerURI:                      "{{ .url }}/{{ .job_workflow_ref }}",
						BuildSignerDigest:                   "job_workflow_sha",
						RunnerEnvironment:                   "runner_environment",
						SourceRepositoryURI:                 "{{ .url }}/{{ .repository }}",
						SourceRepositoryDigest:              "sha",
						SourceRepositoryRef:                 "ref",
						SourceRepositoryIdentifier:          "repository_id",
						SourceRepositoryOwnerURI:            "{{ .url }}/{{ .repository_owner }}",
						SourceRepositoryOwnerIdentifier:     "repository_owner_id",
						BuildConfigURI:                      "{{ .url }}/{{ .workflow_ref }}",
						BuildConfigDigest:                   "workflow_sha",
						BuildTrigger:                        "event_name",
						RunInvocationURI:                    "{{ .url }}/{{ .repository }}/actions/runs/{{ .run_id }}/attempts/{{ .run_attempt }}",
						SourceRepositoryVisibilityAtSigning: "repository_visibility",
						DeploymentEnvironment:               "environment",
					},
					DefaultTemplateValues: map[string]string{
						"url":         "https://github.com",
						"environment": "",
					},
					SubjectAlternativeNameTemplate: "{{.url}}/{{.job_workflow_ref}}",
				},
			},
		},
		`GitHub workflow challenge without environment claim should not have environment extension`: {
			WantFacts: map[string]func(x509.Certificate) error{
				`Certifificate should have correct issuer`:                       factDeprecatedExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}, "https://token.actions.githubusercontent.com"),
				`Certificate has correct trigger extension`:                      factDeprecatedExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 2}, "trigger"),
				`Certificate has correct SHA extension`:                          factDeprecatedExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 3}, "sha"),
				`Certificate has correct workflow extension`:                     factDeprecatedExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 4}, "workflowname"),
				`Certificate has correct repository extension`:                   factDeprecatedExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 5}, "repository"),
				`Certificate has correct ref extension`:                          factDeprecatedExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 6}, "ref"),
				`Certificate has correct issuer (v2) extension`:                  factExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}, "https://token.actions.githubusercontent.com"),
				`Certificate has correct builder signer URI extension`:           factExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 9}, "https://github.com/jobWorkflowRef"),
				`Certificate has correct builder signer digest extension`:        factExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 10}, "jobWorkflowSha"),
				`Certificate has correct runner environment extension`:           factExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 11}, "runnerEnv"),
				`Certificate has correct source repo URI extension`:              factExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 12}, "https://github.com/repository"),
				`Certificate has correct source repo digest extension`:           factExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 13}, "sha"),
				`Certificate has correct source repo ref extension`:              factExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 14}, "ref"),
				`Certificate has correct source repo ID extension`:               factExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 15}, "repoID"),
				`Certificate has correct source repo owner URI extension`:        factExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 16}, "https://github.com/repoOwner"),
				`Certificate has correct source repo owner ID extension`:         factExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 17}, "repoOwnerID"),
				`Certificate has correct build config URI extension`:             factExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 18}, "https://github.com/workflowRef"),
				`Certificate has correct build config digest extension`:          factExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 19}, "workflowSHA"),
				`Certificate has correct build trigger extension`:                factExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 20}, "trigger"),
				`Certificate has correct run invocation ID extension`:            factExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 21}, "https://github.com/repository/actions/runs/runID/attempts/runAttempt"),
				`Certificate has correct source repository visibility extension`: factExtensionIs(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 22}, "public"),
				`Certificate should not have environment extension`:              factExtensionIsMissing(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 23}),
			},
			Claims: map[string]any{
				"event_name":            "trigger",
				"sha":                   "sha",
				"workflow":              "workflowname",
				"repository":            "repository",
				"ref":                   "ref",
				"job_workflow_sha":      "jobWorkflowSha",
				"job_workflow_ref":      "jobWorkflowRef",
				"runner_environment":    "runnerEnv",
				"repository_id":         "repoID",
				"repository_owner":      "repoOwner",
				"repository_owner_id":   "repoOwnerID",
				"workflow_ref":          "workflowRef",
				"workflow_sha":          "workflowSHA",
				"run_id":                "runID",
				"run_attempt":           "runAttempt",
				"repository_visibility": "public",
			},
			Principal: ciPrincipal{
				ClaimsMetadata: config.IssuerMetadata{
					ExtensionTemplates: certificate.Extensions{
						GithubWorkflowTrigger:               "event_name",
						GithubWorkflowSHA:                   "sha",
						GithubWorkflowName:                  "workflow",
						GithubWorkflowRepository:            "repository",
						GithubWorkflowRef:                   "ref",
						BuildSignerURI:                      "{{ .url }}/{{ .job_workflow_ref }}",
						BuildSignerDigest:                   "job_workflow_sha",
						RunnerEnvironment:                   "runner_environment",
						SourceRepositoryURI:                 "{{ .url }}/{{ .repository }}",
						SourceRepositoryDigest:              "sha",
						SourceRepositoryRef:                 "ref",
						SourceRepositoryIdentifier:          "repository_id",
						SourceRepositoryOwnerURI:            "{{ .url }}/{{ .repository_owner }}",
						SourceRepositoryOwnerIdentifier:     "repository_owner_id",
						BuildConfigURI:                      "{{ .url }}/{{ .workflow_ref }}",
						BuildConfigDigest:                   "workflow_sha",
						BuildTrigger:                        "event_name",
						RunInvocationURI:                    "{{ .url }}/{{ .repository }}/actions/runs/{{ .run_id }}/attempts/{{ .run_attempt }}",
						SourceRepositoryVisibilityAtSigning: "repository_visibility",
						DeploymentEnvironment:               "environment",
					},
					DefaultTemplateValues: map[string]string{
						"url":         "https://github.com",
						"environment": "",
					},
					SubjectAlternativeNameTemplate: "{{.url}}/{{.job_workflow_ref}}",
				},
			},
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			var cert x509.Certificate
			claims, err := json.Marshal(test.Claims)
			if err != nil {
				t.Fatal(err)
			}
			token := &oidc.IDToken{}
			token.Issuer = "https://token.actions.githubusercontent.com"
			withClaims(token, claims)

			test.Principal.Token = token
			err = test.Principal.Embed(context.TODO(), &cert)
			if err != nil {
				t.Error(err)
			}
			for factName, fact := range test.WantFacts {
				t.Run(factName, func(t *testing.T) {
					if err := fact(cert); err != nil {
						t.Error(err)
					}
				})
			}
		})
	}
}

func factExtensionIs(oid asn1.ObjectIdentifier, value string) func(x509.Certificate) error {
	return func(cert x509.Certificate) error {
		for _, ext := range cert.ExtraExtensions {
			if ext.Id.Equal(oid) {
				var strVal string
				_, _ = asn1.Unmarshal(ext.Value, &strVal)
				if value != strVal {
					return fmt.Errorf("expected oid %v to be %s, but got %s", oid, value, strVal)
				}
				return nil
			}
		}
		return errors.New("extension not set")
	}
}

func factExtensionIsMissing(oid asn1.ObjectIdentifier) func(x509.Certificate) error {
	return func(cert x509.Certificate) error {
		for _, ext := range cert.ExtraExtensions {
			if ext.Id.Equal(oid) {
				return fmt.Errorf("expected oid %v to be missing, but it was found", oid)
			}
		}
		return nil
	}
}

func factDeprecatedExtensionIs(oid asn1.ObjectIdentifier, value string) func(x509.Certificate) error {
	return func(cert x509.Certificate) error {
		for _, ext := range cert.ExtraExtensions {
			if ext.Id.Equal(oid) {
				if !bytes.Equal(ext.Value, []byte(value)) {
					return fmt.Errorf("expected oid %v to be %s, but got %s", oid, value, ext.Value)
				}
				return nil
			}
		}
		return errors.New("extension not set")
	}
}
