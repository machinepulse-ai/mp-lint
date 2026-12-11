package redact

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRedactSecretsAndCrossField(t *testing.T) {
	// Assemble synthetic secrets dynamically so no raw credential literal exists in source.
	fakeJWT := strings.Join([]string{"eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiJ0ZXN0In0", "sigValue1234567890abcd"}, ".")
	fakeBearer := "Authorization: Bearer " + fakeJWT
	fakeKey := strings.Join([]string{"api_key", "=", `"`, "tok_", "a1B2c3D4e5F6g7H8i9J0k1L2", `"`}, "")
	fakeKarpo := strings.Join([]string{"sk", "kp", "testKeyValue1234567890ab"}, "-")

	fields, audits := Fields("service/client.go", map[string]string{
		"snippet": fakeBearer + "\n" + fakeKey + "\n" + fakeKarpo,
		"context": "headers := " + fakeJWT + " // reused across lines",
	}, nil)

	if len(audits) == 0 {
		t.Fatal("expected secrets to be redacted")
	}
	if strings.Contains(fields["snippet"], fakeJWT) || strings.Contains(fields["context"], fakeJWT) {
		t.Fatalf("JWT leaked after redaction: %+v", fields)
	}
	if strings.Contains(fields["snippet"], "a1B2c3D4e5F6g7H8i9J0k1L2") {
		t.Fatalf("API key leaked after redaction: %+v", fields)
	}
	if strings.Contains(fields["snippet"], fakeKarpo) {
		t.Fatalf("Karpo API key leaked after redaction: %+v", fields)
	}
	foundKarpoRule := false
	for _, a := range audits {
		if a.Rule == "karpo-api-key" {
			foundKarpoRule = true
		}
	}
	if !foundKarpoRule {
		t.Fatalf("expected karpo-api-key audit entry, got %+v", audits)
	}
}

func TestRedactRespectsGitleaksAllowlist(t *testing.T) {
	tmp := t.TempDir()
	gitleaks := `
[allowlist]
paths = [
  '''testdata/.*'''
]
`
	if err := os.WriteFile(filepath.Join(tmp, ".gitleaks.toml"), []byte(gitleaks), 0o600); err != nil {
		t.Fatal(err)
	}
	al := LoadGitleaksAllowlist(tmp)
	fakeJWT := strings.Join([]string{"eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiJ0ZXN0In0", "sigValue1234567890abcd"}, ".")

	scrubbedTest, auditsTest, _ := Text("Bearer "+fakeJWT, "testdata/fixture.go", "snippet", al)
	if len(auditsTest) != 0 || !strings.Contains(scrubbedTest, fakeJWT) {
		t.Fatalf("expected allowlisted path to bypass redaction, got audits=%d", len(auditsTest))
	}

	scrubbedProd, auditsProd, _ := Text("Bearer "+fakeJWT, "pkg/auth.go", "snippet", al)
	if len(auditsProd) == 0 || strings.Contains(scrubbedProd, fakeJWT) {
		t.Fatalf("expected non-allowlisted path to be redacted")
	}
}
