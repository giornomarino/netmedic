package updater

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestIsNewerVersion(t *testing.T) {
	cases := []struct {
		latest, current string
		want            bool
	}{
		{"1.0.1", "1.0.0", true},
		{"v1.1.0", "1.0.9", true},
		{"2.0.0", "1.9.9", true},
		{"1.0.0", "1.0.0", false},
		{"1.0.0", "1.0.1", false},
		{"0.9.9", "1.0.0", false},
	}
	for _, tc := range cases {
		if got := isNewerVersion(tc.latest, tc.current); got != tc.want {
			t.Errorf("isNewerVersion(%q, %q) = %v, want %v", tc.latest, tc.current, got, tc.want)
		}
	}
}

func TestReleaseSignatureAndOrigin(t *testing.T) {
	pub, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	const tag = "v67.1.9"
	name := artifactName("windows", "amd64")
	digest := sha256.Sum256([]byte("signed release"))
	sig := hex.EncodeToString(ed25519.Sign(private, SignatureMessage(tag, name, digest[:])))
	if !verifyArtifact(pub, tag, name, digest[:], sig) ||
		verifyArtifact(pub, tag, "other.exe", digest[:], sig) ||
		verifyArtifact(pub, "v67.1.10", name, digest[:], sig) ||
		verifyArtifact(pub, tag, name, []byte("tampered"), sig) {
		t.Fatal("signature verification failed to enforce tag, asset name and digest")
	}
	repo := "giornomarino/netmedic"
	good := "https://github.com/" + repo + "/releases/download/" + tag + "/" + name
	for _, test := range []struct{ candidate, expected string }{
		{good, good},
		{"https://example.org/NetMedic.exe", ""},
		{"https://github.com/other/repo/releases/download/" + tag + "/" + name, ""},
	} {
		if got := assetURL([]ghAsset{{Name: name, BrowserDownloadURL: test.candidate}}, repo, tag, name); got != test.expected {
			t.Errorf("assetURL(%q) = %q", test.candidate, got)
		}
	}
}
