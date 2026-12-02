// release-sign creates detached signatures for NetMedic release artifacts.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"

	"netmedic/internal/updater"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--generate-keypair" {
		public, private, err := ed25519.GenerateKey(nil)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("NETMEDIC_UPDATE_PUBLIC_KEY=%x\nNETMEDIC_SIGNING_SEED=%x\n", public, private.Seed())
		return
	}
	seed, err := hex.DecodeString(strings.TrimSpace(os.Getenv("NETMEDIC_SIGNING_SEED")))
	if err != nil || len(seed) != ed25519.SeedSize {
		log.Fatal("NETMEDIC_SIGNING_SEED must contain an Ed25519 seed in hex")
	}
	private := ed25519.NewKeyFromSeed(seed)
	public := hex.EncodeToString(private.Public().(ed25519.PublicKey))
	if public != strings.ToLower(strings.TrimSpace(os.Getenv("NETMEDIC_UPDATE_PUBLIC_KEY"))) {
		log.Fatal("the signing seed does not match NETMEDIC_UPDATE_PUBLIC_KEY")
	}
	if len(os.Args) < 3 || !strings.HasPrefix(os.Args[1], "v") {
		log.Fatal("usage: release-sign <version-tag> <asset>...")
	}
	for _, path := range os.Args[2:] {
		if err := sign(private, os.Args[1], path); err != nil {
			log.Fatal(err)
		}
	}
}

func sign(private ed25519.PrivateKey, tag, path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return err
	}
	msg := updater.SignatureMessage(tag, filepath.Base(path), hash.Sum(nil))
	signature := ed25519.Sign(private, msg)
	return os.WriteFile(path+".sig", []byte(fmt.Sprintf("%x\n", signature)), 0644)
}
