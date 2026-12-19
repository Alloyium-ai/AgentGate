// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf

// Command browser-issuer exposes the existing test provider to the isolated
// browser test for as long as its parent holds stdin open. Never deployed.
package main

import (
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"os"
	"strconv"

	"alloyium.local/kernel-poc/internal/control/oidctest"
)

func main() {
	if len(os.Args) != 2 {
		log.Fatal("expected a loopback TLS port")
	}
	port, err := strconv.ParseUint(os.Args[1], 10, 16)
	if err != nil || port == 0 {
		log.Fatal("invalid loopback TLS port")
	}
	issuer := oidctest.NewTLS()
	defer issuer.Close()
	issuer.Redirect = "https://127.0.0.1:" + strconv.Itoa(int(port)) + "/auth/callback"
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.Server.Certificate().Raw})
	if err := json.NewEncoder(os.Stdout).Encode(map[string]string{
		"url": issuer.URL(), "cert": string(cert), "client": issuer.ClientID, "secret": issuer.Secret,
	}); err != nil {
		log.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
}
