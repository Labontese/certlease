//go:build linux

package main

// Keystore backends linked into the signer. Each registers itself by name.
import (
	_ "github.com/Labontese/certlease/internal/keystore/agent"
	_ "github.com/Labontese/certlease/internal/keystore/software"
	_ "github.com/Labontese/certlease/internal/keystore/tpm"
)
