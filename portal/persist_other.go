// DOCARA-Lite — Adaptive Persistence Engine (Non-Linux Stubs)
// Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
// Licensed under the GNU General Public License v3.0 (GPL-3.0). See LICENSE for details.

//go:build !linux

package main

import "runtime"

func probeLocalPersistence(cfgPath, vaultURL string) PersistenceStatus {
	return evaluatePersistence(PersistEnvSnapshot{
		OS:         runtime.GOOS,
		ConfigPath: cfgPath,
		VaultURL:   vaultURL,
	})
}

func installLocalPersistence(cfgPath, vaultURL string, _ bool) PersistenceResult {
	st := probeLocalPersistence(cfgPath, vaultURL)
	return PersistenceResult{
		OK:      false,
		Action:  "install",
		Message: st.Summary,
		Status:  st,
	}
}

func uninstallLocalPersistence(cfgPath, vaultURL string, _ bool) PersistenceResult {
	st := probeLocalPersistence(cfgPath, vaultURL)
	return PersistenceResult{
		OK:      false,
		Action:  "uninstall",
		Message: st.Summary,
		Status:  st,
	}
}
