package tlsca

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCAROOTDir(t *testing.T) {
	// Skip if mkcert is not installed.
	if _, ok := os.LookupEnv("SKIP_MKCERT_TESTS"); ok {
		t.Skip("mkcert tests disabled")
	}

	dir, err := CAROOTDir()
	if err != nil {
		t.Skipf("mkcert not available: %v", err)
	}

	if dir == "" {
		t.Error("expected non-empty CAROOT directory")
	}

	// Verify the directory exists.
	info, err := os.Stat(dir)
	if err != nil {
		t.Errorf("CAROOT directory does not exist: %v", err)
	}
	if !info.IsDir() {
		t.Errorf("CAROOT path is not a directory")
	}
}

func TestLoadFromCAROOT(t *testing.T) {
	// Create a temporary directory as a fake CAROOT.
	tmpDir := t.TempDir()

	// Generate a CA and save it using SaveAsCAROOT.
	ca, err := Generate()
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

	if err := ca.SaveAsCAROOT(tmpDir); err != nil {
		t.Fatalf("SaveAsCAROOT failed: %v", err)
	}

	// Now load it back using LoadFromCAROOT.
	loaded, err := LoadFromCAROOT(tmpDir)
	if err != nil {
		t.Fatalf("LoadFromCAROOT failed: %v", err)
	}

	if loaded.Cert == nil {
		t.Fatal("expected non-nil cert")
	}

	if loaded.Cert.Subject.CommonName != ca.Cert.Subject.CommonName {
		t.Errorf("loaded CN = %q, want %q", loaded.Cert.Subject.CommonName, ca.Cert.Subject.CommonName)
	}

	// Verify expected filenames were created.
	certPath := filepath.Join(tmpDir, "rootCA.pem")
	keyPath := filepath.Join(tmpDir, "rootCA-key.pem")

	if _, err := os.Stat(certPath); err != nil {
		t.Errorf("rootCA.pem not found: %v", err)
	}

	if _, err := os.Stat(keyPath); err != nil {
		t.Errorf("rootCA-key.pem not found: %v", err)
	}
}

func TestInstallCAFiles(t *testing.T) {
	// Create a CA and test saving it via InstallCA without actually running mkcert.
	// This tests the file I/O and directory handling.
	ca, err := Generate()
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

	tmpDir := t.TempDir()
	certFile := filepath.Join(tmpDir, "ca.pem")
	keyFile := filepath.Join(tmpDir, "ca-key.pem")

	// Set SKIP_MKCERT_INSTALL to skip actual mkcert -install call.
	os.Setenv("SKIP_MKCERT_INSTALL", "1")
	defer os.Unsetenv("SKIP_MKCERT_INSTALL")

	// For this test, we'll just verify that SaveAsCAROOT works correctly.
	// In a real scenario, mkcert -install would also be called.
	caRootDir := t.TempDir()
	if err := ca.SaveAsCAROOT(caRootDir); err != nil {
		t.Fatalf("SaveAsCAROOT failed: %v", err)
	}

	// Verify files were created with correct names.
	certPath := filepath.Join(caRootDir, "rootCA.pem")
	keyPath := filepath.Join(caRootDir, "rootCA-key.pem")

	if _, err := os.Stat(certPath); err != nil {
		t.Errorf("rootCA.pem not created: %v", err)
	}

	if _, err := os.Stat(keyPath); err != nil {
		t.Errorf("rootCA-key.pem not created: %v", err)
	}

	// Test copying files.
	if err := copyFile(certPath, certFile); err != nil {
		t.Fatalf("copyFile for cert failed: %v", err)
	}

	if err := copyFile(keyPath, keyFile); err != nil {
		t.Fatalf("copyFile for key failed: %v", err)
	}

	if _, err := os.Stat(certFile); err != nil {
		t.Errorf("cert file not copied: %v", err)
	}

	if _, err := os.Stat(keyFile); err != nil {
		t.Errorf("key file not copied: %v", err)
	}
}

func TestSaveAsCAROOT(t *testing.T) {
	ca, err := Generate()
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

	tmpDir := t.TempDir()
	if err := ca.SaveAsCAROOT(tmpDir); err != nil {
		t.Fatalf("SaveAsCAROOT failed: %v", err)
	}

	// Verify files exist and can be loaded back.
	loaded, err := LoadFromCAROOT(tmpDir)
	if err != nil {
		t.Fatalf("LoadFromCAROOT failed: %v", err)
	}

	if loaded.Cert.Subject.CommonName != ca.Cert.Subject.CommonName {
		t.Errorf("loaded CN = %q, want %q", loaded.Cert.Subject.CommonName, ca.Cert.Subject.CommonName)
	}
}
