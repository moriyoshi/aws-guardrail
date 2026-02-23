package tlsca

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// CAROOTDir returns the path mkcert uses for its root CA files.
// Shells out to: mkcert -CAROOT
func CAROOTDir() (string, error) {
	cmd := exec.Command("mkcert", "-CAROOT")
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("mkcert -CAROOT failed: %w", err)
	}
	return strings.TrimSpace(out.String()), nil
}

// LoadFromCAROOT loads rootCA.pem and rootCA-key.pem from the given directory.
func LoadFromCAROOT(dir string) (*CA, error) {
	certFile := filepath.Join(dir, "rootCA.pem")
	keyFile := filepath.Join(dir, "rootCA-key.pem")
	return Load(certFile, keyFile)
}

// InstallCA writes ca as rootCA.pem / rootCA-key.pem into a temporary directory,
// sets CAROOT to that directory, and runs mkcert -install.
// If saveCertFile/saveKeyFile are non-empty, the files are also copied there.
func InstallCA(ca *CA, saveCertFile, saveKeyFile string) error {
	// Create temporary directory for mkcert.
	tmpDir, err := os.MkdirTemp("", "mkcert-*")
	if err != nil {
		return fmt.Errorf("failed to create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	// Save CA to temp directory using mkcert naming convention.
	if err := ca.SaveAsCAROOT(tmpDir); err != nil {
		return fmt.Errorf("failed to save CA to temp dir: %w", err)
	}

	// Run mkcert -install with CAROOT pointing to tmpDir.
	cmd := exec.Command("mkcert", "-install")
	cmd.Env = append(os.Environ(), "CAROOT="+tmpDir)
	cmd.Stdout = io.MultiWriter(os.Stdout)
	cmd.Stderr = io.MultiWriter(os.Stderr)

	if err := cmd.Run(); err != nil {
		return fmt.Errorf("mkcert -install failed: %w", err)
	}

	// Copy files to save location if specified.
	if saveCertFile != "" && saveKeyFile != "" {
		srcCert := filepath.Join(tmpDir, "rootCA.pem")
		if err := copyFile(srcCert, saveCertFile); err != nil {
			return fmt.Errorf("failed to copy cert file: %w", err)
		}

		srcKey := filepath.Join(tmpDir, "rootCA-key.pem")
		if err := copyFile(srcKey, saveKeyFile); err != nil {
			return fmt.Errorf("failed to copy key file: %w", err)
		}
	}

	return nil
}

// copyFile copies the contents of src to dst.
func copyFile(src, dst string) error {
	srcFile, err := os.Open(src)
	if err != nil {
		return err
	}
	defer srcFile.Close()

	dstFile, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer dstFile.Close()

	_, err = io.Copy(dstFile, srcFile)
	return err
}
