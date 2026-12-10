package config

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// InitialProfile is a recognizable, secret-free profile awaiting TUI setup.
const InitialProfile = "# WeroxyClient: configure Host, Port and Key in the TUI.\n"

var ErrUnconfigured = errors.New("Client is not configured; set up the connection in the menu first")

// DefaultUserPath never probes the private system service profile.
func DefaultUserPath() (string, error) {
	if runtime.GOOS == "windows" {
		dir, err := os.UserConfigDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(dir, "weroxy_client", "client.conf"), nil
	}
	if os.Geteuid() == 0 && os.Getenv("SUDO_USER") != "" && os.Getenv("SUDO_USER") != "root" {
		account, err := user.Lookup(os.Getenv("SUDO_USER"))
		if err != nil || !filepath.IsAbs(account.HomeDir) {
			return "", fmt.Errorf("Unable to determine the invoking user's home directory")
		}
		return filepath.Join(account.HomeDir, ".config", "weroxy_client", "client.conf"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		account, lookupErr := user.Current()
		if lookupErr != nil || !filepath.IsAbs(account.HomeDir) {
			return "", fmt.Errorf("Unable to determine the current user's home directory")
		}
		home = account.HomeDir
	}
	return filepath.Join(home, ".config", "weroxy_client", "client.conf"), nil
}

// EnsureUserProfile creates only a new private profile; existing content stays intact.
func EnsureUserProfile(path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("Profile directory must be an ordinary directory")
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		info, statErr := os.Lstat(path)
		if statErr != nil {
			return statErr
		}
		if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			return errors.New("Existing profile must be a regular file with mode 0600")
		}
		return EnsureProfileOwner(path)
	}
	if err != nil {
		return err
	}
	_, writeErr := f.WriteString(InitialProfile)
	if writeErr == nil {
		writeErr = f.Sync()
	}
	closeErr := f.Close()
	if writeErr != nil {
		_ = os.Remove(path)
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return EnsureProfileOwner(path)
}

// EnsureProfileOwner restores the invoking user's ownership after sudo setup.
func EnsureProfileOwner(path string) error {
	if runtime.GOOS == "windows" || os.Geteuid() != 0 || os.Getenv("SUDO_USER") == "" || os.Getenv("SUDO_USER") == "root" {
		return nil
	}
	account, err := user.Lookup(os.Getenv("SUDO_USER"))
	if err != nil {
		return err
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(account.Gid)
	if err != nil {
		return err
	}
	cfg, err := Load(path)
	if err != nil && !errors.Is(err, ErrUnconfigured) {
		return err
	}
	for _, item := range []string{filepath.Dir(path), path, cfg.KeyPath} {
		if item == "" {
			continue
		}
		if item == cfg.KeyPath && filepath.Dir(item) != filepath.Dir(path) {
			continue
		}
		info, e := os.Lstat(item)
		if e != nil {
			return e
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("Configuration must not be a symbolic link")
		}
		if e = os.Chown(item, uid, gid); e != nil {
			return e
		}
	}
	return nil
}

// Purge removes only a named profile and its own generated files, never other profiles.
func Purge(path string) error {
	path = filepath.Clean(path)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("Configuration must be a regular file")
	}
	dir := filepath.Dir(path)
	dirInfo, err := os.Lstat(dir)
	if err != nil || !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("Profile directory must be an ordinary directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	cfg, _ := readProfile(path)
	var files []string
	base := filepath.Base(path)
	dedicated := base == "client.conf" && (filepath.Base(dir) == "weroxy_client" || dir == "/etc/weroxycli")
	var credentials []string
	sharedKey := false
	for _, entry := range entries {
		name := entry.Name()
		switch {
		case name == base:
		case strings.HasPrefix(name, base+".repair-"):
			files = append(files, filepath.Join(dir, name))
		case strings.HasPrefix(name, ".weroxy-key-"), name == "client.key", name == "weroxy-tls.crt", name == "weroxy-client.status":
			credentials = append(credentials, filepath.Join(dir, name))
		default:
			// Other profiles can use the same directory and their own generated keys.
			dedicated = false
			if cfg.KeyPath != "" && entry.Type().IsRegular() {
				sibling, err := readProfile(filepath.Join(dir, name))
				if err == nil && filepath.Clean(sibling.KeyPath) == filepath.Clean(cfg.KeyPath) {
					sharedKey = true
				}
			}
		}
	}
	if dedicated {
		files = append(files, credentials...)
	} else if !sharedKey && filepath.Dir(cfg.KeyPath) == dir && (filepath.Base(cfg.KeyPath) == "client.key" || strings.HasPrefix(filepath.Base(cfg.KeyPath), ".weroxy-key-")) {
		files = append(files, cfg.KeyPath)
	}
	for _, item := range append(files, path) {
		if err := os.Remove(item); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	// Remove the directory only if it is now empty.
	_ = os.Remove(dir)
	return nil
}
