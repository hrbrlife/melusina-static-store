package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/hrbrlife/melusina-store-sidecar/catalogselection"
)

const decisionSeedPrefix = "ml-dsa-65-seed-v1:"

var decisionKeyStoreID = regexp.MustCompile(`^[a-z][a-z0-9-]{1,51}$`)

type storeDecisionKeyReport struct {
	Schema      string `json:"schema"`
	StoreID     string `json:"storeId"`
	DecisionKey string `json:"decisionKey"`
	Fingerprint string `json:"fingerprint"`
}

func runStoreDecisionKey(mode string, args []string) error {
	flags := flag.NewFlagSet(mode, flag.ContinueOnError)
	seedPath := flags.String("decision-key-path", "", "path to the Store decision seed in its private directory")
	storeID := flags.String("store-id", "", "Store ID from the commissioning plan")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 || !decisionKeyStoreID.MatchString(*storeID) ||
		!filepath.IsAbs(*seedPath) || filepath.Clean(*seedPath) != *seedPath || *seedPath == "/" {
		return errors.New("requires a valid -store-id and an absolute -decision-key-path")
	}
	report, err := prepareStoreDecisionKey(*seedPath, *storeID, mode == "store-decision-key-create")
	if err != nil {
		return fmt.Errorf("%s: %w", mode, err)
	}
	return json.NewEncoder(os.Stdout).Encode(report)
}

func prepareStoreDecisionKey(path, storeID string, create bool) (storeDecisionKeyReport, error) {
	var report storeDecisionKeyReport
	dir, err := openDecisionSeedDirectory(filepath.Dir(path))
	if err != nil {
		return report, err
	}
	defer dir.Close()

	var seed [catalogselection.EstateSeedSize]byte
	defer clear(seed[:])
	var keyID, fingerprint string
	if create {
		if _, err := rand.Read(seed[:]); err != nil {
			return report, fmt.Errorf("generate Store decision seed: %w", err)
		}
		keyID, fingerprint = catalogselection.EstateDecisionIdentity(&seed)
		raw := encodeDecisionSeed(&seed, fingerprint)
		defer clear(raw)
		if err := publishDecisionSeed(dir, filepath.Base(path), raw); err != nil {
			return report, fmt.Errorf("create Store decision seed: %w", err)
		}
	} else {
		if err := readDecisionSeed(int(dir.Fd()), filepath.Base(path), &seed); err != nil {
			return report, fmt.Errorf("read Store decision seed: %w", err)
		}
		keyID, fingerprint = catalogselection.EstateDecisionIdentity(&seed)
	}
	return storeDecisionKeyReport{
		Schema: "melusina.store-decision-key.v1", StoreID: storeID, DecisionKey: keyID, Fingerprint: fingerprint,
	}, nil
}

func openDecisionSeedDirectory(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, errors.New("Store decision key needs a private directory")
	}
	const flags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	fd, err := syscall.Open("/", flags, 0)
	if err != nil {
		return nil, err
	}
	uid := uint32(os.Geteuid())
	parts := strings.Split(path[1:], "/")
	for i, part := range parts {
		next, err := syscall.Openat(fd, part, flags, 0)
		_ = syscall.Close(fd)
		if err != nil {
			return nil, fmt.Errorf("open Store decision key directory: %w", err)
		}
		fd = next
		var info syscall.Stat_t
		if err := syscall.Fstat(fd, &info); err != nil {
			_ = syscall.Close(fd)
			return nil, err
		}
		trustedOwner := info.Uid == 0 || info.Uid == uid
		sharedRoot := info.Uid == 0 && info.Mode&syscall.S_ISVTX != 0
		private := info.Uid == uid && info.Mode&07777 == 0700
		if !trustedOwner || (info.Mode&0022 != 0 && !sharedRoot) || (i == len(parts)-1 && !private) {
			_ = syscall.Close(fd)
			return nil, errors.New("unsafe Store decision key directory permissions or ownership")
		}
	}
	return os.NewFile(uintptr(fd), path), nil
}

func decisionSeedFileSize() int {
	return len(decisionSeedPrefix) + base64.RawURLEncoding.EncodedLen(catalogselection.EstateSeedSize) + hex.EncodedLen(sha256.Size) + 2
}

func encodeDecisionSeed(seed *[catalogselection.EstateSeedSize]byte, fingerprint string) []byte {
	raw := make([]byte, 0, decisionSeedFileSize())
	raw = append(raw, decisionSeedPrefix...)
	raw = base64.RawURLEncoding.AppendEncode(raw, seed[:])
	raw = append(raw, ':')
	raw = append(raw, fingerprint...)
	return append(raw, '\n')
}

func decodeDecisionSeed(raw []byte, seed *[catalogselection.EstateSeedSize]byte) error {
	if len(raw) != decisionSeedFileSize() || !bytes.HasPrefix(raw, []byte(decisionSeedPrefix)) || raw[len(raw)-1] != '\n' {
		return errors.New("invalid Store decision seed format")
	}
	separator := len(decisionSeedPrefix) + base64.RawURLEncoding.EncodedLen(len(seed))
	if raw[separator] != ':' {
		return errors.New("invalid Store decision seed format")
	}
	if size, err := base64.RawURLEncoding.Strict().Decode(seed[:], raw[len(decisionSeedPrefix):separator]); err != nil || size != len(seed) {
		return errors.New("invalid Store decision seed encoding")
	}
	_, fingerprint := catalogselection.EstateDecisionIdentity(seed)
	if string(raw[separator+1:len(raw)-1]) != fingerprint {
		return errors.New("Store decision seed fingerprint does not match")
	}
	return nil
}

func publishDecisionSeed(dir *os.File, name string, raw []byte) error {
	dirFD := int(dir.Fd())
	tempName := ".decision-seed-" + rand.Text()
	fd, err := syscall.Openat(dirFD, tempName, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), tempName)
	defer syscall.Unlinkat(dirFD, tempName)
	if err := f.Chmod(0600); err != nil {
		return errors.Join(err, f.Close())
	}
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	// Publish the synced file without replacing a commissioned key, including
	// when an interrupted installer run and its retry both attempt creation.
	// Use the checked directory descriptor for both paths.
	openedDir := fmt.Sprintf("/proc/self/fd/%d", dirFD)
	if err := os.Link(filepath.Join(openedDir, tempName), filepath.Join(openedDir, name)); err != nil {
		return err
	}
	if err := syscall.Unlinkat(dirFD, tempName); err != nil {
		return err
	}
	return dir.Sync()
}

func readDecisionSeed(dirFD int, name string, seed *[catalogselection.EstateSeedSize]byte) error {
	fd, err := syscall.Openat(dirFD, name, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode() != 0600 || info.Size() != int64(decisionSeedFileSize()) ||
		info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return errors.New("Store decision seed must be a mode-0600 file owned by the caller")
	}
	raw, err := io.ReadAll(io.LimitReader(f, int64(decisionSeedFileSize()+1)))
	defer clear(raw)
	if err != nil {
		return err
	}
	return decodeDecisionSeed(raw, seed)
}
