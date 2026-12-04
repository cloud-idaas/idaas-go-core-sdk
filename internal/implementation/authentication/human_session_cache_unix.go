//go:build darwin || linux

package authentication

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

func openPrivateHumanCacheDirectory(path string, create bool) (int, error) {
	dir := filepath.Dir(path)
	if create {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return -1, err
		}
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	var info unix.Stat_t
	if err := unix.Fstat(fd, &info); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	if info.Uid != uint32(os.Geteuid()) || info.Mode&0o077 != 0 {
		_ = unix.Close(fd)
		return -1, os.ErrPermission
	}
	return fd, nil
}

func privateHumanCacheFile(info *unix.Stat_t) bool {
	return info.Mode&unix.S_IFMT == unix.S_IFREG &&
		info.Mode&0o077 == 0 &&
		info.Nlink == 1 &&
		info.Uid == uint32(os.Geteuid())
}

func readPrivateHumanCache(path string) ([]byte, error) {
	dir, err := openPrivateHumanCacheDirectory(path, false)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dir)
	fd, err := unix.Openat(dir, filepath.Base(path),
		unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "human session")
	defer file.Close()
	var info unix.Stat_t
	if err := unix.Fstat(fd, &info); err != nil {
		return nil, err
	}
	if !privateHumanCacheFile(&info) {
		return nil, os.ErrPermission
	}
	data, err := io.ReadAll(io.LimitReader(file, humanCacheMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > humanCacheMaxBytes {
		return nil, errors.New("human session cache exceeds size limit")
	}
	return data, nil
}

func writePrivateHumanCache(path string, data []byte) error {
	return writePrivateHumanCacheIf(context.Background(), path, data, nil)
}

func writePrivateHumanCacheIf(ctx context.Context, path string, data []byte, matches func() bool) error {
	if len(data) > humanCacheMaxBytes {
		return errors.New("human session cache exceeds size limit")
	}
	dir, err := openPrivateHumanCacheDirectory(path, true)
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	// The directory inode is stable across atomic cache replacements.
	if err := lockPrivateHumanCacheDirectory(ctx, dir); err != nil {
		return err
	}
	if matches != nil && !matches() {
		return nil
	}
	name := filepath.Base(path)
	var target unix.Stat_t
	if err := unix.Fstatat(dir, name, &target, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		if !privateHumanCacheFile(&target) {
			return os.ErrPermission
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return err
	}
	var suffix [16]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return err
	}
	temporary := ".human-session-" + hex.EncodeToString(suffix[:])
	fd, err := unix.Openat(dir, temporary, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Unlinkat(dir, temporary, 0) }()
	file := os.NewFile(uintptr(fd), "temporary human session")
	defer file.Close()
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return unix.Renameat(dir, temporary, dir, name)
}

func lockPrivateHumanCacheDirectory(ctx context.Context, dir int) error {
	waitCtx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	retry := time.NewTicker(10 * time.Millisecond)
	defer retry.Stop()
	for {
		if err := waitCtx.Err(); err != nil {
			return err
		}
		err := unix.Flock(dir, unix.LOCK_EX|unix.LOCK_NB)
		if !errors.Is(err, unix.EWOULDBLOCK) {
			return err
		}
		select {
		case <-waitCtx.Done():
			return waitCtx.Err()
		case <-retry.C:
		}
	}
}
