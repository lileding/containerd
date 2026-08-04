/*
   Copyright 2026 The dfvmm Authors.

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/

// Package runvraw implements the raw-rootfs snapshotter used by runv.
package runvraw

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/containerd/v2/core/snapshots/storage"
	"github.com/containerd/log"
)

const defaultImageSize int64 = 1024 * 1024 * 1024

type Snapshotter struct {
	root      string
	baseImage string
	imagesDir string
	workDir   string
	imageSize int64
	ms        *storage.MetaStore
}

func NewSnapshotter(root string, imageSize int64) (snapshots.Snapshotter, error) {
	if imageSize == 0 {
		imageSize = defaultImageSize
	}
	if imageSize < 64*1024*1024 {
		return nil, fmt.Errorf("runv raw image size %d is smaller than 64 MiB", imageSize)
	}
	if err := os.MkdirAll(root, 0700); err != nil {
		return nil, err
	}

	imagesDir := filepath.Join(root, "images")
	if err := os.MkdirAll(imagesDir, 0700); err != nil {
		return nil, err
	}
	workDir := filepath.Join(root, "work")
	if err := os.MkdirAll(workDir, 0700); err != nil {
		return nil, err
	}

	baseImage := filepath.Join(root, "base.raw")
	if _, err := os.Stat(baseImage); errors.Is(err, os.ErrNotExist) {
		if err := createExt2Image(baseImage, imageSize); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}

	metaStore, err := storage.NewMetaStore(filepath.Join(root, "metadata.db"))
	if err != nil {
		return nil, err
	}
	return &Snapshotter{
		root:      root,
		baseImage: baseImage,
		imagesDir: imagesDir,
		workDir:   workDir,
		imageSize: imageSize,
		ms:        metaStore,
	}, nil
}

func (s *Snapshotter) Stat(ctx context.Context, key string) (snapshots.Info, error) {
	var info snapshots.Info
	err := s.ms.WithTransaction(ctx, false, func(ctx context.Context) error {
		var transactionErr error
		_, info, _, transactionErr = storage.GetInfo(ctx, key)
		return transactionErr
	})
	return info, err
}

func (s *Snapshotter) Update(ctx context.Context, info snapshots.Info, fieldpaths ...string) (snapshots.Info, error) {
	err := s.ms.WithTransaction(ctx, true, func(ctx context.Context) error {
		var transactionErr error
		info, transactionErr = storage.UpdateInfo(ctx, info, fieldpaths...)
		return transactionErr
	})
	return info, err
}

func (s *Snapshotter) Usage(ctx context.Context, key string) (snapshots.Usage, error) {
	var snapshot storage.Snapshot
	err := s.ms.WithTransaction(ctx, false, func(ctx context.Context) error {
		id, info, _, err := storage.GetInfo(ctx, key)
		if err != nil {
			return err
		}
		snapshot.ID = id
		snapshot.Kind = info.Kind
		if info.Kind == snapshots.KindView {
			snapshot, err = storage.GetSnapshot(ctx, key)
		}
		return err
	})
	if err != nil {
		return snapshots.Usage{}, err
	}
	info, err := os.Stat(s.imageForSnapshot(snapshot))
	if err != nil {
		return snapshots.Usage{}, err
	}
	return snapshots.Usage{Size: info.Size(), Inodes: 1}, nil
}

func (s *Snapshotter) Prepare(ctx context.Context, key, parent string, opts ...snapshots.Opt) ([]mount.Mount, error) {
	return s.createSnapshot(ctx, snapshots.KindActive, key, parent, opts)
}

func (s *Snapshotter) View(ctx context.Context, key, parent string, opts ...snapshots.Opt) ([]mount.Mount, error) {
	return s.createSnapshot(ctx, snapshots.KindView, key, parent, opts)
}

// Mounts returns the guest rootfs.  Prepare and View instead return a private
// host null mount so that OCI extraction never exposes a writable raw image to
// the guest before the host VND mount has been released.
func (s *Snapshotter) Mounts(ctx context.Context, key string) ([]mount.Mount, error) {
	var snapshot storage.Snapshot
	err := s.ms.WithTransaction(ctx, false, func(ctx context.Context) error {
		id, info, _, err := storage.GetInfo(ctx, key)
		if err != nil {
			return err
		}
		snapshot.ID = id
		snapshot.Kind = info.Kind
		if info.Kind == snapshots.KindView {
			snapshot, err = storage.GetSnapshot(ctx, key)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	if err := s.releaseWork(snapshot.ID); err != nil {
		return nil, err
	}
	return []mount.Mount{{
		Source:  s.imageForSnapshot(snapshot),
		Type:    "runv-raw",
		Options: []string{"ro"},
	}}, nil
}

func (s *Snapshotter) Commit(ctx context.Context, name, key string, opts ...snapshots.Opt) error {
	var snapshot storage.Snapshot
	err := s.ms.WithTransaction(ctx, false, func(ctx context.Context) error {
		var err error
		snapshot, err = storage.GetSnapshot(ctx, key)
		return err
	})
	if err != nil {
		return err
	}
	if snapshot.Kind != snapshots.KindActive {
		return fmt.Errorf("snapshot %q is not active", key)
	}
	if err := s.releaseWork(snapshot.ID); err != nil {
		return err
	}
	if err := checkExt2Image(s.imageForSnapshot(snapshot)); err != nil {
		return err
	}

	return s.ms.WithTransaction(ctx, true, func(ctx context.Context) error {
		info, err := os.Stat(s.imageForSnapshot(snapshot))
		if err != nil {
			return err
		}
		_, err = storage.CommitActive(ctx, key, name, snapshots.Usage{Size: info.Size(), Inodes: 1}, opts...)
		return err
	})
}

func (s *Snapshotter) Remove(ctx context.Context, key string) (err error) {
	var (
		id       string
		kind     snapshots.Kind
		image    string
		renamed  string
		original string
	)
	err = s.ms.WithTransaction(ctx, true, func(ctx context.Context) error {
		id, kind, err = storage.Remove(ctx, key)
		if err != nil {
			return err
		}
		if err := s.releaseWork(id); err != nil {
			return err
		}
		if kind == snapshots.KindView {
			return nil
		}
		original = s.imagePath(id)
		renamed = filepath.Join(s.imagesDir, "rm-"+id)
		if err := os.Rename(original, renamed); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				renamed = ""
				return nil
			}
			return err
		}
		image = renamed
		return nil
	})
	if err != nil {
		return err
	}
	if image != "" {
		if err := os.Remove(image); err != nil {
			log.G(ctx).WithError(err).WithField("path", image).Warn("failed to remove raw snapshot image")
		}
	}
	return nil
}

func (s *Snapshotter) Walk(ctx context.Context, fn snapshots.WalkFunc, filters ...string) error {
	return s.ms.WithTransaction(ctx, false, func(ctx context.Context) error {
		return storage.WalkInfo(ctx, fn, filters...)
	})
}

func (s *Snapshotter) Close() error {
	return s.ms.Close()
}

func (s *Snapshotter) createSnapshot(ctx context.Context, kind snapshots.Kind, key, parent string, opts []snapshots.Opt) (_ []mount.Mount, err error) {
	var snapshot storage.Snapshot
	var createdImage string
	err = s.ms.WithTransaction(ctx, true, func(ctx context.Context) error {
		var err error
		snapshot, err = storage.CreateSnapshot(ctx, kind, key, parent, opts...)
		if err != nil {
			return err
		}

		if kind == snapshots.KindActive || len(snapshot.ParentIDs) == 0 {
			createdImage = s.imagePath(snapshot.ID)
			source := s.baseImage
			if len(snapshot.ParentIDs) != 0 {
				source = s.imagePath(snapshot.ParentIDs[0])
			}
			if err := copyImage(createdImage, source); err != nil {
				return err
			}
		}
		return s.mountWork(snapshot.ID, s.imageForSnapshot(snapshot), kind == snapshots.KindView)
	})
	if err != nil {
		_ = s.releaseWork(snapshot.ID)
		if createdImage != "" {
			_ = os.Remove(createdImage)
		}
		return nil, err
	}

	options := []string(nil)
	if kind == snapshots.KindView {
		options = []string{"ro"}
	}
	return []mount.Mount{{Source: s.workPath(snapshot.ID), Type: "null", Options: options}}, nil
}

func (s *Snapshotter) imageForSnapshot(snapshot storage.Snapshot) string {
	if snapshot.Kind == snapshots.KindView && len(snapshot.ParentIDs) != 0 {
		return s.imagePath(snapshot.ParentIDs[0])
	}
	return s.imagePath(snapshot.ID)
}

func (s *Snapshotter) imagePath(id string) string {
	return filepath.Join(s.imagesDir, id+".raw")
}

func (s *Snapshotter) workPath(id string) string {
	return filepath.Join(s.workDir, id)
}

func (s *Snapshotter) devicePath(id string) string {
	return filepath.Join(s.workPath(id), ".vnd")
}

func (s *Snapshotter) mountWork(id, image string, readOnly bool) error {
	work := s.workPath(id)
	if err := os.Mkdir(work, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	output, err := runCommand(context.Background(), "vnconfig", "vn", image)
	if err != nil {
		return fmt.Errorf("configure VND for %s: %w: %s", image, err, output)
	}
	device := strings.TrimSpace(string(output))
	if !strings.HasPrefix(device, "/dev/") {
		device = "/dev/" + device
	}
	args := []string{"-t", "ext2fs"}
	if readOnly {
		args = append(args, "-o", "ro")
	}
	args = append(args, device, work)
	output, err = runCommand(context.Background(), "mount", args...)
	if err != nil {
		_, _ = runCommand(context.Background(), "vnconfig", "-u", device)
		return fmt.Errorf("mount VND %s: %w: %s", device, err, output)
	}
	if err := os.WriteFile(s.devicePath(id), []byte(device+"\n"), 0600); err != nil {
		_, _ = runCommand(context.Background(), "umount", work)
		_, _ = runCommand(context.Background(), "vnconfig", "-u", device)
		return err
	}
	return nil
}

func (s *Snapshotter) releaseWork(id string) error {
	deviceBytes, err := os.ReadFile(s.devicePath(id))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	work := s.workPath(id)
	device := strings.TrimSpace(string(deviceBytes))
	output, err := runCommand(context.Background(), "umount", work)
	if err != nil && !strings.Contains(string(output), "not currently mounted") && !strings.Contains(string(output), "not mounted") {
		return fmt.Errorf("unmount work path %s: %w: %s", work, err, output)
	}
	output, err = runCommand(context.Background(), "vnconfig", "-u", device)
	if err != nil && !strings.Contains(string(output), "not configured") {
		return fmt.Errorf("unconfigure VND %s: %w: %s", device, err, output)
	}
	if err := os.Remove(s.devicePath(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Remove(work); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func createExt2Image(image string, imageSize int64) error {
	file, err := os.OpenFile(image, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	if err := file.Truncate(imageSize); err != nil {
		_ = file.Close()
		_ = os.Remove(image)
		return err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(image)
		return err
	}
	output, err := runCommand(context.Background(), "mke2fs", "-q", "-F", "-t", "ext2", image)
	if err != nil {
		_ = os.Remove(image)
		return fmt.Errorf("format raw image %s: %w: %s", image, err, output)
	}
	return nil
}

func checkExt2Image(image string) error {
	output, err := runCommand(context.Background(), "e2fsck", "-p", image)
	if err == nil {
		return nil
	}
	var exitError *exec.ExitError
	if errors.As(err, &exitError) && exitError.ExitCode() == 1 {
		return nil
	}
	return fmt.Errorf("check raw image %s: %w: %s", image, err, output)
}

func copyImage(target, source string) error {
	sourceFile, err := os.Open(source)
	if err != nil {
		return err
	}
	defer sourceFile.Close()
	targetFile, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer targetFile.Close()
	if _, err := io.Copy(targetFile, sourceFile); err != nil {
		_ = os.Remove(target)
		return err
	}
	return targetFile.Sync()
}

func runCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

var _ snapshots.Snapshotter = (*Snapshotter)(nil)
