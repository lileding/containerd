//go:build dragonfly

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

package runvraw

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSnapshotLifecycle(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root for VND and ext2fs mounts")
	}
	ctx := context.Background()
	root := t.TempDir()
	instance, err := NewSnapshotter(root, 64*1024*1024)
	if err != nil {
		t.Fatal(err)
	}
	snapshotter := instance.(*Snapshotter)
	defer snapshotter.Close()

	mounts, err := snapshotter.Prepare(ctx, "active", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(mounts) != 1 || mounts[0].Type != "null" {
		t.Fatalf("Prepare mounts = %#v, want one null mount", mounts)
	}
	target := t.TempDir()
	runTestCommand(t, "mount", "-t", "null", mounts[0].Source, target)
	if err := os.WriteFile(filepath.Join(target, "payload"), []byte("runvraw"), 0644); err != nil {
		t.Fatal(err)
	}
	runTestCommand(t, "umount", target)

	if err := snapshotter.Commit(ctx, "committed", "active"); err != nil {
		t.Fatal(err)
	}
	runtimeMounts, err := snapshotter.Mounts(ctx, "committed")
	if err != nil {
		t.Fatal(err)
	}
	if len(runtimeMounts) != 1 || runtimeMounts[0].Type != "runv-raw" || runtimeMounts[0].Source == "" {
		t.Fatalf("Mounts = %#v, want one runv-raw mount", runtimeMounts)
	}
	workEntries, err := os.ReadDir(snapshotter.workDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(workEntries) != 0 {
		t.Fatalf("work directory remains populated after commit: %#v", workEntries)
	}

	output := runTestCommand(t, "vnconfig", "vn", runtimeMounts[0].Source)
	device := strings.TrimSpace(string(output))
	if !strings.HasPrefix(device, "/dev/") {
		device = "/dev/" + device
	}
	defer func() { _, _ = exec.Command("vnconfig", "-u", device).CombinedOutput() }()
	verify := t.TempDir()
	runTestCommand(t, "mount", "-t", "ext2fs", "-o", "ro", device, verify)
	defer func() { _, _ = exec.Command("umount", verify).CombinedOutput() }()
	payload, err := os.ReadFile(filepath.Join(verify, "payload"))
	if err != nil {
		t.Fatal(err)
	}
	if string(payload) != "runvraw" {
		t.Fatalf("payload = %q", payload)
	}
	runTestCommand(t, "umount", verify)
	runTestCommand(t, "vnconfig", "-u", device)

	if err := snapshotter.Remove(ctx, "committed"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(runtimeMounts[0].Source); !os.IsNotExist(err) {
		t.Fatalf("raw image remains after Remove: %v", err)
	}
}

func runTestCommand(t *testing.T, name string, args ...string) []byte {
	t.Helper()
	output, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v: %s", name, strings.Join(args, " "), err, output)
	}
	return output
}
