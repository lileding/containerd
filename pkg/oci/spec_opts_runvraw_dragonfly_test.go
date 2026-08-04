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

package oci

import (
	"context"
	"testing"

	"github.com/containerd/containerd/v2/core/containers"
)

func TestWithAdditionalGIDsSkipsRunvrawRoot(t *testing.T) {
	container := &containers.Container{
		Snapshotter: "runvraw",
		SnapshotKey: "guest-rootfs",
	}
	spec := &Spec{}

	if err := WithAdditionalGIDs("root")(context.Background(), nil, container, spec); err != nil {
		t.Fatal(err)
	}
	if spec.Process != nil {
		t.Fatalf("root runvraw lookup changed the spec: %#v", spec.Process)
	}
}
