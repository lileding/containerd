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

package plugin

import (
	"errors"

	"github.com/containerd/containerd/v2/plugins"
	"github.com/containerd/containerd/v2/plugins/snapshots/runvraw"
	"github.com/containerd/platforms"
	"github.com/containerd/plugin"
	"github.com/containerd/plugin/registry"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

type Config struct {
	RootPath  string `toml:"root_path"`
	ImageSize int64  `toml:"image_size"`
}

func init() {
	registry.Register(&plugin.Registration{
		Type:   plugins.SnapshotPlugin,
		ID:     "runvraw",
		Config: &Config{},
		InitFn: func(ic *plugin.InitContext) (any, error) {
			ic.Meta.Platforms = append(ic.Meta.Platforms, platforms.Normalize(ocispec.Platform{
				OS:           "linux",
				Architecture: "amd64",
			}))
			config, ok := ic.Config.(*Config)
			if !ok {
				return nil, errors.New("invalid runvraw configuration")
			}
			root := ic.Properties[plugins.PropertyRootDir]
			if config.RootPath != "" {
				root = config.RootPath
			}
			ic.Meta.Exports[plugins.SnapshotterRootDir] = root
			return runvraw.NewSnapshotter(root, config.ImageSize)
		},
	})
}
