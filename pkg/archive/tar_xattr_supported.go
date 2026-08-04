//go:build !windows && !dragonfly

/*
   Copyright The containerd Authors.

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

package archive

import (
	"github.com/containerd/continuity/sysx"
	"golang.org/x/sys/unix"
)

func lgetxattr(path, attr string) ([]byte, error) {
	data, err := sysx.LGetxattr(path, attr)
	if err == unix.ENOTSUP || err == sysx.ENODATA {
		return nil, nil
	}
	return data, err
}

func llistxattr(path string) ([]string, error) {
	return sysx.LListxattr(path)
}

func xattrUnavailable(err error) bool {
	return err == unix.ENOTSUP || err == sysx.ENODATA
}

func lsetxattr(path, key string, value []byte) error {
	return unix.Lsetxattr(path, key, value, 0)
}

func lsetxattrCreatePlatform(path, key string, value []byte) error {
	err := unix.Lsetxattr(path, key, value, unix.XATTR_CREATE)
	if err == unix.ENOTSUP || err == unix.ENODATA || err == unix.EEXIST {
		return nil
	}
	return err
}
