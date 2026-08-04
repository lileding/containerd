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

package archive

// DragonFly's extattr ABI is not exposed by x/sys/unix. OCI xattrs are not
// required for a raw ext2 rootfs, so preserve archive contents while dropping
// xattrs until a native extattr implementation is available.
func lgetxattr(string, string) ([]byte, error) {
	return nil, nil
}

func llistxattr(string) ([]string, error) {
	return nil, nil
}

func xattrUnavailable(error) bool {
	return true
}

func lsetxattr(string, string, []byte) error {
	return nil
}

func lsetxattrCreatePlatform(string, string, []byte) error {
	return nil
}
