//go:build dragonfly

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

package mount

import (
	"fmt"
	"os/exec"
)

// mount uses mount(8) because x/sys/unix has no DragonFly mount wrapper.
func (m *Mount) mount(target string) error {
	var args []string
	for _, option := range m.Options {
		args = append(args, "-o", option)
	}
	args = append(args, "-t", m.Type, m.Source, target)

	command := exec.Command("mount", args...)
	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("failed to mount %s: %w: %s", target, err, output)
	}
	return nil
}
