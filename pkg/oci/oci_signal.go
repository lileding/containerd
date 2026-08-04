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
	"fmt"
	"strconv"
	"strings"
	"syscall"
)

// ParseLinuxSignal translates an OCI/Linux signal name to its Linux ABI number.
func ParseLinuxSignal(raw string) (syscall.Signal, error) {
	if value, err := strconv.Atoi(raw); err == nil {
		if value > 0 && value <= 64 {
			return syscall.Signal(value), nil
		}
		return -1, fmt.Errorf("invalid Linux signal: %s", raw)
	}

	name := strings.TrimPrefix(strings.ToUpper(raw), "SIG")
	switch name {
	case "HUP":
		return 1, nil
	case "INT":
		return 2, nil
	case "QUIT":
		return 3, nil
	case "ILL":
		return 4, nil
	case "TRAP":
		return 5, nil
	case "ABRT", "IOT":
		return 6, nil
	case "BUS":
		return 7, nil
	case "FPE":
		return 8, nil
	case "KILL":
		return 9, nil
	case "USR1":
		return 10, nil
	case "SEGV":
		return 11, nil
	case "USR2":
		return 12, nil
	case "PIPE":
		return 13, nil
	case "ALRM":
		return 14, nil
	case "TERM":
		return 15, nil
	case "STKFLT":
		return 16, nil
	case "CHLD", "CLD":
		return 17, nil
	case "CONT":
		return 18, nil
	case "STOP":
		return 19, nil
	case "TSTP":
		return 20, nil
	case "TTIN":
		return 21, nil
	case "TTOU":
		return 22, nil
	case "URG":
		return 23, nil
	case "XCPU":
		return 24, nil
	case "XFSZ":
		return 25, nil
	case "VTALRM":
		return 26, nil
	case "PROF":
		return 27, nil
	case "WINCH":
		return 28, nil
	case "IO", "POLL":
		return 29, nil
	case "PWR":
		return 30, nil
	case "SYS":
		return 31, nil
	}
	if name == "RTMIN" {
		return 34, nil
	}
	if name == "RTMAX" {
		return 64, nil
	}
	if strings.HasPrefix(name, "RTMIN+") {
		return parseLinuxRealtimeSignal(raw, strings.TrimPrefix(name, "RTMIN+"), 34, 64)
	}
	if strings.HasPrefix(name, "RTMAX-") {
		return parseLinuxRealtimeSignal(raw, strings.TrimPrefix(name, "RTMAX-"), 64, 34)
	}
	return -1, fmt.Errorf("invalid Linux signal: %s", raw)
}

func parseLinuxRealtimeSignal(raw, offset string, base, limit int) (syscall.Signal, error) {
	value, err := strconv.Atoi(offset)
	if err != nil || value < 0 {
		return -1, fmt.Errorf("invalid Linux signal: %s", raw)
	}
	if base < limit {
		value += base
		if value <= limit {
			return syscall.Signal(value), nil
		}
	} else {
		value = base - value
		if value >= limit {
			return syscall.Signal(value), nil
		}
	}
	return -1, fmt.Errorf("invalid Linux signal: %s", raw)
}
