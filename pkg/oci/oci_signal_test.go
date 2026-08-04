package oci

import "testing"

func TestParseLinuxSignal(t *testing.T) {
	tests := []struct {
		input string
		want  int
	}{
		{"SIGTERM", 15},
		{"SIGUSR1", 10},
		{"SIGRTMIN+5", 39},
		{"SIGRTMAX-2", 62},
		{"64", 64},
	}
	for _, test := range tests {
		got, err := ParseLinuxSignal(test.input)
		if err != nil || int(got) != test.want {
			t.Fatalf("ParseLinuxSignal(%q) = %d, %v; want %d, nil", test.input, got, err, test.want)
		}
	}
	if _, err := ParseLinuxSignal("SIGNOPE"); err == nil {
		t.Fatal("ParseLinuxSignal accepted an invalid signal")
	}
}
