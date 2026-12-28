package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestBuildDateFromEpoch(t *testing.T) {
	for _, test := range []struct {
		epoch string
		want  string
	}{
		{epoch: "1700000000", want: "2023-11-14T22:13:20Z"},
		{epoch: "0", want: "N/A"},
		{epoch: "invalid", want: "N/A"},
	} {
		if got := buildDateFromEpoch(test.epoch); got != test.want {
			t.Errorf("buildDateFromEpoch(%q) = %q, want %q", test.epoch, got, test.want)
		}
	}
}

func TestMainEntrypoint(t *testing.T) {
	if os.Getenv("TACHYONCI_TEST_MAIN") == "1" {
		os.Args = []string{"tachyonci", "--version"}
		main()
		return
	}
	args := []string{"-test.run=^TestMainEntrypoint$"}
	for _, arg := range os.Args[1:] {
		if strings.HasPrefix(arg, "-test.gocoverdir=") {
			args = append(args, arg)
		}
	}
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), "TACHYONCI_TEST_MAIN=1")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("main --version subprocess: %v\n%s", err, output)
	}
	if !strings.Contains(string(output), "tachyonci devel") || !strings.Contains(string(output), "Built:") {
		t.Fatalf("main --version output did not include program version: %s", output)
	}
}
