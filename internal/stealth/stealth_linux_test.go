//go:build linux

package stealth

import (
	"errors"
	"os"
	"testing"
)

// These tests are compiled with GOOS=linux and are intended to run in the
// Alpine VM. The memfd re-exec integration is documented in
// docs/STEALTH-VERIFICATION.md and is not executed on a Windows host.

func TestNormalTestBinaryIsNotMemfd(t *testing.T) {
	if RunningFromMemfd() {
		t.Fatal("ordinary test binary should not report memfd execution")
	}
}

func TestApplyRuntimeRejectsNonMemfdStage(t *testing.T) {
	t.Setenv(StageEnv, StageValue)
	err := ApplyRuntime(RuntimeOptions{ProcessName: "test-comm", UnlinkOriginal: true})
	if !errors.Is(err, ErrStageMismatch) {
		t.Fatalf("ApplyRuntime error = %v, want ErrStageMismatch", err)
	}
	if os.Getenv(OriginalEnv) != "" {
		t.Fatal("test unexpectedly has original path set")
	}
}

func TestReexecIfNeededRejectsNonMemfdStage(t *testing.T) {
	t.Setenv(StageEnv, StageValue)
	if err := ReexecIfNeeded(ReexecOptions{MemfdName: "test"}); !errors.Is(err, ErrStageMismatch) {
		t.Fatalf("ReexecIfNeeded error = %v, want ErrStageMismatch", err)
	}
}
