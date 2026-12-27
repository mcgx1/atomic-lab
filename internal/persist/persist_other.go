//go:build !windows

package persist

// The Windows-only persistence methods are unavailable on other platforms.

func installRunKey(o Options) (Result, error) {
	return Result{Method: "runkey", Status: "unsupported"}, ErrUnsupported
}

func uninstallRunKey(o Options) (Result, error) {
	return Result{Method: "runkey", Status: "unsupported"}, ErrUnsupported
}

func runKeyStatus(o Options) (Result, error) {
	return Result{Method: "runkey", Status: "unsupported"}, nil
}

func installSchtask(o Options) (Result, error) {
	return Result{Method: "schtask", Status: "unsupported"}, ErrUnsupported
}

func uninstallSchtask(o Options) (Result, error) {
	return Result{Method: "schtask", Status: "unsupported"}, ErrUnsupported
}

func schtaskStatus(o Options) (Result, error) {
	return Result{Method: "schtask", Status: "unsupported"}, nil
}
