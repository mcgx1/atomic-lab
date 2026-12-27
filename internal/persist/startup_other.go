//go:build !windows

package persist

func installStartup(o Options) (Result, error) {
	return Result{Method: "startup", Status: "unsupported"}, ErrUnsupported
}

func uninstallStartup(o Options) (Result, error) {
	return Result{Method: "startup", Status: "unsupported"}, ErrUnsupported
}

func startupStatus(o Options) (Result, error) {
	return Result{Method: "startup", Status: "unsupported"}, nil
}
