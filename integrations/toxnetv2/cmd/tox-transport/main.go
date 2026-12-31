package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"atomic-lab/integrations/toxnetv2/internal/bootstrap"
	"atomic-lab/integrations/toxnetv2/internal/protocol"
)

type inputResult struct {
	line []byte
	err  error
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tox-transport", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		savedataPath    string
		allowPubkeys    string
		remoteBootstrap bool
	)
	fs.StringVar(&savedataPath, "savedata", "./tox-transport.data", "Tox savedata 文件路径（含私钥，权限应为 0600）")
	fs.StringVar(&allowPubkeys, "allow-pubkeys", "", "允许的 64 位十六进制公钥，逗号分隔；空值表示拒绝所有未列入的节点")
	fs.BoolVar(&remoteBootstrap, "remote-bootstrap", true, "启动时尝试从 https://nodes.tox.chat/json 获取额外引导节点（2 秒超时）")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "用法: tox-transport [flags]")
		fmt.Fprintln(fs.Output(), "通过 stdin/stdout 与 Atomic relay 交换换行分隔 JSON；日志只写 stderr。")
		fmt.Fprintln(fs.Output())
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "tox-transport: unexpected positional arguments: %v\n", fs.Args())
		fs.Usage()
		return 2
	}

	allow, err := protocol.ParseAllowlist(allowPubkeys)
	if err != nil {
		return failStartup(stdout, stderr, fmt.Errorf("invalid -allow-pubkeys: %w", err))
	}

	nodes := bootstrap.StaticNodes()
	if remoteBootstrap {
		ctx, cancel := context.WithTimeout(context.Background(), bootstrap.RemoteFetchTimeout)
		client := &http.Client{Timeout: bootstrap.RemoteFetchTimeout}
		remote, fetchErr := bootstrap.FetchRemoteNodes(ctx, client, bootstrap.DefaultRemoteURL)
		cancel()
		if fetchErr != nil {
			fmt.Fprintf(stderr, "tox-transport: remote bootstrap list unavailable (using static nodes): %v\n", fetchErr)
		} else {
			nodes = append(nodes, remote...)
		}
	}

	savedata, savedataExists, err := loadSavedata(savedataPath)
	if err != nil {
		return failStartup(stdout, stderr, err)
	}

	sig := make(chan os.Signal, 2)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)

	if err := runTransport(savedataPath, allow, nodes, savedata, savedataExists, stdin, stdout, sig); err != nil {
		fmt.Fprintf(stderr, "tox-transport: %v\n", err)
		return 1
	}
	return 0
}

func loadSavedata(path string) ([]byte, bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("read savedata: %w", err)
	}
	if len(data) == 0 {
		return nil, false, fmt.Errorf("savedata %q is empty", path)
	}
	return data, true, nil
}

// readInput reads bounded lines on its own goroutine so the engine can keep
// iterating toxcore and react to signals while stdin is idle. Backpressure is
// intentional: the channel is unbuffered, so at most one line is in flight.
func readInput(r io.Reader, out chan<- inputResult) {
	defer close(out)
	br := bufio.NewReaderSize(r, protocol.MaxLineBytes+2)
	for {
		line, err := protocol.ReadLine(br, protocol.MaxLineBytes)
		if err != nil {
			out <- inputResult{err: err}
			if errors.Is(err, protocol.ErrLineTooLong) {
				continue
			}
			return
		}
		out <- inputResult{line: line}
	}
}

func failStartup(stdout, stderr io.Writer, err error) int {
	_ = protocol.WriteLine(stdout, protocol.NewErrorEvent(err.Error()))
	fmt.Fprintf(stderr, "tox-transport: %v\n", err)
	return 1
}
