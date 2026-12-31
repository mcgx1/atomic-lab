package toxnet

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"sync"
)

// Run builds a router and serves the JSONL transport protocol on in/out. It
// returns when in reaches EOF or ctx is cancelled. Logging goes through the
// configured slog handler, never to out (stdout is reserved for JSONL).
//
// On cancellation Serve closes in/out when they implement io.Closer so blocked
// pipe reads/writes unblock and no worker goroutines are left behind.
func Run(ctx context.Context, cfg Config, in io.Reader, out io.Writer) error {
	if ctx == nil {
		return errors.New("toxnet: nil context")
	}
	if in == nil || out == nil {
		return errors.New("toxnet: input and output are required")
	}
	router, err := NewRouter(cfg)
	if err != nil {
		return err
	}
	return (&Relay{Router: router, Logger: router.logger}).Serve(ctx, in, out)
}

// RunWithTransport spawns transportPath with args, attaches the optional cgo
// transport sidecar's stdin/stdout as the JSONL pipes, and runs the router in
// process. The sidecar's stderr is inherited. The sidecar is killed on context
// cancellation and waited for before this function returns.
//
// If transport_bin is empty in cmd/c2's config, call Run with the process's or
// caller-provided io.Reader/io.Writer instead.
func RunWithTransport(ctx context.Context, cfg Config, transportPath string, args []string) error {
	if ctx == nil {
		return errors.New("toxnet: nil context")
	}
	if strings.TrimSpace(transportPath) == "" {
		return errors.New("toxnet: transport path is empty")
	}
	router, err := NewRouter(cfg)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, transportPath, args...)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("toxnet: transport stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("toxnet: transport stdout pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("toxnet: start transport: %w", err)
	}

	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- (&Relay{Router: router, Logger: router.logger}).Serve(ctx, stdout, stdin)
	}()
	runErr := <-runErrCh
	_ = stdin.Close()
	if runErr != nil && cmd.Process != nil {
		// Do not hang waiting for a transport that stopped reading its pipe.
		_ = cmd.Process.Kill()
	}
	waitErr := cmd.Wait()
	if runErr != nil {
		return runErr
	}
	if ctx.Err() != nil {
		return nil
	}
	if waitErr != nil {
		return fmt.Errorf("toxnet: transport process: %w", waitErr)
	}
	return nil
}

// Relay reads transport events from an io.Reader, dispatches messages through a
// bounded worker pool, and writes send lines to an io.Writer.
type Relay struct {
	Router *Router
	Logger *slog.Logger // optional override; defaults to Router's logger
}

type inboundMessage struct {
	from string
	text string
}

type lineEvent struct {
	line    []byte
	tooLong bool
}

type transportEvent struct {
	Type      string `json:"type"`
	From      string `json:"from"`
	Message   string `json:"message"`
	Error     string `json:"error"`
	ToxID     string `json:"tox_id"`
	PublicKey string `json:"public_key"`
	Name      string `json:"name"`
}

type outboundLine struct {
	Type    string `json:"type"`
	To      string `json:"to"`
	Message string `json:"message"`
}

// Serve processes newline-delimited JSONL from in until EOF or cancellation.
func (r *Relay) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	if r == nil || r.Router == nil {
		return errors.New("toxnet: relay router is required")
	}
	if ctx == nil {
		return errors.New("toxnet: nil context")
	}
	if in == nil || out == nil {
		return errors.New("toxnet: input and output are required")
	}
	router := r.Router
	logger := r.Logger
	if logger == nil {
		logger = router.logger
	}
	if logger == nil {
		logger = slog.Default()
	}
	if router.replay == nil {
		router.replay = newReplayCache(DefaultMaxReplayEntries)
	}
	workers := router.workers
	if workers <= 0 {
		workers = DefaultWorkers
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	closeInput := func() {
		if c, ok := in.(io.Closer); ok {
			_ = c.Close()
		}
	}
	closeOutput := func() {
		if c, ok := out.(io.Closer); ok {
			_ = c.Close()
		}
	}
	// Parent cancellation must unblock any in-flight pipe read/write so workers
	// can drain and Serve can join them.
	stopParentClose := context.AfterFunc(ctx, func() {
		closeInput()
		closeOutput()
	})
	defer stopParentClose()

	jobs := make(chan inboundMessage, workers*2)
	var wg sync.WaitGroup
	var errMu sync.Mutex
	var firstErr error
	recordErr := func(err error) {
		if err == nil {
			return
		}
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		errMu.Unlock()
		cancel()
		closeOutput()
	}
	getErr := func() error {
		errMu.Lock()
		defer errMu.Unlock()
		return firstErr
	}

	writer := &sendWriter{w: out}
	chunkLimit := MaxChunkBytes
	if router.maxReplyBytes > 0 && router.maxReplyBytes < chunkLimit {
		chunkLimit = router.maxReplyBytes
	}
	if chunkLimit < 1 {
		chunkLimit = 1
	}

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				if runCtx.Err() != nil {
					continue
				}
				reply, ok, err := router.HandleMessage(runCtx, job.from, job.text)
				if err != nil {
					logger.Debug("toxnet: message not handled", "err", err)
					continue
				}
				if !ok || reply == "" {
					continue
				}
				chunks := ChunkText(reply, chunkLimit)
				if len(chunks) == 0 {
					continue
				}
				if err := writer.SendChunks(job.from, chunks); err != nil {
					recordErr(err)
					return
				}
			}
		}()
	}

	events := make(chan lineEvent)
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		defer close(events)
		r.readLines(runCtx, in, events, logger)
	}()

	finalize := func() error {
		close(jobs)
		wg.Wait()
		if ctx.Err() != nil {
			return nil
		}
		return getErr()
	}

	for {
		select {
		case ev, ok := <-events:
			if !ok {
				return finalize()
			}
			if ev.tooLong {
				logger.Warn("toxnet: input line dropped because it exceeds the line limit", "max_bytes", router.maxLineBytes)
				continue
			}
			if len(ev.line) == 0 {
				continue
			}
			r.dispatchLine(runCtx, ev.line, jobs, logger)
		case <-runCtx.Done():
			closeInput()
			<-readerDone
			close(jobs)
			wg.Wait()
			if ctx.Err() != nil {
				return nil
			}
			return getErr()
		}
	}
}

func (r *Relay) dispatchLine(ctx context.Context, line []byte, jobs chan<- inboundMessage, logger *slog.Logger) {
	var ev transportEvent
	if err := json.Unmarshal(line, &ev); err != nil {
		logger.Debug("toxnet: invalid transport JSON ignored")
		return
	}
	typ := strings.ToLower(strings.TrimSpace(ev.Type))
	switch typ {
	case "message":
		from := strings.TrimSpace(ev.From)
		if from == "" {
			logger.Warn("toxnet: transport message missing from ignored")
			return
		}
		select {
		case jobs <- inboundMessage{from: from, text: ev.Message}:
		case <-ctx.Done():
		}
	case "ready":
		// The operator needs the C2 node's 76-hex Tox ID to add it as a
		// friend. Log identity metadata only; message bodies never appear.
		logger.Info("toxnet: transport ready",
			"tox_id", sanitizeShort(ev.ToxID, 76),
			"public_key", sanitizeShort(ev.PublicKey, 64),
			"name", sanitizeShort(ev.Name, 64))
	case "friend_request":
		logger.Info("toxnet: transport friend request observed")
	case "status":
		logger.Debug("toxnet: transport status event")
	case "error":
		logger.Warn("toxnet: transport reported an error", "error", sanitizeShort(ev.Error, 512))
	case "":
		logger.Debug("toxnet: transport event without type ignored")
	default:
		logger.Debug("toxnet: unknown transport event ignored", "type", sanitizeShort(typ, 32))
	}
}

// readLines reads bounded lines and sends them to events until EOF/cancel.
func (r *Relay) readLines(ctx context.Context, in io.Reader, events chan<- lineEvent, logger *slog.Logger) {
	br := bufio.NewReaderSize(in, 64*1024)
	for {
		line, tooLong, err := readBoundedLine(br, r.Router.maxLineBytes)
		if err != nil {
			if !errors.Is(err, io.EOF) && ctx.Err() == nil {
				logger.Debug("toxnet: input read stopped", "err", err)
			}
			return
		}
		if tooLong {
			select {
			case events <- lineEvent{tooLong: true}:
			case <-ctx.Done():
				return
			}
			continue
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}
		// Keep a private copy so the event does not alias the reader buffer.
		evLine := append([]byte(nil), trimmed...)
		select {
		case events <- lineEvent{line: evLine}:
		case <-ctx.Done():
			return
		}
	}
}

// readBoundedLine returns one line without its newline. Lines longer than max
// are consumed and discarded (tooLong=true) rather than growing memory or
// stopping the service.
func readBoundedLine(br *bufio.Reader, max int) ([]byte, bool, error) {
	if max <= 0 {
		max = DefaultMaxLineBytes
	}
	var acc []byte
	tooLong := false
	for {
		frag, isPrefix, err := br.ReadLine()
		if err != nil {
			return nil, false, err
		}
		if !tooLong {
			if len(acc)+len(frag) > max {
				tooLong = true
				acc = nil
			} else {
				acc = append(acc, frag...)
			}
		}
		if !isPrefix {
			if tooLong {
				return nil, true, nil
			}
			return acc, false, nil
		}
	}
}

// sendWriter serialises complete replies (all chunks contiguous) under one
// mutex so concurrent workers cannot interleave lines from different replies.
type sendWriter struct {
	mu sync.Mutex
	w  io.Writer
}

// SendChunks encodes each chunk as a separate send line and writes the whole
// reply while holding the writer lock.
func (sw *sendWriter) SendChunks(to string, chunks []string) error {
	if len(chunks) == 0 {
		return nil
	}
	var buf bytes.Buffer
	for _, chunk := range chunks {
		b, err := json.Marshal(outboundLine{Type: "send", To: to, Message: chunk})
		if err != nil {
			return err
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	sw.mu.Lock()
	defer sw.mu.Unlock()
	data := buf.Bytes()
	for len(data) > 0 {
		n, err := sw.w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 || n > len(data) {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}
