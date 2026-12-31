package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	tox "github.com/TokTok/go-toxcore-c"

	"atomic-lab/integrations/toxnetv2/internal/bootstrap"
	"atomic-lab/integrations/toxnetv2/internal/protocol"
)

// engine owns the Tox instance. All toxcore calls, including callbacks, happen
// on the single goroutine running run(): go-toxcore-c invokes its callbacks
// synchronously from Iterate(), and this bridge never calls into toxcore from
// the stdin reader or signal goroutine.
type engine struct {
	t            *tox.Tox
	allow        protocol.Allowlist
	savedataPath string
	out          *output
}

// output serialises protocol events onto stdout from the engine goroutine.
// The first write/encode error is retained so the main loop can shut down.
type output struct {
	w   *bufio.Writer
	err error
}

func newOutput(w io.Writer) *output {
	return &output{w: bufio.NewWriterSize(w, 4096)}
}

func (o *output) write(ev any) {
	if o.err != nil {
		return
	}
	line, err := protocol.MarshalLine(ev)
	if err != nil {
		o.err = err
		return
	}
	if _, err := o.w.Write(line); err != nil {
		o.err = err
		return
	}
	if err := o.w.Flush(); err != nil {
		o.err = err
	}
}

func newEngine(path string, allow protocol.Allowlist, nodes []bootstrap.Node, savedata []byte, savedataExists bool, out *output) (*engine, error) {
	opt := tox.NewToxOptions()
	if savedataExists {
		if len(savedata) == 0 {
			return nil, errors.New("savedata file is empty")
		}
		opt.Savedata_data = savedata
		opt.Savedata_type = tox.SAVEDATA_TYPE_TOX_SAVE
	}

	t := tox.NewTox(opt)
	if t == nil {
		return nil, errors.New("toxcore failed to create a Tox instance (savedata may be corrupt or incompatible)")
	}

	e := &engine{
		t:            t,
		allow:        allow,
		savedataPath: path,
		out:          out,
	}

	// The go-toxcore-c wrappers queue these callbacks while Iterate() runs and
	// invoke them before Iterate returns, on this same goroutine.
	t.CallbackFriendRequest(func(t *tox.Tox, pubkey string, message string, userData interface{}) {
		e.onFriendRequest(t, pubkey, message)
	}, nil)
	t.CallbackFriendMessage(func(t *tox.Tox, friendNumber uint32, message string, userData interface{}) {
		e.onFriendMessage(t, friendNumber, message)
	}, nil)
	t.CallbackFriendConnectionStatus(func(t *tox.Tox, friendNumber uint32, status int, userData interface{}) {
		e.onFriendConnectionStatus(t, friendNumber, status)
	}, nil)
	t.CallbackSelfConnectionStatus(func(t *tox.Tox, status int, userData interface{}) {
		e.onSelfConnectionStatus(status)
	}, nil)

	e.bootstrap(nodes)
	return e, nil
}

func (e *engine) bootstrap(nodes []bootstrap.Node) {
	for _, node := range nodes {
		if !node.Valid() {
			continue
		}
		key, err := protocol.NormalizePublicKey(node.PublicKey)
		if err != nil {
			continue
		}
		// AddTcpRelay in go-toxcore-c v0.2.17 panics unless the key is upper-case.
		toxKey := strings.ToUpper(key)

		if ok, err := e.t.Bootstrap(node.Address, uint16(node.Port), toxKey); err != nil {
			log.Printf("tox-transport: bootstrap %s:%d failed: %v", node.Address, node.Port, err)
		} else if !ok {
			log.Printf("tox-transport: bootstrap %s:%d was not accepted", node.Address, node.Port)
		}

		if node.TCPPort > 0 {
			if ok, err := e.t.AddTcpRelay(node.Address, uint16(node.TCPPort), toxKey); err != nil {
				log.Printf("tox-transport: TCP relay %s:%d failed: %v", node.Address, node.TCPPort, err)
			} else if !ok {
				log.Printf("tox-transport: TCP relay %s:%d was not accepted", node.Address, node.TCPPort)
			}
		}
	}
}

func (e *engine) saveSavedata() error {
	return writeFileAtomic(e.savedataPath, e.t.GetSavedata())
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create savedata directory: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".tox-transport-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary savedata: %w", err)
	}
	tmpName := tmp.Name()
	// After a successful rename this remove is a harmless ENOENT.
	defer func() { _ = os.Remove(tmpName) }()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("set savedata permissions: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write savedata: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync savedata: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close savedata: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace savedata: %w", err)
	}
	return nil
}

func (e *engine) emitError(message string) {
	e.out.write(protocol.NewErrorEvent(message))
}

func (e *engine) emitReadyAndStatus() {
	e.out.write(protocol.NewReadyEvent(
		strings.ToLower(e.t.SelfGetAddress()),
		strings.ToLower(e.t.SelfGetPublicKey()),
		e.t.SelfGetName(),
	))
	e.out.write(protocol.NewStatusEvent(e.t.SelfGetConnectionStatus() != tox.CONNECTION_NONE, ""))
}

func (e *engine) onFriendRequest(t *tox.Tox, pubkey string, message string) {
	key, err := protocol.NormalizePublicKey(pubkey)
	if err != nil {
		e.emitError("ignored friend request with invalid sender key")
		return
	}
	if !e.allow.Allowed(key) {
		// Default-deny: non-allowlisted friend requests are neither accepted
		// nor reported to the relay.
		return
	}

	toxKey := strings.ToUpper(key)
	if _, err := t.FriendByPublicKey(toxKey); err != nil {
		if _, addErr := t.FriendAddNorequest(toxKey); addErr != nil {
			if _, checkErr := t.FriendByPublicKey(toxKey); checkErr != nil {
				e.emitError("failed to auto-accept allowed friend request")
				return
			}
		} else if saveErr := e.saveSavedata(); saveErr != nil {
			e.emitError("failed to persist savedata after accepting friend request: " + saveErr.Error())
		}
	}

	e.out.write(protocol.NewFriendRequestEvent(key, message))
}

func (e *engine) onFriendMessage(t *tox.Tox, friendNumber uint32, message string) {
	peer, err := t.FriendGetPublicKey(friendNumber)
	if err != nil {
		e.emitError("failed to resolve friend key for incoming message")
		return
	}
	key, err := protocol.NormalizePublicKey(peer)
	if err != nil {
		e.emitError("incoming message had invalid sender key")
		return
	}
	if !e.allow.Allowed(key) {
		// Drop non-allowlisted traffic before it reaches the relay. The body is
		// deliberately never logged or echoed.
		return
	}
	e.out.write(protocol.NewMessageEvent(key, message))
}

func (e *engine) onFriendConnectionStatus(t *tox.Tox, friendNumber uint32, status int) {
	peer, err := t.FriendGetPublicKey(friendNumber)
	if err != nil {
		return
	}
	key, err := protocol.NormalizePublicKey(peer)
	if err != nil {
		return
	}
	if !e.allow.Allowed(key) {
		return
	}
	e.out.write(protocol.NewStatusEvent(status != tox.CONNECTION_NONE, key))
}

func (e *engine) onSelfConnectionStatus(status int) {
	e.out.write(protocol.NewStatusEvent(status != tox.CONNECTION_NONE, ""))
}

func (e *engine) handleInput(r inputResult) error {
	if r.err != nil {
		if errors.Is(r.err, io.EOF) {
			return io.EOF
		}
		if errors.Is(r.err, protocol.ErrLineTooLong) {
			e.emitError(fmt.Sprintf("inbound line exceeds %d-byte limit", protocol.MaxLineBytes))
			return nil
		}
		e.emitError("stdin read failed")
		return fmt.Errorf("read stdin: %w", r.err)
	}

	cmd, err := protocol.ParseCommand(r.line)
	if err != nil {
		if errors.Is(err, protocol.ErrEmptyLine) {
			e.emitError("empty command line")
		} else {
			e.emitError(err.Error())
		}
		return nil
	}

	e.handleCommand(cmd)
	return nil
}

func (e *engine) handleCommand(cmd protocol.Command) {
	switch cmd.Type {
	case protocol.CommandSend:
		e.cmdSend(cmd)
	case protocol.CommandAddFriend:
		e.cmdAddFriend(cmd)
	case protocol.CommandAcceptFriend:
		e.cmdAcceptFriend(cmd)
	case protocol.CommandRemoveFriend:
		e.cmdRemoveFriend(cmd)
	case protocol.CommandStatus:
		e.emitReadyAndStatus()
	default:
		e.emitError("unsupported command")
	}
}

func (e *engine) cmdSend(cmd protocol.Command) {
	if !e.allow.Allowed(cmd.To) {
		e.emitError("send rejected: recipient is not in -allow-pubkeys")
		return
	}
	if len(cmd.Message) == 0 || len(cmd.Message) > tox.MAX_MESSAGE_LENGTH {
		e.emitError("send failed: message length is out of bounds")
		return
	}
	friendNumber, err := e.t.FriendByPublicKey(strings.ToUpper(cmd.To))
	if err != nil {
		e.emitError("send failed: recipient is not a friend")
		return
	}
	if _, err := e.t.FriendSendMessage(friendNumber, cmd.Message); err != nil {
		e.emitError("send failed: " + err.Error())
	}
}

func (e *engine) cmdAddFriend(cmd protocol.Command) {
	if !e.allow.Allowed(cmd.PublicKey) {
		e.emitError("add_friend rejected: public_key is not in -allow-pubkeys")
		return
	}
	if cmd.Address == "" {
		e.emitError("add_friend requires address (76-hex Tox address); a 64-hex public_key alone is not sufficient for tox_friend_add")
		return
	}
	if !strings.HasPrefix(cmd.Address, cmd.PublicKey) {
		e.emitError("add_friend rejected: address does not match public_key")
		return
	}
	if len(cmd.Message) == 0 || len(cmd.Message) > tox.MAX_FRIEND_REQUEST_LENGTH {
		e.emitError("add_friend failed: message length is out of bounds")
		return
	}
	if _, err := e.t.FriendAdd(strings.ToUpper(cmd.Address), cmd.Message); err != nil {
		e.emitError("add_friend failed: " + err.Error())
		return
	}
	if err := e.saveSavedata(); err != nil {
		e.emitError("failed to persist savedata after add_friend: " + err.Error())
	}
}

func (e *engine) cmdAcceptFriend(cmd protocol.Command) {
	if !e.allow.Allowed(cmd.PublicKey) {
		e.emitError("accept_friend rejected: public_key is not in -allow-pubkeys")
		return
	}
	toxKey := strings.ToUpper(cmd.PublicKey)
	if _, err := e.t.FriendByPublicKey(toxKey); err == nil {
		return // Already a friend: accept_friend is idempotent.
	}
	if _, err := e.t.FriendAddNorequest(toxKey); err != nil {
		if _, checkErr := e.t.FriendByPublicKey(toxKey); checkErr == nil {
			return
		}
		e.emitError("accept_friend failed: " + err.Error())
		return
	}
	if err := e.saveSavedata(); err != nil {
		e.emitError("failed to persist savedata after accept_friend: " + err.Error())
	}
}

func (e *engine) cmdRemoveFriend(cmd protocol.Command) {
	toxKey := strings.ToUpper(cmd.PublicKey)
	friendNumber, err := e.t.FriendByPublicKey(toxKey)
	if err != nil {
		e.emitError("remove_friend failed: public key is not a friend")
		return
	}
	if _, err := e.t.FriendDelete(friendNumber); err != nil {
		e.emitError("remove_friend failed: " + err.Error())
		return
	}
	if err := e.saveSavedata(); err != nil {
		e.emitError("failed to persist savedata after remove_friend: " + err.Error())
	}
}

func (e *engine) run(in <-chan inputResult, sig <-chan os.Signal) error {
	timer := time.NewTimer(time.Millisecond)
	defer timer.Stop()

	for {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}

		e.t.Iterate()
		if e.out.err != nil {
			return fmt.Errorf("write stdout: %w", e.out.err)
		}

		interval := time.Duration(e.t.IterationInterval()) * time.Millisecond
		if interval <= 0 {
			interval = 10 * time.Millisecond
		}
		timer.Reset(interval)

		select {
		case <-sig:
			return nil
		case r, ok := <-in:
			if !ok {
				return nil
			}
			if err := e.handleInput(r); err != nil {
				if errors.Is(err, io.EOF) {
					return nil
				}
				return err
			}
			if e.out.err != nil {
				return fmt.Errorf("write stdout: %w", e.out.err)
			}
		case <-timer.C:
		}
	}
}

func runTransport(
	savedataPath string,
	allow protocol.Allowlist,
	nodes []bootstrap.Node,
	savedata []byte,
	savedataExists bool,
	stdin io.Reader,
	stdout io.Writer,
	sig <-chan os.Signal,
) error {
	out := newOutput(stdout)
	e, err := newEngine(savedataPath, allow, nodes, savedata, savedataExists, out)
	if err != nil {
		out.write(protocol.NewErrorEvent(err.Error()))
		if out.err != nil {
			return fmt.Errorf("%v; additionally failed to write error event: %w", err, out.err)
		}
		return err
	}
	defer e.t.Kill()

	// Persist immediately so a newly generated identity exists on disk before
	// the sidecar reports readiness.
	if err := e.saveSavedata(); err != nil {
		out.write(protocol.NewErrorEvent("failed to persist initial savedata: " + err.Error()))
		return fmt.Errorf("persist initial savedata: %w", err)
	}

	in := make(chan inputResult)
	go readInput(stdin, in)

	e.emitReadyAndStatus()
	if out.err != nil {
		return fmt.Errorf("write stdout: %w", out.err)
	}

	loopErr := e.run(in, sig)
	saveErr := e.saveSavedata()
	if saveErr != nil {
		out.write(protocol.NewErrorEvent("failed to persist savedata: " + saveErr.Error()))
	}

	if loopErr != nil {
		return loopErr
	}
	if saveErr != nil {
		return fmt.Errorf("persist savedata: %w", saveErr)
	}
	if out.err != nil {
		return fmt.Errorf("write stdout: %w", out.err)
	}
	return nil
}
