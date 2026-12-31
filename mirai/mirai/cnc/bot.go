package main

import (
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// Bot represents one connected bot. Writes (keepalive echo and attack
// dispatch) are serialized with writeMu and always carry a write deadline so a
// stalled bot cannot block the dispatcher forever. The connection is closed
// once (closeOnce); closing unblocks the handler's read loop.
type Bot struct {
	uid          int
	conn         net.Conn
	version      byte
	source       string
	writeTimeout time.Duration

	writeMu   sync.Mutex
	closeOnce sync.Once
}

func NewBot(conn net.Conn, version byte, source string, writeTimeout time.Duration) (*Bot, error) {
	if conn == nil {
		return nil, errors.New("bot connection must not be nil")
	}
	if writeTimeout <= 0 {
		writeTimeout = 10 * time.Second
	}
	return &Bot{
		uid:          -1,
		conn:         conn,
		version:      version,
		source:       source,
		writeTimeout: writeTimeout,
	}, nil
}

// Handle runs the bot keepalive loop: every two-byte frame received from the
// bot is echoed back. It returns when the connection fails, the idle timeout
// expires, or the connection is closed.
func (b *Bot) Handle(idleTimeout time.Duration) {
	if idleTimeout <= 0 {
		idleTimeout = 180 * time.Second
	}
	buf := make([]byte, 2)
	for {
		if err := b.conn.SetReadDeadline(time.Now().Add(idleTimeout)); err != nil {
			return
		}
		if _, err := io.ReadFull(b.conn, buf); err != nil {
			return
		}
		if err := b.write(buf); err != nil {
			return
		}
	}
}

func (b *Bot) write(p []byte) error {
	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	if err := b.conn.SetWriteDeadline(time.Now().Add(b.writeTimeout)); err != nil {
		return err
	}
	return writeFull(b.conn, p)
}

// QueueBuf sends an attack frame to this bot. On a write error the bot is
// closed so its handler exits and removes it from the client list.
func (b *Bot) QueueBuf(buf []byte) error {
	if len(buf) == 0 {
		return errors.New("empty attack frame")
	}
	if err := b.write(buf); err != nil {
		b.Close()
		return err
	}
	return nil
}

func (b *Bot) Close() {
	b.closeOnce.Do(func() { _ = b.conn.Close() })
}
