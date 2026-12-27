// Package ircbot is a minimal lab-only IRC client used to exercise an
// IRC-style command channel against a mock/isolated IRC server. It performs
// plain TCP only; no external IRC network is contacted by tests.
package ircbot

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

type Config struct {
	Server   string
	Nick     string
	User     string
	Channel  string
	Password string
}

type Client struct {
	cfg  Config
	conn net.Conn
	mu   sync.Mutex
}

func Dial(ctx context.Context, cfg Config) (*Client, error) {
	if cfg.Server == "" || cfg.Nick == "" || cfg.Channel == "" {
		return nil, errors.New("ircbot: Server, Nick and Channel required")
	}
	user := cfg.User
	if user == "" {
		user = cfg.Nick
	}
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", cfg.Server)
	if err != nil {
		return nil, err
	}
	c := &Client{cfg: cfg, conn: conn}
	if cfg.Password != "" {
		if err := c.sendRaw("PASS " + cfg.Password); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	if err := c.sendRaw("NICK " + cfg.Nick); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := c.sendRaw(fmt.Sprintf("USER %s 0 * :%s", user, user)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := c.sendRaw("JOIN " + cfg.Channel); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return c, nil
}

func (c *Client) sendRaw(line string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := c.conn.Write([]byte(line + "\r\n"))
	return err
}

// Send sends a PRIVMSG to target (channel or nick).
func (c *Client) Send(target, message string) error {
	target = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, target)
	if target == "" {
		return errors.New("ircbot: empty target")
	}
	return c.sendRaw("PRIVMSG " + target + " :" + strings.ReplaceAll(strings.ReplaceAll(message, "\r", " "), "\n", " "))
}

func (c *Client) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

// Run reads IRC lines until ctx is cancelled or the connection closes.
// PING is answered with PONG; PRIVMSG lines are delivered to handler with the
// target channel and message text. handler may be nil.
func (c *Client) Run(ctx context.Context, handler func(target, message string)) error {
	stop := context.AfterFunc(ctx, func() { _ = c.conn.Close() })
	defer stop()
	scanner := bufio.NewScanner(c.conn)
	scanner.Buffer(make([]byte, 4096), 64<<10)
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !scanner.Scan() {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err := scanner.Err(); err != nil {
				return err
			}
			return errors.New("ircbot: connection closed")
		}
		line := strings.TrimRight(scanner.Text(), "\r\n")
		if strings.HasPrefix(line, "PING ") {
			_ = c.sendRaw("PONG " + strings.TrimPrefix(line, "PING "))
			continue
		}
		// :nick!user@host PRIVMSG #chan :text
		idx := strings.Index(line, " PRIVMSG ")
		if idx < 0 {
			continue
		}
		rest := line[idx+len(" PRIVMSG "):]
		parts := strings.SplitN(rest, " :", 2)
		if len(parts) != 2 {
			continue
		}
		if handler != nil {
			handler(strings.TrimSpace(parts[0]), parts[1])
		}
	}
}
