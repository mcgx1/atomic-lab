package ircbot

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

func TestIRCBotRegistrationCommandAndPing(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	lines := make(chan string, 8)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		for i := 0; i < 3; i++ {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			lines <- strings.TrimSpace(line)
		}
		_, _ = fmt.Fprint(c, ":srv 001 test :welcome\r\n:u!x@y PRIVMSG #lab :!ping\r\nPING :srv-token\r\n")
		// Read PONG from bot.
		line, err := r.ReadString('\n')
		if err == nil {
			lines <- strings.TrimSpace(line)
		}
		// Give the client time to consume PRIVMSG.
		time.Sleep(100 * time.Millisecond)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	client, err := Dial(ctx, Config{Server: ln.Addr().String(), Nick: "labot", Channel: "#lab"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	got := make(chan string, 1)
	runDone := make(chan error, 1)
	go func() {
		runDone <- client.Run(ctx, func(target, msg string) {
			got <- target + "|" + msg
		})
	}()
	select {
	case g := <-got:
		if g != "#lab|!ping" {
			t.Fatalf("privmsg=%q", g)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no PRIVMSG delivered to handler")
	}
	// Verify registration lines and PONG.
	sawNick, sawUser, sawJoin, sawPong := false, false, false, false
	for i := 0; i < 4; i++ {
		select {
		case line := <-lines:
			switch {
			case strings.HasPrefix(line, "NICK "):
				sawNick = true
			case strings.HasPrefix(line, "USER "):
				sawUser = true
			case strings.HasPrefix(line, "JOIN #lab"):
				sawJoin = true
			case strings.HasPrefix(line, "PONG "):
				sawPong = true
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for IRC registration/PONG")
		}
	}
	if !sawNick || !sawUser || !sawJoin || !sawPong {
		t.Fatalf("missing IRC lines: nick=%v user=%v join=%v pong=%v", sawNick, sawUser, sawJoin, sawPong)
	}
	if err := client.Send("#lab", "ack"); err != nil {
		t.Fatalf("send: %v", err)
	}
	cancel()
	select {
	case <-runDone:
	case <-time.After(time.Second):
	}
}
