package admin

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"atomic-lab/internal/auth"
	"atomic-lab/internal/hub"
	"atomic-lab/internal/protocol"
	"atomic-lab/internal/store"
)

type keyPair struct {
	signer ssh.Signer
	line   string
}

func makeKey(t *testing.T, comment string) keyPair {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pubKey, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pubKey))) + " " + comment + "\n"
	return keyPair{signer: signer, line: line}
}

func setupAdmin(t *testing.T) (*store.Store, *hub.Hub, string, map[string]keyPair, func()) {
	t.Helper()
	dir, err := os.MkdirTemp(".", "admin-test-*")
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "admin.sqlite3"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, u := range []struct{ name, role string }{{"admin", "admin"}, {"operator", "operator"}, {"viewer", "viewer"}} {
		if _, err := st.CreateUser(ctx, store.CreateUserParams{Username: u.name, PasswordHash: "not-used-for-ssh", Role: u.role}); err != nil {
			t.Fatal(err)
		}
	}
	keys := map[string]keyPair{
		"admin":    makeKey(t, "admin"),
		"operator": makeKey(t, "operator"),
		"viewer":   makeKey(t, "viewer"),
		"other":    makeKey(t, "other"),
	}
	authFile := filepath.Join(dir, "authorized_keys")
	var b strings.Builder
	for _, name := range []string{"admin", "operator", "viewer"} {
		b.WriteString(keys[name].line)
	}
	if err := os.WriteFile(authFile, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	hostKey := filepath.Join(dir, "ssh_host_ed25519_key")
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := hub.New(logger, 8, 100)
	srv := NewServer(st, h, logger, "127.0.0.1:0", hostKey, authFile)
	if err := srv.Init(); err != nil {
		t.Fatalf("init: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx2, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx2, ln)
	}()
	cleanup := func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
		_ = st.Close()
		_ = os.RemoveAll(dir)
	}
	return st, h, ln.Addr().String(), keys, cleanup
}

func dialAdmin(t *testing.T, addr, user string, key ssh.Signer) (*ssh.Client, error) {
	t.Helper()
	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(key)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	}
	return ssh.Dial("tcp", addr, cfg)
}

func runCmd(t *testing.T, client *ssh.Client, cmd string) (string, error) {
	t.Helper()
	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	defer sess.Close()
	out, err := sess.CombinedOutput(cmd)
	return string(out), err
}

func TestAdminSSHKeyAuthAndRBAC(t *testing.T) {
	st, _, addr, keys, cleanup := setupAdmin(t)
	defer cleanup()
	ctx := context.Background()

	// Unauthorized key must be rejected.
	if _, err := dialAdmin(t, addr, "admin", keys["other"].signer); err == nil {
		t.Fatal("unauthorized key should be rejected")
	}

	adminClient, err := dialAdmin(t, addr, "admin", keys["admin"].signer)
	if err != nil {
		t.Fatalf("admin dial: %v", err)
	}
	defer adminClient.Close()
	out, err := runCmd(t, adminClient, "status")
	if err != nil || !strings.Contains(out, "online_agents=0") {
		t.Fatalf("admin status: %q err=%v", out, err)
	}
	out, err = runCmd(t, adminClient, "users")
	if err != nil || !strings.Contains(out, "operator role=operator") || strings.Contains(out, "not-used-for-ssh") {
		t.Fatalf("admin users: %q err=%v", out, err)
	}
	out, err = runCmd(t, adminClient, "audit")
	if err != nil || !strings.Contains(out, "actor=") && strings.Contains(out, "error") {
		t.Fatalf("admin audit: %q err=%v", out, err)
	}

	operatorClient, err := dialAdmin(t, addr, "operator", keys["operator"].signer)
	if err != nil {
		t.Fatalf("operator dial: %v", err)
	}
	defer operatorClient.Close()
	out, err = runCmd(t, operatorClient, "users")
	if err == nil || !strings.Contains(out, "permission denied") {
		t.Fatalf("operator users should be denied: %q err=%v", out, err)
	}
	out, err = runCmd(t, operatorClient, "create noop - {\"x\":1}")
	if err != nil || !strings.Contains(out, "created task") {
		t.Fatalf("operator create: %q err=%v", out, err)
	}
	tasks, _ := st.ListTasks(ctx, 10)
	if len(tasks) != 1 || tasks[0].CreatedBy != "operator" || tasks[0].State != "pending" {
		t.Fatalf("operator task not persisted: %+v", tasks)
	}

	viewerClient, err := dialAdmin(t, addr, "viewer", keys["viewer"].signer)
	if err != nil {
		t.Fatalf("viewer dial: %v", err)
	}
	defer viewerClient.Close()
	out, err = runCmd(t, viewerClient, "status")
	if err != nil || !strings.Contains(out, "online_agents=0") {
		t.Fatalf("viewer status: %q err=%v", out, err)
	}
	out, err = runCmd(t, viewerClient, "create noop -")
	if err == nil || !strings.Contains(out, "permission denied") {
		t.Fatalf("viewer create should be denied: %q err=%v", out, err)
	}
}

func TestAdminTaskDispatchCancelAudit(t *testing.T) {
	st, h, addr, keys, cleanup := setupAdmin(t)
	defer cleanup()
	ctx := context.Background()
	client, err := dialAdmin(t, addr, "operator", keys["operator"].signer)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	sess := h.NewSession("s-admin-test", "agent-1", nil)
	if err := h.Register(sess); err != nil {
		t.Fatal(err)
	}
	defer h.Remove(sess)

	out, err := runCmd(t, client, `create noop agent-1 {"n":1}`)
	if err != nil || !strings.Contains(out, "state=assigned") {
		t.Fatalf("create assigned: %q err=%v", out, err)
	}
	re := regexp.MustCompile(`id=([0-9a-f]+)`)
	m := re.FindStringSubmatch(out)
	if len(m) != 2 {
		t.Fatalf("no task id in output: %q", out)
	}
	id := m[1]
	select {
	case f := <-sess.Send:
		if f.Type != protocol.TypeTaskAssign {
			t.Fatalf("frame type=%s", f.Type)
		}
		var assign protocol.TaskAssign
		if err := protocol.UnmarshalPayload(f.Payload, &assign); err != nil || assign.TaskID != id {
			t.Fatalf("assign payload=%+v err=%v", assign, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("task not queued")
	}
	out, err = runCmd(t, client, "tasks")
	if err != nil || !strings.Contains(out, id) || !strings.Contains(out, "state=assigned") {
		t.Fatalf("tasks output: %q err=%v", out, err)
	}
	out, err = runCmd(t, client, "task "+id)
	if err != nil || !strings.Contains(out, "type=noop") {
		t.Fatalf("task detail: %q err=%v", out, err)
	}
	out, err = runCmd(t, client, "cancel "+id)
	if err != nil || !strings.Contains(out, "cancelled task") {
		t.Fatalf("cancel: %q err=%v", out, err)
	}
	got, _ := st.GetTask(ctx, id)
	if got.State != "cancelled" {
		t.Fatalf("task state=%q", got.State)
	}
	// Cancellation frame should be queued to the agent.
	select {
	case f := <-sess.Send:
		if f.Type != protocol.TypeTaskCancel {
			t.Fatalf("expected cancel frame, got %s", f.Type)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancel frame not queued")
	}
	audits, err := st.ListAudit(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	var sawCreate, sawCancel bool
	for _, a := range audits {
		if a.Actor == "operator" && a.Action == "task.create" && a.Target == id {
			sawCreate = true
		}
		if a.Actor == "operator" && a.Action == "task.cancel" && a.Target == id {
			sawCancel = true
		}
	}
	if !sawCreate || !sawCancel {
		t.Fatalf("audit missing create/cancel: %+v", audits)
	}
}

func TestEnsureHostKey(t *testing.T) {
	dir, err := os.MkdirTemp(".", "hostkey-test-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "host_key")
	if err := EnsureHostKey(path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("host key is not PEM")
	}
	if _, err := ssh.ParsePrivateKey(data); err != nil {
		t.Fatalf("host key not parseable: %v", err)
	}
	// Second call must not overwrite existing key.
	if err := EnsureHostKey(path); err != nil {
		t.Fatal(err)
	}
	data2, _ := os.ReadFile(path)
	if string(data) != string(data2) {
		t.Fatal("EnsureHostKey overwrote existing key")
	}
}

func TestAdminUserAndTokenManagement(t *testing.T) {
	st, _, addr, keys, cleanup := setupAdmin(t)
	defer cleanup()
	ctx := context.Background()
	adminClient, err := dialAdmin(t, addr, "admin", keys["admin"].signer)
	if err != nil {
		t.Fatal(err)
	}
	defer adminClient.Close()
	out, err := runCmd(t, adminClient, "user create alice operator")
	if err != nil || !strings.Contains(out, "created user=alice role=operator password=") {
		t.Fatalf("user create: %q err=%v", out, err)
	}
	pwRE := regexp.MustCompile(`password=(\S+)`)
	m := pwRE.FindStringSubmatch(out)
	if len(m) != 2 {
		t.Fatalf("no generated password in output: %q", out)
	}
	alice, err := st.GetUserByUsername(ctx, "alice")
	if err != nil || alice.Role != "operator" {
		t.Fatalf("alice record: %+v err=%v", alice, err)
	}
	if ok, err := auth.VerifyPassword(m[1], alice.PasswordHash); err != nil || !ok {
		t.Fatalf("generated password does not verify: ok=%v err=%v", ok, err)
	}
	// reset password invalidates old one
	out, err = runCmd(t, adminClient, "user reset-password alice")
	if err != nil || !strings.Contains(out, "reset user=alice password=") {
		t.Fatalf("reset password: %q err=%v", out, err)
	}
	m2 := pwRE.FindStringSubmatch(out)
	if len(m2) != 2 || m2[1] == m[1] {
		t.Fatalf("new password not different: %q", out)
	}
	alice, _ = st.GetUserByUsername(ctx, "alice")
	if ok, _ := auth.VerifyPassword(m[1], alice.PasswordHash); ok {
		t.Fatal("old password still valid after reset")
	}
	if ok, _ := auth.VerifyPassword(m2[1], alice.PasswordHash); !ok {
		t.Fatal("new password does not verify")
	}
	// role change
	if out, err = runCmd(t, adminClient, "user role alice viewer"); err != nil || !strings.Contains(out, "role=viewer") {
		t.Fatalf("user role: %q err=%v", out, err)
	}
	alice, _ = st.GetUserByUsername(ctx, "alice")
	if alice.Role != "viewer" {
		t.Fatalf("alice role=%q", alice.Role)
	}
	// disable/enable
	if out, err = runCmd(t, adminClient, "user disable alice"); err != nil || !strings.Contains(out, "disabled user=alice") {
		t.Fatalf("user disable: %q err=%v", out, err)
	}
	alice, _ = st.GetUserByUsername(ctx, "alice")
	if !alice.Disabled {
		t.Fatal("alice not disabled")
	}
	if out, err = runCmd(t, adminClient, "user enable alice"); err != nil || !strings.Contains(out, "enabled user=alice") {
		t.Fatalf("user enable: %q err=%v", out, err)
	}
	// self disable refused, last admin protection
	if out, err = runCmd(t, adminClient, "user disable admin"); err == nil || !strings.Contains(out, "refusing") {
		t.Fatalf("self disable should refuse: %q err=%v", out, err)
	}
	if out, err = runCmd(t, adminClient, "user role admin viewer"); err == nil || !strings.Contains(out, "last enabled admin") {
		t.Fatalf("last admin demotion should fail: %q err=%v", out, err)
	}
	// remove alice
	if out, err = runCmd(t, adminClient, "user remove alice"); err != nil || !strings.Contains(out, "removed user=alice") {
		t.Fatalf("user remove: %q err=%v", out, err)
	}
	if _, err := st.GetUserByUsername(ctx, "alice"); err == nil {
		t.Fatal("alice still exists after removal")
	}
	// Token create/list/revoke
	out, err = runCmd(t, adminClient, "token create ci operator 24")
	if err != nil || !strings.Contains(out, "created token id=") {
		t.Fatalf("token create: %q err=%v", out, err)
	}
	tokRE := regexp.MustCompile(`token=(\S+)`)
	tm := tokRE.FindStringSubmatch(out)
	if len(tm) != 2 {
		t.Fatalf("no token in output: %q", out)
	}
	tok, err := st.GetAPITokenByHash(ctx, auth.HashToken(tm[1]))
	if err != nil || tok.Scopes != "operator" || tok.RevokedAt != 0 {
		t.Fatalf("token record: %+v err=%v", tok, err)
	}
	if out, err = runCmd(t, adminClient, "token list"); err != nil || !strings.Contains(out, "name=\"ci\"") {
		t.Fatalf("token list: %q err=%v", out, err)
	}
	if out, err = runCmd(t, adminClient, fmt.Sprintf("token revoke %d", tok.ID)); err != nil || !strings.Contains(out, "revoked token") {
		t.Fatalf("token revoke: %q err=%v", out, err)
	}
	tok, _ = st.GetAPITokenByHash(ctx, auth.HashToken(tm[1]))
	if tok.RevokedAt == 0 {
		t.Fatal("token not revoked")
	}
	// Operator role cannot manage users/tokens.
	opClient, err := dialAdmin(t, addr, "operator", keys["operator"].signer)
	if err != nil {
		t.Fatal(err)
	}
	defer opClient.Close()
	if out, err = runCmd(t, opClient, "user list"); err == nil || !strings.Contains(out, "permission denied") {
		t.Fatalf("operator user list should be denied: %q err=%v", out, err)
	}
	if out, err = runCmd(t, opClient, "token list"); err == nil || !strings.Contains(out, "permission denied") {
		t.Fatalf("operator token list should be denied: %q err=%v", out, err)
	}
	// Audit contains user/token actions.
	audits, _ := st.ListAudit(ctx, 100)
	var sawUserCreate, sawTokenCreate bool
	for _, a := range audits {
		if a.Action == "user.create" && a.Target == "alice" {
			sawUserCreate = true
		}
		if a.Action == "token.create" {
			sawTokenCreate = true
		}
	}
	if !sawUserCreate || !sawTokenCreate {
		t.Fatalf("audit missing user/token actions: %+v", audits)
	}
}
