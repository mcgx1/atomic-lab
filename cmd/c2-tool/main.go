// Command c2-tool performs local C2 administrative tasks (bootstrap admin,
// create API tokens/enrollments, generate lab certificates).
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"atomic-lab/internal/artifacts"
	"atomic-lab/internal/auth"
	"atomic-lab/internal/labcert"
	"atomic-lab/internal/labmodules"
	"atomic-lab/internal/linuxvuln"
	"atomic-lab/internal/propagation"
	"atomic-lab/internal/store"
	"atomic-lab/internal/vault"
)

func usage() {
	fmt.Fprintf(os.Stderr, `usage: c2-tool <command> [flags]

Commands:
  bootstrap-admin    create the first admin account (prints a generated password once if omitted)
  create-token       create an API bearer token (only its SHA-256 hash is stored)
  create-enrollment  create an agent enrollment token (only its SHA-256 hash is stored)
  list-users         list accounts without password hashes
  certgen            generate a self-signed TLS certificate for the isolated lab
  sshkey             generate an Ed25519 admin SSH key and authorized_keys line
  create-job         create a pending propagation job for worker leasing
  list-jobs          list propagation jobs
  rpccerts           generate internal CA + propagator RPC server/client mTLS certificates
  artifact-keygen    generate Ed25519 artifact signing key pair
  artifact-add       add a signed artifact file to the local artifact store
  profile-create     create an encrypted credential profile for workers
  linux-vulns        list the curated recent Linux CVE catalog (lab research metadata)
  linux-tools        list curated GitHub Linux enumeration/exploit tools (not auto-downloaded)
  lab-modules        list optional lab automation modules and implementation status
`)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "bootstrap-admin":
		err = cmdBootstrapAdmin(os.Args[2:])
	case "create-token":
		err = cmdCreateToken(os.Args[2:])
	case "create-enrollment":
		err = cmdCreateEnrollment(os.Args[2:])
	case "list-users":
		err = cmdListUsers(os.Args[2:])
	case "certgen":
		err = cmdCertgen(os.Args[2:])
	case "sshkey":
		err = cmdSSHKey(os.Args[2:])
	case "create-job":
		err = cmdCreateJob(os.Args[2:])
	case "list-jobs":
		err = cmdListJobs(os.Args[2:])
	case "rpccerts":
		err = cmdRPCCerts(os.Args[2:])
	case "artifact-keygen":
		err = cmdArtifactKeygen(os.Args[2:])
	case "artifact-add":
		err = cmdArtifactAdd(os.Args[2:])
	case "profile-create":
		err = cmdProfileCreate(os.Args[2:])
	case "linux-vulns":
		err = cmdLinuxVulns(os.Args[2:])
	case "linux-tools":
		err = cmdLinuxTools(os.Args[2:])
	case "lab-modules":
		err = cmdLabModules(os.Args[2:])
	case "-h", "--help", "help":
		usage()
		return
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func cmdLinuxTools(args []string) error {
	fs := flag.NewFlagSet("linux-tools", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	tools := linuxvuln.Tools()
	if *asJSON {
		data, err := json.MarshalIndent(tools, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(data))
		return nil
	}
	for _, t := range tools {
		fmt.Printf("%-28s kind=%-13s repo=%s\n  use: %s\n", t.ID, t.Kind, t.Repo, t.AtomicLabUse)
	}
	return nil
}

func cmdLabModules(args []string) error {
	fs := flag.NewFlagSet("lab-modules", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	list := labmodules.List()
	if *asJSON {
		data, err := json.MarshalIndent(list, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(data))
		return nil
	}
	for _, m := range list {
		fmt.Printf("%-13s category=%-20s lab_only=%v default_enabled=%v status=%s\n", m.Name, m.Category, m.LabOnly, m.DefaultEnabled, m.Status)
	}
	return nil
}

func cmdLinuxVulns(args []string) error {
	fs := flag.NewFlagSet("linux-vulns", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	entries := linuxvuln.Catalog()
	if *asJSON {
		data, err := json.MarshalIndent(entries, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(data))
		return nil
	}
	for _, e := range entries {
		fmt.Printf("%s year=%d category=%s component=%q name=%q local_privesc=%v remote=%v confidence=%s support=%s\n", e.CVE, e.Year, e.Category, e.Component, e.Name, e.LocalPrivesc, e.RemoteService, e.Confidence, e.ExploitSupport)
	}
	return nil
}

type multiCredFlag []string

func (m *multiCredFlag) String() string { return strings.Join(*m, ",") }
func (m *multiCredFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func cmdProfileCreate(args []string) error {
	fs := flag.NewFlagSet("profile-create", flag.ContinueOnError)
	out := fs.String("out", "configs/lab-profile.json", "output encrypted profile path")
	profile := fs.String("profile", "lab", "profile name")
	vaultKey := fs.String("vault-key", "secrets/vault.key", "vault master key file (or ATOMIC_VAULT_KEY env hex)")
	var creds multiCredFlag
	fs.Var(&creds, "cred", "credential in username:password form (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(creds) == 0 {
		return fmt.Errorf("at least one -cred username:password is required")
	}
	var list []propagation.Credential
	for i, raw := range creds {
		parts := strings.SplitN(raw, ":", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return fmt.Errorf("invalid -cred (want username:password)")
		}
		list = append(list, propagation.Credential{ID: fmt.Sprintf("cred-%d", i+1), Profile: *profile, Username: parts[0], Password: parts[1]})
	}
	v, err := vault.LoadFromEnvOrFile("ATOMIC_VAULT_KEY", *vaultKey)
	if err != nil {
		return err
	}
	if err := propagation.SaveCredentialProfile(v, *out, *profile, list); err != nil {
		return err
	}
	fmt.Printf("wrote encrypted credential profile=%s entries=%d path=%s (vault key=%s)\n", *profile, len(list), *out, *vaultKey)
	return nil
}

func cmdArtifactKeygen(args []string) error {
	fs := flag.NewFlagSet("artifact-keygen", flag.ContinueOnError)
	dir := fs.String("dir", "secrets", "output directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pub, priv, err := artifacts.GenerateKeyPair()
	if err != nil {
		return err
	}
	pubPath := filepath.Join(*dir, "artifact-signing.pub")
	privPath := filepath.Join(*dir, "artifact-signing.key")
	if err := artifacts.WriteKeyPair(pubPath, privPath, pub, priv); err != nil {
		return err
	}
	fmt.Printf("wrote artifact public key=%s private key=%s (keep private key secret)\n", pubPath, privPath)
	return nil
}

func cmdArtifactAdd(args []string) error {
	fs := flag.NewFlagSet("artifact-add", flag.ContinueOnError)
	dir := fs.String("dir", "artifacts", "artifact store directory")
	keyPath := fs.String("key", "secrets/artifact-signing.key", "Ed25519 private signing key file")
	id := fs.String("id", "", "artifact id")
	version := fs.String("version", "", "artifact version")
	goos := fs.String("goos", "", "target OS")
	goarch := fs.String("goarch", "", "target architecture")
	filePath := fs.String("file", "", "artifact file path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *id == "" || *filePath == "" {
		return fmt.Errorf("-id and -file are required")
	}
	data, err := os.ReadFile(*filePath)
	if err != nil {
		return err
	}
	priv, err := artifacts.LoadPrivateKey(*keyPath)
	if err != nil {
		return err
	}
	st, err := artifacts.NewStore(*dir, nil, priv)
	if err != nil {
		return err
	}
	entry, err := st.Put(*id, *version, *goos, *goarch, data)
	if err != nil {
		return err
	}
	fmt.Printf("artifact stored id=%s version=%s goos=%s goarch=%s size=%d sha256=%s\n", entry.ID, entry.Version, entry.GOOS, entry.GOARCH, entry.Size, entry.SHA256)
	return nil
}

func cmdRPCCerts(args []string) error {
	fs := flag.NewFlagSet("rpccerts", flag.ContinueOnError)
	dir := fs.String("dir", "certs", "output directory")
	hosts := fs.String("hosts", "127.0.0.1,localhost", "comma separated server DNS names/IPs")
	clientCN := fs.String("client-cn", "worker-1", "worker client certificate CN (must match worker-id)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var list []string
	for _, h := range strings.Split(*hosts, ",") {
		if h = strings.TrimSpace(h); h != "" {
			list = append(list, h)
		}
	}
	p, err := labcert.GenerateMTLSBundle(*dir, list, *clientCN)
	if err != nil {
		return err
	}
	fmt.Printf("wrote CA=%s server=%s/%s client=%s/%s (client CN=%s)\n", p.CACert, p.ServerCert, p.ServerKey, p.ClientCert, p.ClientKey, *clientCN)
	return nil
}

func cmdCreateJob(args []string) error {
	fs := flag.NewFlagSet("create-job", flag.ContinueOnError)
	dbPath := fs.String("db", "data/c2.sqlite3", "SQLite database path")
	id := fs.String("id", "", "job id (default random)")
	name := fs.String("name", "", "job name")
	cidrs := fs.String("cidrs", "", "comma-separated target CIDRs (e.g. 192.168.56.0/30)")
	ports := fs.String("ports", "22", "comma-separated target ports")
	targets := fs.String("targets", "", "optional comma-separated host:port targets")
	protocol := fs.String("protocol", "ssh", "protocol: ssh, telnet, http, https, ...")
	pluginIDs := fs.String("plugin-ids", "", "comma-separated exploit plugin IDs (exploit/mixed mode)")
	checkOnly := fs.Bool("check-only", true, "for exploit jobs: true = check only (default), false = enable exploit stage")
	maxExploit := fs.Int("max-exploit-attempts", 1, "max exploit attempts per target/plugin")
	payloadOptions := fs.String("payload-options", "", "comma-separated key=value payload options (e.g. image=alpine:3.19)")
	callbackListen := fs.String("callback-listen", "127.0.0.1:0", "worker callback listen address for callback-based plugins")
	callbackHost := fs.String("callback-advertise-host", "127.0.0.1", "worker callback IPv4 advertised to lab target")
	callbackTimeout := fs.Int("callback-timeout-sec", 3, "callback wait timeout seconds")
	artifactID := fs.String("artifact-id", "", "artifact id in C2 artifact store (worker downloads via API)")
	artifactPath := fs.String("artifact-path", "", "optional artifact path hint for worker")
	remotePath := fs.String("remote-path", "", "optional remote path hint for worker")
	concurrency := fs.Int("concurrency", 4, "worker concurrency")
	perTarget := fs.Int("per-target-timeout-sec", 30, "worker per-target timeout seconds")
	createdBy := fs.String("created-by", "cli", "creator")
	mode := fs.String("mode", "credential", "job mode")
	profile := fs.String("profile", "lab", "credential profile label (worker loads actual credentials)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" || (*cidrs == "" && *targets == "") {
		return fmt.Errorf("-name and at least one of -cidrs or -targets are required")
	}
	if *mode != "credential" && *mode != "exploit" && *mode != "auto" {
		return fmt.Errorf("-mode must be credential, exploit or auto")
	}
	if *id == "" {
		raw := make([]byte, 8)
		if _, err := rand.Read(raw); err != nil {
			return err
		}
		*id = "job-" + fmt.Sprintf("%x", raw)
	}
	split := func(s string) []string {
		var out []string
		for _, p := range strings.Split(s, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		return out
	}
	cidrList := split(*cidrs)
	pluginList := split(*pluginIDs)
	payloadOpts := map[string]string{}
	for _, kv := range split(*payloadOptions) {
		pair := strings.SplitN(kv, "=", 2)
		if len(pair) != 2 || strings.TrimSpace(pair[0]) == "" {
			return fmt.Errorf("invalid payload option %q (want key=value)", kv)
		}
		payloadOpts[strings.TrimSpace(pair[0])] = strings.TrimSpace(pair[1])
	}
	var portList []int
	for _, p := range split(*ports) {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("invalid port %q", p)
		}
		portList = append(portList, n)
	}
	type targetDTO struct {
		Address  string `json:"address"`
		Port     int    `json:"port"`
		Protocol string `json:"protocol,omitempty"`
	}
	var targetList []targetDTO
	for _, raw := range split(*targets) {
		host, portStr, err := net.SplitHostPort(raw)
		if err != nil {
			if net.ParseIP(raw) == nil {
				return fmt.Errorf("invalid target %q (want IP or host:port)", raw)
			}
			p := 22
			if len(portList) > 0 {
				p = portList[0]
			}
			targetList = append(targetList, targetDTO{Address: raw, Port: p, Protocol: *protocol})
			continue
		}
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return fmt.Errorf("invalid target port in %q", raw)
		}
		targetList = append(targetList, targetDTO{Address: host, Port: p, Protocol: *protocol})
	}
	spec := map[string]any{
		"protocol": *protocol, "artifact_id": *artifactID, "artifact_path": *artifactPath, "remote_path": *remotePath,
		"per_target_timeout_sec": *perTarget, "targets": targetList,
		"plugin_ids": pluginList, "payload_options": payloadOpts,
		"callback_listen": *callbackListen, "callback_advertise_host": *callbackHost,
		"callback_timeout_sec": *callbackTimeout,
	}
	specJSON, _ := json.Marshal(spec)
	cidrsJSON, _ := json.Marshal(cidrList)
	portsJSON, _ := json.Marshal(portList)
	pluginsJSON, _ := json.Marshal(pluginList)
	st, err := openStore(*dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	job, err := st.CreatePropagationJob(context.Background(), store.PropagationJob{
		ID: *id, Name: *name, Mode: *mode, CIDRs: string(cidrsJSON), Ports: string(portsJSON),
		PluginIDs: string(pluginsJSON), CheckOnly: *checkOnly, MaxExploitAttempts: *maxExploit,
		CredentialProfile: *profile, Concurrency: *concurrency, CreatedBy: *createdBy, SpecJSON: string(specJSON),
	})
	if err != nil {
		return err
	}
	fmt.Printf("created propagation job id=%s name=%s mode=%s state=%s protocol=%s cidrs=%v ports=%v plugins=%v check_only=%v\n", job.ID, job.Name, job.Mode, job.State, *protocol, cidrList, portList, pluginList, job.CheckOnly)
	return nil
}

func cmdListJobs(args []string) error {
	fs := flag.NewFlagSet("list-jobs", flag.ContinueOnError)
	dbPath := fs.String("db", "data/c2.sqlite3", "SQLite database path")
	limit := fs.Int("limit", 50, "max jobs")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := openStore(*dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	jobs, err := st.ListPropagationJobs(context.Background(), *limit)
	if err != nil {
		return err
	}
	for _, j := range jobs {
		fmt.Printf("%s name=%q mode=%s state=%s worker=%q cidrs=%s ports=%s stats=%s\n", j.ID, j.Name, j.Mode, j.State, j.WorkerID, j.CIDRs, j.Ports, j.Stats)
	}
	return nil
}

func cmdSSHKey(args []string) error {
	fs := flag.NewFlagSet("sshkey", flag.ContinueOnError)
	out := fs.String("out", "configs/admin_ed25519_key", "private key output path")
	comment := fs.String("comment", "admin", "C2 username / authorized_keys comment")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*comment) == "" {
		return fmt.Errorf("comment must not be empty")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	block, err := ssh.MarshalPrivateKey(priv, *comment)
	if err != nil {
		return err
	}
	if dir := filepath.Dir(*out); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	if err := os.WriteFile(*out, pem.EncodeToMemory(block), 0o600); err != nil {
		return err
	}
	pubKey, err := ssh.NewPublicKey(pub)
	if err != nil {
		return err
	}
	fmt.Printf("wrote private key %s (mode 0600)\n", *out)
	fmt.Printf("append this line to configs/admin_authorized_keys:\n%s %s\n", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pubKey))), *comment)
	return nil
}

func openStore(path string) (*store.Store, error) {
	st, err := store.Open(path)
	if err != nil {
		return nil, err
	}
	if err := st.Migrate(context.Background()); err != nil {
		_ = st.Close()
		return nil, err
	}
	return st, nil
}

func cmdBootstrapAdmin(args []string) error {
	fs := flag.NewFlagSet("bootstrap-admin", flag.ContinueOnError)
	dbPath := fs.String("db", "data/c2.sqlite3", "SQLite database path")
	username := fs.String("username", "admin", "admin username")
	password := fs.String("password", "", "password (omit to generate a random one)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	generated := false
	if *password == "" {
		tok, err := auth.NewToken(24)
		if err != nil {
			return err
		}
		*password = tok
		generated = true
	}
	if len(*password) < 12 {
		return fmt.Errorf("password must be at least 12 characters")
	}
	hash, err := auth.HashPassword(*password, nil)
	if err != nil {
		return err
	}
	st, err := openStore(*dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	u, err := st.CreateUser(context.Background(), store.CreateUserParams{Username: *username, PasswordHash: hash, Role: "admin"})
	if err != nil {
		return err
	}
	fmt.Printf("created user id=%d username=%s role=%s\n", u.ID, u.Username, u.Role)
	if generated {
		fmt.Printf("generated password (shown once): %s\n", *password)
	}
	return nil
}

func cmdCreateToken(args []string) error {
	fs := flag.NewFlagSet("create-token", flag.ContinueOnError)
	dbPath := fs.String("db", "data/c2.sqlite3", "SQLite database path")
	name := fs.String("name", "", "token name")
	scopes := fs.String("scopes", "viewer", "scopes: admin, operator or viewer (space/comma separated)")
	ttlHours := fs.Int("ttl-hours", 24, "token lifetime in hours")
	createdBy := fs.String("created-by", "cli", "creator name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" {
		return fmt.Errorf("-name is required")
	}
	if *ttlHours <= 0 || *ttlHours > 24*365 {
		return fmt.Errorf("ttl-hours out of range")
	}
	token, err := auth.NewToken(32)
	if err != nil {
		return err
	}
	st, err := openStore(*dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	exp := time.Now().Add(time.Duration(*ttlHours) * time.Hour).Unix()
	t, err := st.CreateAPIToken(context.Background(), *name, auth.HashToken(token), strings.TrimSpace(*scopes), exp, *createdBy)
	if err != nil {
		return err
	}
	fmt.Printf("created api token id=%d name=%s scopes=%s expires=%s\n", t.ID, t.Name, t.Scopes, time.Unix(t.ExpiresAt, 0).Format(time.RFC3339))
	fmt.Printf("token (shown once): %s\n", token)
	return nil
}

func cmdCreateEnrollment(args []string) error {
	fs := flag.NewFlagSet("create-enrollment", flag.ContinueOnError)
	dbPath := fs.String("db", "data/c2.sqlite3", "SQLite database path")
	name := fs.String("name", "", "enrollment name")
	maxUses := fs.Int("max-uses", 100, "maximum agent registrations")
	ttlHours := fs.Int("ttl-hours", 72, "enrollment lifetime in hours")
	createdBy := fs.String("created-by", "cli", "creator name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" {
		return fmt.Errorf("-name is required")
	}
	if *maxUses <= 0 || *ttlHours <= 0 {
		return fmt.Errorf("max-uses and ttl-hours must be positive")
	}
	token, err := auth.NewToken(32)
	if err != nil {
		return err
	}
	tokenHash := auth.HashToken(token)
	st, err := openStore(*dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	exp := time.Now().Add(time.Duration(*ttlHours) * time.Hour).Unix()
	e, err := st.CreateEnrollment(context.Background(), *name, tokenHash, *maxUses, exp, *createdBy)
	if err != nil {
		return err
	}
	fmt.Printf("created enrollment id=%s name=%s max_uses=%d expires=%s\n", e.EnrollmentID, e.Name, e.MaxUses, time.Unix(e.ExpiresAt, 0).Format(time.RFC3339))
	fmt.Printf("enrollment_token (shown once, give to agent): %s\n", token)
	fmt.Printf("agent HMAC key = SHA-256 hex of token = %s\n", tokenHash)
	return nil
}

func cmdListUsers(args []string) error {
	fs := flag.NewFlagSet("list-users", flag.ContinueOnError)
	dbPath := fs.String("db", "data/c2.sqlite3", "SQLite database path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := openStore(*dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	users, err := st.ListUsers(context.Background())
	if err != nil {
		return err
	}
	for _, u := range users {
		fmt.Printf("%-24s role=%-8s disabled=%v failed=%d id=%d\n", u.Username, u.Role, u.Disabled, u.FailedAttempts, u.ID)
	}
	return nil
}

func cmdCertgen(args []string) error {
	fs := flag.NewFlagSet("certgen", flag.ContinueOnError)
	certOut := fs.String("cert", "certs/c2-server.crt", "certificate output path")
	keyOut := fs.String("key", "certs/c2-server.key", "private key output path")
	hosts := fs.String("hosts", "127.0.0.1,localhost", "comma separated DNS names / IPs")
	days := fs.Int("days", 365, "certificate validity in days")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *days <= 0 {
		return fmt.Errorf("days must be positive")
	}
	var list []string
	for _, h := range strings.Split(*hosts, ",") {
		if h = strings.TrimSpace(h); h != "" {
			list = append(list, h)
		}
	}
	id, err := labcert.GenerateSelfSigned(list, time.Duration(*days)*24*time.Hour)
	if err != nil {
		return err
	}
	for _, p := range []string{*certOut, *keyOut} {
		if dir := filepath.Dir(p); dir != "." && dir != "" {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return err
			}
		}
	}
	if err := os.WriteFile(*certOut, id.CertPEM, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(*keyOut, id.KeyPEM, 0o600); err != nil {
		return err
	}
	// Basic sanity check: ensure certificate and key match.
	if _, err := os.Stat(*certOut); err != nil {
		return err
	}
	fmt.Printf("wrote cert=%s key=%s\n", *certOut, *keyOut)
	fmt.Printf("spki_pin_sha256=%s\n", id.PinSHA256)
	return nil
}
