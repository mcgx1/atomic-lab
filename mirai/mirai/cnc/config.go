package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
)

// Defaults for the lab-safe configuration. The CNC binds to loopback only
// unless the operator explicitly overrides the listen addresses.
const (
	defaultAdminListen    = "127.0.0.1:23"
	defaultAPIListen      = "127.0.0.1:101"
	defaultPromptFile     = "prompt.txt"
	defaultSchemaFile     = "schema.sql"
	defaultMaxBots        = 100000
	defaultMaxAdminConns  = 32
	defaultMaxAPIConns    = 128
	defaultMaxAttackDur   = 300
	defaultMaxConcurrent  = 4
	defaultDBMaxOpenConns = 16
	defaultDBMaxIdleConns = 4

	maxLineLen = 1024
)

// Config holds every runtime knob of the CNC. The database DSN is kept in an
// unexported field and is never printed by String/GoString, so accidental
// logging of a Config cannot leak the database password.
type Config struct {
	AdminListen string
	APIListen   string

	PromptFile string

	InitSchema bool
	SchemaFile string

	dbDSN                string
	DBTimeout            time.Duration
	DBMaxOpenConns       int
	DBMaxIdleConns       int
	DBConnMaxLifetime    time.Duration
	HandshakeTimeout     time.Duration
	LoginTimeout         time.Duration
	AdminIdleTimeout     time.Duration
	BotIdleTimeout       time.Duration
	WriteTimeout         time.Duration
	MaxBots              int
	MaxAdminConns        int
	MaxAPIConns          int
	MaxAttackDuration    uint32
	MaxConcurrentAttacks int
	MaxBotsPerAttack     int
}

type cliFlags struct {
	adminListen string
	apiListen   string
	promptFile  string
	schemaFile  string
	initSchema  bool

	dbDSN      string
	dbHost     string
	dbPort     string
	dbUser     string
	dbPassword string
	dbName     string

	maxAttackDuration    string
	maxConcurrentAttacks string
	maxBotsPerAttack     string
	maxBots              string
	maxAdminConns        string
	maxAPIConns          string
}

func newFlagSet(raw *cliFlags) *flag.FlagSet {
	fs := flag.NewFlagSet("mirai-cnc", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&raw.adminListen, "admin-listen", "", "admin (telnet) listen address (env MIRAI_ADMIN_LISTEN, default "+defaultAdminListen+")")
	fs.StringVar(&raw.apiListen, "api-listen", "", "API listen address (env MIRAI_API_LISTEN, default "+defaultAPIListen+")")
	fs.StringVar(&raw.promptFile, "prompt-file", "", "admin banner file (env MIRAI_PROMPT_FILE, default "+defaultPromptFile+")")
	fs.StringVar(&raw.dbDSN, "db-dsn", "", "Go MySQL DSN, e.g. user:pass@tcp(127.0.0.1:3306)/mirai (env MIRAI_DB_DSN)")
	fs.StringVar(&raw.dbHost, "db-host", "", "MySQL host when no DSN is given (env MIRAI_DB_HOST, default 127.0.0.1)")
	fs.StringVar(&raw.dbPort, "db-port", "", "MySQL port when no DSN is given (env MIRAI_DB_PORT, default 3306)")
	fs.StringVar(&raw.dbUser, "db-user", "", "MySQL user (env MIRAI_DB_USER, required without DSN)")
	fs.StringVar(&raw.dbPassword, "db-password", "", "MySQL password (env MIRAI_DB_PASSWORD preferred; visible in process list)")
	fs.StringVar(&raw.dbName, "db-name", "", "MySQL database name (env MIRAI_DB_NAME, required without DSN)")
	fs.BoolVar(&raw.initSchema, "init-schema", false, "apply the schema file and exit")
	fs.StringVar(&raw.schemaFile, "schema-file", "", "schema file for -init-schema (default "+defaultSchemaFile+")")
	fs.StringVar(&raw.maxAttackDuration, "max-attack-duration", "", "maximum attack duration in seconds (env MIRAI_MAX_ATTACK_DURATION, default 300)")
	fs.StringVar(&raw.maxConcurrentAttacks, "max-concurrent-attacks", "", "maximum concurrent attacks (env MIRAI_MAX_CONCURRENT_ATTACKS, default 4)")
	fs.StringVar(&raw.maxBotsPerAttack, "max-bots-per-attack", "", "maximum bots per explicit attack count (env MIRAI_MAX_BOTS_PER_ATTACK, default MIRAI_MAX_BOTS)")
	fs.StringVar(&raw.maxBots, "max-bots", "", "maximum connected bots (env MIRAI_MAX_BOTS, default 100000)")
	fs.StringVar(&raw.maxAdminConns, "max-admin-conns", "", "maximum concurrent admin sessions (env MIRAI_MAX_ADMIN_CONNS, default 32)")
	fs.StringVar(&raw.maxAPIConns, "max-api-conns", "", "maximum concurrent API sessions (env MIRAI_MAX_API_CONNS, default 128)")
	return fs
}

// LoadConfig builds the runtime configuration from CLI flags and environment
// variables. Flags take precedence over environment variables. Database
// credentials have no built-in defaults: either MIRAI_DB_DSN (or -db-dsn) is
// set, or MIRAI_DB_USER, MIRAI_DB_PASSWORD and MIRAI_DB_NAME must be provided.
func LoadConfig(args []string, getenv func(string) string) (*Config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	raw := &cliFlags{}
	fs := newFlagSet(raw)
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
	}
	set := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })

	str := func(flagName, envName, def string) string {
		if set[flagName] {
			return rawValue(raw, flagName)
		}
		if v := strings.TrimSpace(getenv(envName)); v != "" {
			return v
		}
		return def
	}
	secret := func(flagName, envName string) string {
		if set[flagName] {
			return rawValue(raw, flagName)
		}
		return getenv(envName)
	}
	explicit := func(flagName, envName string) bool {
		return set[flagName] || strings.TrimSpace(getenv(envName)) != ""
	}

	cfg := &Config{
		AdminListen: str("admin-listen", "MIRAI_ADMIN_LISTEN", defaultAdminListen),
		APIListen:   str("api-listen", "MIRAI_API_LISTEN", defaultAPIListen),
		PromptFile:  str("prompt-file", "MIRAI_PROMPT_FILE", defaultPromptFile),
		SchemaFile:  str("schema-file", "MIRAI_SCHEMA_FILE", defaultSchemaFile),
		InitSchema:  raw.initSchema,
	}
	if err := validateListenAddress("admin listen address", cfg.AdminListen); err != nil {
		return nil, err
	}
	if err := validateListenAddress("API listen address", cfg.APIListen); err != nil {
		return nil, err
	}

	// Database configuration: DSN wins over the individual components.
	dsn := ""
	if set["db-dsn"] {
		dsn = raw.dbDSN
	} else if v := strings.TrimSpace(getenv("MIRAI_DB_DSN")); v != "" {
		dsn = v
	}
	if dsn != "" {
		if err := validateMySQLDSN(dsn); err != nil {
			return nil, err
		}
		cfg.dbDSN = dsn
	} else {
		host := str("db-host", "MIRAI_DB_HOST", "127.0.0.1")
		portStr := str("db-port", "MIRAI_DB_PORT", "3306")
		user := str("db-user", "MIRAI_DB_USER", "")
		password := secret("db-password", "MIRAI_DB_PASSWORD")
		name := str("db-name", "MIRAI_DB_NAME", "")
		var missing []string
		if user == "" {
			missing = append(missing, "MIRAI_DB_USER")
		}
		if password == "" {
			missing = append(missing, "MIRAI_DB_PASSWORD")
		}
		if name == "" {
			missing = append(missing, "MIRAI_DB_NAME")
		}
		if len(missing) > 0 {
			return nil, fmt.Errorf("database configuration is missing: set MIRAI_DB_DSN, or set %s (no insecure defaults are used)", strings.Join(missing, ", "))
		}
		port, err := parseIntRange("database port (MIRAI_DB_PORT/-db-port)", portStr, 1, 65535)
		if err != nil {
			return nil, err
		}
		built, err := buildMySQLDSN(host, port, user, password, name)
		if err != nil {
			return nil, err
		}
		cfg.dbDSN = built
	}

	parseDur := func(envName string, def time.Duration, min, max time.Duration) (time.Duration, error) {
		v := strings.TrimSpace(getenv(envName))
		if v == "" {
			return def, nil
		}
		d, err := time.ParseDuration(v)
		if err != nil || d < min || d > max {
			return 0, fmt.Errorf("%s must be a duration between %s and %s", envName, min, max)
		}
		return d, nil
	}
	var err error
	if cfg.DBTimeout, err = parseDur("MIRAI_DB_TIMEOUT", 5*time.Second, time.Second, time.Minute); err != nil {
		return nil, err
	}
	if cfg.DBConnMaxLifetime, err = parseDur("MIRAI_DB_CONN_MAX_LIFETIME", 5*time.Minute, time.Minute, 24*time.Hour); err != nil {
		return nil, err
	}
	if cfg.HandshakeTimeout, err = parseDur("MIRAI_HANDSHAKE_TIMEOUT", 10*time.Second, time.Second, time.Minute); err != nil {
		return nil, err
	}
	if cfg.LoginTimeout, err = parseDur("MIRAI_LOGIN_TIMEOUT", 60*time.Second, 5*time.Second, 10*time.Minute); err != nil {
		return nil, err
	}
	if cfg.AdminIdleTimeout, err = parseDur("MIRAI_ADMIN_IDLE_TIMEOUT", 120*time.Second, 10*time.Second, 24*time.Hour); err != nil {
		return nil, err
	}
	if cfg.BotIdleTimeout, err = parseDur("MIRAI_BOT_IDLE_TIMEOUT", 180*time.Second, 10*time.Second, 24*time.Hour); err != nil {
		return nil, err
	}
	if cfg.WriteTimeout, err = parseDur("MIRAI_WRITE_TIMEOUT", 10*time.Second, time.Second, 5*time.Minute); err != nil {
		return nil, err
	}

	intOpt := func(flagName, envName, def string, min, max int) (int, error) {
		v := def
		if explicit(flagName, envName) {
			v = str(flagName, envName, def)
		}
		return parseIntRange(flagName+" / "+envName, v, min, max)
	}
	if cfg.MaxBots, err = intOpt("max-bots", "MIRAI_MAX_BOTS", strconv.Itoa(defaultMaxBots), 1, 1000000); err != nil {
		return nil, err
	}
	if cfg.MaxAdminConns, err = intOpt("max-admin-conns", "MIRAI_MAX_ADMIN_CONNS", strconv.Itoa(defaultMaxAdminConns), 1, 4096); err != nil {
		return nil, err
	}
	if cfg.MaxAPIConns, err = intOpt("max-api-conns", "MIRAI_MAX_API_CONNS", strconv.Itoa(defaultMaxAPIConns), 1, 4096); err != nil {
		return nil, err
	}
	if cfg.DBMaxOpenConns, err = parseIntRange("MIRAI_DB_MAX_OPEN_CONNS", envOr(getenv, "MIRAI_DB_MAX_OPEN_CONNS", strconv.Itoa(defaultDBMaxOpenConns)), 1, 1024); err != nil {
		return nil, err
	}
	if cfg.DBMaxIdleConns, err = parseIntRange("MIRAI_DB_MAX_IDLE_CONNS", envOr(getenv, "MIRAI_DB_MAX_IDLE_CONNS", strconv.Itoa(defaultDBMaxIdleConns)), 0, 1024); err != nil {
		return nil, err
	}
	if cfg.DBMaxIdleConns > cfg.DBMaxOpenConns {
		return nil, errors.New("MIRAI_DB_MAX_IDLE_CONNS must not exceed MIRAI_DB_MAX_OPEN_CONNS")
	}
	maxDur, err := parseIntRange("MIRAI_MAX_ATTACK_DURATION/-max-attack-duration", str("max-attack-duration", "MIRAI_MAX_ATTACK_DURATION", strconv.Itoa(defaultMaxAttackDur)), 1, 3600)
	if err != nil {
		return nil, err
	}
	cfg.MaxAttackDuration = uint32(maxDur)
	if cfg.MaxConcurrentAttacks, err = intOpt("max-concurrent-attacks", "MIRAI_MAX_CONCURRENT_ATTACKS", strconv.Itoa(defaultMaxConcurrent), 1, 10000); err != nil {
		return nil, err
	}
	maxBotsPerAttackDef := strconv.Itoa(cfg.MaxBots)
	if cfg.MaxBotsPerAttack, err = intOpt("max-bots-per-attack", "MIRAI_MAX_BOTS_PER_ATTACK", maxBotsPerAttackDef, 1, cfg.MaxBots); err != nil {
		return nil, err
	}
	return cfg, nil
}

func rawValue(raw *cliFlags, name string) string {
	switch name {
	case "admin-listen":
		return strings.TrimSpace(raw.adminListen)
	case "api-listen":
		return strings.TrimSpace(raw.apiListen)
	case "prompt-file":
		return strings.TrimSpace(raw.promptFile)
	case "schema-file":
		return strings.TrimSpace(raw.schemaFile)
	case "db-dsn":
		return strings.TrimSpace(raw.dbDSN)
	case "db-host":
		return strings.TrimSpace(raw.dbHost)
	case "db-port":
		return strings.TrimSpace(raw.dbPort)
	case "db-user":
		return strings.TrimSpace(raw.dbUser)
	case "db-password":
		return raw.dbPassword
	case "db-name":
		return strings.TrimSpace(raw.dbName)
	case "max-attack-duration":
		return strings.TrimSpace(raw.maxAttackDuration)
	case "max-concurrent-attacks":
		return strings.TrimSpace(raw.maxConcurrentAttacks)
	case "max-bots-per-attack":
		return strings.TrimSpace(raw.maxBotsPerAttack)
	case "max-bots":
		return strings.TrimSpace(raw.maxBots)
	case "max-admin-conns":
		return strings.TrimSpace(raw.maxAdminConns)
	case "max-api-conns":
		return strings.TrimSpace(raw.maxAPIConns)
	}
	return ""
}

func envOr(getenv func(string) string, name, def string) string {
	if v := strings.TrimSpace(getenv(name)); v != "" {
		return v
	}
	return def
}

func parseIntRange(name, value string, min, max int) (int, error) {
	v, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer", name)
	}
	if v < min || v > max {
		return 0, fmt.Errorf("%s must be between %d and %d", name, min, max)
	}
	return v, nil
}

func validateListenAddress(name, addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%s must be in host:port form: %v", name, err)
	}
	_ = host
	if portStr == "" {
		return fmt.Errorf("%s has no port", name)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("%s has an invalid port", name)
	}
	return nil
}

// buildMySQLDSN assembles a Go MySQL DSN from the individual components. The
// resulting string contains the password and must never be logged.
func buildMySQLDSN(host string, port int, user, password, name string) (string, error) {
	if strings.TrimSpace(host) == "" {
		return "", errors.New("database host must not be empty")
	}
	if user == "" || name == "" {
		return "", errors.New("database user and name are required")
	}
	c := mysql.NewConfig()
	c.User = user
	c.Passwd = password
	c.Net = "tcp"
	c.Addr = net.JoinHostPort(host, strconv.Itoa(port))
	c.DBName = name
	c.Timeout = 5 * time.Second
	c.ReadTimeout = 10 * time.Second
	c.WriteTimeout = 10 * time.Second
	c.ParseTime = false
	c.MultiStatements = false
	return c.FormatDSN(), nil
}

// validateMySQLDSN parses a caller supplied DSN and verifies that it names a
// database. Error messages never echo the DSN itself.
func validateMySQLDSN(dsn string) error {
	c, err := mysql.ParseDSN(dsn)
	if err != nil {
		return fmt.Errorf("invalid MySQL DSN: %v", err)
	}
	if c.DBName == "" {
		return errors.New("invalid MySQL DSN: a database name is required")
	}
	if c.Addr == "" {
		return errors.New("invalid MySQL DSN: a server address is required")
	}
	return nil
}

// String returns a redacted summary. The DSN and password are never included.
func (c *Config) String() string {
	addr, dbName, dbUser := "", "", ""
	if parsed, err := mysql.ParseDSN(c.dbDSN); err == nil {
		addr, dbName, dbUser = parsed.Addr, parsed.DBName, parsed.User
	}
	return fmt.Sprintf("Config{admin_listen=%s api_listen=%s prompt_file=%s db_addr=%s db_name=%s db_user=%s db_dsn=<redacted> db_pool=%d/%d max_bots=%d max_admin_conns=%d max_api_conns=%d max_attack_duration=%ds max_concurrent_attacks=%d max_bots_per_attack=%d}",
		c.AdminListen, c.APIListen, c.PromptFile, addr, dbName, dbUser, c.DBMaxOpenConns, c.DBMaxIdleConns,
		c.MaxBots, c.MaxAdminConns, c.MaxAPIConns, c.MaxAttackDuration, c.MaxConcurrentAttacks, c.MaxBotsPerAttack)
}

// GoString is implemented so %#v cannot leak the DSN either.
func (c *Config) GoString() string {
	return c.String()
}

func (c *Config) AttackLimits() AttackLimits {
	return AttackLimits{
		MaxDuration:     c.MaxAttackDuration,
		MaxBots:         c.MaxBotsPerAttack,
		MaxTargets:      255,
		MaxCommandBytes: maxLineLen,
		MaxFlagValueLen: 255,
	}
}

// Usage renders the flag and environment reference printed for -h/-help.
func Usage() string {
	var b strings.Builder
	b.WriteString("Usage: mirai-cnc [flags]\n\nFlags:\n")
	raw := &cliFlags{}
	fs := newFlagSet(raw)
	fs.SetOutput(&b)
	fs.PrintDefaults()
	b.WriteString("\nEnvironment variables:\n")
	b.WriteString("  MIRAI_DB_DSN                 Go MySQL DSN (preferred; overrides the MIRAI_DB_* components)\n")
	b.WriteString("  MIRAI_DB_HOST/PORT/USER/PASSWORD/NAME  DB components (host/port default 127.0.0.1:3306; user/password/name required)\n")
	b.WriteString("  MIRAI_DB_MAX_OPEN_CONNS      connection pool size (default 16)\n")
	b.WriteString("  MIRAI_DB_MAX_IDLE_CONNS      idle connections (default 4)\n")
	b.WriteString("  MIRAI_DB_CONN_MAX_LIFETIME   connection lifetime (default 5m)\n")
	b.WriteString("  MIRAI_DB_TIMEOUT             per-request DB timeout (default 5s)\n")
	b.WriteString("  MIRAI_HANDSHAKE_TIMEOUT      bot/admin classification timeout (default 10s)\n")
	b.WriteString("  MIRAI_LOGIN_TIMEOUT          admin/API login line timeout (default 60s)\n")
	b.WriteString("  MIRAI_ADMIN_IDLE_TIMEOUT     admin idle timeout (default 120s)\n")
	b.WriteString("  MIRAI_BOT_IDLE_TIMEOUT       bot keepalive timeout (default 180s)\n")
	b.WriteString("  MIRAI_WRITE_TIMEOUT          per-write deadline (default 10s)\n")
	b.WriteString("  MIRAI_PROMPT_FILE            admin banner file (default prompt.txt)\n")
	b.WriteString("  MIRAI_SCHEMA_FILE            schema file for -init-schema (default schema.sql)\n")
	return b.String()
}
