package main

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/go-sql-driver/mysql"
)

func newMockDB(t *testing.T) (*Database, sqlmock.Sqlmock) {
	t.Helper()
	db, mock, err := sqlmock.New(sqlmock.QueryMatcherOption(sqlmock.QueryMatcherEqual))
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	t.Cleanup(func() {
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("unmet SQL expectations: %v", err)
		}
		_ = db.Close()
	})
	return newDatabase(db), mock
}

func TestTryLoginHashedPassword(t *testing.T) {
	db, mock := newMockDB(t)
	mock.ExpectQuery(sqlSelectLoginUser).WithArgs("alice").
		WillReturnRows(sqlmock.NewRows([]string{"username", "max_bots", "admin", "password"}).
			AddRow("alice", 10, 0, hashPassword("secret")))

	ok, info, err := db.TryLogin(context.Background(), "alice", "secret")
	if err != nil || !ok {
		t.Fatalf("TryLogin = %v, %v", ok, err)
	}
	if info.username != "alice" || info.maxBots != 10 || info.admin != 0 {
		t.Errorf("info = %+v", info)
	}
}

func TestTryLoginWrongPasswordStoresNothing(t *testing.T) {
	db, mock := newMockDB(t)
	mock.ExpectQuery(sqlSelectLoginUser).WithArgs("alice").
		WillReturnRows(sqlmock.NewRows([]string{"username", "max_bots", "admin", "password"}).
			AddRow("alice", 10, 0, hashPassword("secret")))
	ok, _, err := db.TryLogin(context.Background(), "alice", "wrong")
	if err != nil || ok {
		t.Fatalf("TryLogin = %v, %v; want false, nil", ok, err)
	}

	mock.ExpectQuery(sqlSelectLoginUser).WithArgs("alice").
		WillReturnRows(sqlmock.NewRows([]string{"username", "max_bots", "admin", "password"}).
			AddRow("alice", 10, 0, nil))
	ok, _, err = db.TryLogin(context.Background(), "alice", "secret")
	if err != nil || ok {
		t.Fatalf("TryLogin with NULL password = %v, %v; want false, nil", ok, err)
	}
}

func TestTryLoginLegacyPlaintextUpgradesToSHA256(t *testing.T) {
	db, mock := newMockDB(t)
	mock.ExpectQuery(sqlSelectLoginUser).WithArgs("bob").
		WillReturnRows(sqlmock.NewRows([]string{"username", "max_bots", "admin", "password"}).
			AddRow("bob", -1, 1, "legacy-pw"))
	mock.ExpectExec(sqlUpdatePasswordCAS).
		WithArgs(hashPassword("legacy-pw"), "bob", "legacy-pw").
		WillReturnResult(sqlmock.NewResult(0, 1))

	ok, info, err := db.TryLogin(context.Background(), "bob", "legacy-pw")
	if err != nil || !ok {
		t.Fatalf("legacy TryLogin = %v, %v", ok, err)
	}
	if info.admin != 1 || info.maxBots != -1 {
		t.Errorf("info = %+v", info)
	}
}

func TestTryLoginUnknownUserAndDatabaseError(t *testing.T) {
	db, mock := newMockDB(t)
	mock.ExpectQuery(sqlSelectLoginUser).WithArgs("nobody").WillReturnError(sql.ErrNoRows)
	ok, _, err := db.TryLogin(context.Background(), "nobody", "pw")
	if err != nil || ok {
		t.Fatalf("unknown user = %v, %v; want false, nil", ok, err)
	}

	mock.ExpectQuery(sqlSelectLoginUser).WithArgs("alice").WillReturnError(errors.New("connection refused"))
	ok, _, err = db.TryLogin(context.Background(), "alice", "pw")
	if ok || err == nil {
		t.Fatalf("database error = %v, %v; want false, non-nil", ok, err)
	}
}

func TestCreateUserHashesPasswordAndDetectsDuplicate(t *testing.T) {
	db, mock := newMockDB(t)
	mock.ExpectExec(sqlInsertUser).
		WithArgs("carol", hashPassword("pw123456"), int64(5), int64(60), int64(30)).
		WillReturnResult(sqlmock.NewResult(4, 1))
	ok, err := db.CreateUser(context.Background(), "carol", "pw123456", 5, 30, 60)
	if err != nil || !ok {
		t.Fatalf("CreateUser = %v, %v", ok, err)
	}

	mock.ExpectExec(sqlInsertUser).
		WithArgs("carol", hashPassword("pw123456"), int64(5), int64(60), int64(30)).
		WillReturnError(&mysql.MySQLError{Number: 1062, Message: "Duplicate entry"})
	ok, err = db.CreateUser(context.Background(), "carol", "pw123456", 5, 30, 60)
	if err != nil || ok {
		t.Fatalf("duplicate CreateUser = %v, %v; want false, nil", ok, err)
	}

	mock.ExpectExec(sqlInsertUser).
		WithArgs("dave", hashPassword("pw"), int64(-1), int64(0), int64(0)).
		WillReturnError(errors.New("disk full"))
	if ok, err := db.CreateUser(context.Background(), "dave", "pw", -1, 0, 0); ok || err == nil {
		t.Fatalf("database error CreateUser = %v, %v; want false, non-nil", ok, err)
	}

	mock.ExpectExec(sqlInsertUser).
		WithArgs("erin", hashPassword("pw"), int64(1), int64(0), int64(0)).
		WillReturnResult(sqlmock.NewResult(0, 0))
	if ok, err := db.CreateUser(context.Background(), "erin", "pw", 1, 0, 0); ok || err == nil {
		t.Fatalf("zero-rows CreateUser = %v, %v; want false, non-nil", ok, err)
	}
}

func TestVerifyPasswordLegacyAndHashed(t *testing.T) {
	ok, upgrade := verifyPassword(hashPassword("pw"), "pw")
	if !ok || upgrade {
		t.Errorf("hashed verify = %v, %v; want true, false", ok, upgrade)
	}
	if ok, _ := verifyPassword(hashPassword("pw"), "nope"); ok {
		t.Error("hashed wrong password accepted")
	}
	ok, upgrade = verifyPassword("plain", "plain")
	if !ok || !upgrade {
		t.Errorf("legacy verify = %v, %v; want true, true", ok, upgrade)
	}
	if ok, _ := verifyPassword("", ""); ok {
		t.Error("empty legacy password accepted")
	}
	if ok, _ := verifyPassword("plain", "other"); ok {
		t.Error("legacy wrong password accepted")
	}
}

func TestContainsWhitelistedTargetsUsesPrefixMath(t *testing.T) {
	db, mock := newMockDB(t)
	rows := sqlmock.NewRows([]string{"prefix", "netmask"}).
		AddRow("invalid", 8).
		AddRow("::1", 128).
		AddRow("10.0.0.0", 33).
		AddRow("10.0.0.0", 8).
		AddRow("192.168.1.5", 32)
	mock.ExpectQuery(sqlSelectWhitelist).WillReturnRows(rows)

	attack := &Attack{Targets: map[uint32]uint8{0x0a010203: 32}} // 10.1.2.3/32
	blocked, err := db.ContainsWhitelistedTargets(context.Background(), attack)
	if err != nil || !blocked {
		t.Fatalf("ContainsWhitelistedTargets = %v, %v; want true, nil", blocked, err)
	}

	rows2 := sqlmock.NewRows([]string{"prefix", "netmask"}).AddRow("192.168.1.5", 32)
	mock.ExpectQuery(sqlSelectWhitelist).WillReturnRows(rows2)
	attack2 := &Attack{Targets: map[uint32]uint8{0xc0a80100: 24}} // 192.168.1.0/24 overlaps 192.168.1.5/32
	blocked, err = db.ContainsWhitelistedTargets(context.Background(), attack2)
	if err != nil || !blocked {
		t.Fatalf("more specific attack target = %v, %v; want true, nil", blocked, err)
	}

	rows3 := sqlmock.NewRows([]string{"prefix", "netmask"}).AddRow("192.168.2.0", 24)
	mock.ExpectQuery(sqlSelectWhitelist).WillReturnRows(rows3)
	attack3 := &Attack{Targets: map[uint32]uint8{0x0a010203: 32}}
	blocked, err = db.ContainsWhitelistedTargets(context.Background(), attack3)
	if err != nil || blocked {
		t.Fatalf("disjoint target = %v, %v; want false, nil", blocked, err)
	}
}

func TestContainsWhitelistedTargetsPropagatesErrors(t *testing.T) {
	db, mock := newMockDB(t)
	mock.ExpectQuery(sqlSelectWhitelist).WillReturnError(errors.New("db down"))
	blocked, err := db.ContainsWhitelistedTargets(context.Background(), &Attack{Targets: map[uint32]uint8{0x7f000001: 32}})
	if err == nil {
		t.Fatal("query error was swallowed")
	}
	if blocked {
		t.Fatal("blocked should be false on error (caller must deny on error)")
	}

	rowErr := errors.New("row failure")
	mock.ExpectQuery(sqlSelectWhitelist).WillReturnRows(
		sqlmock.NewRows([]string{"prefix", "netmask"}).AddRow("192.168.9.9", 32).RowError(0, rowErr))
	_, err = db.ContainsWhitelistedTargets(context.Background(), &Attack{Targets: map[uint32]uint8{0x7f000001: 32}})
	if err == nil {
		t.Fatal("rows error was swallowed")
	}
}

func TestCanLaunchAttackSuccess(t *testing.T) {
	db, mock := newMockDB(t)
	mock.ExpectBegin()
	mock.ExpectQuery(sqlSelectUserLimits).WithArgs("alice").
		WillReturnRows(sqlmock.NewRows([]string{"id", "duration_limit", "cooldown"}).AddRow(7, 0, 0))
	mock.ExpectQuery(sqlSelectRecentHistory).WithArgs(int64(7), int64(0)).
		WillReturnRows(sqlmock.NewRows([]string{"time_sent", "duration"}))
	mock.ExpectExec(sqlInsertHistory).
		WithArgs(int64(7), int64(30), "udp 127.0.0.1 30", int64(10)).
		WillReturnResult(sqlmock.NewResult(1, 1))
	mock.ExpectCommit()

	ok, err := db.CanLaunchAttack(context.Background(), "alice", 30, "udp 127.0.0.1 30", 10, 0)
	if err != nil || !ok {
		t.Fatalf("CanLaunchAttack = %v, %v; want true, nil", ok, err)
	}
}

func TestCanLaunchAttackDurationLimit(t *testing.T) {
	db, mock := newMockDB(t)
	mock.ExpectBegin()
	mock.ExpectQuery(sqlSelectUserLimits).WithArgs("alice").
		WillReturnRows(sqlmock.NewRows([]string{"id", "duration_limit", "cooldown"}).AddRow(7, 60, 0))
	mock.ExpectRollback()
	ok, err := db.CanLaunchAttack(context.Background(), "alice", 61, "udp 127.0.0.1 61", 10, 0)
	if ok || err == nil || !strings.Contains(err.Error(), "longer than 60 seconds") {
		t.Fatalf("duration limit = %v, %v", ok, err)
	}
}

func TestCanLaunchAttackCooldown(t *testing.T) {
	db, mock := newMockDB(t)
	now := time.Now().Unix()
	mock.ExpectBegin()
	mock.ExpectQuery(sqlSelectUserLimits).WithArgs("alice").
		WillReturnRows(sqlmock.NewRows([]string{"id", "duration_limit", "cooldown"}).AddRow(7, 0, 10))
	mock.ExpectQuery(sqlSelectRecentHistory).WithArgs(int64(7), int64(10)).
		WillReturnRows(sqlmock.NewRows([]string{"time_sent", "duration"}).AddRow(now-5, 30))
	mock.ExpectRollback()

	ok, err := db.CanLaunchAttack(context.Background(), "alice", 30, "udp 127.0.0.1 30", 10, 0)
	if ok || err == nil || !strings.Contains(err.Error(), "Please wait") {
		t.Fatalf("cooldown = %v, %v", ok, err)
	}
}

func TestCanLaunchAttackConcurrentSkipsHistoryCheck(t *testing.T) {
	db, mock := newMockDB(t)
	mock.ExpectBegin()
	mock.ExpectQuery(sqlSelectUserLimits).WithArgs("alice").
		WillReturnRows(sqlmock.NewRows([]string{"id", "duration_limit", "cooldown"}).AddRow(7, 0, 300))
	// allowConcurrent=1 must not query history even though cooldown is set.
	mock.ExpectExec(sqlInsertHistory).
		WithArgs(int64(7), int64(5), "udp 127.0.0.1 5", int64(-1)).
		WillReturnResult(sqlmock.NewResult(1, 1))
	mock.ExpectCommit()
	ok, err := db.CanLaunchAttack(context.Background(), "alice", 5, "udp 127.0.0.1 5", -1, 1)
	if err != nil || !ok {
		t.Fatalf("concurrent launch = %v, %v", ok, err)
	}
}

func TestCanLaunchAttackMissingUserAndRollbackOnError(t *testing.T) {
	db, mock := newMockDB(t)
	mock.ExpectBegin()
	mock.ExpectQuery(sqlSelectUserLimits).WithArgs("ghost").WillReturnError(sql.ErrNoRows)
	mock.ExpectRollback()
	ok, err := db.CanLaunchAttack(context.Background(), "ghost", 5, "udp 127.0.0.1 5", 1, 0)
	if ok || !errors.Is(err, errAccountTerminated) {
		t.Fatalf("missing user = %v, %v", ok, err)
	}

	mock.ExpectBegin()
	mock.ExpectQuery(sqlSelectUserLimits).WithArgs("alice").
		WillReturnRows(sqlmock.NewRows([]string{"id", "duration_limit", "cooldown"}).AddRow(7, 0, 0))
	mock.ExpectQuery(sqlSelectRecentHistory).WithArgs(int64(7), int64(0)).
		WillReturnRows(sqlmock.NewRows([]string{"time_sent", "duration"}))
	mock.ExpectExec(sqlInsertHistory).WillReturnError(errors.New("insert failed"))
	mock.ExpectRollback()
	ok, err = db.CanLaunchAttack(context.Background(), "alice", 5, "udp 127.0.0.1 5", 1, 0)
	if ok || err == nil {
		t.Fatalf("insert error = %v, %v", ok, err)
	}
}

func TestCheckApiCode(t *testing.T) {
	db, mock := newMockDB(t)
	mock.ExpectQuery(sqlSelectAPIKey).WithArgs("key-1").
		WillReturnRows(sqlmock.NewRows([]string{"username", "max_bots", "admin"}).AddRow("alice", 20, 1))
	ok, info, err := db.CheckApiCode(context.Background(), "key-1")
	if err != nil || !ok || info.username != "alice" || info.maxBots != 20 || info.admin != 1 {
		t.Fatalf("CheckApiCode valid = %v, %+v, %v", ok, info, err)
	}

	mock.ExpectQuery(sqlSelectAPIKey).WithArgs("bad").
		WillReturnRows(sqlmock.NewRows([]string{"username", "max_bots", "admin"}))
	if ok, _, err := db.CheckApiCode(context.Background(), "bad"); ok || err != nil {
		t.Fatalf("CheckApiCode unknown = %v, %v", ok, err)
	}

	mock.ExpectQuery(sqlSelectAPIKey).WithArgs("key-2").WillReturnError(errors.New("db down"))
	if ok, _, err := db.CheckApiCode(context.Background(), "key-2"); ok || err == nil {
		t.Fatalf("CheckApiCode error = %v, %v", ok, err)
	}

	if ok, _, err := db.CheckApiCode(context.Background(), ""); ok || err != nil {
		t.Fatalf("CheckApiCode empty = %v, %v", ok, err)
	}
}

func TestSchemaBootstrapHashMatchesDocumentedPassword(t *testing.T) {
	data, err := os.ReadFile("schema.sql")
	if err != nil {
		t.Fatalf("read schema.sql: %v", err)
	}
	schema := string(data)
	want := "'" + hashPassword("MiraiLab-ChangeMe!") + "'"
	if !strings.Contains(schema, want) {
		t.Errorf("schema.sql bootstrap hash does not match documented password; want %s", want)
	}
	for _, table := range []string{"`users`", "`history`", "`whitelist`"} {
		if !strings.Contains(schema, table) {
			t.Errorf("schema.sql does not define table %s", table)
		}
	}
}
