package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/allodium-co/dataplane/internal/authz/rulestore"
	"github.com/allodium-co/dataplane/internal/querylog"
)

func setupCommand(ctx context.Context, args []string, getenv func(string) string, stderr io.Writer) int {
	fs := newFlagSet("setup", "Creates or converges the query_history store, its roles and Polaris's role,\n"+
		"then the access_rules store and its roles, as the Postgres admin. Reads\n"+
		"QUERY_LOG_WRITER_PASSWORD, QUERY_LOG_READER_PASSWORD, QUERY_LOG_MAINTAINER_PASSWORD,\n"+
		"POLARIS_DB_PASSWORD and ACCESS_RULES_VERIFIER_PASSWORD.", stderr)
	retention := retentionFlag(fs)
	role := fs.String("polaris-role", querylog.DefaultPolarisRole, "the role that owns Polaris's database")
	database := fs.String("polaris-database", querylog.DefaultPolarisDatabase, "Polaris's database")
	if code, done := parse(fs, args); done {
		return code
	}
	return finish("setup", setup(ctx, querylog.SetupConfig{
		WriterPassword:     getenv("QUERY_LOG_WRITER_PASSWORD"),
		ReaderPassword:     getenv("QUERY_LOG_READER_PASSWORD"),
		MaintainerPassword: getenv("QUERY_LOG_MAINTAINER_PASSWORD"),
		PolarisPassword:    getenv("POLARIS_DB_PASSWORD"),
		PolarisRole:        *role,
		PolarisDatabase:    *database,
		RetentionMonths:    *retention,
	}, getenv("ACCESS_RULES_VERIFIER_PASSWORD")))
}

func setup(ctx context.Context, cfg querylog.SetupConfig, accessRulesPassword string) error {
	if accessRulesPassword == "" {
		return errors.New("ACCESS_RULES_VERIFIER_PASSWORD is empty")
	}
	admin, err := pgx.ParseConfig("")
	if err != nil {
		return fmt.Errorf("connection settings: %w", err)
	}
	res, err := querylog.Setup(ctx, admin, cfg, time.Now())
	if err != nil {
		return err
	}
	logPartitions("setup", res)
	return rulestore.Setup(ctx, admin, accessRulesPassword)
}
