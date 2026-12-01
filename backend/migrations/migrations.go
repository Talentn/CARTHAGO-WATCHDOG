package migrations

import _ "embed"

//go:embed postgres/0001_init.sql
var pg0001 string

//go:embed postgres/0002_ek_chain.sql
var pg0002 string

//go:embed postgres/0003_detections.sql
var pg0003 string

//go:embed postgres/0004_telemetry_v2.sql
var pg0004 string

//go:embed postgres/0005_bot_evidence.sql
var pg0005 string

//go:embed postgres/0020_dashboard_auth.sql
var pg0020 string

//go:embed postgres/0021_oracle.sql
var pg0021 string

//go:embed postgres/0022_bans.sql
var pg0022 string

//go:embed postgres/0023_known_cheats.sql
var pg0023 string

//go:embed postgres/0024_economy.sql
var pg0024 string

//go:embed postgres/0025_learning.sql
var pg0025 string

//go:embed postgres/0026_shadow.sql
var pg0026 string

//go:embed postgres/0027_driver_list.sql
var pg0027 string

//go:embed postgres/0028_match_replay.sql
var pg0028 string

//go:embed postgres/0029_toxicity.sql
var pg0029 string

//go:embed postgres/0030_player_reports.sql
var pg0030 string

//go:embed postgres/0031_map_outlines.sql
var pg0031 string

//go:embed postgres/0032_community_review.sql
var pg0032 string

//go:embed postgres/0033_enforcement.sql
var pg0033 string

//go:embed postgres/0034_client_trust.sql
var pg0034 string

//go:embed postgres/0040_retention.sql
var pg0040 string

//go:embed postgres/0050_dashboard_reauth_passkeys.sql
var pg0050 string

//go:embed postgres/0051_dashboard_audit_seal.sql
var pg0051 string

//go:embed postgres/0052_dashboard_login_limits.sql
var pg0052 string

//go:embed postgres/0053_player_tickets.sql
var pg0053 string

//go:embed postgres/0070_oracle_case_queue.sql
var pg0070 string

//go:embed postgres/0071_dma_protection.sql
var pg0071 string

// Migration is one numbered PostgreSQL schema migration tracked in schema_migrations.
type Migration struct {
	Number int
	Name   string
	SQL    string
}

// Postgres lists every schema migration in ascending order.
var Postgres = []Migration{
	{Number: 1, Name: "init", SQL: pg0001},
	{Number: 2, Name: "ek_chain", SQL: pg0002},
	{Number: 3, Name: "detections", SQL: pg0003},
	{Number: 4, Name: "telemetry_v2", SQL: pg0004},
	{Number: 5, Name: "bot_evidence", SQL: pg0005},
	{Number: 20, Name: "dashboard_auth", SQL: pg0020},
	{Number: 21, Name: "oracle", SQL: pg0021},
	{Number: 22, Name: "bans", SQL: pg0022},
	{Number: 23, Name: "known_cheats", SQL: pg0023},
	{Number: 24, Name: "economy", SQL: pg0024},
	{Number: 25, Name: "learning", SQL: pg0025},
	{Number: 26, Name: "shadow", SQL: pg0026},
	{Number: 27, Name: "driver_list", SQL: pg0027},
	{Number: 28, Name: "match_replay", SQL: pg0028},
	{Number: 29, Name: "toxicity", SQL: pg0029},
	{Number: 30, Name: "player_reports", SQL: pg0030},
	{Number: 31, Name: "map_outlines", SQL: pg0031},
	{Number: 32, Name: "community_review", SQL: pg0032},
	{Number: 33, Name: "enforcement", SQL: pg0033},
	{Number: 34, Name: "client_trust", SQL: pg0034},
	{Number: 40, Name: "retention", SQL: pg0040},
	{Number: 50, Name: "dashboard_reauth_passkeys", SQL: pg0050},
	{Number: 51, Name: "dashboard_audit_seal", SQL: pg0051},
	{Number: 52, Name: "dashboard_login_limits", SQL: pg0052},
	{Number: 53, Name: "player_tickets", SQL: pg0053},
	{Number: 70, Name: "oracle_case_queue", SQL: pg0070},
	{Number: 71, Name: "dma_protection", SQL: pg0071},
}
