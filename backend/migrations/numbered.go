package migrations

import _ "embed"

// Numbered is a migration that is tracked by its number in the schema_migrations table,
// not by its position in a list.
//
// The migrations in SQLite (0001 to 0019) are applied by position and recorded in PRAGMA
// user_version, so two branches that each append "the next one" give the same version to
// different schemas. From 0020 on a migration is recorded by number: branches can add
// migrations independently as long as their numbers differ, and a database applies
// whichever it has not seen yet, in ascending order.
type Numbered struct {
	Number int
	Name   string
	SQL    string
	// Position and Probe describe a migration that a branch first added to the
	// position-based list, before it was given a number here: Position is the user_version
	// that branch's gateway left behind, and Probe is a table that exists only where the
	// migration ran. A database that reports Position and has the Probe table is taken over
	// as it is: the migration is recorded under its number and user_version goes back to
	// the end of the closed list. Zero and empty for a migration that was always numbered.
	Position int
	Probe    string
}

//go:embed sqlite/0020_dashboard_auth.sql
var sqliteDashboardAuth string

//go:embed sqlite/0021_oracle.sql
var sqliteOracle string

//go:embed sqlite/0022_bans.sql
var sqliteBans string

//go:embed sqlite/0023_known_cheats.sql
var sqliteKnownCheats string

//go:embed sqlite/0024_economy.sql
var sqliteEconomy string

//go:embed sqlite/0025_learning.sql
var sqliteLearning string

//go:embed sqlite/0026_shadow.sql
var sqliteShadow string

//go:embed sqlite/0027_driver_list.sql
var sqliteDriverList string

//go:embed sqlite/0028_match_replay.sql
var sqliteMatchReplay string

//go:embed sqlite/0029_toxicity.sql
var sqliteToxicity string

//go:embed sqlite/0030_player_reports.sql
var sqlitePlayerReports string

//go:embed sqlite/0031_map_outlines.sql
var sqliteMapOutlines string

//go:embed sqlite/0032_community_review.sql
var sqliteCommunityReview string

//go:embed sqlite/0033_enforcement.sql
var sqliteEnforcement string

//go:embed sqlite/0034_client_trust.sql
var sqliteClientTrust string

//go:embed sqlite/0040_retention.sql
var sqliteRetention string

//go:embed sqlite/0050_dashboard_reauth_passkeys.sql
var sqliteDashboardReauthPasskeys string

//go:embed sqlite/0051_dashboard_audit_seal.sql
var sqliteDashboardAuditSeal string

//go:embed sqlite/0052_dashboard_login_limits.sql
var sqliteDashboardLoginLimits string

//go:embed sqlite/0053_player_tickets.sql
var sqlitePlayerTickets string

//go:embed sqlite/0070_oracle_case_queue.sql
var sqliteOracleCaseQueue string

// SQLiteNumbered lists the numbered migrations in ascending order. They run after every
// migration in SQLite.
var SQLiteNumbered = []Numbered{
	{Number: 20, Name: "dashboard_auth", SQL: sqliteDashboardAuth},
	// Was 0006 by position on the ai-engine branch.
	{Number: 21, Name: "oracle", SQL: sqliteOracle, Position: 6, Probe: "oracle_scores"},
	{Number: 22, Name: "bans", SQL: sqliteBans},
	{Number: 23, Name: "known_cheats", SQL: sqliteKnownCheats},
	{Number: 24, Name: "economy", SQL: sqliteEconomy},
	{Number: 25, Name: "learning", SQL: sqliteLearning},
	{Number: 26, Name: "shadow", SQL: sqliteShadow},
	{Number: 27, Name: "driver_list", SQL: sqliteDriverList},
	{Number: 28, Name: "match_replay", SQL: sqliteMatchReplay},
	{Number: 29, Name: "toxicity", SQL: sqliteToxicity},
	{Number: 30, Name: "player_reports", SQL: sqlitePlayerReports},
	{Number: 31, Name: "map_outlines", SQL: sqliteMapOutlines},
	{Number: 32, Name: "community_review", SQL: sqliteCommunityReview},
	{Number: 33, Name: "enforcement", SQL: sqliteEnforcement},
	{Number: 34, Name: "client_trust", SQL: sqliteClientTrust},
	{Number: 40, Name: "retention", SQL: sqliteRetention},
	{Number: 50, Name: "dashboard_reauth_passkeys", SQL: sqliteDashboardReauthPasskeys},
	{Number: 51, Name: "dashboard_audit_seal", SQL: sqliteDashboardAuditSeal},
	{Number: 52, Name: "dashboard_login_limits", SQL: sqliteDashboardLoginLimits},
	{Number: 53, Name: "player_tickets", SQL: sqlitePlayerTickets},
	{Number: 70, Name: "oracle_case_queue", SQL: sqliteOracleCaseQueue},
}
